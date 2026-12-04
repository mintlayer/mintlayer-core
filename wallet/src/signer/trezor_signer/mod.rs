// Copyright (c) 2024 RBB S.r.l
// opensource@mintlayer.org
// SPDX-License-Identifier: MIT
// Licensed under the MIT License;
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// https://github.com/mintlayer/mintlayer-core/blob/master/LICENSE
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, TryLockError},
    time::Duration,
};

use async_trait::async_trait;
use itertools::{Itertools, izip};

use common::{
    address::Address,
    chain::{
        AccountCommand, AccountNonce, AccountOutPoint, AccountSpending, ChainConfig, Destination,
        OrderAccountCommand, OutPointSourceId, SighashInputCommitmentVersion,
        SignedTransactionIntent, Transaction, TxInput, TxOutput, UtxoOutPoint,
        config::ChainType,
        output_value::OutputValue,
        signature::{
            DestinationSigError,
            inputsig::{
                InputWitness,
                arbitrary_message::ArbitraryMessageSignature,
                authorize_hashed_timelock_contract_spend::AuthorizedHashedTimelockContractSpend,
                authorize_pubkey_spend::AuthorizedPublicKeySpend,
                authorize_pubkeyhash_spend::AuthorizedPublicKeyHashSpend,
                classical_multisig::{
                    authorize_classical_multisig::AuthorizedClassicalMultisigSpend,
                    multisig_partial_signature::{self, PartiallySignedMultisigChallenge},
                },
                standard_signature::StandardInputSignature,
            },
            sighash::{sighashtype::SigHashType, signature_hash},
        },
        timelock::OutputTimeLock,
        tokens::{NftIssuance, TokenId, TokenIssuance, TokenTotalSupply},
    },
    primitives::{BlockHeight, H256, Idable},
};
use crypto::key::{
    SigAuxDataProvider, Signature, SignatureError,
    extended::ExtendedPublicKey,
    hdkd::{chain_code::ChainCode, derivable::Derivable, u31::U31},
    secp256k1::{Secp256k1PublicKey, extended_keys::Secp256k1ExtendedPublicKey},
    signature::SignatureKind,
};
use logging::log;
use randomness::make_true_rng;
use serialization::Encode;
use trezor_client::{
    Features, Model,
    client::{TransactionId, mintlayer::MintlayerSignature},
    find_devices,
    protos::{
        MintlayerAccountCommandTxInput, MintlayerAccountSpendingDelegationBalance,
        MintlayerAccountTxInput, MintlayerAddressPath, MintlayerAddressType, MintlayerBurnTxOutput,
        MintlayerChainType, MintlayerChangeTokenAuthority, MintlayerChangeTokenMetadataUri,
        MintlayerConcludeOrder, MintlayerConcludeOrderV1, MintlayerCreateDelegationIdTxOutput,
        MintlayerCreateOrderTxOutput, MintlayerCreateStakePoolTxOutput,
        MintlayerDataDepositTxOutput, MintlayerDelegateStakingTxOutput, MintlayerFillOrder,
        MintlayerFillOrderV1, MintlayerFreezeOrder, MintlayerFreezeToken, MintlayerHtlcTxOutput,
        MintlayerIssueFungibleTokenTxOutput, MintlayerIssueNftTxOutput,
        MintlayerLockThenTransferTxOutput, MintlayerLockTokenSupply, MintlayerMintTokens,
        MintlayerOrderCommandTxInput, MintlayerOutputValue, MintlayerProduceBlockFromStakeTxOutput,
        MintlayerTokenOutputValue, MintlayerTokenTotalSupply, MintlayerTokenTotalSupplyType,
        MintlayerUnfreezeToken, MintlayerUnmintTokens, MintlayerUtxoType,
        features::Capability,
        mintlayer_tx_ack::{MintlayerTxInput, MintlayerTxOutput},
    },
};
use trezor_client::{
    Trezor,
    protos::{MintlayerTransferTxOutput, MintlayerUtxoTxInput},
};
use utils::ensure;
use wallet_storage::{
    WalletStorageReadLocked, WalletStorageReadUnlocked, WalletStorageWriteUnlocked,
};
use wallet_types::{
    AccountId,
    account_info::DEFAULT_ACCOUNT_INDEX,
    hw_data::{HardwareWalletData, HardwareWalletFullInfo, TrezorFullInfo},
    partially_signed_transaction::{
        OrderAdditionalInfo, PartiallySignedTransaction, PtxAdditionalInfo, TokenAdditionalInfo,
        TokensAdditionalInfo,
    },
    signature_status::SignatureStatus,
};

use crate::{
    Account, WalletError, WalletResult,
    key_chain::{AccountKeyChainImplHardware, AccountKeyChains, FoundPubKey, make_account_path},
    signer::{
        hardware_signer_utils::{
            StandaloneInput, StandaloneInputs, arbitrary_message_signature_from_raw_sig,
            sign_with_standalone_private_keys,
        },
        utils::produce_uniparty_signature_for_input,
    },
};

use super::{Signer, SignerError, SignerProvider, SignerResult, utils::is_htlc_utxo};

const REQUIRED_FIRMWARE_MAJOR_VERSION: u32 = 1;

/// The longest wait for a device operation before it is abandoned with an error.
/// Deliberately generous: an operation that requires user interaction with the
/// device is slow even when everything works.
pub const DEVICE_OPERATION_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct FoundDevice {
    pub device_name: String,
    pub device_id: String,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SelectedDevice {
    pub device_id: String,
}

/// Signer errors
#[derive(thiserror::Error, Debug, Eq, PartialEq)]
pub enum TrezorError {
    #[error("No connected Trezor device found")]
    NoDeviceFound,
    #[error("No compatible Trezor device found with Mintlayer capabilities")]
    NoCompatibleDeviceFound,
    #[error("There are multiple connected Trezor devices found {0:?}")]
    NoUniqueDeviceFound(Vec<FoundDevice>),
    #[error("Cannot get the supported features for the connected Trezor device")]
    CannotGetDeviceFeatures,
    #[error(
        "The connected Trezor device does not support the Mintlayer capabilities, please install the correct firmware"
    )]
    MintlayerFeaturesNotSupported,
    #[error("Trezor device error: {0}")]
    DeviceError(String),
    #[error("USB error while communicating with the Trezor device")]
    UsbError,
    #[error("Invalid public key returned from trezor")]
    InvalidKey,
    #[error("Invalid Signature error: {0}")]
    SignatureError(#[from] SignatureError),
    #[error("Missing multisig index for signature returned from Device")]
    MissingMultisigIndexForSignature,
    #[error("Multiple signatures returned for a single address from Device")]
    MultipleSignaturesReturned,
    #[error("A multisig signature was returned for a single address from Device")]
    MultisigSignatureReturned,
    #[error(
        "The file being loaded is a Ledger wallet and cannot be used with the connected Trezor device"
    )]
    WalletFileIsLedgerWallet,
    #[error(
        "The file being loaded is a software wallet and cannot be used with the connected Trezor device"
    )]
    WalletFileIsSoftwareWallet,
    #[error(
        "Public keys mismatch - wrong device or passphrase.\n\
         Last used device id: \"{file_device_id}\", connected device id: \"{connected_device_id}\".\n\
         Last used device name: \"{file_device_name}\", connected device name: \"{connected_device_name}\"."
    )]
    HardwareWalletDifferentMnemonicOrPassphrase {
        file_device_id: String,
        connected_device_id: String,
        file_device_name: String,
        connected_device_name: String,
    },
    #[error(
        "The file being loaded corresponds to the connected hardware wallet, but public keys are different. Maybe a wrong passphrase was entered?"
    )]
    HardwareWalletDifferentPassphrase,
    #[error("Timed out waiting for the Trezor device")]
    DeviceOperationTimeout,
    #[error("Another operation on the Trezor device is still in progress")]
    DeviceBusy,
    #[error("Missing hardware wallet data in database")]
    MissingHardwareWalletData,
    #[error("Firmware prerelease id parse error: {0}")]
    FirmwarePrereleaseIdParseError(String),
    #[error("Firmware build metadata parse error: {0}")]
    FirmwareBuildMetadataParseError(String),
    #[error(
        "Wrong firmware version, required: {required_major_version}.x.x, actual: {actual_version}"
    )]
    WrongFirmwareVersion {
        required_major_version: u32,
        actual_version: semver::Version,
    },
}

// Note:
// 1) sig_aux_data_provider is only used for signing with standalone keys.
// 2) signing with Trezor is equivalent to signing with the software signer using PredefinedSigAuxDataProvider.
pub struct TrezorSigner {
    chain_config: Arc<ChainConfig>,
    client: Arc<Mutex<Trezor>>,
    session_id: Vec<u8>,
    sig_aux_data_provider: Mutex<Box<dyn SigAuxDataProvider + Send>>,
}

impl TrezorSigner {
    pub fn new(
        chain_config: Arc<ChainConfig>,
        client: Arc<Mutex<Trezor>>,
        session_id: Vec<u8>,
    ) -> Self {
        Self::new_with_sig_aux_data_provider(
            chain_config,
            client,
            session_id,
            Box::new(make_true_rng()),
        )
    }

    pub fn new_with_sig_aux_data_provider(
        chain_config: Arc<ChainConfig>,
        client: Arc<Mutex<Trezor>>,
        session_id: Vec<u8>,
        sig_aux_data_provider: Box<dyn SigAuxDataProvider + Send>,
    ) -> Self {
        Self {
            chain_config,
            client,
            session_id,
            sig_aux_data_provider: Mutex::new(sig_aux_data_provider),
        }
    }

    /// Calls initialize on the device with the current session_id.
    ///
    /// If the operation fails due to an USB error (which may indicate a lost connection to the device),
    /// the function will attempt to reconnect to the Trezor device once before returning an error.
    ///
    /// All device I/O runs on the blocking thread pool bounded by `DEVICE_OPERATION_TIMEOUT`
    /// (see `run_device_operation`), so a wedged device cannot block the wallet task; only
    /// the local database reads in between run on the wallet task itself.
    async fn check_session(
        &mut self,
        db_tx: &mut impl WalletStorageReadLocked,
        key_chain: &impl AccountKeyChains,
    ) -> SignerResult<()> {
        let session_id = self.session_id.clone();
        let client = Arc::clone(&self.client);
        let init_result = run_device_operation(move || -> Result<(), SignerError> {
            let mut client = try_lock_client(&client)?;
            match client.init_device(Some(session_id)) {
                Ok(()) => Ok(()),
                // A USB error may indicate a lost connection to the device; keep it
                // distinguishable so the caller can attempt the reconnect below.
                Err(trezor_client::Error::TransportSendMessage(
                    trezor_client::transport::error::Error::Usb(_),
                )) => Err(TrezorError::UsbError.into()),
                Err(err) => Err(TrezorError::DeviceError(err.to_string()).into()),
            }
        })
        .await;

        match init_result {
            Ok(()) => Ok(()),
            // In case of a USB error try to reconnect, and try again
            Err(SignerError::TrezorError(TrezorError::UsbError)) => {
                // The last used device id comes from the local database, while the
                // device search and the public key check are device operations,
                // bounded like every other device I/O.
                let selected_device = match db_tx.get_hardware_wallet_data()? {
                    Some(HardwareWalletData::Trezor(data)) => SelectedDevice {
                        device_id: data.device_id,
                    },
                    _ => {
                        return Err(SignerError::TrezorError(
                            TrezorError::MissingHardwareWalletData,
                        ));
                    }
                };

                let (mut new_client, info, session_id) = run_device_operation(move || {
                    find_trezor_device(Some(selected_device)).map_err(SignerError::TrezorError)
                })
                .await?;

                let account_index = key_chain.account_index();
                let chain_config = Arc::clone(&self.chain_config);
                let (expected_pk, new_client) = run_device_operation(
                    move || -> Result<(ExtendedPublicKey, Trezor), SignerError> {
                        let expected_pk =
                            fetch_extended_pub_key(&mut new_client, &chain_config, account_index)
                                .map_err(SignerError::TrezorError)?;
                        Ok((expected_pk, new_client))
                    },
                )
                .await?;

                check_public_keys_against_key_chain(db_tx, &expected_pk, &info, key_chain)?;

                let mut client = try_lock_client(&self.client)?;
                *client = new_client;
                self.session_id = session_id;
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    /// Attempts to perform an operation on the Trezor client.
    ///
    /// The device client is synchronous, so the operation runs on the blocking
    /// thread pool bounded by `DEVICE_OPERATION_TIMEOUT`: a stuck or disconnected
    /// device reports a typed error instead of blocking the wallet task forever.
    ///
    /// If the operation fails due to an USB error (which may indicate a lost connection to the device),
    /// the function will attempt to reconnect to the Trezor device once before returning an error.
    async fn perform_trezor_operation<F, R>(
        &mut self,
        operation: F,
        db_tx: &mut impl WalletStorageReadLocked,
        key_chain: &impl AccountKeyChains,
    ) -> SignerResult<R>
    where
        F: Fn(&mut Trezor) -> Result<R, trezor_client::Error> + Send + 'static,
        R: Send + 'static,
    {
        self.check_session(db_tx, key_chain).await?;

        let client = Arc::clone(&self.client);
        run_device_operation(move || -> Result<R, SignerError> {
            let mut client = try_lock_client(&client)?;
            operation(&mut client).map_err(|e| TrezorError::DeviceError(e.to_string()).into())
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    fn make_signature<'a, 'b, F, F2>(
        &self,
        signatures: &[MintlayerSignature],
        standalone_inputs: &'a [StandaloneInput],
        destination: &'b Destination,
        sighash_type: SigHashType,
        sighash: H256,
        key_chain: &impl AccountKeyChains,
        make_witness: F,
        sign_with_standalone_private_key: F2,
    ) -> SignerResult<(Option<InputWitness>, SignatureStatus)>
    where
        F: Fn(StandardInputSignature) -> InputWitness,
        F2: Fn(&'a StandaloneInput, &'b Destination) -> SignerResult<InputWitness>,
    {
        match destination {
            Destination::AnyoneCanSpend => Ok((
                Some(InputWitness::NoSignature(None)),
                SignatureStatus::FullySigned,
            )),
            Destination::PublicKeyHash(_) => {
                if let Some(signature) = single_signature(signatures)? {
                    let pk = key_chain
                        .find_public_key(destination)
                        .ok_or(SignerError::DestinationNotFromThisWallet)?
                        .into_public_key();
                    let sig = Signature::from_raw_data(
                        &signature.signature,
                        SignatureKind::Secp256k1Schnorr,
                    )
                    .map_err(TrezorError::SignatureError)?;
                    let sig = AuthorizedPublicKeyHashSpend::new(pk, sig);
                    // The signature comes from an external device, so verify it locally
                    // before marking the input as fully signed.
                    StandardInputSignature::new(sighash_type, sig.encode()).verify_signature(
                        &self.chain_config,
                        destination,
                        &sighash,
                    )?;
                    let sig = make_witness(StandardInputSignature::new(sighash_type, sig.encode()));

                    Ok((Some(sig), SignatureStatus::FullySigned))
                } else {
                    let standalone = match standalone_inputs {
                        [] => return Ok((None, SignatureStatus::NotSigned)),
                        [standalone] => standalone,
                        _ => return Err(TrezorError::MultisigSignatureReturned.into()),
                    };

                    let sig = sign_with_standalone_private_key(standalone, destination)?;
                    Ok((Some(sig), SignatureStatus::FullySigned))
                }
            }
            Destination::PublicKey(_) => {
                if let Some(signature) = single_signature(signatures)? {
                    let sig = Signature::from_raw_data(
                        &signature.signature,
                        SignatureKind::Secp256k1Schnorr,
                    )
                    .map_err(TrezorError::SignatureError)?;
                    let sig = AuthorizedPublicKeySpend::new(sig);
                    // The signature comes from an external device, so verify it locally
                    // before marking the input as fully signed.
                    StandardInputSignature::new(sighash_type, sig.encode()).verify_signature(
                        &self.chain_config,
                        destination,
                        &sighash,
                    )?;
                    let sig = make_witness(StandardInputSignature::new(sighash_type, sig.encode()));

                    Ok((Some(sig), SignatureStatus::FullySigned))
                } else {
                    let standalone = match standalone_inputs {
                        [] => return Ok((None, SignatureStatus::NotSigned)),
                        [standalone] => standalone,
                        _ => return Err(TrezorError::MultisigSignatureReturned.into()),
                    };

                    let sig = sign_with_standalone_private_key(standalone, destination)?;
                    Ok((Some(sig), SignatureStatus::FullySigned))
                }
            }
            Destination::ClassicMultisig(_) => {
                if let Some(challenge) = key_chain.find_multisig_challenge(destination) {
                    let (current_signatures, status) = self.update_and_check_multisig(
                        signatures,
                        AuthorizedClassicalMultisigSpend::new_empty(challenge.clone()),
                        sighash,
                    )?;

                    let (current_signatures, status) = sign_with_standalone_private_keys(
                        &self.chain_config,
                        self.sig_aux_data_provider.lock().expect("poisoned mutex").as_mut(),
                        current_signatures,
                        standalone_inputs,
                        status,
                        sighash,
                    )?;

                    let sig = make_witness(StandardInputSignature::new(
                        sighash_type,
                        current_signatures.encode(),
                    ));
                    return Ok((Some(sig), status));
                }

                Ok((None, SignatureStatus::NotSigned))
            }
            Destination::ScriptHash(_) => Ok((None, SignatureStatus::NotSigned)),
        }
    }

    fn to_trezor_output_msgs(
        &self,
        ptx: &PartiallySignedTransaction,
        tokens_additional_info: &TokensAdditionalInfo,
    ) -> SignerResult<Vec<MintlayerTxOutput>> {
        ptx.tx()
            .outputs()
            .iter()
            .map(|out| {
                to_trezor_output_msg(
                    &self.chain_config,
                    out,
                    ptx.additional_info(),
                    tokens_additional_info,
                )
            })
            .collect()
    }

    fn check_signature_status(
        &self,
        sighash: H256,
        current_signatures: &AuthorizedClassicalMultisigSpend,
    ) -> Result<SignatureStatus, SignerError> {
        let msg = sighash.encode();
        let verifier = PartiallySignedMultisigChallenge::from_partial(
            &self.chain_config,
            &msg,
            current_signatures,
        )?;
        let status = match verifier.verify_signatures(&self.chain_config)? {
            multisig_partial_signature::SigsVerifyResult::CompleteAndValid => {
                SignatureStatus::FullySigned
            }
            multisig_partial_signature::SigsVerifyResult::Incomplete => {
                let challenge = current_signatures.challenge();
                SignatureStatus::PartialMultisig {
                    required_signatures: challenge.min_required_signatures(),
                    num_signatures: current_signatures.signatures().len() as u8,
                }
            }
            multisig_partial_signature::SigsVerifyResult::Invalid => {
                SignatureStatus::InvalidSignature
            }
        };
        Ok(status)
    }

    fn update_and_check_multisig(
        &self,
        signatures: &[MintlayerSignature],
        mut current_signatures: AuthorizedClassicalMultisigSpend,
        sighash: H256,
    ) -> SignerResult<(AuthorizedClassicalMultisigSpend, SignatureStatus)> {
        for sig in signatures {
            let idx = sig.multisig_idx.ok_or(TrezorError::MissingMultisigIndexForSignature)?;
            let sig = Signature::from_raw_data(&sig.signature, SignatureKind::Secp256k1Schnorr)
                .map_err(TrezorError::SignatureError)?;
            current_signatures.add_signature(idx as u8, sig);
        }

        let status = self.check_signature_status(sighash, &current_signatures)?;

        Ok((current_signatures, status))
    }
}

/// Lock the device client without waiting: a previous operation that timed out may
/// still hold the lock on the blocking thread pool, and the caller must get a typed
/// error instead of blocking the wallet task on a stuck device.
fn try_lock_client(client: &Arc<Mutex<Trezor>>) -> SignerResult<MutexGuard<'_, Trezor>> {
    match client.try_lock() {
        Ok(client) => Ok(client),
        Err(TryLockError::WouldBlock) => Err(TrezorError::DeviceBusy.into()),
        Err(TryLockError::Poisoned(_)) => panic!("poisoned lock"),
    }
}

/// Runs a blocking device operation on the blocking thread pool, bounded by
/// `DEVICE_OPERATION_TIMEOUT`: a stuck or disconnected device reports a typed error
/// instead of blocking the wallet task forever. The closure must acquire the device
/// client itself with `try_lock_client`, so an operation abandoned by this timeout
/// never blocks the wallet task waiting for the client lock.
async fn run_device_operation<F, R, E>(operation: F) -> SignerResult<R>
where
    F: FnOnce() -> Result<R, E> + Send + 'static,
    R: Send + 'static,
    E: Into<SignerError> + Send + 'static,
{
    run_device_operation_bounded(DEVICE_OPERATION_TIMEOUT, operation).await
}

/// Testable variant of [`run_device_operation`] with an explicit timeout.
async fn run_device_operation_bounded<F, R, E>(
    timeout_duration: std::time::Duration,
    operation: F,
) -> SignerResult<R>
where
    F: FnOnce() -> Result<R, E> + Send + 'static,
    R: Send + 'static,
    E: Into<SignerError> + Send + 'static,
{
    let operation = tokio::time::timeout(
        timeout_duration,
        utils::tokio_spawn_blocking(operation, "Trezor device operation"),
    )
    .await;

    match operation {
        // The inner result is the operation outcome: a device error or a busy lock.
        Ok(Ok(result)) => result.map_err(Into::into),
        Ok(Err(join_error)) => Err(TrezorError::DeviceError(join_error.to_string()).into()),
        // Note: the abandoned operation keeps running and holds the client lock
        // until the device releases it; further attempts report the device as busy
        // rather than blocking the wallet task on it.
        Err(_elapsed) => {
            log::warn!(
                "Trezor device operation timed out; the abandoned operation may still hold the device, and a wallet (or node) restart may be needed if the device does not recover"
            );
            Err(TrezorError::DeviceOperationTimeout.into())
        }
    }
}

#[async_trait]
impl Signer for TrezorSigner {
    async fn sign_tx(
        &mut self,
        ptx: PartiallySignedTransaction,
        tokens_additional_info: &TokensAdditionalInfo,
        key_chain: &(impl AccountKeyChains + Sync),
        mut db_tx: impl WalletStorageReadUnlocked + Send,
        block_height: BlockHeight,
    ) -> SignerResult<(
        PartiallySignedTransaction,
        Vec<SignatureStatus>,
        Vec<SignatureStatus>,
    )> {
        let (inputs, standalone_inputs) = to_trezor_input_msgs(
            &ptx,
            tokens_additional_info,
            key_chain,
            &self.chain_config,
            &db_tx,
        )?;
        let outputs = self.to_trezor_output_msgs(&ptx, tokens_additional_info)?;
        let utxos = to_trezor_utxo_msgs(&ptx, tokens_additional_info, &self.chain_config)?;
        let chain_type = to_trezor_chain_type(&self.chain_config);

        let input_commitment_version = self
            .chain_config
            .chainstate_upgrades()
            .version_at_height(block_height)
            .1
            .sighash_input_commitment_version();
        let input_commitment_version = match input_commitment_version {
            SighashInputCommitmentVersion::V0 => {
                trezor_client::client::SighashInputCommitmentsVersion::V0
            }
            SighashInputCommitmentVersion::V1 => {
                trezor_client::client::SighashInputCommitmentsVersion::V1
            }
        };

        let new_signatures = self
            .perform_trezor_operation(
                move |client| {
                    client.mintlayer_sign_tx(
                        chain_type,
                        inputs.clone(),
                        outputs.clone(),
                        utxos.clone(),
                        input_commitment_version,
                    )
                },
                &mut db_tx,
                key_chain,
            )
            .await?;

        let input_commitments =
            ptx.make_sighash_input_commitments_at_height(&self.chain_config, block_height)?;

        let (witnesses, prev_statuses, new_statuses) = itertools::process_results(
            izip!(
                ptx.witnesses(),
                ptx.input_utxos(),
                ptx.destinations(),
                ptx.htlc_secrets()
            )
            .enumerate()
            .map(|(input_index, (witness, input_utxo, destination, htlc_secret))| -> SignerResult<_> {
                let is_htlc_input = input_utxo.as_ref().is_some_and(is_htlc_utxo);
                let make_witness = |sig: StandardInputSignature| {
                    let sig = if is_htlc_input {
                        let sighash_type = sig.sighash_type();
                        let spend = if let Some(htlc_secret) = htlc_secret {
                            AuthorizedHashedTimelockContractSpend::Spend(
                                htlc_secret.clone(),
                                sig.into_raw_signature(),
                            )
                        } else {
                            AuthorizedHashedTimelockContractSpend::Refund(sig.into_raw_signature())
                        };

                        let serialized_spend = spend.encode();
                        StandardInputSignature::new(sighash_type, serialized_spend)
                    }
                    else {
                        sig
                    };

                    InputWitness::Standard(sig)
                };

                let sign_with_standalone_private_key = |standalone: &StandaloneInput, destination: &Destination| {
                    produce_uniparty_signature_for_input(
                        is_htlc_input,
                        htlc_secret.clone(),
                        &standalone.private_key,
                        destination.clone(),
                        ptx.tx(),
                        &input_commitments,
                        input_index,
                        self.sig_aux_data_provider.lock().expect("poisoned mutex").as_mut()
                    )
                };

                let input_utxo = &ptx.input_utxos()[input_index];

                match witness {
                    Some(w) => match w {
                        InputWitness::NoSignature(_) => Ok((
                            Some(w.clone()),
                            SignatureStatus::FullySigned,
                            SignatureStatus::FullySigned,
                        )),
                        InputWitness::Standard(sig) => match destination {
                            Some(destination) => {
                                if tx_verifier::input_check::signature_only_check::verify_tx_signature(
                                    &self.chain_config,
                                    destination,
                                    &ptx,
                                    &input_commitments,
                                    input_index,
                                    input_utxo.clone()
                                )
                                .is_ok()
                                {
                                    Ok((
                                        Some(w.clone()),
                                        SignatureStatus::FullySigned,
                                        SignatureStatus::FullySigned,
                                    ))
                                } else if let Destination::ClassicMultisig(_) = destination {
                                    let sighash = signature_hash(
                                        sig.sighash_type(),
                                        ptx.tx(),
                                        &input_commitments,
                                        input_index,
                                    )?;

                                    let current_signatures = if is_htlc_input {
                                        let htlc_spend = AuthorizedHashedTimelockContractSpend::from_data(sig.raw_signature())?;
                                        match htlc_spend {
                                            AuthorizedHashedTimelockContractSpend::Spend(_, _) => {
                                                return Err(SignerError::HtlcRefundExpectedForMultisig);
                                            },
                                            AuthorizedHashedTimelockContractSpend::Refund(raw_sig) => {
                                                AuthorizedClassicalMultisigSpend::from_data(&raw_sig)?
                                            },
                                        }
                                    } else {
                                        AuthorizedClassicalMultisigSpend::from_data(sig.raw_signature())?
                                    };

                                    let previous_status = SignatureStatus::PartialMultisig {
                                        required_signatures: current_signatures
                                            .challenge()
                                            .min_required_signatures(),
                                        num_signatures: current_signatures.signatures().len() as u8,
                                    };

                                    let (current_signatures, new_status) = if let Some(signatures) = new_signatures.get(input_index)
                                    {
                                        self.update_and_check_multisig(signatures, current_signatures, sighash)?
                                    } else {
                                        (current_signatures, previous_status)
                                    };

                                    let (current_signatures, new_status) =
                                        sign_with_standalone_private_keys(
                                            &self.chain_config,
                                            self.sig_aux_data_provider.lock().expect("poisoned mutex").as_mut(),
                                            current_signatures,
                                            standalone_inputs.get(&(input_index as u32)).map_or(&[], |x| x.as_slice()),
                                            new_status,
                                            sighash
                                        )?;

                                    let sighash_type = SigHashType::all();
                                    let sig = make_witness(StandardInputSignature::new(
                                        sighash_type,
                                        current_signatures.encode(),
                                    ));

                                    Ok((Some(sig), previous_status, new_status))
                                } else {
                                    Ok((
                                        None,
                                        SignatureStatus::InvalidSignature,
                                        SignatureStatus::NotSigned,
                                    ))
                                }
                            }
                            None => Ok((
                                Some(w.clone()),
                                SignatureStatus::UnknownSignature,
                                SignatureStatus::UnknownSignature,
                            )),
                        },
                    },
                    None => match (destination, new_signatures.get(input_index)) {
                        (Some(destination), Some(sig)) => {
                            let sighash_type = SigHashType::all();
                            let sighash = signature_hash(sighash_type, ptx.tx(), &input_commitments, input_index)?;
                            let (sig, status) = self.make_signature(
                                sig,
                                standalone_inputs.get(&(input_index as u32)).map_or(&[], |x| x.as_slice()),
                                destination,
                                sighash_type,
                                sighash,
                                key_chain,
                                make_witness,
                                sign_with_standalone_private_key,
                            )?;
                            Ok((sig, SignatureStatus::NotSigned, status))
                        }
                        (Some(destination), None) => {
                            let standalone = match standalone_inputs.get(&(input_index as u32)).map(|x| x.as_slice()) {
                                Some([standalone]) => standalone,
                                Some(_) => return Err(TrezorError::MultisigSignatureReturned.into()),
                                None => return Ok((None, SignatureStatus::NotSigned, SignatureStatus::NotSigned))
                            };

                            let sig = produce_uniparty_signature_for_input(
                                is_htlc_input,
                                htlc_secret.clone(),
                                &standalone.private_key,
                                destination.clone(),
                                ptx.tx(),
                                &input_commitments,
                                input_index,
                                self.sig_aux_data_provider.lock().expect("poisoned mutex").as_mut()
                            )?;

                            Ok((Some(sig), SignatureStatus::NotSigned, SignatureStatus::FullySigned))
                        }
                        (None, _) => {
                            Ok((None, SignatureStatus::NotSigned, SignatureStatus::NotSigned))
                        }
                    },
                }
            }),
            |iter| iter.multiunzip()
        )?;

        Ok((ptx.with_witnesses(witnesses)?, prev_statuses, new_statuses))
    }

    async fn sign_challenge(
        &mut self,
        message: &[u8],
        destination: &Destination,
        key_chain: &(impl AccountKeyChains + Sync),
        mut db_tx: impl WalletStorageReadUnlocked + Send,
    ) -> SignerResult<ArbitraryMessageSignature> {
        match key_chain.find_public_key(destination) {
            Some(FoundPubKey::Hierarchy(xpub)) => {
                let address_n: Vec<_> = xpub
                    .get_derivation_path()
                    .as_slice()
                    .iter()
                    .map(|c| c.into_encoded_index())
                    .collect();

                let addr_type = match destination {
                    Destination::PublicKey(_) => MintlayerAddressType::PUBLIC_KEY,
                    Destination::PublicKeyHash(_) => MintlayerAddressType::PUBLIC_KEY_HASH,
                    Destination::AnyoneCanSpend => {
                        return Err(SignerError::SigningError(
                            DestinationSigError::AttemptedToProduceSignatureForAnyoneCanSpend,
                        ))
                    }
                    Destination::ClassicMultisig(_) => {
                        return Err(SignerError::SigningError(
                            DestinationSigError::AttemptedToProduceClassicalMultisigSignatureInUnipartySignatureCode,
                        ))
                    }
                    Destination::ScriptHash(_) => {
                        return Err(SignerError::SigningError(
                            DestinationSigError::Unsupported,
                        ))
                    }
                };

                let chain_type = to_trezor_chain_type(&self.chain_config);
                let message = message.to_vec();

                let sig = self
                    .perform_trezor_operation(
                        move |client| {
                            client.mintlayer_sign_message(
                                chain_type,
                                address_n.clone(),
                                addr_type,
                                message.clone(),
                            )
                        },
                        &mut db_tx,
                        key_chain,
                    )
                    .await?;

                arbitrary_message_signature_from_raw_sig(&sig, destination.into(), xpub)
            }
            Some(FoundPubKey::Standalone(acc_public_key)) => {
                let standalone_pk = db_tx
                    .get_account_standalone_private_key(&acc_public_key)?
                    .ok_or(SignerError::DestinationNotFromThisWallet)?;

                let sig = ArbitraryMessageSignature::produce_uniparty_signature(
                    &standalone_pk,
                    destination,
                    message,
                    self.sig_aux_data_provider.lock().expect("poisoned mutex").as_mut(),
                )?;
                Ok(sig)
            }
            None => Err(SignerError::DestinationNotFromThisWallet),
        }
    }

    async fn sign_transaction_intent(
        &mut self,
        transaction: &Transaction,
        input_destinations: &[Destination],
        intent: &str,
        key_chain: &(impl AccountKeyChains + Sync),
        mut db_tx: impl WalletStorageReadUnlocked + Send,
    ) -> SignerResult<SignedTransactionIntent> {
        let tx_id = transaction.get_id();
        let message_to_sign = SignedTransactionIntent::get_message_to_sign(intent, &tx_id);

        let mut signatures = Vec::with_capacity(input_destinations.len());
        for dest in input_destinations {
            let dest = SignedTransactionIntent::normalize_destination(dest);
            let sig = self
                .sign_challenge(message_to_sign.as_bytes(), &dest, key_chain, &mut db_tx)
                .await?;
            signatures.push(sig.into_raw());
        }

        Ok(SignedTransactionIntent::from_components(
            message_to_sign,
            signatures,
            input_destinations,
            &self.chain_config,
        )?)
    }
}

fn to_trezor_input_msgs(
    ptx: &PartiallySignedTransaction,
    tokens_additional_info: &TokensAdditionalInfo,
    key_chain: &impl AccountKeyChains,
    chain_config: &ChainConfig,
    db_tx: &impl WalletStorageReadUnlocked,
) -> SignerResult<(Vec<MintlayerTxInput>, StandaloneInputs)> {
    let res: (Vec<_>, BTreeMap<_, _>) = itertools::process_results(
        ptx.tx().inputs().iter().zip(ptx.destinations()).enumerate().map(
            |(idx, (inp, dest))| -> SignerResult<_> {
                let (address_paths, standalone_inputs) =
                    dest.as_ref().map_or(Ok((vec![], vec![])), |dest| {
                        destination_to_address_paths(key_chain, dest, db_tx)
                    })?;

                let input = match inp {
                    TxInput::Utxo(outpoint) => to_trezor_utxo_input(outpoint, address_paths),
                    TxInput::Account(outpoint) => {
                        to_trezor_account_input(chain_config, address_paths, outpoint)
                    }
                    TxInput::AccountCommand(nonce, command) => to_trezor_account_command_input(
                        chain_config,
                        address_paths,
                        nonce,
                        command,
                        ptx.additional_info(),
                        tokens_additional_info,
                    ),
                    TxInput::OrderAccountCommand(command) => to_trezor_order_command_input(
                        chain_config,
                        address_paths,
                        command,
                        ptx.additional_info(),
                        tokens_additional_info,
                    ),
                }?;

                Ok((input, (idx as u32, standalone_inputs)))
            },
        ),
        |iter| iter.unzip(),
    )?;

    Ok(res)
}

fn to_trezor_account_command_input(
    chain_config: &ChainConfig,
    address_paths: Vec<MintlayerAddressPath>,
    nonce: &AccountNonce,
    command: &AccountCommand,
    ptx_additional_info: &PtxAdditionalInfo,
    tokens_additional_info: &TokensAdditionalInfo,
) -> SignerResult<MintlayerTxInput> {
    let mut inp_req = MintlayerAccountCommandTxInput::new();
    inp_req.addresses = address_paths;
    inp_req.set_nonce(nonce.value());
    match command {
        AccountCommand::MintTokens(token_id, amount) => {
            let mut req = MintlayerMintTokens::new();
            req.set_token_id(Address::new(chain_config, *token_id)?.into_string());
            req.set_amount(amount.into_atoms().to_be_bytes().to_vec());

            inp_req.mint = Some(req).into();
        }
        AccountCommand::UnmintTokens(token_id) => {
            let mut req = MintlayerUnmintTokens::new();
            req.set_token_id(Address::new(chain_config, *token_id)?.into_string());

            inp_req.unmint = Some(req).into();
        }
        AccountCommand::FreezeToken(token_id, unfreezable) => {
            let mut req = MintlayerFreezeToken::new();
            req.set_token_id(Address::new(chain_config, *token_id)?.into_string());
            req.set_is_token_unfreezable(unfreezable.as_bool());

            inp_req.freeze_token = Some(req).into();
        }
        AccountCommand::UnfreezeToken(token_id) => {
            let mut req = MintlayerUnfreezeToken::new();
            req.set_token_id(Address::new(chain_config, *token_id)?.into_string());

            inp_req.unfreeze_token = Some(req).into();
        }
        AccountCommand::LockTokenSupply(token_id) => {
            let mut req = MintlayerLockTokenSupply::new();
            req.set_token_id(Address::new(chain_config, *token_id)?.into_string());

            inp_req.lock_token_supply = Some(req).into();
        }
        AccountCommand::ChangeTokenAuthority(token_id, dest) => {
            let mut req = MintlayerChangeTokenAuthority::new();
            req.set_token_id(Address::new(chain_config, *token_id)?.into_string());
            req.set_destination(Address::new(chain_config, dest.clone())?.into_string());

            inp_req.change_token_authority = Some(req).into();
        }
        AccountCommand::ChangeTokenMetadataUri(token_id, uri) => {
            let mut req = MintlayerChangeTokenMetadataUri::new();
            req.set_token_id(Address::new(chain_config, *token_id)?.into_string());
            req.set_metadata_uri(uri.clone());

            inp_req.change_token_metadata_uri = Some(req).into();
        }
        AccountCommand::ConcludeOrder(order_id) => {
            let mut req = MintlayerConcludeOrder::new();
            req.set_order_id(Address::new(chain_config, *order_id)?.into_string());

            let OrderAdditionalInfo {
                initially_asked,
                initially_given,
                ask_balance,
                give_balance,
            } = ptx_additional_info
                .get_order_info(order_id)
                .ok_or(SignerError::MissingTxExtraInfo)?;

            req.initially_asked = Some(to_trezor_output_value(
                initially_asked,
                tokens_additional_info,
                chain_config,
            )?)
            .into();
            req.initially_given = Some(to_trezor_output_value(
                initially_given,
                tokens_additional_info,
                chain_config,
            )?)
            .into();
            req.ask_balance = Some(ask_balance.into_atoms().to_be_bytes().to_vec());
            req.give_balance = Some(give_balance.into_atoms().to_be_bytes().to_vec());

            inp_req.conclude_order = Some(req).into();
        }
        AccountCommand::FillOrder(order_id, amount, dest) => {
            let mut req = MintlayerFillOrder::new();
            req.set_order_id(Address::new(chain_config, *order_id)?.into_string());
            req.set_amount(amount.into_atoms().to_be_bytes().to_vec());
            req.set_destination(Address::new(chain_config, dest.clone())?.into_string());

            let OrderAdditionalInfo {
                initially_asked,
                initially_given,
                ask_balance,
                give_balance,
            } = ptx_additional_info
                .get_order_info(order_id)
                .ok_or(SignerError::MissingTxExtraInfo)?;

            req.initially_asked = Some(to_trezor_output_value(
                initially_asked,
                tokens_additional_info,
                chain_config,
            )?)
            .into();
            req.initially_given = Some(to_trezor_output_value(
                initially_given,
                tokens_additional_info,
                chain_config,
            )?)
            .into();
            req.ask_balance = Some(ask_balance.into_atoms().to_be_bytes().to_vec());
            req.give_balance = Some(give_balance.into_atoms().to_be_bytes().to_vec());

            inp_req.fill_order = Some(req).into();
        }
    }
    let mut inp = MintlayerTxInput::new();
    inp.account_command = Some(inp_req).into();
    Ok(inp)
}

fn to_trezor_order_command_input(
    chain_config: &ChainConfig,
    address_paths: Vec<MintlayerAddressPath>,
    command: &OrderAccountCommand,
    ptx_additional_info: &PtxAdditionalInfo,
    tokens_additional_info: &TokensAdditionalInfo,
) -> SignerResult<MintlayerTxInput> {
    let mut inp_req = MintlayerOrderCommandTxInput::new();
    inp_req.addresses = address_paths;
    match command {
        OrderAccountCommand::FreezeOrder(order_id) => {
            let mut req = MintlayerFreezeOrder::new();
            req.set_order_id(Address::new(chain_config, *order_id)?.into_string());

            inp_req.freeze = Some(req).into();
        }
        OrderAccountCommand::ConcludeOrder(order_id) => {
            let mut req = MintlayerConcludeOrderV1::new();
            req.set_order_id(Address::new(chain_config, *order_id)?.into_string());

            let OrderAdditionalInfo {
                initially_asked,
                initially_given,
                ask_balance,
                give_balance,
            } = ptx_additional_info
                .get_order_info(order_id)
                .ok_or(SignerError::MissingTxExtraInfo)?;

            req.initially_asked = Some(to_trezor_output_value(
                initially_asked,
                tokens_additional_info,
                chain_config,
            )?)
            .into();
            req.initially_given = Some(to_trezor_output_value(
                initially_given,
                tokens_additional_info,
                chain_config,
            )?)
            .into();
            req.ask_balance = Some(ask_balance.into_atoms().to_be_bytes().to_vec());
            req.give_balance = Some(give_balance.into_atoms().to_be_bytes().to_vec());

            inp_req.conclude = Some(req).into();
        }
        OrderAccountCommand::FillOrder(order_id, amount) => {
            let mut req = MintlayerFillOrderV1::new();
            req.set_order_id(Address::new(chain_config, *order_id)?.into_string());
            req.set_amount(amount.into_atoms().to_be_bytes().to_vec());

            let OrderAdditionalInfo {
                initially_asked,
                initially_given,
                ask_balance: _,
                give_balance: _,
            } = ptx_additional_info
                .get_order_info(order_id)
                .ok_or(SignerError::MissingTxExtraInfo)?;

            req.initially_asked = Some(to_trezor_output_value(
                initially_asked,
                tokens_additional_info,
                chain_config,
            )?)
            .into();

            req.initially_given = Some(to_trezor_output_value(
                initially_given,
                tokens_additional_info,
                chain_config,
            )?)
            .into();

            inp_req.fill = Some(req).into();
        }
    }
    let mut inp = MintlayerTxInput::new();
    inp.order_command = Some(inp_req).into();
    Ok(inp)
}

fn to_trezor_account_input(
    chain_config: &ChainConfig,
    address_paths: Vec<MintlayerAddressPath>,
    outpoint: &AccountOutPoint,
) -> SignerResult<MintlayerTxInput> {
    let mut inp_req = MintlayerAccountTxInput::new();
    inp_req.addresses = address_paths;
    inp_req.set_nonce(outpoint.nonce().value());
    match outpoint.account() {
        AccountSpending::DelegationBalance(delegation_id, amount) => {
            let mut deleg_balance_req = MintlayerAccountSpendingDelegationBalance::new();
            deleg_balance_req
                .set_delegation_id(Address::new(chain_config, *delegation_id)?.into_string());
            deleg_balance_req.set_amount(amount.into_atoms().to_be_bytes().to_vec());
            inp_req.delegation_balance = Some(deleg_balance_req).into();
        }
    }
    let mut inp = MintlayerTxInput::new();
    inp.account = Some(inp_req).into();
    Ok(inp)
}

fn to_trezor_utxo_input(
    outpoint: &UtxoOutPoint,
    address_paths: Vec<MintlayerAddressPath>,
) -> SignerResult<MintlayerTxInput> {
    let mut inp_req = MintlayerUtxoTxInput::new();
    let id = match outpoint.source_id() {
        OutPointSourceId::Transaction(id) => {
            inp_req.set_type(MintlayerUtxoType::TRANSACTION);
            id.to_hash().0
        }
        OutPointSourceId::BlockReward(id) => {
            inp_req.set_type(MintlayerUtxoType::BLOCK);
            id.to_hash().0
        }
    };
    inp_req.set_prev_hash(id.to_vec());
    inp_req.set_prev_index(outpoint.output_index());

    inp_req.addresses = address_paths;

    let mut inp = MintlayerTxInput::new();
    inp.utxo = Some(inp_req).into();
    Ok(inp)
}

/// Find the derivation paths to the key in the destination, or multiple in the case of a multisig
fn destination_to_address_paths(
    key_chain: &impl AccountKeyChains,
    dest: &Destination,
    db_tx: &impl WalletStorageReadUnlocked,
) -> SignerResult<(Vec<MintlayerAddressPath>, Vec<StandaloneInput>)> {
    destination_to_address_paths_impl(key_chain, dest, None, db_tx)
}

fn destination_to_address_paths_impl(
    key_chain: &impl AccountKeyChains,
    dest: &Destination,
    multisig_idx: Option<u32>,
    db_tx: &impl WalletStorageReadUnlocked,
) -> SignerResult<(Vec<MintlayerAddressPath>, Vec<StandaloneInput>)> {
    match key_chain.find_public_key(dest) {
        Some(FoundPubKey::Hierarchy(xpub)) => {
            let address_n = xpub
                .get_derivation_path()
                .as_slice()
                .iter()
                .map(|c| c.into_encoded_index())
                .collect();
            Ok((
                vec![MintlayerAddressPath {
                    address_n,
                    multisig_idx,
                    ..Default::default()
                }],
                vec![],
            ))
        }
        Some(FoundPubKey::Standalone(acc_public_key)) => {
            let standalone_input =
                db_tx.get_account_standalone_private_key(&acc_public_key)?.map(|private_key| {
                    StandaloneInput {
                        multisig_idx,
                        private_key,
                    }
                });
            Ok((vec![], standalone_input.into_iter().collect()))
        }
        None if multisig_idx.is_none() => {
            if let Some(challenge) = key_chain.find_multisig_challenge(dest) {
                let (x, y): (Vec<_>, Vec<_>) = itertools::process_results(
                    challenge.public_keys().iter().enumerate().map(|(idx, pk)| {
                        destination_to_address_paths_impl(
                            key_chain,
                            &Destination::PublicKey(pk.clone()),
                            Some(idx as u32),
                            db_tx,
                        )
                    }),
                    |iter| iter.unzip(),
                )?;

                Ok((
                    x.into_iter().flatten().collect(),
                    y.into_iter().flatten().collect(),
                ))
            } else {
                Ok((vec![], vec![]))
            }
        }
        None => Ok((vec![], vec![])),
    }
}

fn to_trezor_output_value(
    output_value: &OutputValue,
    tokens_additional_info: &TokensAdditionalInfo,
    chain_config: &ChainConfig,
) -> SignerResult<MintlayerOutputValue> {
    to_trezor_output_value_with_token_info(
        output_value,
        |token_id| tokens_additional_info.get_info(&token_id),
        chain_config,
    )
}

fn to_trezor_utxo_msgs(
    ptx: &PartiallySignedTransaction,
    tokens_additional_info: &TokensAdditionalInfo,
    chain_config: &ChainConfig,
) -> SignerResult<BTreeMap<TransactionId, BTreeMap<u32, MintlayerTxOutput>>> {
    let mut utxos: BTreeMap<TransactionId, BTreeMap<u32, MintlayerTxOutput>> = BTreeMap::new();

    for (utxo, inp) in ptx.input_utxos().iter().zip(ptx.tx().inputs()) {
        match inp {
            TxInput::Utxo(outpoint) => {
                let utxo = utxo.as_ref().ok_or(SignerError::MissingUtxo)?;
                let id = match outpoint.source_id() {
                    OutPointSourceId::Transaction(id) => id.to_hash().0,
                    OutPointSourceId::BlockReward(id) => id.to_hash().0,
                };
                let out = to_trezor_output_msg(
                    chain_config,
                    utxo,
                    ptx.additional_info(),
                    tokens_additional_info,
                )?;

                let entry_replaced =
                    utxos.entry(id).or_default().insert(outpoint.output_index(), out).is_some();
                // Note: technically this check is redundant, because the tx will be invalid anyway.
                // But when this happens, it may be rather hard to understand why the trezor signer
                // produces a different signature compared to the software signer, especially in
                // tests, where the tx validity is not always fully checked. So it's better to
                // fail early in such a case.
                ensure!(
                    !entry_replaced,
                    SignerError::DuplicateUtxoInput(outpoint.clone())
                );
            }
            TxInput::Account(_)
            | TxInput::AccountCommand(_, _)
            | TxInput::OrderAccountCommand(_) => {}
        }
    }

    Ok(utxos)
}

fn to_trezor_output_msg(
    chain_config: &ChainConfig,
    out: &TxOutput,
    ptx_additional_info: &PtxAdditionalInfo,
    tokens_additional_info: &TokensAdditionalInfo,
) -> SignerResult<MintlayerTxOutput> {
    let res = match out {
        TxOutput::Transfer(value, dest) => {
            let mut out_req = MintlayerTransferTxOutput::new();
            out_req.value = Some(to_trezor_output_value(
                value,
                tokens_additional_info,
                chain_config,
            )?)
            .into();
            out_req.set_address(Address::new(chain_config, dest.clone())?.into_string());

            let mut out = MintlayerTxOutput::new();
            out.transfer = Some(out_req).into();
            out
        }
        TxOutput::LockThenTransfer(value, dest, lock) => {
            let mut out_req = MintlayerLockThenTransferTxOutput::new();
            out_req.value = Some(to_trezor_output_value(
                value,
                tokens_additional_info,
                chain_config,
            )?)
            .into();
            out_req.set_address(Address::new(chain_config, dest.clone())?.into_string());

            out_req.lock = Some(to_trezor_output_lock(lock)).into();

            let mut out = MintlayerTxOutput::new();
            out.lock_then_transfer = Some(out_req).into();
            out
        }
        TxOutput::Burn(value) => {
            let mut out_req = MintlayerBurnTxOutput::new();
            out_req.value = Some(to_trezor_output_value(
                value,
                tokens_additional_info,
                chain_config,
            )?)
            .into();

            let mut out = MintlayerTxOutput::new();
            out.burn = Some(out_req).into();
            out
        }
        TxOutput::CreateDelegationId(dest, pool_id) => {
            let mut out_req = MintlayerCreateDelegationIdTxOutput::new();
            out_req.set_pool_id(Address::new(chain_config, *pool_id)?.into_string());
            out_req.set_destination(Address::new(chain_config, dest.clone())?.into_string());
            let mut out = MintlayerTxOutput::new();
            out.create_delegation_id = Some(out_req).into();
            out
        }
        TxOutput::DelegateStaking(amount, delegation_id) => {
            let mut out_req = MintlayerDelegateStakingTxOutput::new();
            out_req.set_delegation_id(Address::new(chain_config, *delegation_id)?.into_string());
            out_req.set_amount(amount.into_atoms().to_be_bytes().to_vec());
            let mut out = MintlayerTxOutput::new();
            out.delegate_staking = Some(out_req).into();
            out
        }
        TxOutput::CreateStakePool(pool_id, pool_data) => {
            let mut out_req = MintlayerCreateStakePoolTxOutput::new();
            out_req.set_pool_id(Address::new(chain_config, *pool_id)?.into_string());

            out_req.set_pledge(pool_data.pledge().into_atoms().to_be_bytes().to_vec());
            out_req
                .set_staker(Address::new(chain_config, pool_data.staker().clone())?.into_string());
            out_req.set_decommission_key(
                Address::new(chain_config, pool_data.decommission_key().clone())?.into_string(),
            );
            out_req.set_vrf_public_key(
                Address::new(chain_config, pool_data.vrf_public_key().clone())?.into_string(),
            );
            out_req
                .set_cost_per_block(pool_data.cost_per_block().into_atoms().to_be_bytes().to_vec());
            out_req.set_margin_ratio_per_thousand(
                pool_data.margin_ratio_per_thousand().as_per_thousand_int() as u32,
            );

            let mut out = MintlayerTxOutput::new();
            out.create_stake_pool = Some(out_req).into();
            out
        }
        TxOutput::ProduceBlockFromStake(dest, pool_id) => {
            let mut out_req = MintlayerProduceBlockFromStakeTxOutput::new();
            out_req.set_pool_id(Address::new(chain_config, *pool_id)?.into_string());
            out_req.set_destination(Address::new(chain_config, dest.clone())?.into_string());
            let staker_balance = ptx_additional_info
                .get_pool_info(pool_id)
                .ok_or(SignerError::MissingTxExtraInfo)?
                .staker_balance;
            out_req.set_staker_balance(staker_balance.into_atoms().to_be_bytes().to_vec());
            let mut out = MintlayerTxOutput::new();
            out.produce_block_from_stake = Some(out_req).into();
            out
        }
        TxOutput::IssueFungibleToken(token_data) => {
            let mut out_req = MintlayerIssueFungibleTokenTxOutput::new();

            match token_data.as_ref() {
                TokenIssuance::V1(data) => {
                    out_req.set_authority(
                        Address::new(chain_config, data.authority.clone())?.into_string(),
                    );
                    out_req.set_token_ticker(data.token_ticker.clone());
                    out_req.set_metadata_uri(data.metadata_uri.clone());
                    out_req.set_number_of_decimals(data.number_of_decimals as u32);
                    out_req.set_is_freezable(data.is_freezable.as_bool());
                    let mut total_supply = MintlayerTokenTotalSupply::new();
                    match data.total_supply {
                        TokenTotalSupply::Lockable => {
                            total_supply.set_type(MintlayerTokenTotalSupplyType::LOCKABLE)
                        }
                        TokenTotalSupply::Unlimited => {
                            total_supply.set_type(MintlayerTokenTotalSupplyType::UNLIMITED)
                        }
                        TokenTotalSupply::Fixed(amount) => {
                            total_supply.set_type(MintlayerTokenTotalSupplyType::FIXED);
                            total_supply
                                .set_fixed_amount(amount.into_atoms().to_be_bytes().to_vec());
                        }
                    }
                    out_req.total_supply = Some(total_supply).into();
                }
            };

            let mut out = MintlayerTxOutput::new();
            out.issue_fungible_token = Some(out_req).into();
            out
        }
        TxOutput::IssueNft(token_id, nft_data, dest) => {
            let mut out_req = MintlayerIssueNftTxOutput::new();
            out_req.set_token_id(Address::new(chain_config, *token_id)?.into_string());
            out_req.set_destination(Address::new(chain_config, dest.clone())?.into_string());
            match nft_data.as_ref() {
                NftIssuance::V0(data) => {
                    out_req.set_name(data.metadata.name.clone());
                    out_req.set_ticker(data.metadata.ticker().clone());
                    out_req.set_icon_uri(
                        data.metadata.icon_uri().as_ref().clone().unwrap_or_default(),
                    );
                    out_req.set_media_uri(
                        data.metadata.media_uri().as_ref().clone().unwrap_or_default(),
                    );
                    out_req.set_media_hash(data.metadata.media_hash().clone());
                    out_req.set_additional_metadata_uri(
                        data.metadata
                            .additional_metadata_uri()
                            .as_ref()
                            .clone()
                            .unwrap_or_default(),
                    );
                    out_req.set_description(data.metadata.description.clone());
                    if let Some(creator) = data.metadata.creator() {
                        out_req.set_creator(
                            Address::new(
                                chain_config,
                                Destination::PublicKey(creator.public_key.clone()),
                            )?
                            .into_string(),
                        );
                    }
                }
            };
            let mut out = MintlayerTxOutput::new();
            out.issue_nft = Some(out_req).into();
            out
        }
        TxOutput::DataDeposit(data) => {
            let mut out_req = MintlayerDataDepositTxOutput::new();
            out_req.set_data(data.clone());
            let mut out = MintlayerTxOutput::new();
            out.data_deposit = Some(out_req).into();
            out
        }
        TxOutput::Htlc(value, lock) => {
            let mut out_req = MintlayerHtlcTxOutput::new();
            out_req.value = Some(to_trezor_output_value(
                value,
                tokens_additional_info,
                chain_config,
            )?)
            .into();
            out_req.secret_hash = Some(lock.secret_hash.as_bytes().to_vec());

            out_req
                .set_spend_key(Address::new(chain_config, lock.spend_key.clone())?.into_string());
            out_req
                .set_refund_key(Address::new(chain_config, lock.refund_key.clone())?.into_string());

            out_req.refund_timelock = Some(to_trezor_output_lock(&lock.refund_timelock)).into();

            let mut out = MintlayerTxOutput::new();
            out.htlc = Some(out_req).into();
            out
        }
        TxOutput::CreateOrder(data) => {
            let mut out_req = MintlayerCreateOrderTxOutput::new();

            out_req.set_conclude_key(
                Address::new(chain_config, data.conclude_key().clone())?.into_string(),
            );

            out_req.ask = Some(to_trezor_output_value(
                data.ask(),
                tokens_additional_info,
                chain_config,
            )?)
            .into();
            out_req.give = Some(to_trezor_output_value(
                data.give(),
                tokens_additional_info,
                chain_config,
            )?)
            .into();

            let mut out = MintlayerTxOutput::new();
            out.create_order = Some(out_req).into();
            out
        }
    };
    Ok(res)
}

fn to_trezor_output_value_with_token_info<'a, F>(
    value: &OutputValue,
    additional_info: F,
    chain_config: &ChainConfig,
) -> Result<MintlayerOutputValue, SignerError>
where
    F: Fn(TokenId) -> Option<&'a TokenAdditionalInfo>,
{
    match value {
        OutputValue::Coin(amount) => {
            let mut value = MintlayerOutputValue::new();
            value.set_amount(amount.into_atoms().to_be_bytes().to_vec());
            Ok(value)
        }
        OutputValue::TokenV1(token_id, amount) => {
            let mut value = MintlayerOutputValue::new();
            value.set_amount(amount.into_atoms().to_be_bytes().to_vec());
            let info = additional_info(*token_id).ok_or(SignerError::MissingTxExtraInfo)?;

            let mut token_value = MintlayerTokenOutputValue::new();
            token_value.set_token_id(Address::new(chain_config, *token_id)?.into_string());
            token_value.set_number_of_decimals(info.num_decimals as u32);
            token_value.set_token_ticker(info.ticker.clone());
            value.token = Some(token_value).into();
            Ok(value)
        }
        OutputValue::TokenV0(_) => Err(SignerError::UnsupportedTokensV0),
    }
}

fn to_trezor_output_lock(lock: &OutputTimeLock) -> trezor_client::protos::MintlayerOutputTimeLock {
    let mut lock_req = trezor_client::protos::MintlayerOutputTimeLock::new();
    match lock {
        OutputTimeLock::UntilTime(time) => {
            lock_req.set_until_time(time.as_int_seconds());
        }
        OutputTimeLock::UntilHeight(height) => {
            lock_req.set_until_height(height.into_int());
        }
        OutputTimeLock::ForSeconds(sec) => {
            lock_req.set_for_seconds(*sec);
        }
        OutputTimeLock::ForBlockCount(count) => {
            lock_req.set_for_block_count(*count);
        }
    }
    lock_req
}

#[derive(Clone, derive_more::Debug)]
pub struct TrezorSignerProvider {
    #[debug(skip)]
    client: Arc<Mutex<Trezor>>,
    info: TrezorFullInfo,
    session_id: Vec<u8>,
}

impl TrezorSignerProvider {
    /// Creates a new provider by finding the Trezor device to connect to.
    ///
    /// The device search, connection and session setup are device operations, so they run
    /// on the blocking thread pool bounded by `DEVICE_OPERATION_TIMEOUT`: a wedged device
    /// reports a typed error instead of blocking the wallet task forever.
    pub async fn new_bounded(selected: Option<SelectedDevice>) -> WalletResult<Self> {
        let (client, info, session_id) =
            run_device_operation(move || find_trezor_device(selected)).await?;

        Ok(Self {
            client: Arc::new(Mutex::new(client)),
            info,
            session_id,
        })
    }

    /// Creates a new provider by finding the Trezor device recorded in the database and
    /// checking it against the public keys stored there.
    ///
    /// All device operations (the device search, session setup and the expected public
    /// key fetch) run on the blocking thread pool bounded by `DEVICE_OPERATION_TIMEOUT`,
    /// and the device client mutex is acquired inside that bounded region as well; only
    /// local database reads run on the wallet task, between the bounded operations.
    pub async fn load_from_database_bounded(
        chain_config: Arc<ChainConfig>,
        db_tx: &impl WalletStorageReadLocked,
        device_id: Option<String>,
    ) -> WalletResult<Self> {
        // The device to connect to comes from the caller or, failing that, from the
        // local database; this read stays on the wallet task.
        let selected_device = match device_id {
            Some(device_id) => SelectedDevice { device_id },
            None => match db_tx.get_hardware_wallet_data()? {
                Some(HardwareWalletData::Trezor(data)) => SelectedDevice {
                    device_id: data.device_id,
                },
                _ => {
                    return Err(
                        SignerError::TrezorError(TrezorError::MissingHardwareWalletData).into(),
                    );
                }
            },
        };

        let (client, info, session_id) =
            run_device_operation(move || find_trezor_device(Some(selected_device))).await?;

        let provider = Self {
            client: Arc::new(Mutex::new(client)),
            info,
            session_id,
        };

        // The public key check itself runs on the wallet task (see
        // `check_public_keys_against_key_chain`), so the expected public key must be
        // fetched from the device in advance, inside the bounded blocking region.
        let first_acc = db_tx
            .get_accounts_info()?
            .iter()
            .find_map(|(acc_id, info)| {
                (info.account_index() == DEFAULT_ACCOUNT_INDEX).then_some(acc_id)
            })
            .cloned()
            .ok_or(SignerError::WalletNotInitialized)?;
        let loaded_acc =
            provider.load_account_from_database(chain_config.clone(), db_tx, &first_acc)?;
        let expected_pk = provider
            .fetch_extended_pub_key_bounded(&chain_config, loaded_acc.key_chain().account_index())
            .await?;

        check_public_keys_against_key_chain(
            db_tx,
            &expected_pk,
            &provider.info,
            loaded_acc.key_chain(),
        )
        .map_err(WalletError::SignerError)?;

        Ok(provider)
    }

    /// Fetches the account extended public key from the device on the blocking thread
    /// pool, bounded by `DEVICE_OPERATION_TIMEOUT`; the device client mutex is acquired
    /// inside that bounded region, so an operation abandoned by an earlier timeout that
    /// still holds the device reports a typed error instead of blocking the wallet task.
    async fn fetch_extended_pub_key_bounded(
        &self,
        chain_config: &Arc<ChainConfig>,
        account_index: U31,
    ) -> SignerResult<ExtendedPublicKey> {
        let client = Arc::clone(&self.client);
        let chain_config = Arc::clone(chain_config);
        run_device_operation(move || -> SignerResult<ExtendedPublicKey> {
            let mut client = try_lock_client(&client)?;
            fetch_extended_pub_key(&mut client, &chain_config, account_index)
                .map_err(SignerError::TrezorError)
        })
        .await
    }
}

fn to_trezor_chain_type(chain_config: &ChainConfig) -> MintlayerChainType {
    match chain_config.chain_type() {
        ChainType::Mainnet => MintlayerChainType::Mainnet,
        ChainType::Testnet => MintlayerChainType::Testnet,
        ChainType::Regtest => MintlayerChainType::Regtest,
        ChainType::Signet => MintlayerChainType::Signet,
    }
}

/// Check that the public keys in the provided key chain are the same as the ones from the
/// connected hardware wallet
///
/// The expected public key must be fetched from the device in advance, because the check
/// itself runs on the wallet task: fetching is a device operation and must stay on the
/// blocking thread pool bounded by `DEVICE_OPERATION_TIMEOUT`.
fn check_public_keys_against_key_chain(
    db_tx: &impl WalletStorageReadLocked,
    expected_pk: &ExtendedPublicKey,
    trezor_info: &TrezorFullInfo,
    key_chain: &impl AccountKeyChains,
) -> SignerResult<()> {
    if key_chain.account_public_key() == expected_pk {
        return Ok(());
    }

    if let Some(data) = db_tx.get_hardware_wallet_data()? {
        match data {
            HardwareWalletData::Trezor(data) => {
                // If the device_id is the same but public keys are different, maybe a
                // different passphrase was used
                if data.device_id == trezor_info.device_id {
                    return Err(TrezorError::HardwareWalletDifferentPassphrase.into());
                } else {
                    return Err(TrezorError::HardwareWalletDifferentMnemonicOrPassphrase {
                        file_device_id: data.device_id,
                        connected_device_id: trezor_info.device_id.clone(),
                        file_device_name: data.device_name,
                        connected_device_name: trezor_info.device_name.clone(),
                    }
                    .into());
                }
            }
            #[cfg(feature = "ledger")]
            HardwareWalletData::Ledger(_) => {
                return Err(TrezorError::WalletFileIsLedgerWallet.into());
            }
        }
    }

    Err(TrezorError::WalletFileIsSoftwareWallet)?
}

fn fetch_extended_pub_key(
    client: &mut Trezor,
    chain_config: &ChainConfig,
    account_index: U31,
) -> Result<ExtendedPublicKey, TrezorError> {
    let derivation_path = make_account_path(chain_config, account_index);
    let account_path = derivation_path.as_slice().iter().map(|c| c.into_encoded_index()).collect();
    let chain_type = to_trezor_chain_type(chain_config);
    let xpub = client
        .mintlayer_get_public_key(chain_type, account_path)
        .map_err(|e| TrezorError::DeviceError(e.to_string()))?;
    let chain_code = ChainCode::from(xpub.chain_code.0);
    let account_pubkey = Secp256k1ExtendedPublicKey::new_unchecked(
        derivation_path,
        chain_code,
        Secp256k1PublicKey::from_bytes(&xpub.public_key.serialize())
            .map_err(|_| TrezorError::InvalidKey)?,
    );
    let account_pubkey = ExtendedPublicKey::new(account_pubkey);
    Ok(account_pubkey)
}

fn find_trezor_device(
    selected: Option<SelectedDevice>,
) -> Result<(Trezor, TrezorFullInfo, Vec<u8>), TrezorError> {
    let devices = find_devices(false);
    ensure!(!devices.is_empty(), TrezorError::NoDeviceFound);

    let mut devices = devices
        .into_iter()
        .filter(|device| {
            // Note: we don't support `Model::TrezorLegacy` AKA Trezor Model One.
            device.model == Model::Trezor
                // The emulator is only accepted when explicitly enabled: it must never answer
                // a production device search.
                || (cfg!(feature = "trezor-emulator") && device.model == Model::TrezorEmulator)
        })
        .filter_map(|d| {
            d.connect().ok().and_then(|mut c| {
                c.init_device(None).ok()?;

                c.features()?
                    .capabilities
                    .iter()
                    .filter_map(|c| c.enum_value().ok())
                    .contains(&Capability::Capability_Mintlayer)
                    .then_some(c)
            })
        })
        .collect_vec();

    let found_selected_device = selected.as_ref().and_then(|s| {
        devices
            .iter()
            .position(|d| d.features().is_some_and(|f| s.device_id == f.device_id()))
    });

    let mut client = if let Some(position) = found_selected_device {
        devices.remove(position)
    } else {
        match devices.len() {
            0 => return Err(TrezorError::NoCompatibleDeviceFound),
            1 => devices.remove(0),
            _ => {
                let devices = devices
                    .into_iter()
                    .filter_map(|c| {
                        c.features().map(|f| FoundDevice {
                            device_name: get_trezor_device_name(f),
                            device_id: f.device_id().to_owned(),
                        })
                    })
                    .collect();
                return Err(TrezorError::NoUniqueDeviceFound(devices));
            }
        }
    };

    let features = client.features().ok_or(TrezorError::CannotGetDeviceFeatures)?;
    log::debug!(
        "Found Trezor device: id = {}, label = '{}', model = '{}'",
        features.device_id(),
        features.label(),
        features.model()
    );

    let session_id = features.session_id().to_vec();
    let device_name = get_trezor_device_name(features);
    let device_id = features.device_id().to_owned();

    let firmware_version = get_checked_firmware_version(&mut client)?;
    let device_info = TrezorFullInfo {
        device_name,
        device_id,
        firmware_version,
    };

    Ok((client, device_info, session_id))
}

fn get_trezor_device_name(features: &Features) -> String {
    if !features.label().is_empty() {
        features.label()
    } else {
        features.model()
    }
    .to_owned()
}

fn get_checked_firmware_version(client: &mut Trezor) -> Result<semver::Version, TrezorError> {
    let firmware_info = client
        .mintlayer_get_firmware_info()
        .map_err(|e| TrezorError::DeviceError(e.to_string()))?;

    let version = semver::Version {
        major: firmware_info.major_version.into(),
        minor: firmware_info.minor_version.into(),
        patch: firmware_info.patch_version.into(),
        pre: semver::Prerelease::new(&firmware_info.prerelease_id)
            .map_err(|err| TrezorError::FirmwarePrereleaseIdParseError(err.to_string()))?,
        build: semver::BuildMetadata::new(&firmware_info.build_metadata)
            .map_err(|err| TrezorError::FirmwareBuildMetadataParseError(err.to_string()))?,
    };

    ensure!(
        firmware_info.major_version == REQUIRED_FIRMWARE_MAJOR_VERSION,
        TrezorError::WrongFirmwareVersion {
            required_major_version: REQUIRED_FIRMWARE_MAJOR_VERSION,
            actual_version: version.clone(),
        }
    );

    Ok(version)
}

#[async_trait]
impl SignerProvider for TrezorSignerProvider {
    type S = TrezorSigner;
    type K = AccountKeyChainImplHardware;

    fn provide(
        &mut self,
        chain_config: Arc<ChainConfig>,
        _account_index: U31,
        _db_tx: &impl WalletStorageReadLocked,
    ) -> WalletResult<Self::S> {
        Ok(TrezorSigner::new(
            chain_config,
            self.client.clone(),
            self.session_id.clone(),
        ))
    }

    async fn make_new_account<T: WalletStorageWriteUnlocked + Send>(
        &mut self,
        chain_config: Arc<ChainConfig>,
        account_index: U31,
        name: Option<String>,
        db_tx: &mut T,
    ) -> WalletResult<Account<Self::K>> {
        // The public key fetch is a device operation and must not block the wallet task
        // on a wedged device or on the device client mutex.
        let account_pubkey =
            self.fetch_extended_pub_key_bounded(&chain_config, account_index).await?;

        let lookahead_size = db_tx.get_lookahead_size()?;

        let key_chain = AccountKeyChainImplHardware::new_from_hardware_key(
            chain_config.clone(),
            db_tx,
            account_pubkey,
            account_index,
            lookahead_size,
        )?;

        Account::new(chain_config, db_tx, key_chain, name)
    }

    fn load_account_from_database(
        &self,
        chain_config: Arc<ChainConfig>,
        db_tx: &impl WalletStorageReadLocked,
        id: &AccountId,
    ) -> WalletResult<Account<Self::K>> {
        Account::load_from_database(chain_config, db_tx, id)
    }

    fn get_hardware_wallet_info(&self) -> Option<HardwareWalletFullInfo> {
        Some(HardwareWalletFullInfo::Trezor(self.info.clone()))
    }
}

fn single_signature(
    signatures: &[MintlayerSignature],
) -> Result<Option<&MintlayerSignature>, TrezorError> {
    match signatures {
        [] => Ok(None),
        [single] => {
            ensure!(
                single.multisig_idx.is_none(),
                TrezorError::MultisigSignatureReturned
            );
            Ok(Some(single))
        }
        _ => Err(TrezorError::MultipleSignaturesReturned),
    }
}

#[cfg(feature = "enable-trezor-device-tests")]
#[cfg(test)]
mod tests;

#[cfg(feature = "enable-trezor-device-tests")]
#[cfg(test)]
pub mod test_utils;

#[cfg(test)]
mod lock_tests {
    use trezor_client::transport::error::Error as TransportError;
    use trezor_client::transport::{ProtoMessage, Transport};

    use common::chain::config::create_unit_test_config;

    use super::*;

    /// A transport that never talks to a device; enough to construct a client for
    /// the locking tests without any hardware.
    #[derive(Debug)]
    struct NoTransport;

    impl Transport for NoTransport {
        fn session_begin(&mut self) -> Result<(), TransportError> {
            Err(TransportError::DeviceReadTimeout)
        }

        fn session_end(&mut self) -> Result<(), TransportError> {
            Err(TransportError::DeviceReadTimeout)
        }

        fn write_message(&mut self, _message: ProtoMessage) -> Result<(), TransportError> {
            Err(TransportError::DeviceReadTimeout)
        }

        fn read_message(&mut self) -> Result<ProtoMessage, TransportError> {
            Err(TransportError::DeviceReadTimeout)
        }
    }

    fn test_client() -> Arc<Mutex<Trezor>> {
        Arc::new(Mutex::new(trezor_client::client::trezor_with_transport(
            trezor_client::Model::TrezorEmulator,
            Box::new(NoTransport),
        )))
    }

    #[test]
    fn an_idle_client_is_locked_immediately() {
        let client = test_client();
        assert!(try_lock_client(&client).is_ok());
    }

    #[test]
    fn a_busy_client_is_reported_as_busy_instead_of_blocking() {
        let client = test_client();

        // A timed-out device operation may keep holding the lock on the blocking
        // thread pool; a further attempt must fail with a typed error rather than
        // block the wallet task.
        let _locked = client.lock().unwrap();
        assert!(matches!(
            try_lock_client(&client),
            Err(SignerError::TrezorError(TrezorError::DeviceBusy))
        ));
    }

    #[tokio::test]
    async fn a_wedged_device_operation_reports_a_timeout_instead_of_blocking() {
        // The operation blocks until the test releases it, emulating a wedged device
        // that never answers; a short bounded timeout proves the wallet task is not
        // blocked by the wedged operation (a paused clock cannot advance past the
        // timeout while the blocking operation pins the runtime's blocking pool).
        use std::time::Duration;
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

        let result = run_device_operation_bounded(
            Duration::from_millis(100),
            move || -> Result<(), SignerError> {
                let _ = release_rx.recv();
                Ok(())
            },
        )
        .await;

        assert!(matches!(
            result,
            Err(SignerError::TrezorError(
                TrezorError::DeviceOperationTimeout
            ))
        ));

        // Release the abandoned operation so the test runtime can shut down.
        drop(release_tx);
    }

    #[tokio::test]
    async fn an_operation_error_is_reported_by_the_bounded_operation_instead_of_a_timeout() {
        let client = test_client();

        // The operation acquires the client lock and then fails with a device error;
        // the bounded operation must report that error as-is (no timeout involved).
        let result = run_device_operation(move || -> Result<(), SignerError> {
            let _client = try_lock_client(&client)?;
            Err(TrezorError::DeviceError("operation failed".to_string()).into())
        })
        .await;

        assert!(matches!(
            result,
            Err(SignerError::TrezorError(TrezorError::DeviceError(_)))
        ));
    }

    #[tokio::test]
    // Holding the lock across the await is the point of this test: it simulates a timed-out
    // device operation that kept the client locked while the bounded operation runs.
    #[allow(clippy::await_holding_lock)]
    async fn a_busy_client_is_reported_as_busy_by_the_bounded_operation() {
        let client = test_client();

        // A timed-out device operation may keep holding the client lock; the bounded
        // operation must report the busy lock as a typed error rather than block.
        let _locked = client.lock().unwrap();
        let client_for_operation = Arc::clone(&client);
        let result = run_device_operation(move || -> Result<(), SignerError> {
            // The guard, if acquired, is dropped when the closure ends; acquiring is the assertion.
            let _acquired_guard = try_lock_client(&client_for_operation)?;
            Ok(())
        })
        .await;

        assert!(matches!(
            result,
            Err(SignerError::TrezorError(TrezorError::DeviceBusy))
        ));
    }

    fn test_provider() -> TrezorSignerProvider {
        TrezorSignerProvider {
            client: test_client(),
            info: TrezorFullInfo {
                device_name: "test device".to_owned(),
                device_id: "test device id".to_owned(),
                firmware_version: semver::Version::new(1, 0, 0),
            },
            session_id: Vec::new(),
        }
    }

    #[tokio::test]
    async fn a_device_error_from_the_bounded_provider_fetch_is_reported_as_is() {
        // The provider's client transport always fails; the bounded provider fetch must
        // surface that failure as a device error instead of blocking or timing out.
        let provider = test_provider();
        let chain_config = Arc::new(create_unit_test_config());

        let result = provider.fetch_extended_pub_key_bounded(&chain_config, U31::ZERO).await;

        assert!(matches!(
            result,
            Err(SignerError::TrezorError(TrezorError::DeviceError(_)))
        ));
    }

    #[tokio::test]
    // Holding the lock across the await is the point of this test: it simulates a timed-out
    // device operation that kept the client locked while the bounded fetch runs.
    #[allow(clippy::await_holding_lock)]
    async fn a_busy_provider_client_is_reported_as_busy_by_the_bounded_provider_fetch() {
        // A timed-out device operation may keep holding the client lock; the bounded
        // provider fetch must report the busy lock as a typed error rather than block
        // the wallet task on the device client mutex.
        let provider = test_provider();
        let chain_config = Arc::new(create_unit_test_config());
        let _locked = provider.client.lock().unwrap();

        let result = provider.fetch_extended_pub_key_bounded(&chain_config, U31::ZERO).await;

        assert!(matches!(
            result,
            Err(SignerError::TrezorError(TrezorError::DeviceBusy))
        ));
    }
}
