// Copyright (c) 2023 RBB S.r.l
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
    collections::{BTreeMap, BTreeSet},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Arc,
};

use common::{
    address::{Address, AddressError, RpcAddress, pubkeyhash::PublicKeyHash},
    chain::{
        AccountCommand, AccountOutPoint, Block, ChainConfig, Currency, DelegationId, Destination,
        GenBlock, IdCreationError, OrderAccountCommand, OrderId, OutPointSourceId, PoolId,
        RpcOrderInfo, SignedTransaction, SignedTransactionIntent, Transaction,
        TransactionCreationError, TxInput, TxOutput, TxOutputTag, UtxoOutPoint,
        block::timestamp::BlockTimestamp,
        classic_multisig::ClassicMultisigChallenge,
        htlc::{HashedTimelockContract, HtlcSecret, HtlcSecretHash},
        make_delegation_id, make_order_id, make_token_id,
        output_value::OutputValue,
        signature::{
            DestinationSigError,
            inputsig::arbitrary_message::{ArbitraryMessageSignature, SignArbitraryMessageError},
        },
        tokens::{IsTokenUnfreezable, Metadata, RPCFungibleTokenInfo, TokenId, TokenIssuance},
    },
    primitives::{
        Amount, BlockHeight, H256, Id, Idable,
        id::{WithId, hash_encoded},
    },
    size_estimation::SizeEstimationError,
};
use consensus::PoSGenerateBlockInputData;
use crypto::{
    key::{
        PrivateKey, PublicKey,
        extended::ExtendedPublicKey,
        hdkd::{child_number::ChildNumber, derivable::Derivable, u31::U31},
    },
    vrf::VRFPublicKey,
};
use mempool::{FeeRate, MempoolConfig};
use tx_verifier::{CheckTransactionError, check_transaction, error::TokenIssuanceError};
use utils::{debug_panic_or_log, ensure};
use wallet_storage::{
    DefaultBackend, Store, StoreTxRo, StoreTxRw, StoreTxRwUnlocked, TransactionRoLocked,
    TransactionRwLocked, TransactionRwUnlocked, Transactional, WalletStorageReadLocked,
    WalletStorageReadUnlocked, WalletStorageWriteLocked, WalletStorageWriteUnlocked,
};
use wallet_types::{
    AccountId, AccountKeyPurposeId, BlockInfo, KeyPurpose, KeychainUsageState, SignedTxWithFees,
    account_info::{StandaloneAddressDetails, StandaloneAddresses},
    chain_info::ChainInfo,
    hw_data::HardwareWalletFullInfo,
    partially_signed_transaction::{
        PartiallySignedTransaction, PartiallySignedTransactionError, PoolAdditionalInfo,
        PtxAdditionalInfo, TokenAdditionalInfo, TokensAdditionalInfo, TxAdditionalInfo,
    },
    seed_phrase::SerializableSeedPhrase,
    signature_status::SignatureStatus,
    utxo_types::{UtxoState, UtxoStates, UtxoTypes},
    wallet_tx::{TxData, TxState},
    wallet_type::{WalletControllerMode, WalletType},
    with_locked::WithLocked,
};

#[cfg(feature = "trezor")]
use crate::signer::trezor_signer::{FoundDevice, TrezorError};
use crate::{
    Account, SendRequest,
    account::{
        CoinSelectionAlgo, CreatedBlockKey, CreatedBlocksPage, CurrentFeeRate, DelegationData,
        OrderData, OutputCacheInconsistencyError, PoolData, TxInfo, UnconfirmedTokenInfo,
        UtxoSelectorError, transaction_list::TransactionList,
    },
    destination_getters::HtlcSpendingCondition,
    key_chain::{
        AccountKeyChainImplSoftware, KeyChainError, LOOKAHEAD_SIZE, MasterKeyChain, VRF_INDEX,
        make_account_path, make_path_to_vrf_key,
    },
    send_request::{
        IssueNftArguments, SelectedInputs, StakePoolCreationArguments, check_payment_outputs,
        make_issue_token_outputs,
    },
    signer::{Signer, SignerError, SignerProvider},
    wallet_events::{WalletEvents, WalletEventsNoOp},
};

pub use bip39::{Language, Mnemonic};
pub use wallet_storage::Error;

pub const WALLET_VERSION_UNINITIALIZED: u32 = 0;
pub const WALLET_VERSION_V1: u32 = 1;
pub const WALLET_VERSION_V2: u32 = 2;
pub const WALLET_VERSION_V3: u32 = 3;
pub const WALLET_VERSION_V4: u32 = 4;
pub const WALLET_VERSION_V5: u32 = 5;
pub const WALLET_VERSION_V6: u32 = 6;
pub const WALLET_VERSION_V7: u32 = 7;
pub const CURRENT_WALLET_VERSION: u32 = WALLET_VERSION_V7;

/// Wallet errors
#[derive(thiserror::Error, Debug, Eq, PartialEq)]
pub enum WalletError {
    #[error("Wallet is not initialized")]
    WalletNotInitialized,
    #[error("A {0} wallet is trying to open a {1} wallet file")]
    DifferentWalletType(WalletControllerMode, WalletType),
    #[error("Trying to open a {0} wallet file as a software wallet")]
    HardwareWalletOpenedAsSoftwareWallet(WalletType),
    #[error("The wallet belongs to a different chain than the one specified")]
    DifferentChainType,
    #[error(
        "Unsupported wallet version: {0}, max supported version of this software is {CURRENT_WALLET_VERSION}"
    )]
    UnsupportedWalletVersion(u32),
    #[error("Wallet payments to script-hash destinations are not supported")]
    ScriptHashPaymentUnsupported,
    #[error("Wallet database error: {0}")]
    DatabaseError(#[from] wallet_storage::Error),
    #[error("Transaction already present: {0}")]
    DuplicateTransaction(Id<Transaction>),
    #[error("No transaction found: {0}")]
    NoTransactionFound(Id<Transaction>),
    #[error(
        "Cursor does not refer to a created block in this account's current history; restart pagination"
    )]
    InvalidCreatedBlocksCursor,
    #[error("Key chain error: {0}")]
    KeyChainError(#[from] KeyChainError),
    #[error("No account found")] // TODO implement display for AccountId
    NoAccountFound(AccountId),
    #[error("No account found with index {0}")]
    NoAccountFoundWithIndex(U31),
    #[error("Account with index {0} already exists")]
    AccountAlreadyExists(U31),
    #[error("Cannot create a new account when last account is still empty")]
    EmptyLastAccount,
    #[error("Cannot create a new account with an empty string name")]
    EmptyAccountName,
    #[error("The maximum number of accounts has been exceeded: {0}")]
    AbsoluteMaxNumAccountsExceeded(U31),
    #[error("Not implemented: {0}")]
    NotImplemented(&'static str),
    #[error("Unsupported transaction output type")] // TODO implement display for TxOutput
    UnsupportedTransactionOutput(Box<TxOutput>),
    #[error("Size estimation error: {0}")]
    SizeEstimationError(#[from] SizeEstimationError),
    #[error("Output amounts overflow")]
    OutputAmountOverflow,
    #[error("Fee amounts overflow")]
    FeeAmountOverflow,
    #[error("Inconsistent produce block from stake for pool id: {0}, missing CreateStakePool")]
    InconsistentProduceBlockFromStake(PoolId),
    #[error("Delegation nonce overflow for id: {0}")]
    DelegationNonceOverflow(DelegationId),
    #[error("Token issuance nonce overflow for id: {0}")]
    TokenIssuanceNonceOverflow(TokenId),
    #[error("Order nonce overflow for id: {0}")]
    OrderNonceOverflow(OrderId),
    #[error("Unknown token with Id {0}")]
    UnknownTokenId(TokenId),
    #[error("Unknown order with Id {0}")]
    UnknownOrderId(OrderId),
    #[error("Transaction creation error: {0}")]
    TransactionCreation(#[from] TransactionCreationError),
    #[error("Partially signed transaction error: {0}")]
    PartiallySignedTransactionError(#[from] PartiallySignedTransactionError),
    #[error("Transaction signing error: {0}")]
    TransactionSig(#[from] DestinationSigError),
    #[error("Delegation not found with id {0}")]
    DelegationNotFound(DelegationId),
    #[error("Insufficient UTXO amount: {0:?}, required: {1:?}")]
    InsufficientUtxoAmount(Amount, Amount),
    #[error("Token issuance error: {0}")]
    TokenIssuance(#[from] TokenIssuanceError),
    #[error("{0}")]
    InvalidTransaction(#[from] CheckTransactionError),
    #[error("No UTXOs")]
    NoUtxos,
    #[error("Coin selection error: {0}")]
    CoinSelectionError(#[from] UtxoSelectorError),
    #[error("Cannot change a transaction's state from {0} to {1}")]
    CannotChangeTransactionState(TxState, TxState),
    #[error("Cannot mark as conflicted transaction in {0} state")]
    CannotMarkTxAsConflictedIfInState(TxState),
    #[error("Transaction with Id {0} not found")]
    CannotFindTransactionWithId(Id<Transaction>),
    #[error("Transaction with Id {0} cannot map to a block")]
    TransactionIdCannotMapToBlock(Id<Transaction>),
    #[error("Descendant transaction with Id {0} not found")]
    CannotFindDescendantTransactionWithId(Id<Transaction>),
    #[error("Address error: {0}")]
    AddressError(#[from] AddressError),
    #[error("Unknown pool id {0}")]
    UnknownPoolId(PoolId),
    #[error("Cannot find UTXO {0:?}")]
    CannotFindUtxo(UtxoOutPoint),
    #[error("The partially signed transaction's input UTXO does not match the node's UTXO: {0:?}")]
    PartiallySignedTransactionUtxoMismatch(UtxoOutPoint),
    #[error("Selected UTXO {0:?} is already consumed")]
    ConsumedUtxo(UtxoOutPoint),
    #[error("Selected UTXO {0:?} is still locked")]
    LockedUtxo(UtxoOutPoint),
    #[error("Selected UTXO {0:?} is a token v0 and cannot be used")]
    TokenV0Utxo(UtxoOutPoint),
    #[error("Token v0 from {0:?} is deprecated and cannot be used")]
    TokenV0(OutPointSourceId),
    #[error("Cannot change a Locked Token supply")]
    CannotChangeLockedTokenSupply,
    #[error("Cannot lock Token supply in state: {0}")]
    CannotLockTokenSupply(&'static str),
    #[error("Cannot revert lock Token supply in state: {0}")]
    InconsistentUnlockTokenSupply(&'static str),
    #[error(
        "Cannot mint Token over the fixed supply {0:?}, current supply {1:?} trying to mint {2:?}"
    )]
    CannotMintFixedTokenSupply(Amount, Amount, Amount),
    #[error("Trying to unmint {0:?} but the current supply is {1:?}")]
    CannotUnmintTokenSupply(Amount, Amount),
    #[error("Cannot freeze a not freezable token")]
    CannotFreezeNotFreezableToken,
    #[error("Cannot freeze an already frozen token")]
    CannotFreezeAlreadyFrozenToken,
    #[error("Cannot unfreeze this token")]
    CannotUnfreezeToken,
    #[error("Cannot unfreeze a not frozen token")]
    CannotUnfreezeANotFrozenToken,
    #[error("Cannot use a frozen token")]
    CannotUseFrozenToken,
    #[error("Cannot change a not owned token")]
    CannotChangeNotOwnedToken(TokenId),
    #[error("Cannot change a non-fungible token")]
    CannotChangeNonFungibleToken(TokenId),
    #[error("The size of the data to be deposited: {0} is too big, max size is: {1}")]
    DataDepositToBig(usize, usize),
    #[error("Cannot deposit empty data")]
    EmptyDataDeposit,
    #[error("Cannot reduce lookahead size to {0} as it is below the last known used key {1}")]
    ReducedLookaheadSize(u32, u32),
    #[error("Wallet file {0} error: {1}")]
    WalletFileError(PathBuf, String),
    #[error(
        "Failed to completely sign the decommission transaction. \
            This wallet does not seem to have the decommission key. \
            Consider using a decommission-request, and passing it to the wallet that has the decommission key"
    )]
    PartiallySignedTransactionInDecommissionCommand,
    #[error(
        "Failed to create decommission request as all the signatures are present. Use staking-decommission-pool command."
    )]
    FullySignedTransactionInDecommissionReq,
    #[error("Destination does not belong to this wallet")]
    DestinationNotFromThisWallet,
    #[error("Sign message error: {0}")]
    SignMessageError(#[from] SignArbitraryMessageError),
    #[error("Input cannot be spent {0:?}")]
    InputCannotBeSpent(TxOutput),
    #[error("Failed to convert partially signed tx to signed")]
    FailedToConvertPartiallySignedTx(Box<PartiallySignedTransaction>),
    #[error("The specified address is not found in this wallet")]
    AddressNotFound,
    #[error("The specified standalone address {0} is not found in this wallet")]
    StandaloneAddressNotFound(RpcAddress<Destination>),
    #[error("Signer error: {0}")]
    SignerError(#[from] SignerError),
    #[error("Info for the order {0} is missing")]
    OrderInfoMissing(OrderId),
    #[error("Calculating filled amount for order {0} failed")]
    CalculateOrderFilledAmountFailed(OrderId),
    #[error("Staker destination must be a public key")]
    StakerDestinationMustBePublicKey,
    #[error(
        "A VRF public key must be specified when creating a staking pool using a hardware wallet"
    )]
    VrfKeyMustBeProvided,
    #[error("Cannot change a {from} wallet type to {to}")]
    CannotChangeWalletType { from: WalletType, to: WalletType },
    #[error("Missing additional data for Pool {0}")]
    MissingPoolAdditionalData(PoolId),
    #[error("Missing additional data for Token {0}")]
    MissingTokenAdditionalData(TokenId),
    #[error("Mismatched additional data for token {0}")]
    MismatchedTokenAdditionalData(TokenId),
    #[error("Unsupported operation for a Hardware wallet")]
    UnsupportedHardwareWalletOperation,
    #[error("Id creation error: {0}")]
    IdCreationError(#[from] IdCreationError),
    #[error("Output cache inconsistency error: {0}")]
    OutputCacheInconsistencyError(#[from] OutputCacheInconsistencyError),

    #[error("This UTXO type is not supported here: {0:?}")]
    UnsupportedUtxoType(TxOutputTag),

    #[error("This account doesn't have the keys necessary to sign the transaction")]
    NoKeysToSignTx,

    #[error("UTXO missing: {0:?}")]
    UtxoMissing(UtxoOutPoint),

    #[error("HTLC secret provided for non-HTLC UTXO")]
    HtlcSecretProvidedForNonHtlcUtxo,

    #[error(
        "The provided HTLC secret doesn't match the hash (expected: {expected:x}, actual: {actual:x})"
    )]
    HtlcSecretDoesntMatchHash {
        expected: HtlcSecretHash,
        actual: HtlcSecretHash,
    },

    #[error("No blocks provided for scanning")]
    ScanNoBlocks,
    #[error(
        "Invalid scan data: common block height {common_block_height} is higher than the account best block height {best_block_height}"
    )]
    ScanInvalidCommonBlockHeight {
        common_block_height: BlockHeight,
        best_block_height: BlockHeight,
    },
    #[error("Block height overflow while scanning blocks")]
    ScanBlockHeightOverflow,
    #[error("Lookahead size must be between 1 and {0}")]
    InvalidLookaheadSize(u32),
}

pub(crate) fn checked_next_height(height: BlockHeight) -> WalletResult<BlockHeight> {
    height.checked_add(1).ok_or(WalletError::ScanBlockHeightOverflow)
}

/// Result type used for the wallet
pub type WalletResult<T> = Result<T, WalletError>;

/// Wallet tracks all pools that can be decommissioned or used for staking by the wallet.
/// Filter allows to query for a specific set of pools.
pub enum WalletPoolsFilter {
    All,
    Decommission,
    Stake,
}

pub struct Wallet<B: storage::Backend + 'static, P: SignerProvider> {
    chain_config: Arc<ChainConfig>,
    // Note: unlike the chain config, the mempool config may potentially change, e.g. if the node
    // is restarted with different parameters. At this moment, node restart requires the wallet
    // to be restarted as well, so it's not an issue for now. But when we implement automatic
    // reconnection, the mempool config stored here should be updated each time we reconnect to
    // the node. See https://github.com/mintlayer/mintlayer-core/issues/2064.
    mempool_config: Arc<MempoolConfig>,
    db: Store<B>,
    accounts: BTreeMap<U31, Account<P::K>>,
    latest_median_time: BlockTimestamp,
    next_unused_account: (U31, Account<P::K>),
    signer_provider: P,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct WalletSyncingState {
    pub account_best_blocks: BTreeMap<U31, (Id<GenBlock>, BlockHeight)>,
    pub unused_account_best_block: (Id<GenBlock>, BlockHeight),
}

pub fn open_or_create_wallet_file<P: AsRef<Path>>(path: P) -> WalletResult<Store<DefaultBackend>> {
    Ok(Store::new(DefaultBackend::new(path))?)
}

pub fn create_wallet_in_memory() -> WalletResult<Store<DefaultBackend>> {
    Ok(Store::new(DefaultBackend::new_in_memory())?)
}

pub enum WalletCreation<W> {
    Wallet(W),
    #[cfg(feature = "trezor")]
    MultipleAvailableTrezorDevices(Vec<FoundDevice>),
}

impl<W> WalletCreation<W> {
    pub fn map_wallet<F, W2>(self, f: F) -> WalletCreation<W2>
    where
        F: Fn(W) -> W2,
    {
        match self {
            Self::Wallet(w) => WalletCreation::Wallet(f(w)),
            #[cfg(feature = "trezor")]
            Self::MultipleAvailableTrezorDevices(devices) => {
                WalletCreation::MultipleAvailableTrezorDevices(devices)
            }
        }
    }

    pub fn wallet(self) -> WalletResult<W> {
        match self {
            WalletCreation::Wallet(w) => Ok(w),
            #[cfg(feature = "trezor")]
            WalletCreation::MultipleAvailableTrezorDevices(devices) => {
                Err(WalletError::SignerError(SignerError::TrezorError(
                    TrezorError::NoUniqueDeviceFound(devices),
                )))
            }
        }
    }
}

impl<B, P> Wallet<B, P>
where
    B: storage::BackendWithSendableTransactions + 'static,
    P: SignerProvider,
{
    pub async fn create_new_wallet<F: AsyncFnOnce(&mut StoreTxRwUnlocked<B>) -> WalletResult<P>>(
        chain_config: Arc<ChainConfig>,
        mempool_config: Arc<MempoolConfig>,
        db: Store<B>,
        best_block: (BlockHeight, Id<GenBlock>),
        wallet_type: WalletType,
        signer_provider: F,
    ) -> WalletResult<WalletCreation<Self>> {
        let mut wallet = Self::new_wallet(
            chain_config,
            mempool_config,
            db,
            wallet_type,
            signer_provider,
        )
        .await?;

        match &mut wallet {
            WalletCreation::Wallet(w) => {
                w.set_best_block(best_block.0, best_block.1)?;
            }
            #[cfg(feature = "trezor")]
            WalletCreation::MultipleAvailableTrezorDevices(_) => {}
        }

        Ok(wallet)
    }

    pub async fn recover_wallet<F: AsyncFnOnce(&mut StoreTxRwUnlocked<B>) -> WalletResult<P>>(
        chain_config: Arc<ChainConfig>,
        mempool_config: Arc<MempoolConfig>,
        db: Store<B>,
        wallet_type: WalletType,
        signer_provider: F,
    ) -> WalletResult<WalletCreation<Self>> {
        Self::new_wallet(
            chain_config,
            mempool_config,
            db,
            wallet_type,
            signer_provider,
        )
        .await
    }

    async fn new_wallet<F: AsyncFnOnce(&mut StoreTxRwUnlocked<B>) -> WalletResult<P>>(
        chain_config: Arc<ChainConfig>,
        mempool_config: Arc<MempoolConfig>,
        mut db: Store<B>,
        wallet_type: WalletType,
        signer_provider: F,
    ) -> WalletResult<WalletCreation<Self>> {
        let mut db_tx = db.transaction_rw_unlocked(None)?;

        db_tx.set_storage_version(CURRENT_WALLET_VERSION)?;
        db_tx.set_chain_info(&ChainInfo::new(chain_config.as_ref()))?;
        db_tx.set_lookahead_size(LOOKAHEAD_SIZE)?;
        db_tx.set_wallet_type(wallet_type)?;
        let mut signer_provider = match signer_provider(&mut db_tx).await {
            Ok(x) => x,
            #[cfg(feature = "trezor")]
            Err(WalletError::SignerError(SignerError::TrezorError(
                TrezorError::NoUniqueDeviceFound(devices),
            ))) => return Ok(WalletCreation::MultipleAvailableTrezorDevices(devices)),
            Err(err) => return Err(err),
        };

        if let Some(info) = signer_provider.get_hardware_wallet_info() {
            db_tx.set_hardware_wallet_data(info.into())?;
        }

        let default_account = Wallet::<B, P>::create_next_unused_account(
            U31::ZERO,
            chain_config.clone(),
            &mut db_tx,
            None,
            &mut signer_provider,
        )
        .await?;

        let next_unused_account = Wallet::<B, P>::create_next_unused_account(
            U31::ONE,
            chain_config.clone(),
            &mut db_tx,
            None,
            &mut signer_provider,
        )
        .await?;

        db_tx.commit()?;

        let latest_median_time = chain_config.genesis_block().timestamp();
        let wallet = Wallet {
            chain_config,
            mempool_config,
            db,
            accounts: [default_account].into(),
            latest_median_time,
            next_unused_account,
            signer_provider,
        };

        Ok(WalletCreation::Wallet(wallet))
    }

    /// Migrate the wallet DB from version 1 to version 2
    /// * save the chain info in the DB based on the chain type specified by the user
    /// * reset transactions
    async fn migration_v2(
        db: &mut Store<B>,
        chain_config: Arc<ChainConfig>,
        signer_provider: &mut P,
    ) -> WalletResult<()> {
        let mut db_tx = db.transaction_rw_unlocked(None)?;
        // set new chain info to the one provided by the user assuming it is the correct one
        db_tx.set_chain_info(&ChainInfo::new(chain_config.as_ref()))?;

        // reset wallet transaction as now we will need to rescan the blockchain to store the
        // correct order of the transactions to avoid bugs in loading them in the wrong order
        Self::reset_wallet_transactions(chain_config.clone(), &mut db_tx)?;

        // Create the next unused account
        Self::migrate_next_unused_account(chain_config, &mut db_tx, signer_provider).await?;

        db_tx.set_storage_version(WALLET_VERSION_V2)?;
        db_tx.commit()?;
        logging::log::info!(
            "Successfully migrated wallet database to latest version {}",
            WALLET_VERSION_V2
        );

        Ok(())
    }

    /// Migrate the wallet DB from version 2 to version 3
    /// * reset transactions as now we store SignedTransaction instead of Transaction in WalletTx
    fn migration_v3(db: &mut Store<B>, chain_config: Arc<ChainConfig>) -> WalletResult<()> {
        let mut db_tx = db.transaction_rw_unlocked(None)?;
        // reset wallet transaction as now we will need to rescan the blockchain to store the
        // correct order of the transactions to avoid bugs in loading them in the wrong order
        Self::reset_wallet_transactions(chain_config.clone(), &mut db_tx)?;

        db_tx.set_storage_version(WALLET_VERSION_V3)?;
        db_tx.commit()?;
        logging::log::info!(
            "Successfully migrated wallet database to latest version {}",
            WALLET_VERSION_V3
        );

        Ok(())
    }

    /// Migrate the wallet DB from version 3 to version 4
    /// * set lookahead_size in the DB
    fn migration_v4(db: &mut Store<B>) -> WalletResult<()> {
        let mut db_tx = db.transaction_rw_unlocked(None)?;

        db_tx.set_lookahead_size(LOOKAHEAD_SIZE)?;
        db_tx.set_storage_version(WALLET_VERSION_V4)?;
        db_tx.commit()?;
        logging::log::info!(
            "Successfully migrated wallet database to latest version {}",
            WALLET_VERSION_V4
        );

        Ok(())
    }

    /// Migrate the wallet DB from version 4 to version 5
    /// * set vrf key_chain usage
    fn migration_v5(
        db: &mut Store<B>,
        chain_config: Arc<ChainConfig>,
        signer_provider: &P,
    ) -> WalletResult<()> {
        let mut db_tx = db.transaction_rw_unlocked(None)?;

        for (id, info) in db_tx.get_accounts_info()? {
            let root_vrf_key = MasterKeyChain::load_root_vrf_key(&db_tx)?;
            let account_path = make_account_path(&chain_config, info.account_index());
            let legacy_key_path = make_path_to_vrf_key(&chain_config, info.account_index());
            let legacy_vrf_key = root_vrf_key
                .clone()
                .derive_absolute_path(&legacy_key_path)
                .map_err(|err| WalletError::KeyChainError(KeyChainError::Derivation(err)))?
                .to_public_key();

            let account_vrf_pub_key = root_vrf_key
                .derive_absolute_path(&account_path)
                .map_err(|err| WalletError::KeyChainError(KeyChainError::Derivation(err)))?
                .derive_child(VRF_INDEX)
                .map_err(|err| WalletError::KeyChainError(KeyChainError::Derivation(err)))?
                .to_public_key();

            db_tx.set_account_vrf_public_keys(
                &id,
                &wallet_types::account_info::AccountVrfKeys {
                    account_vrf_key: account_vrf_pub_key.clone(),
                    legacy_vrf_key: legacy_vrf_key.clone(),
                },
            )?;
        }

        Self::reset_wallet_transactions_and_load(
            chain_config.clone(),
            &mut db_tx,
            signer_provider,
        )?;

        db_tx.set_storage_version(WALLET_VERSION_V5)?;
        db_tx.commit()?;
        logging::log::info!(
            "Successfully migrated wallet database to latest version {}",
            WALLET_VERSION_V5
        );

        Ok(())
    }

    fn migration_v6(db: &mut Store<B>, _chain_config: Arc<ChainConfig>) -> WalletResult<()> {
        let mut db_tx = db.transaction_rw(None)?;
        // nothing to do the seed phrase na passphrase are backwards compatible
        db_tx.set_storage_version(WALLET_VERSION_V6)?;
        db_tx.commit()?;

        logging::log::info!(
            "Successfully migrated wallet database to latest version {}",
            WALLET_VERSION_V6
        );
        Ok(())
    }

    fn migration_v7(
        db: &mut Store<B>,
        chain_config: Arc<ChainConfig>,
        controller_mode: WalletControllerMode,
    ) -> WalletResult<()> {
        let mut db_tx = db.transaction_rw(None)?;
        let accs = db_tx.get_accounts_info()?;
        // if all accounts are still on genesis this is a cold wallet
        let cold_wallet =
            accs.values().all(|acc| acc.best_block_id() == chain_config.genesis_block_id());

        ensure!(
            controller_mode == WalletControllerMode::Hot || cold_wallet,
            WalletError::DifferentWalletType(controller_mode, WalletType::Hot)
        );

        db_tx.set_wallet_type(controller_mode.into())?;

        db_tx.set_storage_version(WALLET_VERSION_V7)?;
        db_tx.commit()?;

        logging::log::info!(
            "Successfully migrated wallet database to latest version {}",
            WALLET_VERSION_V7
        );
        Ok(())
    }

    /// Check the wallet DB version and perform any migrations needed
    async fn check_and_migrate_db<
        F: Fn(u32) -> Result<(), WalletError>,
        F2: AsyncFnOnce(StoreTxRo<B>) -> WalletResult<P>,
    >(
        db: &mut Store<B>,
        chain_config: Arc<ChainConfig>,
        pre_migration: F,
        controller_mode: WalletControllerMode,
        signer_provider: F2,
    ) -> WalletResult<P> {
        let db_tx = db.transaction_ro()?;
        let version = db_tx.get_storage_version()?;
        ensure!(
            version != WALLET_VERSION_UNINITIALIZED,
            WalletError::WalletNotInitialized
        );
        // Version 1 did not store a chain identity. Check all later supported versions
        // before any migration or wallet-type conversion can modify the database.
        if (WALLET_VERSION_V2..=CURRENT_WALLET_VERSION).contains(&version) {
            Self::validate_chain_info(&chain_config, &db_tx)?;
        }
        let mut signer_provider = signer_provider(db_tx).await?;

        loop {
            let version = db.transaction_ro()?.get_storage_version()?;

            match version {
                WALLET_VERSION_UNINITIALIZED => {
                    debug_panic_or_log!("A migration went wrong");
                    return Err(WalletError::WalletNotInitialized);
                }
                WALLET_VERSION_V1 => {
                    pre_migration(WALLET_VERSION_V1)?;
                    Self::migration_v2(db, chain_config.clone(), &mut signer_provider).await?;
                }
                WALLET_VERSION_V2 => {
                    pre_migration(WALLET_VERSION_V2)?;
                    Self::migration_v3(db, chain_config.clone())?;
                }
                WALLET_VERSION_V3 => {
                    pre_migration(WALLET_VERSION_V3)?;
                    Self::migration_v4(db)?;
                }
                WALLET_VERSION_V4 => {
                    pre_migration(WALLET_VERSION_V4)?;
                    Self::migration_v5(db, chain_config.clone(), &signer_provider)?;
                }
                WALLET_VERSION_V5 => {
                    pre_migration(WALLET_VERSION_V5)?;
                    Self::migration_v6(db, chain_config.clone())?;
                }
                WALLET_VERSION_V6 => {
                    pre_migration(WALLET_VERSION_V6)?;
                    Self::migration_v7(db, chain_config.clone(), controller_mode)?;
                }
                CURRENT_WALLET_VERSION => return Ok(signer_provider),
                unsupported_version => {
                    return Err(WalletError::UnsupportedWalletVersion(unsupported_version));
                }
            }
        }
    }

    fn validate_chain_info(
        chain_config: &ChainConfig,
        db_tx: &impl WalletStorageReadLocked,
    ) -> WalletResult<()> {
        let chain_info = db_tx.get_chain_info()?;
        ensure!(
            chain_info.is_same(chain_config),
            WalletError::DifferentChainType
        );
        Ok(())
    }

    fn validate_wallet_type(
        db_tx: &impl WalletStorageReadLocked,
        controller_mode: WalletControllerMode,
    ) -> WalletResult<()> {
        let this_wallet_type = db_tx.get_wallet_type()?;
        ensure!(
            this_wallet_type.is_compatible(controller_mode),
            WalletError::DifferentWalletType(controller_mode, this_wallet_type)
        );

        Ok(())
    }

    fn migrate_cold_to_hot_wallet(db: &mut Store<B>) -> WalletResult<()> {
        let mut db_tx = db.transaction_rw(None)?;
        db_tx.set_wallet_type(WalletType::Hot)?;
        db_tx.commit()?;
        Ok(())
    }

    fn migrate_hot_to_cold_wallet(
        db: &mut Store<B>,
        chain_config: Arc<ChainConfig>,
        signer_provider: &P,
    ) -> WalletResult<()> {
        let mut db_tx = db.transaction_rw(None)?;
        db_tx.set_wallet_type(WalletType::Cold)?;
        Self::reset_wallet_transactions_and_load(chain_config, &mut db_tx, signer_provider)?;
        db_tx.commit()?;
        Ok(())
    }

    fn force_migrate_wallet_type(
        wallet_type: WalletType,
        db: &mut Store<B>,
        chain_config: Arc<ChainConfig>,
        signer_provider: &P,
    ) -> Result<(), WalletError> {
        let current_wallet_type = db.transaction_ro()?.get_wallet_type()?;
        match (current_wallet_type, wallet_type) {
            (WalletType::Cold, WalletType::Hot) => Self::migrate_cold_to_hot_wallet(db)?,
            (WalletType::Hot, WalletType::Cold) => {
                Self::migrate_hot_to_cold_wallet(db, chain_config, signer_provider)?
            }
            #[cfg(feature = "trezor")]
            (WalletType::Cold | WalletType::Hot, WalletType::Trezor)
            | (WalletType::Trezor, WalletType::Hot | WalletType::Cold) => {
                return Err(WalletError::CannotChangeWalletType {
                    from: current_wallet_type,
                    to: wallet_type,
                });
            }
            #[cfg(all(feature = "trezor", feature = "ledger"))]
            (WalletType::Ledger, WalletType::Trezor) | (WalletType::Trezor, WalletType::Ledger) => {
                return Err(WalletError::CannotChangeWalletType {
                    from: current_wallet_type,
                    to: wallet_type,
                });
            }
            #[cfg(feature = "ledger")]
            (WalletType::Cold | WalletType::Hot, WalletType::Ledger)
            | (WalletType::Ledger, WalletType::Hot | WalletType::Cold) => {
                return Err(WalletError::CannotChangeWalletType {
                    from: current_wallet_type,
                    to: wallet_type,
                });
            }
            (WalletType::Cold, WalletType::Cold) => {}
            (WalletType::Hot, WalletType::Hot) => {}
            #[cfg(feature = "trezor")]
            (WalletType::Trezor, WalletType::Trezor) => {}
            #[cfg(feature = "ledger")]
            (WalletType::Ledger, WalletType::Ledger) => {}
        }
        Ok(())
    }

    /// Reset all scanned transactions and revert all accounts to the genesis block
    /// this will cause the wallet to rescan the blockchain
    pub fn reset_wallet_to_genesis(&mut self) -> WalletResult<()> {
        logging::log::info!(
            "Resetting the wallet to genesis and starting to rescan the blockchain"
        );
        let mut db_tx = self.db.transaction_rw(None)?;
        let mut accounts = Self::reset_wallet_transactions_and_load(
            self.chain_config.clone(),
            &mut db_tx,
            &self.signer_provider,
        )?;
        let next_unused_account = accounts.pop_last().ok_or(WalletError::WalletNotInitialized)?;
        db_tx.commit()?;
        self.next_unused_account = next_unused_account;
        self.accounts = accounts;
        Ok(())
    }

    /// Replace the previous node's mempool view in one wallet transaction. Inactive
    /// transactions retain their identity and remain subject to normal reconciliation.
    pub fn replace_mempool(
        &mut self,
        config: MempoolConfig,
        transactions: &[SignedTransaction],
        wallet_events: &impl WalletEvents,
    ) -> WalletResult<()> {
        let updates = crate::wallet_events::MempoolUpdates::default();
        self.for_accounts_rw(false, |account, db_tx| {
            account.reset_inmempool_txs_to_inactive(db_tx, Some(&updates))?;
            account.scan_new_inmempool_transactions(transactions, db_tx, &updates)
        })?;
        self.mempool_config = Arc::new(config);
        updates.publish(wallet_events);
        Ok(())
    }

    /// Resets all transactions in all accounts from in-mempool state to inactive.
    pub fn reset_inmempool_txs_to_inactive(
        &mut self,
        wallet_events: Option<&impl WalletEvents>,
    ) -> WalletResult<()> {
        self.for_accounts_rw(false, |account, db_tx| {
            account.reset_inmempool_txs_to_inactive(db_tx, wallet_events)
        })
    }

    fn reset_wallet_transactions(
        chain_config: Arc<ChainConfig>,
        db_tx: &mut impl WalletStorageWriteLocked,
    ) -> WalletResult<()> {
        db_tx.clear_transactions()?;
        db_tx.clear_addresses()?;
        db_tx.clear_public_keys()?;

        let lookahead_size = db_tx.get_lookahead_size().unwrap_or(LOOKAHEAD_SIZE);

        // set all accounts best block to genesis
        for (id, mut info) in db_tx.get_accounts_info()? {
            info.update_best_block(BlockHeight::new(0), chain_config.genesis_block_id());
            info.set_lookahead_size(lookahead_size);
            db_tx.set_account(&id, &info)?;
            db_tx.set_account_unconfirmed_tx_counter(&id, 0)?;
            db_tx.set_keychain_usage_state(
                &AccountKeyPurposeId::new(id.clone(), KeyPurpose::Change),
                &KeychainUsageState::new(None, None),
            )?;
            db_tx.set_keychain_usage_state(
                &AccountKeyPurposeId::new(id.clone(), KeyPurpose::ReceiveFunds),
                &KeychainUsageState::new(None, None),
            )?;
            db_tx
                .set_vrf_keychain_usage_state(&id.clone(), &KeychainUsageState::new(None, None))?;
        }

        Ok(())
    }

    fn reset_wallet_transactions_and_load(
        chain_config: Arc<ChainConfig>,
        db_tx: &mut impl WalletStorageWriteLocked,
        signer_provider: &P,
    ) -> WalletResult<BTreeMap<U31, Account<P::K>>> {
        Self::reset_wallet_transactions(chain_config.clone(), db_tx)?;

        // set all accounts best block to genesis
        db_tx
            .get_accounts_info()?
            .into_keys()
            .map(|id| {
                let mut account =
                    signer_provider.load_account_from_database(chain_config.clone(), db_tx, &id)?;
                account.top_up_addresses(db_tx)?;
                account.scan_genesis(db_tx, &WalletEventsNoOp)?;

                Ok((account.account_index(), account))
            })
            .collect()
    }

    async fn migrate_next_unused_account<T: WalletStorageWriteUnlocked + Send>(
        chain_config: Arc<ChainConfig>,
        db_tx: &mut T,
        signer_provider: &mut P,
    ) -> WalletResult<()> {
        let accounts_info = db_tx.get_accounts_info()?;
        let mut accounts: BTreeMap<U31, Account<P::K>> = accounts_info
            .keys()
            .map(|account_id| {
                signer_provider.load_account_from_database(chain_config.clone(), db_tx, account_id)
            })
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .map(|account| (account.account_index(), account))
            .collect();
        let last_account = accounts.pop_last().ok_or(WalletError::WalletNotInitialized)?;

        let next_account_index = last_account
            .0
            .plus_one()
            .map_err(|_| WalletError::AbsoluteMaxNumAccountsExceeded(last_account.0))?;

        Wallet::<B, P>::create_next_unused_account(
            next_account_index,
            chain_config.clone(),
            db_tx,
            None,
            signer_provider,
        )
        .await?;

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn load_wallet<
        F: Fn(u32) -> WalletResult<()>,
        F2: AsyncFnOnce(StoreTxRo<B>) -> WalletResult<P>,
    >(
        chain_config: Arc<ChainConfig>,
        mempool_config: Arc<MempoolConfig>,
        mut db: Store<B>,
        password: Option<String>,
        pre_migration: F,
        controller_mode: WalletControllerMode,
        force_change_wallet_type: bool,
        signer_provider: F2,
    ) -> WalletResult<WalletCreation<Self>> {
        if let Some(password) = password {
            db.unlock_private_keys(&password)?;
        }

        let signer_provider = match Self::check_and_migrate_db(
            &mut db,
            chain_config.clone(),
            pre_migration,
            controller_mode,
            signer_provider,
        )
        .await
        {
            Ok(x) => x,
            #[cfg(feature = "trezor")]
            Err(WalletError::SignerError(SignerError::TrezorError(
                TrezorError::NoUniqueDeviceFound(devices),
            ))) => return Ok(WalletCreation::MultipleAvailableTrezorDevices(devices)),
            Err(err) => return Err(err),
        };

        if force_change_wallet_type {
            Self::force_migrate_wallet_type(
                controller_mode.into(),
                &mut db,
                chain_config.clone(),
                &signer_provider,
            )?;
        }

        // The device id stored in the db may not match the actual device id;
        // this may happen if the user has reset the device after the wallet file was created.
        // So we overwrite the hardware wallet data to update the id.
        if let Some(info) = signer_provider.get_hardware_wallet_info() {
            let mut db_tx = db.transaction_rw(None)?;
            db_tx.set_hardware_wallet_data(info.into())?;
            db_tx.commit()?;
        }

        // Please continue to use read-only transaction here.
        // Some unit tests expect that loading the wallet does not change the DB.
        let db_tx = db.transaction_ro()?;

        Self::validate_wallet_type(&db_tx, controller_mode)?;

        let accounts_info = db_tx.get_accounts_info()?;

        let mut accounts: BTreeMap<U31, Account<P::K>> = accounts_info
            .keys()
            .map(|account_id| {
                signer_provider.load_account_from_database(
                    Arc::clone(&chain_config),
                    &db_tx,
                    account_id,
                )
            })
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .map(|account| (account.account_index(), account))
            .collect();

        let latest_median_time =
            db_tx.get_median_time()?.unwrap_or(chain_config.genesis_block().timestamp());

        db_tx.close();

        {
            // Reset all in-mempool transactions to inactive so we can set them properly from the current node again.

            let mut db_tx = db.transaction_rw(None)?;

            for account in accounts.values_mut() {
                account.reset_inmempool_txs_to_inactive(
                    &mut db_tx,
                    Option::<&WalletEventsNoOp>::None,
                )?;
            }

            db_tx.commit()?;
        }

        let next_unused_account = accounts.pop_last().ok_or(WalletError::WalletNotInitialized)?;

        Ok(WalletCreation::Wallet(Wallet {
            chain_config,
            mempool_config,
            db,
            accounts,
            latest_median_time,
            next_unused_account,
            signer_provider,
        }))
    }

    pub fn seed_phrase(&self) -> WalletResult<Option<SerializableSeedPhrase>> {
        self.db.transaction_ro_unlocked()?.get_seed_phrase().map_err(WalletError::from)
    }

    pub fn delete_seed_phrase(&mut self) -> WalletResult<Option<SerializableSeedPhrase>> {
        let mut tx = self.db.transaction_rw_unlocked(None)?;
        let seed_phrase = tx.del_seed_phrase().map_err(WalletError::from)?;
        tx.commit()?;

        // Make sure the (zeroed and then deleted) seed phrase cannot be recovered from the
        // free pages or the WAL of the wallet file.
        self.db.vacuum().map_err(WalletError::from)?;

        Ok(seed_phrase)
    }

    pub fn is_encrypted(&self) -> bool {
        self.db.is_encrypted()
    }

    pub fn is_locked(&self) -> bool {
        self.db.is_locked()
    }

    pub fn encrypt_wallet(&mut self, password: &Option<String>) -> WalletResult<()> {
        self.db.encrypt_private_keys(password).map_err(WalletError::from)
    }

    pub fn lock_wallet(&mut self) -> WalletResult<()> {
        self.db.lock_private_keys().map_err(WalletError::from)
    }

    pub fn unlock_wallet(&mut self, password: &String) -> WalletResult<()> {
        self.db.unlock_private_keys(password).map_err(WalletError::from)
    }

    pub fn set_lookahead_size(
        &mut self,
        lookahead_size: u32,
        force_reduce: bool,
    ) -> WalletResult<()> {
        ensure!(
            lookahead_size > 0 && lookahead_size <= crate::key_chain::MAX_LOOKAHEAD_SIZE,
            WalletError::InvalidLookaheadSize(crate::key_chain::MAX_LOOKAHEAD_SIZE)
        );
        let last_used = self.accounts.values().fold(None, |last, acc| {
            let usage = acc.get_addresses_usage(KeyPurpose::ReceiveFunds);
            std::cmp::max(last, usage.last_used().map(U31::into_u32))
        });

        if let Some(last_used) = last_used {
            ensure!(
                last_used < lookahead_size || force_reduce,
                WalletError::ReducedLookaheadSize(lookahead_size, last_used)
            );
        }

        let mut db_tx = self.db.transaction_rw(None)?;
        db_tx.set_lookahead_size(lookahead_size)?;
        let mut accounts = Self::reset_wallet_transactions_and_load(
            self.chain_config.clone(),
            &mut db_tx,
            &self.signer_provider,
        )?;
        let next_unused_account = accounts.pop_last().ok_or(WalletError::WalletNotInitialized)?;
        db_tx.commit()?;
        self.next_unused_account = next_unused_account;
        self.accounts = accounts;

        Ok(())
    }

    pub fn account_indexes(&self) -> impl Iterator<Item = &U31> {
        self.accounts.keys()
    }

    pub fn number_of_accounts(&self) -> usize {
        self.accounts.len()
    }

    pub fn wallet_info(&self) -> (H256, Vec<Option<String>>) {
        let acc_hash = self
            .accounts
            .values()
            .next()
            .map_or_else(H256::zero, |acc| hash_encoded(&acc.get_account_id()));
        let names = self.accounts.values().map(|acc| acc.name().clone()).collect();
        (acc_hash, names)
    }

    pub fn hardware_wallet_info(&self) -> Option<HardwareWalletFullInfo> {
        self.signer_provider.get_hardware_wallet_info()
    }

    async fn create_next_unused_account<T: WalletStorageWriteUnlocked + Send>(
        next_account_index: U31,
        chain_config: Arc<ChainConfig>,
        db_tx: &mut T,
        name: Option<String>,
        signer_provider: &mut P,
    ) -> WalletResult<(U31, Account<P::K>)> {
        ensure!(
            name.as_ref().is_none_or(|name| !name.is_empty()),
            WalletError::EmptyAccountName
        );

        let account = signer_provider
            .make_new_account(chain_config.clone(), next_account_index, name, db_tx)
            .await?;

        Ok((next_account_index, account))
    }

    /// Promotes the unused account into the used accounts and creates a new unused account
    /// Returns the new index and optional name if provided
    pub async fn create_next_account(
        &mut self,
        name: Option<String>,
    ) -> WalletResult<(U31, Option<String>)> {
        ensure!(
            self.accounts.values().last().is_some_and(|acc| acc.has_transactions()),
            WalletError::EmptyLastAccount
        );
        ensure!(
            name.as_ref().is_none_or(|name| !name.is_empty()),
            WalletError::EmptyAccountName
        );

        let next_account_index =
            self.next_unused_account.0.plus_one().map_err(|_| {
                WalletError::AbsoluteMaxNumAccountsExceeded(self.next_unused_account.0)
            })?;

        let mut db_tx = self.db.transaction_rw_unlocked(None)?;

        let mut next_unused_account = Self::create_next_unused_account(
            next_account_index,
            self.chain_config.clone(),
            &mut db_tx,
            None,
            &mut self.signer_provider,
        )
        .await?;

        // Read before swapping so an aborted/failed DB commit doesn't leave accounts swapped in memory.
        let (best_block_id, best_block_height) = self.next_unused_account.1.best_block();
        let db_res = (|| -> WalletResult<()> {
            self.next_unused_account.1.set_name(name.clone(), &mut db_tx)?;
            next_unused_account.1.update_best_block(
                &mut db_tx,
                best_block_height,
                best_block_id,
            )?;
            db_tx.commit()?;
            Ok(())
        })();

        if let Err(err) = db_res {
            let ro_tx = self.db.transaction_ro()?;
            self.next_unused_account.1.reload_from_database(&ro_tx)?;
            return Err(err);
        }

        std::mem::swap(&mut self.next_unused_account, &mut next_unused_account);
        let (promoted_account_index, promoted_account) = next_unused_account;

        self.accounts.insert(promoted_account_index, promoted_account);

        Ok((promoted_account_index, name))
    }

    pub fn set_account_name(
        &mut self,
        account_index: U31,
        name: Option<String>,
    ) -> WalletResult<(U31, Option<String>)> {
        self.for_account_rw(account_index, |acc, db_tx| {
            acc.set_name(name, db_tx).map(|()| (acc.account_index(), acc.name().clone()))
        })
    }

    pub fn database(&self) -> &Store<B> {
        &self.db
    }

    fn for_account_rw<T>(
        &mut self,
        account_index: U31,
        f: impl FnOnce(&mut Account<P::K>, &mut StoreTxRw<B>) -> WalletResult<T>,
    ) -> WalletResult<T> {
        let mut db_tx = self.db.transaction_rw(None)?;
        let account = Self::get_account_mut(&mut self.accounts, account_index)?;
        match f(account, &mut db_tx) {
            Ok(value) => {
                if let Err(err) = db_tx.commit() {
                    let ro_tx = self.db.transaction_ro()?;
                    account.reload_from_database(&ro_tx)?;
                    return Err(err.into());
                }
                Ok(value)
            }
            Err(err) => {
                db_tx.abort();
                let ro_tx = self.db.transaction_ro()?;
                account.reload_from_database(&ro_tx)?;
                Err(err)
            }
        }
    }

    fn reload_accounts_from_db(
        db: &Store<B>,
        accounts: &mut BTreeMap<U31, Account<P::K>>,
        next_unused_account: Option<&mut Account<P::K>>,
    ) -> WalletResult<()> {
        let ro_tx = db.transaction_ro()?;
        for account in accounts.values_mut() {
            account.reload_from_database(&ro_tx)?;
        }
        if let Some(unused) = next_unused_account {
            unused.reload_from_database(&ro_tx)?;
        }
        Ok(())
    }

    fn for_accounts_rw(
        &mut self,
        include_unused: bool,
        mut f: impl FnMut(&mut Account<P::K>, &mut StoreTxRw<B>) -> WalletResult<()>,
    ) -> WalletResult<()> {
        let mut db_tx = self.db.transaction_rw(None)?;
        let res = (|| {
            for account in self.accounts.values_mut() {
                f(account, &mut db_tx)?;
            }
            if include_unused {
                f(&mut self.next_unused_account.1, &mut db_tx)?;
            }
            Ok(())
        })();

        let unused = include_unused.then_some(&mut self.next_unused_account.1);
        match res {
            Ok(()) => {
                if let Err(err) = db_tx.commit() {
                    Self::reload_accounts_from_db(&self.db, &mut self.accounts, unused)?;
                    return Err(err.into());
                }
                Ok(())
            }
            Err(err) => {
                db_tx.abort();
                Self::reload_accounts_from_db(&self.db, &mut self.accounts, unused)?;
                Err(err)
            }
        }
    }

    fn for_account_rw_unlocked<T>(
        &mut self,
        account_index: U31,
        f: impl FnOnce(
            &mut Account<P::K>,
            &mut StoreTxRwUnlocked<B>,
            &ChainConfig,
            &mut P,
        ) -> WalletResult<T>,
    ) -> WalletResult<T> {
        let mut db_tx = self.db.transaction_rw_unlocked(None)?;
        let account = Self::get_account_mut(&mut self.accounts, account_index)?;
        match f(
            account,
            &mut db_tx,
            &self.chain_config,
            &mut self.signer_provider,
        ) {
            Ok(value) => {
                if let Err(err) = db_tx.commit() {
                    let ro_tx = self.db.transaction_ro()?;
                    account.reload_keys(&ro_tx)?;
                    return Err(err.into());
                }
                Ok(value)
            }
            Err(err) => {
                db_tx.abort();
                // In case of an error we should reload the keys, in the case that the operation has issued new ones;
                // we do this to prevent exhausting the keys from many failed operations, and to
                // keep the cache in sync with the DB, as the DB transaction will roll back.
                let db_tx = self.db.transaction_ro()?;
                account.reload_keys(&db_tx)?;
                Err(err)
            }
        }
    }

    async fn async_for_account_rw_unlocked<R, T>(
        &mut self,
        account_index: U31,
        create_request: impl FnOnce(&mut Account<P::K>, &mut StoreTxRwUnlocked<B>) -> R,
        sign_request: impl AsyncFnOnce(
            R,
            &P::K,
            &mut StoreTxRwUnlocked<B>,
            Arc<ChainConfig>,
            <P as SignerProvider>::S,
        ) -> WalletResult<T>
        + Send,
    ) -> WalletResult<T> {
        let account = Self::get_account_mut(&mut self.accounts, account_index)?;
        let mut db_tx = self.db.transaction_rw_unlocked(None)?;
        let result = create_request(account, &mut db_tx);
        let signer =
            self.signer_provider.provide(self.chain_config.clone(), account_index, &db_tx)?;
        let config = self.chain_config.clone();
        let result = sign_request(result, account.key_chain(), &mut db_tx, config, signer).await;

        match result {
            Ok(value) => {
                if let Err(err) = db_tx.commit() {
                    let ro_tx = self.db.transaction_ro()?;
                    account.reload_keys(&ro_tx)?;
                    return Err(err.into());
                }
                Ok(value)
            }
            Err(err) => {
                db_tx.abort();
                // In case of an error we should reload the keys, in the case that the operation has issued new ones;
                // we do this to prevent exhausting the keys from many failed operations, and to
                // keep the cache in sync with the DB, as the DB transaction will roll back.
                let db_tx = self.db.transaction_ro()?;
                account.reload_keys(&db_tx)?;
                Err(err)
            }
        }
    }

    async fn async_for_account_key_chain_rw_unlocked<T>(
        &mut self,
        account_index: U31,
        f: impl AsyncFnOnce(
            &P::K,
            &mut StoreTxRwUnlocked<B>,
            Arc<ChainConfig>,
            <P as SignerProvider>::S,
        ) -> WalletResult<T>
        + Send,
    ) -> WalletResult<T> {
        self.async_for_account_rw_unlocked(
            account_index,
            |_, _| (),
            async move |_, key_chain, db_tx, chain_config, signer| {
                f(key_chain, db_tx, chain_config, signer).await
            },
        )
        .await
    }

    async fn async_for_account_rw_unlocked_and_check_tx_generic<AddlData: Send>(
        &mut self,
        account_index: U31,
        additional_info: TxAdditionalInfo,
        create_request: impl FnOnce(
            &mut Account<P::K>,
            &mut StoreTxRwUnlocked<B>,
        ) -> WalletResult<(SendRequest, AddlData)>,
        error_mapper: impl FnOnce(WalletError) -> WalletError + Send,
    ) -> WalletResult<(SignedTxWithFees, AddlData)> {
        let (_, best_block_height) = self.get_best_block_for_account(account_index)?;
        let next_block_height = checked_next_height(best_block_height)?;

        self.async_for_account_rw_unlocked(
            account_index,
            create_request,
            async move |request, key_chain, store, chain_config, mut signer| {
                let (mut request, additional_data) = request?;

                let fees = request.get_fees();
                let ptx = request.into_partially_signed_tx(additional_info.ptx_additional_info)?;

                let ptx = signer
                    .sign_tx(
                        ptx,
                        &additional_info.tokens_additional_info,
                        key_chain,
                        store,
                        next_block_height,
                    )
                    .await
                    .map(|(ptx, _, _)| ptx)?;

                let input_commitments =
                    ptx.make_sighash_input_commitments_at_height(&chain_config, next_block_height)?;

                let is_fully_signed =
                    ptx.destinations().iter().enumerate().zip(ptx.witnesses()).all(
                        |((i, destination), witness)| match (witness, destination) {
                            (None | Some(_), None) | (None, Some(_)) => false,
                            (Some(_), Some(destination)) => {
                                let input_utxo = ptx.input_utxos()[i].clone();

                                tx_verifier::input_check::signature_only_check::verify_tx_signature(
                                    &chain_config,
                                    destination,
                                    &ptx,
                                    &input_commitments,
                                    i,
                                    input_utxo,
                                )
                                .is_ok()
                            }
                        },
                    );

                if !is_fully_signed {
                    return Err(error_mapper(WalletError::FailedToConvertPartiallySignedTx(
                        Box::new(ptx),
                    )));
                }

                let tx = ptx.into_signed_tx().map_err(|e| error_mapper(e.into()))?;

                check_transaction(&chain_config, next_block_height, &tx)?;
                let tx = SignedTxWithFees { tx, fees };
                Ok((tx, additional_data))
            },
        )
        .await
    }

    async fn async_for_account_rw_unlocked_and_check_tx(
        &mut self,
        account_index: U31,
        additional_info: TxAdditionalInfo,
        create_request: impl FnOnce(
            &mut Account<P::K>,
            &mut StoreTxRwUnlocked<B>,
        ) -> WalletResult<SendRequest>,
    ) -> WalletResult<SignedTxWithFees> {
        self.async_for_account_rw_unlocked_and_check_tx_generic(
            account_index,
            additional_info,
            |account, db_tx| Ok((create_request(account, db_tx)?, ())),
            |err| err,
        )
        .await
        .map(|(tx, _)| tx)
    }

    fn get_account(&self, account_index: U31) -> WalletResult<&Account<P::K>> {
        self.accounts
            .get(&account_index)
            .ok_or(WalletError::NoAccountFoundWithIndex(account_index))
    }

    fn get_account_mut(
        accounts: &mut BTreeMap<U31, Account<P::K>>,
        account_index: U31,
    ) -> WalletResult<&mut Account<P::K>> {
        accounts
            .get_mut(&account_index)
            .ok_or(WalletError::NoAccountFoundWithIndex(account_index))
    }

    pub fn get_balance(
        &self,
        account_index: U31,
        utxo_states: UtxoStates,
        with_locked: WithLocked,
    ) -> WalletResult<BTreeMap<Currency, Amount>> {
        self.get_account(account_index)?.get_balance(
            utxo_states,
            self.latest_median_time,
            with_locked,
        )
    }

    pub fn get_address_coin_balances(
        &self,
        account_index: U31,
        utxo_states: UtxoStates,
        with_locked: WithLocked,
    ) -> WalletResult<BTreeMap<Destination, Amount>> {
        self.get_account(account_index)?.get_address_coin_balances(
            utxo_states,
            self.latest_median_time,
            with_locked,
        )
    }

    pub fn get_multisig_utxos(
        &self,
        account_index: U31,
        utxo_types: UtxoTypes,
        utxo_states: UtxoStates,
        with_locked: WithLocked,
    ) -> WalletResult<Vec<(UtxoOutPoint, TxOutput)>> {
        self.get_multisig_utxos_with_states(account_index, utxo_types, utxo_states, with_locked)
            .map(|utxos| utxos.into_iter().map(|(outpoint, txo, _state)| (outpoint, txo)).collect())
    }

    pub fn get_utxos(
        &self,
        account_index: U31,
        utxo_types: UtxoTypes,
        utxo_states: UtxoStates,
        with_locked: WithLocked,
    ) -> WalletResult<Vec<(UtxoOutPoint, TxOutput)>> {
        self.get_utxos_with_states(account_index, utxo_types, utxo_states, with_locked)
            .map(|utxos| utxos.into_iter().map(|(outpoint, txo, _state)| (outpoint, txo)).collect())
    }

    /// Same as [`Self::get_utxos`], but also returns the [`UtxoState`] of the
    /// transaction that created each output.
    pub fn get_utxos_with_states(
        &self,
        account_index: U31,
        utxo_types: UtxoTypes,
        utxo_states: UtxoStates,
        with_locked: WithLocked,
    ) -> WalletResult<Vec<(UtxoOutPoint, TxOutput, UtxoState)>> {
        self.account_utxos_with_states(account_index, |account, median_time| {
            account.get_utxos_with_states(utxo_types, median_time, utxo_states, with_locked)
        })
    }

    /// Same as [`Self::get_multisig_utxos`], but also returns the [`UtxoState`]
    /// of the transaction that created each output.
    pub fn get_multisig_utxos_with_states(
        &self,
        account_index: U31,
        utxo_types: UtxoTypes,
        utxo_states: UtxoStates,
        with_locked: WithLocked,
    ) -> WalletResult<Vec<(UtxoOutPoint, TxOutput, UtxoState)>> {
        self.account_utxos_with_states(account_index, |account, median_time| {
            account.get_multisig_utxos_with_states(
                utxo_types,
                median_time,
                utxo_states,
                with_locked,
            )
        })
    }

    fn account_utxos_with_states(
        &self,
        account_index: U31,
        query: impl FnOnce(
            &Account<<P as SignerProvider>::K>,
            BlockTimestamp,
        ) -> Vec<(UtxoOutPoint, &TxOutput, UtxoState)>,
    ) -> WalletResult<Vec<(UtxoOutPoint, TxOutput, UtxoState)>> {
        let account = self.get_account(account_index)?;
        Ok(query(account, self.latest_median_time)
            .into_iter()
            .map(|(outpoint, txo, state)| (outpoint, txo.clone(), state))
            .collect())
    }

    pub fn find_account_destination(&self, acc_outpoint: &AccountOutPoint) -> Option<Destination> {
        self.accounts
            .values()
            .find_map(|acc| acc.find_account_destination(acc_outpoint).ok())
    }

    pub fn find_account_command_destination(&self, cmd: &AccountCommand) -> Option<Destination> {
        self.accounts
            .values()
            .find_map(|acc| acc.find_account_command_destination(cmd).ok())
    }

    pub fn find_order_account_command_destination(
        &self,
        cmd: &OrderAccountCommand,
    ) -> Option<Destination> {
        self.accounts
            .values()
            .find_map(|acc| acc.find_order_account_command_destination(cmd).ok())
    }

    pub fn find_unspent_utxo_and_destination(
        &self,
        outpoint: &UtxoOutPoint,
        htlc_spending_condition: HtlcSpendingCondition,
    ) -> Option<(TxOutput, Destination)> {
        self.accounts.values().find_map(|acc: &Account<P::K>| {
            let current_block_info = BlockInfo {
                height: acc.best_block().1,
                timestamp: self.latest_median_time,
            };
            acc.find_unspent_utxo_and_destination(
                outpoint,
                current_block_info,
                htlc_spending_condition,
            )
            .ok()
        })
    }

    pub fn pending_transactions(
        &self,
        account_index: U31,
    ) -> WalletResult<Vec<WithId<&Transaction>>> {
        let account = self.get_account(account_index)?;
        let transactions = account.pending_transactions();
        Ok(transactions)
    }

    pub fn mainchain_transactions(
        &self,
        account_index: U31,
        destination: Option<Destination>,
        limit: usize,
    ) -> WalletResult<Vec<TxInfo>> {
        let account = self.get_account(account_index)?;
        let transactions = account.mainchain_transactions(destination, limit);
        Ok(transactions)
    }

    pub fn abandon_transaction(
        &mut self,
        account_index: U31,
        tx_id: Id<Transaction>,
    ) -> WalletResult<()> {
        self.for_account_rw(account_index, |account, db_tx| {
            account.abandon_transaction(tx_id, db_tx)
        })
    }

    /// Prune a transaction that is known to be dead (see
    /// [`Account::prune_dead_transaction`]) together with its pending descendants.
    ///
    /// # Caller obligation
    ///
    /// The caller must have verified the transaction is dead via the
    /// reconcile evidence (mempool probe with parent present and a
    /// node-observed rejection over several consecutive passes); the
    /// verification is racy and a too-late re-entry self-heals on
    /// confirmation or rescan. See [`Account::prune_dead_transaction`].
    pub fn prune_dead_transaction(
        &mut self,
        account_index: U31,
        tx_id: Id<Transaction>,
    ) -> WalletResult<()> {
        self.for_account_rw(account_index, |account, db_tx| {
            account.prune_dead_transaction(tx_id, db_tx)
        })
    }

    /// Returns the pending (unconfirmed) user transactions per account: the
    /// transactions the wallet may still have to (re)broadcast. Transactions
    /// the output cache already knows are confirmed, conflicted or abandoned
    /// are filtered out; a transaction with no known state is kept (absence of
    /// evidence is not evidence of death).
    pub fn get_unconfirmed_transactions_per_account(
        &self,
    ) -> WalletResult<BTreeMap<U31, Vec<SignedTransaction>>> {
        let db_tx = self.db.transaction_ro()?;
        let mut result = BTreeMap::new();

        for (account_index, account) in &self.accounts {
            // Only transactions that may still need a (re)broadcast: skip the
            // ones the output cache already knows are confirmed, conflicted or
            // abandoned. A transaction with no wallet tx entry at all is kept
            // (absence of evidence is not evidence of death); any other
            // lookup error is a real storage failure and propagates.
            let mut txs = Vec::new();
            for tx in db_tx.get_user_transactions_for_account(&account.get_account_id())? {
                match account.get_transaction(tx.transaction().get_id()) {
                    Ok(tx_data) => {
                        // `Inactive` = the transaction left the mempool (e.g.
                        // evicted, or reset by a reorg) without being
                        // confirmed or conflicted, so it is exactly the case
                        // that needs a (re)broadcast; it is distinct from
                        // `Abandoned`, which the user requested and which is
                        // excluded. Rebroadcast attempts are capped
                        // downstream by the controller's tracker (stuck
                        // after its attempt/age budget).
                        if matches!(
                            tx_data.state(),
                            TxState::InMempool(_) | TxState::Inactive(_)
                        ) {
                            txs.push(tx);
                        }
                    }
                    Err(WalletError::NoTransactionFound(_)) => txs.push(tx),
                    Err(error) => return Err(error),
                }
            }
            result.insert(*account_index, txs);
        }

        Ok(result)
    }

    pub fn get_pools(
        &self,
        account_index: U31,
        filter: WalletPoolsFilter,
    ) -> WalletResult<Vec<(PoolId, PoolData)>> {
        Ok(self
            .get_account(account_index)?
            .get_pools(filter)
            .map(|(id, data)| (*id, data.clone()))
            .collect())
    }

    pub fn get_delegations(
        &self,
        account_index: U31,
    ) -> WalletResult<impl Iterator<Item = (&DelegationId, &DelegationData)>> {
        let delegations = self.get_account(account_index)?.get_delegations();
        Ok(delegations)
    }

    pub fn get_delegation(
        &self,
        account_index: U31,
        delegation_id: DelegationId,
    ) -> WalletResult<&DelegationData> {
        self.get_account(account_index)?.find_delegation(&delegation_id)
    }

    pub fn get_created_blocks(
        &self,
        account_index: U31,
    ) -> WalletResult<Vec<(BlockHeight, Id<GenBlock>, PoolId)>> {
        let block_ids = self.get_account(account_index)?.get_created_blocks();
        Ok(block_ids)
    }

    pub fn get_created_blocks_page(
        &self,
        account_index: U31,
        before: Option<CreatedBlockKey>,
        limit: NonZeroUsize,
    ) -> WalletResult<CreatedBlocksPage> {
        self.get_account(account_index)?.get_created_blocks_page(before, limit)
    }

    pub fn standalone_address_label_rename(
        &mut self,
        account_index: U31,
        address: Destination,
        label: Option<String>,
    ) -> WalletResult<()> {
        self.for_account_rw(account_index, |account, db_tx| {
            account.standalone_address_label_rename(db_tx, address, label)
        })
    }

    pub fn add_standalone_address(
        &mut self,
        account_index: U31,
        public_key_hash: PublicKeyHash,
        label: Option<String>,
    ) -> WalletResult<()> {
        self.for_account_rw(account_index, |account, db_tx| {
            account.add_standalone_address(db_tx, public_key_hash, label)
        })
    }

    pub fn add_standalone_private_key(
        &mut self,
        account_index: U31,
        private_key: PrivateKey,
        label: Option<String>,
    ) -> WalletResult<()> {
        self.for_account_rw_unlocked(account_index, |account, db_tx, _, _| {
            account.add_standalone_private_key(db_tx, private_key, label)
        })
    }

    pub fn add_standalone_multisig(
        &mut self,
        account_index: U31,
        challenge: ClassicMultisigChallenge,
        label: Option<String>,
    ) -> WalletResult<PublicKeyHash> {
        self.for_account_rw(account_index, |account, db_tx| {
            account.add_standalone_multisig(db_tx, challenge, label)
        })
    }

    pub fn get_new_address(
        &mut self,
        account_index: U31,
    ) -> WalletResult<(ChildNumber, Address<Destination>)> {
        self.for_account_rw(account_index, |account, db_tx| {
            account.get_new_address(db_tx, KeyPurpose::ReceiveFunds)
        })
    }

    pub fn find_public_key(
        &mut self,
        account_index: U31,
        address: Destination,
    ) -> WalletResult<PublicKey> {
        let account = self.get_account(account_index)?;
        match address {
            Destination::PublicKeyHash(addr) => account.find_corresponding_pub_key(&addr),
            Destination::PublicKey(pk) => Ok(pk),
            Destination::ScriptHash(_)
            | Destination::AnyoneCanSpend
            | Destination::ClassicMultisig(_) => Err(WalletError::NoUtxos),
        }
    }

    pub fn account_extended_public_key(
        &self,
        account_index: U31,
    ) -> WalletResult<&ExtendedPublicKey> {
        Ok(self.get_account(account_index)?.get_extended_public_key())
    }

    pub fn get_transaction_list(
        &self,
        account_index: U31,
        skip: usize,
        count: usize,
    ) -> WalletResult<TransactionList> {
        let account = self.get_account(account_index)?;
        account.get_transaction_list(skip, count)
    }

    pub fn get_transaction(
        &self,
        account_index: U31,
        transaction_id: Id<Transaction>,
    ) -> WalletResult<&TxData> {
        let account = self.get_account(account_index)?;
        account.get_transaction(transaction_id)
    }

    pub fn get_transactions_to_be_broadcast(&self) -> WalletResult<Vec<SignedTransaction>> {
        self.db
            .transaction_ro()?
            .get_user_transactions()
            .map_err(WalletError::DatabaseError)
    }

    pub fn get_all_issued_addresses(
        &self,
        account_index: U31,
        key_purpose: KeyPurpose,
    ) -> WalletResult<BTreeMap<ChildNumber, Address<Destination>>> {
        let account = self.get_account(account_index)?;
        Ok(account.get_all_issued_addresses(key_purpose))
    }

    pub fn get_all_standalone_addresses(
        &self,
        account_index: U31,
    ) -> WalletResult<StandaloneAddresses> {
        let account = self.get_account(account_index)?;
        Ok(account.get_all_standalone_addresses())
    }

    pub fn get_all_standalone_address_details(
        &self,
        account_index: U31,
        address: Destination,
    ) -> WalletResult<(
        Destination,
        BTreeMap<Currency, Amount>,
        StandaloneAddressDetails,
    )> {
        let account = self.get_account(account_index)?;
        account.get_all_standalone_address_details(address, self.latest_median_time)
    }

    pub fn get_addresses_usage(
        &self,
        account_index: U31,
        key_purpose: KeyPurpose,
    ) -> WalletResult<&KeychainUsageState> {
        let account = self.get_account(account_index)?;
        Ok(account.get_addresses_usage(key_purpose))
    }

    /// Creates a transaction to send funds to specified addresses.
    ///
    /// # Arguments
    ///
    /// * `&mut self` - A mutable reference to the wallet instance.
    /// * `account_index: U31` - The index of the account from which funds will be sent.
    /// * `outputs: impl IntoIterator<Item = TxOutput>` - An iterator over `TxOutput` items representing the addresses and amounts to which funds will be sent.
    /// * `inputs`: SelectedInputs - if not empty will try to select inputs from those instead of the available ones
    /// * `selection_algo`: Option<CoinSelectionAlgo> - coin selection algorithm to use on the effective set of inputs;
    ///   the default value depends on whether the provided `inputs` are empty.
    /// * `change_addresses`: if present will use those change_addresses instead of generating new ones
    /// * `current_fee_rate: FeeRate` - The current fee rate based on the mempool to be used for the transaction.
    /// * `consolidate_fee_rate: FeeRate` - The fee rate in case of a consolidation event, if the
    ///   current_fee_rate is lower than the consolidate_fee_rate then the wallet will tend to
    ///   use and consolidate multiple smaller inputs, else if the current_fee_rate is higher it will
    ///   tend to use inputs with lowest fee.
    /// * `additional_info` - Any additional info for Tokens or Pools used in the UTXOs of
    ///   the transaction to be created
    ///
    /// # Returns
    ///
    /// A `WalletResult` containing the signed transaction if successful, or an error indicating the reason for failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_transaction_to_addresses(
        &mut self,
        account_index: U31,
        outputs: impl IntoIterator<Item = TxOutput>,
        inputs: SelectedInputs,
        change_addresses: BTreeMap<Currency, Address<Destination>>,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
        additional_info: TxAdditionalInfo,
    ) -> WalletResult<SignedTxWithFees> {
        let request = SendRequest::new().with_outputs(outputs);
        Ok(self
            .create_transaction_to_addresses_impl(
                account_index,
                request,
                inputs,
                change_addresses,
                current_fee_rate,
                consolidate_fee_rate,
                |_s| (),
                additional_info,
            )
            .await?
            .0)
    }

    /// Same as `create_transaction_to_addresses`, but it also allows to specify the "intent" for the transaction,
    /// which will be concatenated with the transaction id and signed with all the keys used to sign the transaction's inputs.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_transaction_to_addresses_with_intent(
        &mut self,
        account_index: U31,
        outputs: impl IntoIterator<Item = TxOutput>,
        inputs: SelectedInputs,
        change_addresses: BTreeMap<Currency, Address<Destination>>,
        intent: String,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
        additional_info: TxAdditionalInfo,
    ) -> WalletResult<(SignedTxWithFees, SignedTransactionIntent)> {
        let request = SendRequest::new().with_outputs(outputs);
        let (signed_tx, input_destinations) = self
            .create_transaction_to_addresses_impl(
                account_index,
                request,
                inputs,
                change_addresses,
                current_fee_rate,
                consolidate_fee_rate,
                |send_request| send_request.destinations().to_owned(),
                additional_info,
            )
            .await?;

        let transaction = signed_tx.transaction();
        let signed_intent = self
            .async_for_account_key_chain_rw_unlocked(
                account_index,
                async move |key_chain, store, _chain_config, mut signer| {
                    signer
                        .sign_transaction_intent(
                            transaction,
                            &input_destinations,
                            &intent,
                            key_chain,
                            store,
                        )
                        .await
                        .map_err(Into::into)
                },
            )
            .await?;

        Ok((signed_tx, signed_intent))
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_transaction_to_addresses_impl<AddlData: Send>(
        &mut self,
        account_index: U31,
        request: SendRequest,
        inputs: SelectedInputs,
        change_addresses: BTreeMap<Currency, Address<Destination>>,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
        additional_data_getter: impl Fn(&SendRequest) -> AddlData,
        additional_info: TxAdditionalInfo,
    ) -> WalletResult<(SignedTxWithFees, AddlData)> {
        check_payment_outputs(request.outputs())?;
        let latest_median_time = self.latest_median_time;
        let mempool_config = Arc::clone(&self.mempool_config);

        self.async_for_account_rw_unlocked_and_check_tx_generic(
            account_index,
            additional_info,
            |account, db_tx| {
                let request = account.select_inputs_for_send_request(
                    request,
                    inputs,
                    None,
                    change_addresses,
                    db_tx,
                    latest_median_time,
                    CurrentFeeRate {
                        current_fee_rate,
                        consolidate_fee_rate,
                    },
                    None,
                    &mempool_config,
                )?;

                let additional_data = additional_data_getter(&request);
                Ok((request, additional_data))
            },
            |err| err,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_unsigned_transaction_to_addresses(
        &mut self,
        account_index: U31,
        outputs: impl IntoIterator<Item = TxOutput>,
        inputs: SelectedInputs,
        selection_algo: Option<CoinSelectionAlgo>,
        change_addresses: BTreeMap<Currency, Address<Destination>>,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
        ptx_additional_info: PtxAdditionalInfo,
    ) -> WalletResult<(PartiallySignedTransaction, BTreeMap<Currency, Amount>)> {
        let request = SendRequest::new().with_outputs(outputs);
        check_payment_outputs(request.outputs())?;
        let latest_median_time = self.latest_median_time;
        let mempool_config = Arc::clone(&self.mempool_config);

        self.for_account_rw(account_index, |account, db_tx| {
            let mut request = account.select_inputs_for_send_request(
                request,
                inputs,
                selection_algo,
                change_addresses,
                db_tx,
                latest_median_time,
                CurrentFeeRate {
                    current_fee_rate,
                    consolidate_fee_rate,
                },
                None,
                &mempool_config,
            )?;

            let fees = request.get_fees();
            let ptx = request.into_partially_signed_tx(ptx_additional_info)?;

            Ok((ptx, fees))
        })
    }

    pub async fn create_sweep_transaction(
        &mut self,
        account_index: U31,
        destination: Destination,
        inputs: Vec<(UtxoOutPoint, TxOutput)>,
        current_fee_rate: FeeRate,
        additional_info: TxAdditionalInfo,
    ) -> WalletResult<SignedTxWithFees> {
        let request = SendRequest::new().with_inputs(
            inputs
                .into_iter()
                .map(|(outpoint, output)| (TxInput::Utxo(outpoint), output, None)),
            &|_| None,
        )?;

        self.async_for_account_rw_unlocked_and_check_tx(
            account_index,
            additional_info,
            |account, _| account.sweep_addresses(destination, request, current_fee_rate),
        )
        .await
    }

    pub async fn create_sweep_from_delegation_transaction(
        &mut self,
        account_index: U31,
        address: Address<Destination>,
        delegation_id: DelegationId,
        delegation_share: Amount,
        current_fee_rate: FeeRate,
    ) -> WalletResult<SignedTxWithFees> {
        self.async_for_account_rw_unlocked_and_check_tx(
            account_index,
            TxAdditionalInfo::new(),
            |account, _| {
                account.sweep_delegation(address, delegation_id, delegation_share, current_fee_rate)
            },
        )
        .await
    }

    pub async fn create_transaction_to_addresses_from_delegation(
        &mut self,
        account_index: U31,
        address: Address<Destination>,
        amount: Amount,
        delegation_id: DelegationId,
        delegation_share: Amount,
        current_fee_rate: FeeRate,
    ) -> WalletResult<SignedTxWithFees> {
        self.async_for_account_rw_unlocked_and_check_tx(
            account_index,
            TxAdditionalInfo::new(),
            |account, _| {
                account.spend_from_delegation(
                    address,
                    amount,
                    delegation_id,
                    delegation_share,
                    current_fee_rate,
                )
            },
        )
        .await
    }

    pub async fn mint_tokens(
        &mut self,
        account_index: U31,
        token_info: &UnconfirmedTokenInfo,
        amount: Amount,
        destination: Address<Destination>,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
    ) -> WalletResult<SignedTxWithFees> {
        let latest_median_time = self.latest_median_time;
        let additional_info = to_token_additional_info(token_info);
        let mempool_config = Arc::clone(&self.mempool_config);

        self.async_for_account_rw_unlocked_and_check_tx(
            account_index,
            additional_info,
            |account, db_tx| {
                account.mint_tokens(
                    db_tx,
                    token_info,
                    destination,
                    amount,
                    latest_median_time,
                    CurrentFeeRate {
                        current_fee_rate,
                        consolidate_fee_rate,
                    },
                    &mempool_config,
                )
            },
        )
        .await
    }

    pub async fn unmint_tokens(
        &mut self,
        account_index: U31,
        token_info: &UnconfirmedTokenInfo,
        amount: Amount,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
    ) -> WalletResult<SignedTxWithFees> {
        let latest_median_time = self.latest_median_time;
        let additional_info = to_token_additional_info(token_info);
        let mempool_config = Arc::clone(&self.mempool_config);

        self.async_for_account_rw_unlocked_and_check_tx(
            account_index,
            additional_info,
            |account, db_tx| {
                account.unmint_tokens(
                    db_tx,
                    token_info,
                    amount,
                    latest_median_time,
                    CurrentFeeRate {
                        current_fee_rate,
                        consolidate_fee_rate,
                    },
                    &mempool_config,
                )
            },
        )
        .await
    }

    pub async fn lock_token_supply(
        &mut self,
        account_index: U31,
        token_info: &UnconfirmedTokenInfo,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
    ) -> WalletResult<SignedTxWithFees> {
        let latest_median_time = self.latest_median_time;
        let additional_info = to_token_additional_info(token_info);
        let mempool_config = Arc::clone(&self.mempool_config);

        self.async_for_account_rw_unlocked_and_check_tx(
            account_index,
            additional_info,
            |account, db_tx| {
                account.lock_token_supply(
                    db_tx,
                    token_info,
                    latest_median_time,
                    CurrentFeeRate {
                        current_fee_rate,
                        consolidate_fee_rate,
                    },
                    &mempool_config,
                )
            },
        )
        .await
    }

    pub async fn freeze_token(
        &mut self,
        account_index: U31,
        token_info: &UnconfirmedTokenInfo,
        is_token_unfreezable: IsTokenUnfreezable,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
    ) -> WalletResult<SignedTxWithFees> {
        let latest_median_time = self.latest_median_time;
        let additional_info = to_token_additional_info(token_info);
        let mempool_config = Arc::clone(&self.mempool_config);

        self.async_for_account_rw_unlocked_and_check_tx(
            account_index,
            additional_info,
            |account, db_tx| {
                account.freeze_token(
                    db_tx,
                    token_info,
                    is_token_unfreezable,
                    latest_median_time,
                    CurrentFeeRate {
                        current_fee_rate,
                        consolidate_fee_rate,
                    },
                    &mempool_config,
                )
            },
        )
        .await
    }

    pub async fn unfreeze_token(
        &mut self,
        account_index: U31,
        token_info: &UnconfirmedTokenInfo,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
    ) -> WalletResult<SignedTxWithFees> {
        let latest_median_time = self.latest_median_time;
        let additional_info = to_token_additional_info(token_info);
        let mempool_config = Arc::clone(&self.mempool_config);

        self.async_for_account_rw_unlocked_and_check_tx(
            account_index,
            additional_info,
            |account, db_tx| {
                account.unfreeze_token(
                    db_tx,
                    token_info,
                    latest_median_time,
                    CurrentFeeRate {
                        current_fee_rate,
                        consolidate_fee_rate,
                    },
                    &mempool_config,
                )
            },
        )
        .await
    }

    pub async fn change_token_authority(
        &mut self,
        account_index: U31,
        token_info: &UnconfirmedTokenInfo,
        address: Address<Destination>,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
    ) -> WalletResult<SignedTxWithFees> {
        let latest_median_time = self.latest_median_time;
        let additional_info = to_token_additional_info(token_info);
        let mempool_config = Arc::clone(&self.mempool_config);

        self.async_for_account_rw_unlocked_and_check_tx(
            account_index,
            additional_info,
            |account, db_tx| {
                account.change_token_authority(
                    db_tx,
                    token_info,
                    address,
                    latest_median_time,
                    CurrentFeeRate {
                        current_fee_rate,
                        consolidate_fee_rate,
                    },
                    &mempool_config,
                )
            },
        )
        .await
    }

    pub async fn change_token_metadata_uri(
        &mut self,
        account_index: U31,
        token_info: &UnconfirmedTokenInfo,
        metadata_uri: Vec<u8>,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
    ) -> WalletResult<SignedTxWithFees> {
        let latest_median_time = self.latest_median_time;
        let additional_info = to_token_additional_info(token_info);
        let mempool_config = Arc::clone(&self.mempool_config);

        self.async_for_account_rw_unlocked_and_check_tx(
            account_index,
            additional_info,
            |account, db_tx| {
                account.change_token_metadata_uri(
                    db_tx,
                    token_info,
                    metadata_uri,
                    latest_median_time,
                    CurrentFeeRate {
                        current_fee_rate,
                        consolidate_fee_rate,
                    },
                    &mempool_config,
                )
            },
        )
        .await
    }

    pub fn find_used_tokens(
        &self,
        account_index: U31,
        input_utxos: &[UtxoOutPoint],
    ) -> WalletResult<BTreeSet<TokenId>> {
        self.get_account(account_index)?
            .find_used_tokens(input_utxos, self.latest_median_time)
    }

    pub fn get_token_unconfirmed_info(
        &self,
        account_index: U31,
        token_info: RPCFungibleTokenInfo,
    ) -> WalletResult<UnconfirmedTokenInfo> {
        self.get_account(account_index)?.get_token_unconfirmed_info(token_info)
    }

    pub async fn create_delegation(
        &mut self,
        account_index: U31,
        outputs: Vec<TxOutput>,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
    ) -> WalletResult<(DelegationId, SignedTxWithFees)> {
        let tx = self
            .create_transaction_to_addresses(
                account_index,
                outputs,
                SelectedInputs::Utxos(vec![]),
                BTreeMap::new(),
                current_fee_rate,
                consolidate_fee_rate,
                TxAdditionalInfo::new(),
            )
            .await?;
        let delegation_id = make_delegation_id(tx.transaction().inputs())?;
        Ok((delegation_id, tx))
    }

    pub async fn issue_new_token(
        &mut self,
        account_index: U31,
        token_issuance: TokenIssuance,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
    ) -> WalletResult<(TokenId, SignedTxWithFees)> {
        let outputs = make_issue_token_outputs(token_issuance, self.chain_config.as_ref())?;

        let tx = self
            .create_transaction_to_addresses(
                account_index,
                outputs,
                SelectedInputs::Utxos(vec![]),
                BTreeMap::new(),
                current_fee_rate,
                consolidate_fee_rate,
                TxAdditionalInfo::new(),
            )
            .await?;
        let next_block_height =
            checked_next_height(self.get_best_block_for_account(account_index)?.1)?;
        let token_id = make_token_id(
            self.chain_config.as_ref(),
            next_block_height,
            tx.transaction().inputs(),
        )?;
        Ok((token_id, tx))
    }

    pub async fn issue_new_nft(
        &mut self,
        account_index: U31,
        address: Address<Destination>,
        metadata: Metadata,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
    ) -> WalletResult<(TokenId, SignedTxWithFees)> {
        let destination = address.into_object();
        let latest_median_time = self.latest_median_time;
        let mempool_config = Arc::clone(&self.mempool_config);

        let signed_transaction = self
            .async_for_account_rw_unlocked_and_check_tx(
                account_index,
                TxAdditionalInfo::new(),
                |account, db_tx| {
                    account.create_issue_nft_tx(
                        db_tx,
                        IssueNftArguments {
                            metadata,
                            destination,
                        },
                        latest_median_time,
                        CurrentFeeRate {
                            current_fee_rate,
                            consolidate_fee_rate,
                        },
                        &mempool_config,
                    )
                },
            )
            .await?;

        let next_block_height =
            checked_next_height(self.get_best_block_for_account(account_index)?.1)?;
        let token_id = make_token_id(
            self.chain_config.as_ref(),
            next_block_height,
            signed_transaction.transaction().inputs(),
        )?;
        Ok((token_id, signed_transaction))
    }

    pub async fn create_stake_pool_with_vrf_key(
        &mut self,
        account_index: U31,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
        stake_pool_arguments: StakePoolCreationArguments,
    ) -> WalletResult<SignedTxWithFees> {
        let latest_median_time = self.latest_median_time;
        let mempool_config = Arc::clone(&self.mempool_config);

        self.async_for_account_rw_unlocked_and_check_tx(
            account_index,
            TxAdditionalInfo::new(),
            |account, db_tx| {
                account.create_stake_pool_with_vrf_key(
                    db_tx,
                    stake_pool_arguments,
                    latest_median_time,
                    CurrentFeeRate {
                        current_fee_rate,
                        consolidate_fee_rate,
                    },
                    &mempool_config,
                )
            },
        )
        .await
    }

    pub async fn decommission_stake_pool(
        &mut self,
        account_index: U31,
        pool_id: PoolId,
        staker_balance: Amount,
        output_address: Option<Destination>,
        current_fee_rate: FeeRate,
    ) -> WalletResult<SignedTxWithFees> {
        let additional_info =
            TxAdditionalInfo::new().with_pool_info(pool_id, PoolAdditionalInfo { staker_balance });
        self.async_for_account_rw_unlocked_and_check_tx_generic(
            account_index,
            additional_info,
            |account: &mut Account<<P as SignerProvider>::K>, db_tx| {
                account
                    .decommission_stake_pool(
                        db_tx,
                        pool_id,
                        staker_balance,
                        output_address,
                        current_fee_rate,
                    )
                    .map(|r| (r, ()))
            },
            |_err| WalletError::PartiallySignedTransactionInDecommissionCommand,
        )
        .await
        .map(|(tx, _)| tx)
    }

    pub async fn decommission_stake_pool_request(
        &mut self,
        account_index: U31,
        pool_id: PoolId,
        staker_balance: Amount,
        output_address: Option<Destination>,
        current_fee_rate: FeeRate,
    ) -> WalletResult<PartiallySignedTransaction> {
        let (_, best_block_height) = self.get_best_block_for_account(account_index)?;
        let next_block_height = checked_next_height(best_block_height)?;

        let ptx_additional_info =
            PtxAdditionalInfo::new().with_pool_info(pool_id, PoolAdditionalInfo { staker_balance });
        self.async_for_account_rw_unlocked(
            account_index,
            |account, db_tx| {
                account.decommission_stake_pool_request(
                    db_tx,
                    pool_id,
                    staker_balance,
                    output_address,
                    current_fee_rate,
                )
            },
            async move |request, key_chain, store, _chain_config, mut signer| {
                let ptx = request?.into_partially_signed_tx(ptx_additional_info)?;

                let ptx = signer
                    .sign_tx(
                        ptx,
                        &TokensAdditionalInfo::new(),
                        key_chain,
                        store,
                        next_block_height,
                    )
                    .await
                    .map(|(ptx, _, _)| ptx)?;

                if ptx.all_signatures_available() {
                    return Err(WalletError::FullySignedTransactionInDecommissionReq);
                }

                Ok(ptx)
            },
        )
        .await
    }

    pub async fn create_htlc_tx(
        &mut self,
        account_index: U31,
        output_value: OutputValue,
        htlc: HashedTimelockContract,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
        additional_info: TxAdditionalInfo,
    ) -> WalletResult<SignedTxWithFees> {
        let latest_median_time = self.latest_median_time;
        let mempool_config = Arc::clone(&self.mempool_config);

        self.async_for_account_rw_unlocked_and_check_tx(
            account_index,
            additional_info,
            |account, db_tx| {
                account.create_htlc_tx(
                    db_tx,
                    output_value,
                    htlc,
                    latest_median_time,
                    CurrentFeeRate {
                        current_fee_rate,
                        consolidate_fee_rate,
                    },
                    &mempool_config,
                )
            },
        )
        .await
    }

    pub fn get_orders(
        &self,
        account_index: U31,
    ) -> WalletResult<impl Iterator<Item = (&OrderId, &OrderData)>> {
        Ok(self.get_account(account_index)?.get_orders())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_order_tx(
        &mut self,
        account_index: U31,
        ask_value: OutputValue,
        give_value: OutputValue,
        conclude_key: Address<Destination>,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
        additional_info: TxAdditionalInfo,
    ) -> WalletResult<(OrderId, SignedTxWithFees)> {
        let latest_median_time = self.latest_median_time;
        let mempool_config = Arc::clone(&self.mempool_config);

        let tx = self
            .async_for_account_rw_unlocked_and_check_tx(
                account_index,
                additional_info,
                |account, db_tx| {
                    account.create_order_tx(
                        db_tx,
                        ask_value,
                        give_value,
                        conclude_key,
                        latest_median_time,
                        CurrentFeeRate {
                            current_fee_rate,
                            consolidate_fee_rate,
                        },
                        &mempool_config,
                    )
                },
            )
            .await?;
        let order_id = make_order_id(tx.tx.inputs())?;
        Ok((order_id, tx))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_conclude_order_tx(
        &mut self,
        account_index: U31,
        order_id: OrderId,
        order_info: RpcOrderInfo,
        output_address: Option<Destination>,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
        additional_info: TxAdditionalInfo,
    ) -> WalletResult<SignedTxWithFees> {
        let latest_median_time = self.latest_median_time;
        let mempool_config = Arc::clone(&self.mempool_config);

        self.async_for_account_rw_unlocked_and_check_tx(
            account_index,
            additional_info,
            |account, db_tx| {
                account.create_conclude_order_tx(
                    db_tx,
                    order_id,
                    order_info,
                    output_address,
                    latest_median_time,
                    CurrentFeeRate {
                        current_fee_rate,
                        consolidate_fee_rate,
                    },
                    &mempool_config,
                )
            },
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_fill_order_tx(
        &mut self,
        account_index: U31,
        order_id: OrderId,
        order_info: RpcOrderInfo,
        fill_amount_in_ask_currency: Amount,
        output_address: Option<Destination>,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
        additional_info: TxAdditionalInfo,
    ) -> WalletResult<SignedTxWithFees> {
        let latest_median_time = self.latest_median_time;
        let mempool_config = Arc::clone(&self.mempool_config);

        self.async_for_account_rw_unlocked_and_check_tx(
            account_index,
            additional_info,
            |account, db_tx| {
                account.create_fill_order_tx(
                    db_tx,
                    order_id,
                    order_info,
                    fill_amount_in_ask_currency,
                    output_address,
                    latest_median_time,
                    CurrentFeeRate {
                        current_fee_rate,
                        consolidate_fee_rate,
                    },
                    &mempool_config,
                )
            },
        )
        .await
    }

    pub async fn create_freeze_order_tx(
        &mut self,
        account_index: U31,
        order_id: OrderId,
        order_info: RpcOrderInfo,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
        additional_info: TxAdditionalInfo,
    ) -> WalletResult<SignedTxWithFees> {
        let latest_median_time = self.latest_median_time;
        let mempool_config = Arc::clone(&self.mempool_config);

        self.async_for_account_rw_unlocked_and_check_tx(
            account_index,
            additional_info,
            |account, db_tx| {
                account.create_freeze_order_tx(
                    db_tx,
                    order_id,
                    order_info,
                    latest_median_time,
                    CurrentFeeRate {
                        current_fee_rate,
                        consolidate_fee_rate,
                    },
                    &mempool_config,
                )
            },
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_spend_utxo_tx(
        &mut self,
        account_index: U31,
        utxo_outpoint: UtxoOutPoint,
        output_address: Destination,
        htlc_secret: Option<HtlcSecret>,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
        additional_info: TxAdditionalInfo,
    ) -> WalletResult<SignedTxWithFees> {
        let latest_median_time = self.latest_median_time;
        let mempool_config = Arc::clone(&self.mempool_config);

        self.async_for_account_rw_unlocked_and_check_tx(
            account_index,
            additional_info,
            |account, db_tx| {
                account.create_spend_utxo_tx(
                    db_tx,
                    utxo_outpoint,
                    output_address,
                    htlc_secret,
                    latest_median_time,
                    CurrentFeeRate {
                        current_fee_rate,
                        consolidate_fee_rate,
                    },
                    &mempool_config,
                )
            },
        )
        .await
    }

    pub async fn sign_raw_transaction(
        &mut self,
        account_index: U31,
        ptx: PartiallySignedTransaction,
        tokens_additional_info: &TokensAdditionalInfo,
    ) -> WalletResult<(
        PartiallySignedTransaction,
        Vec<SignatureStatus>,
        Vec<SignatureStatus>,
    )> {
        let (_, best_block_height) = self.get_best_block_for_account(account_index)?;
        let next_block_height = checked_next_height(best_block_height)?;

        self.async_for_account_key_chain_rw_unlocked(
            account_index,
            async move |key_chain, store, _chain_config, mut signer| {
                signer
                    .sign_tx(
                        ptx,
                        tokens_additional_info,
                        key_chain,
                        store,
                        next_block_height,
                    )
                    .await
                    .map_err(Into::into)
            },
        )
        .await
    }

    pub async fn sign_challenge(
        &mut self,
        account_index: U31,
        challenge: &[u8],
        destination: &Destination,
    ) -> WalletResult<ArbitraryMessageSignature> {
        self.async_for_account_key_chain_rw_unlocked(
            account_index,
            async move |key_chain, store, _chain_config, mut signer| {
                signer
                    .sign_challenge(challenge, destination, key_chain, store)
                    .await
                    .map_err(Into::into)
            },
        )
        .await
    }

    /// Returns the last scanned block hash and height for all accounts.
    /// Returns genesis block when the wallet is just created.
    pub fn get_best_block(&self) -> BTreeMap<U31, (Id<GenBlock>, BlockHeight)> {
        self.accounts
            .iter()
            .map(|(index, account)| (*index, account.best_block()))
            .collect()
    }

    /// Returns the last scanned block hash and height for the account.
    /// Returns genesis block when the account is just created.
    pub fn get_best_block_for_account(
        &self,
        account_index: U31,
    ) -> WalletResult<(Id<GenBlock>, BlockHeight)> {
        Ok(self.get_account(account_index)?.best_block())
    }

    /// Returns the syncing state of the wallet
    /// includes the last scanned block hash and height for each account and the next unused one
    /// if in syncing state else NewlyCreated if this is the first sync after creating a new wallet
    pub fn get_syncing_state(&self) -> WalletSyncingState {
        WalletSyncingState {
            account_best_blocks: self.get_best_block(),
            unused_account_best_block: self.next_unused_account.1.best_block(),
        }
    }

    /// Scan new blocks and update best block hash/height.
    /// New block may reset the chain of previously scanned blocks.
    ///
    /// `common_block_height` is the height of the shared blocks that are still in sync after reorgs.
    /// If `common_block_height` is zero, only the genesis block is considered common.
    pub fn scan_new_blocks(
        &mut self,
        account_index: U31,
        common_block_height: BlockHeight,
        blocks: Vec<Block>,
        wallet_events: &impl WalletEvents,
    ) -> WalletResult<()> {
        self.for_account_rw(account_index, |acc, db_tx| {
            acc.scan_new_blocks(db_tx, wallet_events, common_block_height, &blocks)
        })?;

        wallet_events.new_block();
        Ok(())
    }

    /// Scan new blocks and update best block hash/height.
    /// New block may reset the chain of previously scanned blocks.
    ///
    /// `common_block_height` is the height of the shared blocks that are still in sync after reorgs.
    /// If `common_block_height` is zero, only the genesis block is considered common.
    /// If a new transaction is recognized for the unused account, it is transferred to the used
    /// accounts and a new unused account is created.
    pub async fn scan_new_blocks_unused_account(
        &mut self,
        common_block_height: BlockHeight,
        blocks: Vec<Block>,
        wallet_events: &impl WalletEvents,
    ) -> WalletResult<()> {
        loop {
            let mut db_tx = self.db.transaction_rw(None)?;
            let added_new_tx_in_unused_acc = match self.next_unused_account.1.scan_new_blocks(
                &mut db_tx,
                wallet_events,
                common_block_height,
                &blocks,
            ) {
                Ok(added) => {
                    if let Err(err) = db_tx.commit() {
                        let ro_tx = self.db.transaction_ro()?;
                        self.next_unused_account.1.reload_from_database(&ro_tx)?;
                        return Err(err.into());
                    }
                    added
                }
                Err(err) => {
                    db_tx.abort();
                    let ro_tx = self.db.transaction_ro()?;
                    self.next_unused_account.1.reload_from_database(&ro_tx)?;
                    return Err(err);
                }
            };

            if added_new_tx_in_unused_acc {
                self.create_next_account(None).await?;
            } else {
                break;
            }
        }

        wallet_events.new_block();
        Ok(())
    }

    /// Sets the best block for all accounts
    /// Should be called after creating a new wallet
    fn set_best_block(
        &mut self,
        best_block_height: BlockHeight,
        best_block_id: Id<GenBlock>,
    ) -> WalletResult<()> {
        self.for_accounts_rw(true, |account, db_tx| {
            account.update_best_block(db_tx, best_block_height, best_block_id)
        })
    }

    /// Adds unconfirmed transactions and UTXOs from the mempool
    pub fn add_mempool_transactions(
        &mut self,
        transactions: &[SignedTransaction],
        wallet_events: &impl WalletEvents,
    ) -> WalletResult<()> {
        self.for_accounts_rw(false, |account, db_tx| {
            account.scan_new_inmempool_transactions(transactions, db_tx, wallet_events)
        })
    }

    /// Save an unconfirmed transaction in case we need to rebroadcast it later
    /// and mark it as Inactive for now
    pub fn add_unconfirmed_tx(
        &mut self,
        transaction: SignedTransaction,
        wallet_events: &impl WalletEvents,
    ) -> WalletResult<()> {
        let txs = [transaction];
        self.for_accounts_rw(false, |account, db_tx| {
            account.scan_new_inactive_transactions(&txs, db_tx, wallet_events)
        })
    }

    /// Save an unconfirmed transaction for a specific account in case we need to rebroadcast it later
    /// and mark it as Inactive for now
    pub fn add_account_unconfirmed_tx(
        &mut self,
        account_index: U31,
        transaction: SignedTransaction,
        wallet_events: &impl WalletEvents,
    ) -> WalletResult<()> {
        self.for_account_rw(account_index, |acc, db_tx| {
            acc.scan_new_inactive_transactions(&[transaction], db_tx, wallet_events)
        })
    }

    pub fn set_median_time(&mut self, median_time: BlockTimestamp) -> WalletResult<()> {
        let mut db_tx = self.db.transaction_rw(None)?;
        db_tx.set_median_time(median_time)?;
        db_tx.commit()?;
        self.latest_median_time = median_time;
        Ok(())
    }
}

fn to_token_additional_info(token_info: &UnconfirmedTokenInfo) -> TxAdditionalInfo {
    TxAdditionalInfo::new().with_token_info(
        token_info.token_id(),
        TokenAdditionalInfo {
            num_decimals: token_info.num_decimals(),
            ticker: token_info.token_ticker().to_vec(),
        },
    )
}

impl<B, P> Wallet<B, P>
where
    B: storage::BackendWithSendableTransactions + 'static,
    P: SignerProvider<K = AccountKeyChainImplSoftware>,
{
    pub fn get_vrf_key(
        &mut self,
        account_index: U31,
    ) -> WalletResult<(ChildNumber, Address<VRFPublicKey>)> {
        self.for_account_rw(account_index, |account, db_tx| {
            account.get_new_vrf_key(db_tx)
        })
    }

    pub fn get_all_issued_vrf_public_keys(
        &self,
        account_index: U31,
    ) -> WalletResult<BTreeMap<ChildNumber, (Address<VRFPublicKey>, bool)>> {
        let account = self.get_account(account_index)?;
        Ok(account.get_all_issued_vrf_public_keys())
    }

    pub fn get_legacy_vrf_public_key(
        &self,
        account_index: U31,
    ) -> WalletResult<Address<VRFPublicKey>> {
        let account = self.get_account(account_index)?;
        Ok(account.get_legacy_vrf_public_key())
    }

    pub async fn create_stake_pool(
        &mut self,
        account_index: U31,
        current_fee_rate: FeeRate,
        consolidate_fee_rate: FeeRate,
        stake_pool_arguments: StakePoolCreationArguments,
    ) -> WalletResult<SignedTxWithFees> {
        let latest_median_time = self.latest_median_time;
        let mempool_config = Arc::clone(&self.mempool_config);

        self.async_for_account_rw_unlocked_and_check_tx(
            account_index,
            TxAdditionalInfo::new(),
            |account, db_tx| {
                account.create_stake_pool(
                    db_tx,
                    stake_pool_arguments,
                    latest_median_time,
                    CurrentFeeRate {
                        current_fee_rate,
                        consolidate_fee_rate,
                    },
                    &mempool_config,
                )
            },
        )
        .await
    }

    pub fn get_pos_gen_block_data(
        &self,
        account_index: U31,
        pool_id: PoolId,
    ) -> WalletResult<PoSGenerateBlockInputData> {
        let db_tx = self.db.transaction_ro_unlocked()?;
        self.get_account(account_index)?.get_pos_gen_block_data(&db_tx, pool_id)
    }

    pub fn get_pos_gen_block_data_by_pool_id(
        &self,
        pool_id: PoolId,
    ) -> WalletResult<PoSGenerateBlockInputData> {
        let db_tx = self.db.transaction_ro_unlocked()?;

        for acc in self.accounts.values() {
            if acc.pool_exists(pool_id) {
                return acc.get_pos_gen_block_data(&db_tx, pool_id);
            }
        }

        Err(WalletError::UnknownPoolId(pool_id))
    }
}

#[cfg(test)]
mod tests;

pub mod test_helpers;
