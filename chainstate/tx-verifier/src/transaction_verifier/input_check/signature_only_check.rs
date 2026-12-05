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

use std::convert::Infallible;

use common::chain::{
    ChainConfig, DelegationId, Destination, PoolId, SignedTransaction, TxInput, TxOutput,
    partially_signed_transaction::PartiallySignedTransaction,
    signature::{
        DestinationSigError, Transactable, inputsig::InputWitness,
        sighash::input_commitments::SighashInputCommitment,
    },
    tokens::TokenId,
};
use mintscript::{
    InputInfo, SignatureContext, TranslateInput, script::ScriptError, translate::InputInfoProvider,
};
use utils::ensure;

use super::{InputCheckError, InputCheckErrorPayload, PerInputData};

struct InputVerifyContextSignature<'a, T> {
    chain_config: &'a ChainConfig,
    tx: &'a T,
    outpoint_destination: &'a Destination,
    input_commitments: &'a [SighashInputCommitment<'a>],
    input_num: usize,
    input_data: PerInputData<'a>,
}

impl<T: Transactable> SignatureContext for InputVerifyContextSignature<'_, T> {
    type Tx = T;

    fn chain_config(&self) -> &ChainConfig {
        self.chain_config
    }

    fn transaction(&self) -> &Self::Tx {
        self.tx
    }

    fn input_commitments(&self) -> &[SighashInputCommitment<'_>] {
        self.input_commitments
    }

    fn input_num(&self) -> usize {
        self.input_num
    }
}

impl<T: Transactable> mintscript::translate::SignatureInfoProvider
    for InputVerifyContextSignature<'_, T>
{
    fn get_pool_decommission_destination(
        &self,
        _pool_id: &PoolId,
    ) -> Result<Option<Destination>, pos_accounting::Error> {
        Ok(Some(self.outpoint_destination.clone()))
    }

    fn get_delegation_spend_destination(
        &self,
        _delegation_id: &DelegationId,
    ) -> Result<Option<Destination>, pos_accounting::Error> {
        Ok(Some(self.outpoint_destination.clone()))
    }

    fn get_tokens_authority(
        &self,
        _token_id: &TokenId,
    ) -> Result<Option<Destination>, tokens_accounting::Error> {
        Ok(Some(self.outpoint_destination.clone()))
    }

    fn get_orders_conclude_destination(
        &self,
        _order_id: &common::chain::OrderId,
    ) -> Result<Option<Destination>, orders_accounting::Error> {
        Ok(Some(self.outpoint_destination.clone()))
    }
}

impl<T: Transactable> InputInfoProvider for InputVerifyContextSignature<'_, T> {
    fn input_info(&self) -> &InputInfo<'_> {
        self.input_data.input_info()
    }

    fn witness(&self) -> &InputWitness {
        self.input_data.witness()
    }
}

// Prevent BlockRewardTransactable from being used here
pub trait SignatureOnlyVerifiable {}
impl SignatureOnlyVerifiable for SignedTransaction {}
impl SignatureOnlyVerifiable for PartiallySignedTransaction {}

// Note: the passed `outpoint_destination` value is only used in a limited number of scenarios
// (see `impl SignatureInfoProvider for InputVerifyContextSignature` above). In all other cases
// this parameter is ignored and the actual destination to verify the signature against is taken
// from other sources (e.g. from the utxo or, in the case of a v1 FillOrder input, it is always
// AnyoneCanSpend).
// TODO: the parameter should at least be made optional. Or maybe some kind of `SignatureInfoProvider`
// should be passed here instead of the plain `Destination`.
pub fn verify_tx_signature<T: Transactable + SignatureOnlyVerifiable>(
    chain_config: &ChainConfig,
    outpoint_destination: &Destination,
    tx: &T,
    input_commitments: &[SighashInputCommitment],
    input_num: usize,
    input_utxo: Option<TxOutput>,
) -> Result<(), InputCheckError> {
    let map_sig_err = |e: DestinationSigError| {
        InputCheckError::new(
            input_num,
            ScriptError::<DestinationSigError, Infallible, Infallible>::Signature(e),
        )
    };

    let inputs = tx
        .inputs()
        .ok_or(DestinationSigError::SignatureVerificationWithoutInputs)
        .map_err(map_sig_err)?;
    let input = inputs
        .get(input_num)
        .ok_or(DestinationSigError::InvalidInputIndex(
            input_num,
            inputs.len(),
        ))
        .map_err(map_sig_err)?;

    ensure!(
        inputs.len() == input_commitments.len(),
        map_sig_err(DestinationSigError::InvalidInputCommitmentsCountVsInputs(
            input_commitments.len(),
            inputs.len()
        ))
    );

    let input_info = match input {
        TxInput::Utxo(outpoint) => {
            let utxo = input_utxo.ok_or(InputCheckError::new(
                input_num,
                InputCheckErrorPayload::MissingUtxo(outpoint.clone()),
            ))?;
            InputInfo::Utxo {
                outpoint,
                utxo,
                utxo_source: None,
            }
        }
        TxInput::Account(outpoint) => InputInfo::Account { outpoint },
        TxInput::AccountCommand(_, command) => InputInfo::AccountCommand { command },
        TxInput::OrderAccountCommand(command) => InputInfo::OrderAccountCommand { command },
    };
    let input_witness = tx
        .signatures()
        .get(input_num)
        .and_then(|sig| sig.as_ref())
        .cloned()
        .ok_or(DestinationSigError::SignatureNotFound)
        .map_err(map_sig_err)?;

    let input_data = PerInputData::new(input_info, input_witness);
    let context = InputVerifyContextSignature {
        chain_config,
        tx,
        outpoint_destination,
        input_commitments,
        input_num,
        input_data,
    };
    let script = mintscript::translate::SignatureOnlyTx::translate_input(&context)
        .map_err(|e| InputCheckError::new(input_num, e))?;
    let mut checker = mintscript::ScriptChecker::signature_only(context);
    script.verify(&mut checker).map_err(|e| InputCheckError::new(input_num, e))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::{
        chain::{
            OutPointSourceId, Transaction, UtxoOutPoint, config::create_unit_test_config,
            output_value::OutputValue, signature::Signable,
        },
        primitives::{Amount, H256, Id},
    };

    struct ShortWitnessesTx(Transaction);

    impl Signable for ShortWitnessesTx {
        fn inputs(&self) -> Option<&[TxInput]> {
            Some(self.0.inputs())
        }

        fn outputs(&self) -> Option<&[TxOutput]> {
            Some(self.0.outputs())
        }

        fn version_byte(&self) -> Option<u8> {
            Some(self.0.version_byte())
        }

        fn flags(&self) -> Option<u128> {
            Some(self.0.flags())
        }
    }

    impl Transactable for ShortWitnessesTx {
        fn signatures(&self) -> Vec<Option<InputWitness>> {
            Vec::new()
        }
    }

    impl SignatureOnlyVerifiable for ShortWitnessesTx {}

    #[test]
    fn verify_tx_signature_returns_error_on_short_witnesses() {
        let chain_config = create_unit_test_config();
        let tx = ShortWitnessesTx(
            Transaction::new(
                0,
                vec![TxInput::Utxo(UtxoOutPoint::new(
                    OutPointSourceId::Transaction(Id::<Transaction>::new(H256::zero())),
                    0,
                ))],
                vec![TxOutput::Burn(OutputValue::Coin(Amount::from_atoms(10)))],
            )
            .unwrap(),
        );

        let err = verify_tx_signature(
            &chain_config,
            &Destination::AnyoneCanSpend,
            &tx,
            &[SighashInputCommitment::None],
            0,
            Some(TxOutput::Transfer(
                OutputValue::Coin(Amount::from_atoms(10)),
                Destination::AnyoneCanSpend,
            )),
        )
        .unwrap_err();
        assert_eq!(
            err,
            InputCheckError::new(
                0,
                ScriptError::<DestinationSigError, Infallible, Infallible>::Signature(
                    DestinationSigError::SignatureNotFound,
                ),
            ),
        );
    }
}
