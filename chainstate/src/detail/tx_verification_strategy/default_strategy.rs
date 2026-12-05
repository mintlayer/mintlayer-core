// Copyright (c) 2022 RBB S.r.l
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

use super::{ConnectBlockOutput, TransactionVerificationStrategy};
use crate::TransactionVerifierMakerFn;
use chainstate_types::BlockIndex;
use common::{
    chain::{Block, BlockTxFees, ChainConfig, block::timestamp::BlockTimestamp},
    primitives::{Idable, id::WithId},
};
use constraints_value_accumulator::AccumulatedFee;
use orders_accounting::OrdersAccountingView;
use pos_accounting::PoSAccountingView;
use tokens_accounting::TokensAccountingView;
use tx_verifier::{
    TransactionSource,
    transaction_verifier::{
        TransactionSourceForConnect, TransactionVerifier, error::ConnectTransactionError,
        storage::TransactionVerifierStorageRef,
    },
};
use utils::{shallow_clone::ShallowClone, tap_log::TapLog};
use utxo::UtxosView;

pub struct DefaultTransactionVerificationStrategy {}

impl DefaultTransactionVerificationStrategy {
    pub fn new() -> Self {
        Self {}
    }
}

impl Default for DefaultTransactionVerificationStrategy {
    fn default() -> Self {
        Self::new()
    }
}

impl TransactionVerificationStrategy for DefaultTransactionVerificationStrategy {
    fn connect_block<C, S, M, U, A, T, O>(
        &self,
        tx_verifier_maker: M,
        storage_backend: S,
        chain_config: C,
        block_index: &BlockIndex,
        block: &WithId<Block>,
        median_time_past: BlockTimestamp,
    ) -> Result<ConnectBlockOutput<C, S, U, A, T, O>, ConnectTransactionError>
    where
        C: AsRef<ChainConfig> + ShallowClone,
        S: TransactionVerifierStorageRef,
        U: UtxosView,
        A: PoSAccountingView,
        T: TokensAccountingView,
        O: OrdersAccountingView,
        M: TransactionVerifierMakerFn<C, S, U, A, T, O>,
        ConnectTransactionError: From<<S as utxo::UtxosStorageRead>::Error>,
        <S as utxo::UtxosStorageRead>::Error: From<U::Error>,
    {
        let mut tx_verifier = tx_verifier_maker(storage_backend, chain_config.shallow_clone())?;

        // (experimental) step 9: collect the per-transaction fee of each tx
        // while connecting, to be persisted for serving to API consumers.
        // The DEX trades performed by the transactions are collected alongside.
        let mut block_tx_fees = Vec::with_capacity(block.transactions().len());
        let mut block_dex_trades = Vec::with_capacity(block.transactions().len());
        let total_fees = block
            .transactions()
            .iter()
            .enumerate()
            .try_fold(AccumulatedFee::new(), |total, (tx_index, tx)| {
                let fee = tx_verifier
                    .connect_transaction(
                        &TransactionSourceForConnect::Chain {
                            new_block_index: block_index,
                        },
                        tx,
                        &median_time_past,
                    )
                    .log_err()?;
                let tx_id = tx.transaction().get_id();
                block_dex_trades.extend(tx_verifier.take_dex_trade_infos(
                    block_index,
                    tx_index,
                    tx_id,
                ));
                let tx_fee = fee
                    .clone()
                    .map_into_block_fees(chain_config.as_ref(), block_index.block_height())
                    .map_err(|err| {
                        ConnectTransactionError::ConstrainedValueAccumulatorError(
                            err,
                            block.get_id().into(),
                        )
                    })?;
                block_tx_fees.push((tx_id, tx_fee));
                total
                    .combine(fee)
                    .map_err(|_| ConnectTransactionError::FailedToAddAllFeesOfBlock(block.get_id()))
            })
            .log_err()?;
        let total_fees = total_fees
            .map_into_block_fees(chain_config.as_ref(), block_index.block_height())
            .map_err(|err| {
                ConnectTransactionError::ConstrainedValueAccumulatorError(
                    err,
                    block.get_id().into(),
                )
            })?;

        tx_verifier
            .check_block_reward(block, total_fees, block_index.block_height())
            .log_err()?;

        tx_verifier
            .connect_block_reward(
                block_index,
                block.block_reward_transactable(),
                total_fees,
                median_time_past,
            )
            .log_err()?;

        tx_verifier.set_best_block(block.get_id().into());

        Ok((tx_verifier, BlockTxFees(block_tx_fees), block_dex_trades))
    }

    fn disconnect_block<C, S, M, U, A, T, O>(
        &self,
        tx_verifier_maker: M,
        storage_backend: S,
        chain_config: C,
        block: &WithId<Block>,
    ) -> Result<TransactionVerifier<C, S, U, A, T, O>, ConnectTransactionError>
    where
        C: AsRef<ChainConfig>,
        S: TransactionVerifierStorageRef,
        U: UtxosView,
        A: PoSAccountingView,
        T: TokensAccountingView,
        O: OrdersAccountingView,
        M: TransactionVerifierMakerFn<C, S, U, A, T, O>,
        ConnectTransactionError: From<<S as utxo::UtxosStorageRead>::Error>,
        <S as utxo::UtxosStorageRead>::Error: From<U::Error>,
    {
        let mut tx_verifier = tx_verifier_maker(storage_backend, chain_config)?;

        tx_verifier.disconnect_block_reward(block).log_err()?;

        block
            .transactions()
            .iter()
            .rev()
            .try_for_each(|tx| {
                tx_verifier.disconnect_transaction(&TransactionSource::Chain(block.get_id()), tx)
            })
            .log_err()?;

        tx_verifier.set_best_block(block.prev_block_id());

        Ok(tx_verifier)
    }
}
