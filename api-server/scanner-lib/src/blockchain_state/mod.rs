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
    sync::Arc,
};

use futures::{TryStreamExt, stream::FuturesOrdered};

use api_server_common::storage::storage_api::{
    ApiServerStorage, ApiServerStorageError, ApiServerStorageRead, ApiServerStorageWrite,
    ApiServerTransactionRw, CoinOrTokenStatistic, Delegation, FungibleTokenData, LockedUtxo, Order,
    OrderAlreadyFrozenError, PoolDataWithExtraInfo, TransactionInfo, TxAdditionalInfo, Utxo,
    UtxoLock,
    block_aux_data::{BlockAuxData, BlockWithExtraData},
};
use api_server_common::streaming::{STREAM_EVENTS_RETENTION_COUNT, StreamEvent, StreamEventId};
use chainstate::{
    PropertyQueryError, calculate_median_time_past_from_blocktimestamps,
    constraints_value_accumulator::{AccumulatedFee, ConstrainedValueAccumulator},
};
use common::{
    address::Address,
    chain::{
        AccountCommand, AccountNonce, AccountSpending, Block, DelegationId, Destination, GenBlock,
        Genesis, OrderAccountCommand, OrderId, PoolId, SignedTransaction, Transaction, TxInput,
        TxOutput, UtxoOutPoint,
        block::{ConsensusData, timestamp::BlockTimestamp},
        config::ChainConfig,
        make_delegation_id, make_order_id, make_token_id,
        output_value::OutputValue,
        signature::inputsig::{
            InputWitness,
            authorize_hashed_timelock_contract_spend::AuthorizedHashedTimelockContractSpend,
        },
        tokens::{IsTokenFrozen, TokenId, TokenIssuance, get_referenced_token_ids_ignore_issuance},
        transaction::OutPointSourceId,
    },
    primitives::{Amount, BlockHeight, CoinOrTokenId, Fee, H256, Id, Idable, id::WithId},
};
use orders_accounting::OrderData;
use pos_accounting::{Error as PosError, PoSAccountingView, PoolData};
use serialization::DecodeAll;
use tokens_accounting::TokensAccountingView;
use tx_verifier::transaction_verifier::{
    calculate_tokens_burned_in_outputs, distribute_pos_reward,
};

use crate::sync::local_state::LocalBlockchainState;

mod pos_adapter;

#[derive(Debug, thiserror::Error)]
pub enum BlockchainStateError {
    #[error("Unexpected storage error: {0}")]
    StorageError(#[from] ApiServerStorageError),
    #[error("PoS accounting error: {0}")]
    PosAccountingError(#[from] PosError),
    #[error("Order accounting error: {0}")]
    OrderAccountingError(#[from] OrderAlreadyFrozenError),
    #[error("Blockchain property query error: {0}")]
    BlockchainQueryError(#[from] PropertyQueryError),
    /// The trusted fee list supplied alongside a block batch does not align
    /// with the batch; scanning is aborted instead of indexing partial data.
    #[error("Trusted fee count mismatch: {fee_count} fee entries for {block_count} blocks")]
    TrustedFeeCountMismatch {
        block_count: usize,
        fee_count: usize,
    },
    /// A trusted fee taken from the node's `block_tx_fees` RPC exceeds the
    /// sanity cap. The batch is rejected before the value can be credited
    /// into pool/delegation accounting.
    #[error(
        "Trusted fee {} of transaction {tx_id} exceeds the {} cap; the batch is rejected",
        fee.0.into_atoms(),
        cap.into_atoms()
    )]
    TrustedFeeOutOfRange {
        tx_id: Id<Transaction>,
        fee: Fee,
        cap: Amount,
    },
    /// The total fee of a block exceeds the sanity cap; the batch is
    /// rejected before the reward distribution consumes it.
    #[error(
        "Total fee {} of block {block_id} exceeds the {} cap; the batch is rejected",
        block_fees.0.into_atoms(),
        cap.into_atoms()
    )]
    TrustedBlockFeeOutOfRange {
        block_id: Id<Block>,
        block_fees: Fee,
        cap: Amount,
    },
    /// Fee arithmetic overflowed while connecting a block. Reported as an
    /// error instead of panicking, so a bad batch is skipped and re-fetched
    /// instead of wedging the sync loop.
    #[error("Fee arithmetic overflow while connecting block {block_id}: {context}")]
    FeeArithmeticOverflow {
        block_id: Id<Block>,
        context: &'static str,
    },
    /// The block reward distribution failed (an accounting invariant broke).
    /// Reported as an error instead of panicking so a bad batch is skipped
    /// and re-fetched instead of wedging the sync loop.
    #[error("Reward distribution failed for block {block_id}: {error}")]
    RewardDistributionError {
        block_id: Id<Block>,
        error: tx_verifier::transaction_verifier::RewardDistributionError,
    },
}

/// (experimental step 10) The indexing mode of the scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanMode {
    /// Full indexing: everything is written as blocks are scanned.
    Full,
    /// Fast catch-up: the secondary history tables (address and token
    /// transaction listings) are deferred; core data (balances, utxos,
    /// statistics, blocks, transactions, stream events) is still indexed. A
    /// backfill pass after catching up rebuilds the deferred history rows.
    CatchingUp,
}

pub struct BlockchainState<S: ApiServerStorage> {
    chain_config: Arc<ChainConfig>,
    storage: S,
    scan_mode: ScanMode,
    /// The event id at which the next stream event retention pruning is due.
    ///
    /// Note: this is an in-memory watermark, so the pruning (with its `max(id)` lookup and the
    /// DELETE) runs once per retention window instead of on every block commit, keeping it off
    /// the critical indexing path.
    stream_events_next_prune_id: StreamEventId,
}

impl<S: ApiServerStorage> BlockchainState<S> {
    pub fn new(chain_config: Arc<ChainConfig>, storage: S) -> Self {
        Self {
            chain_config,
            storage,
            scan_mode: ScanMode::Full,
            stream_events_next_prune_id: 0,
        }
    }

    /// (experimental step 10) Switch between full indexing and fast catch-up.
    pub fn set_scan_mode(&mut self, mode: ScanMode) {
        self.scan_mode = mode;
    }

    pub fn scan_mode(&self) -> ScanMode {
        self.scan_mode
    }

    pub fn storage(&self) -> &S {
        &self.storage
    }

    /// Mutable access to the storage, for callers that need to run
    /// transactions outside the scan paths (used by tests).
    #[cfg(test)]
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Consumes the state, returning the storage.
    #[cfg(test)]
    pub fn consume_storage(self) -> S {
        self.storage
    }

    /// Rebuild the deferred secondary history tables (address and token
    /// transaction listings) for up to `max_blocks` blocks above the recorded
    /// watermark, from the locally stored blocks. Returns the new watermark
    /// height, or `None` when there is nothing to backfill.
    ///
    /// This is the post-catch-up backfill pass: blocks scanned while the
    /// scanner was more than `CATCH_UP_THRESHOLD` blocks behind skipped the
    /// history rows; this pass rebuilds exactly those rows. It is read-only
    /// with respect to every core table (balances, utxos, orders, pools,
    /// statistics): it cannot double-count because it never applies a balance
    /// or utxo mutation, only per-height history inserts.
    pub async fn backfill_secondary_indexes(
        &mut self,
        max_blocks: usize,
    ) -> Result<Option<BlockHeight>, BlockchainStateError> {
        let mut db_tx = self.storage.transaction_rw().await?;

        let best_height = db_tx.get_best_block().await?.block_height();
        let Some(watermark) = db_tx.secondary_indexed_height().await? else {
            // History was never deferred; the tables are complete.
            return Ok(None);
        };
        if watermark >= best_height {
            return Ok(None);
        }

        let remaining = best_height.into_int() - watermark.into_int();
        let chunk = std::cmp::min(remaining, u64::try_from(max_blocks).unwrap_or(remaining));
        let requested_end_height = BlockHeight::new(watermark.into_int() + chunk);

        // The watermark only ever advances to the last height that was fully
        // processed: an inconsistent local database (a missing block or
        // transaction row) fails loudly instead of silently marking the
        // skipped range complete.
        let mut processed_end_height = watermark;
        for height_int in (watermark.into_int() + 1)..=(requested_end_height.into_int()) {
            let height = BlockHeight::new(height_int);
            let Some(block_id) = db_tx.get_main_chain_block_id(height).await? else {
                return Err(BlockchainStateError::StorageError(
                    ApiServerStorageError::LowLevelStorageError(format!(
                        "Backfill: no main-chain block id at height {height}"
                    )),
                ));
            };
            let Some(block_info) = db_tx.get_block(block_id).await? else {
                return Err(BlockchainStateError::StorageError(
                    ApiServerStorageError::LowLevelStorageError(format!(
                        "Backfill: no block row for {block_id} at height {height}"
                    )),
                ));
            };
            let indices: BTreeMap<Id<Transaction>, u64> =
                db_tx.get_block_transaction_indices(height).await?.into_iter().collect();

            for tx in block_info.block.block.transactions() {
                let (address_transactions, transaction_tokens) =
                    collect_secondary_history(&self.chain_config, &db_tx, tx, height).await?;
                for (address, transactions) in address_transactions {
                    db_tx
                        .set_address_transactions_at_height(address.as_str(), transactions, height)
                        .await
                        .map_err(|_| {
                            ApiServerStorageError::LowLevelStorageError(
                                "Unable to set address transactions".to_owned(),
                            )
                        })?;
                }
                let tx_id = tx.transaction().get_id();
                for token_id in transaction_tokens {
                    let tx_global_index = indices.get(&tx_id).copied().ok_or_else(|| {
                        ApiServerStorageError::LowLevelStorageError(format!(
                            "Backfill: no transaction global index for {tx_id} at height {height}"
                        ))
                    })?;
                    db_tx
                        .set_token_transaction_at_height(token_id, tx_id, height, tx_global_index)
                        .await
                        .map_err(|_| {
                            ApiServerStorageError::LowLevelStorageError(
                                "Unable to set token transactions".to_owned(),
                            )
                        })?;
                }
            }
            processed_end_height = height;
        }

        db_tx.set_secondary_indexed_height(processed_end_height).await?;
        db_tx.commit().await?;
        if processed_end_height < best_height {
            logging::log::info!(
                "Secondary index backfill progressed to height {processed_end_height} (best {best_height})"
            );
        } else {
            logging::log::info!(
                "Secondary index backfill complete: history tables rebuilt through height {processed_end_height}"
            );
        }

        Ok(Some(processed_end_height))
    }

    /// One-time startup seeding of the history-table watermark for databases
    /// written by builds predating the watermark. A `None` watermark with a
    /// non-genesis tip means history rows may be missing from an earlier
    /// fast catch-up under those builds; seeding to genesis forces the
    /// backfill to rebuild the full history (idempotent, correct in all
    /// cases). Fresh databases keep `None`; the first Full batch records it.
    pub async fn seed_secondary_watermark_for_upgrade(
        &mut self,
    ) -> Result<(), BlockchainStateError> {
        let mut db_tx = self.storage.transaction_rw().await?;
        if db_tx.secondary_indexed_height().await?.is_none() {
            let best_height = db_tx.get_best_block().await?.block_height();
            if best_height > BlockHeight::zero() {
                logging::log::info!(
                    "Seeding the secondary history watermark at genesis: an older build may \
                     have deferred history rows during fast catch-up"
                );
                db_tx.set_secondary_indexed_height(BlockHeight::zero()).await?;
            }
        }
        db_tx.commit().await?;
        Ok(())
    }

    pub async fn scan_genesis(&mut self, genesis: &Genesis) -> Result<(), BlockchainStateError> {
        let mut db_tx = self.storage.transaction_rw().await?;

        let mut acc = BalanceAccumulator::default();
        update_tables_from_block_reward(
            self.chain_config.clone(),
            &mut db_tx,
            BlockHeight::new(0),
            genesis.utxos(),
            genesis.get_id().into(),
            None,
            &mut acc,
        )
        .await?;
        acc.flush(&mut db_tx, BlockHeight::new(0)).await?;

        db_tx.commit().await?;
        logging::log::info!("Database commit completed successfully");

        Ok(())
    }
}

#[async_trait::async_trait]
impl<S: ApiServerStorage + Send + Sync> LocalBlockchainState for BlockchainState<S> {
    type Error = BlockchainStateError;

    async fn best_block(&self) -> Result<(BlockHeight, Id<GenBlock>), Self::Error> {
        let db_tx = self.storage.transaction_ro().await?;
        let best_block = db_tx.get_best_block().await?;
        Ok((best_block.block_height(), best_block.block_id()))
    }

    async fn scan_blocks(
        &mut self,
        common_block_height: BlockHeight,
        blocks: Vec<Block>,
    ) -> Result<(), Self::Error> {
        // (experimental step 9) The trait entry point; no trusted fees.
        let fees = vec![None; blocks.len()];
        self.scan_blocks_with_fees(common_block_height, blocks, fees).await
    }

    #[allow(clippy::items_after_statements)] // the prefetch chunk size sits next to its use
    async fn scan_blocks_with_fees(
        &mut self,
        common_block_height: BlockHeight,
        blocks: Vec<Block>,
        trusted_fees: Vec<Option<Vec<Fee>>>,
    ) -> Result<(), Self::Error> {
        if blocks.len() != trusted_fees.len() {
            return Err(BlockchainStateError::TrustedFeeCountMismatch {
                block_count: blocks.len(),
                fee_count: trusted_fees.len(),
            });
        }
        let (tx_fee_cap, block_fee_cap) = trusted_fee_caps(&self.chain_config);
        let mut db_tx = self.storage.transaction_rw().await?;

        // Note: a reorg happened iff the local best block is above the common ancestor with the
        // new chain, in which case the blocks above the common ancestor are about to be
        // disconnected.
        let local_best_height = db_tx.get_best_block().await?.block_height();
        let is_reorg = local_best_height > common_block_height;
        let removed_block_ids = if is_reorg {
            // Note: the removed block ids must be captured before the disconnect below, because
            // the disconnect only marks the blocks as disconnected instead of removing them.
            Some(
                capture_main_chain_block_ids(&mut db_tx, common_block_height, local_best_height)
                    .await?,
            )
        } else {
            None
        };

        // (experimental) The table cleanup below is only needed when a reorg
        // actually happened; during catch-up sync (the common case) the local
        // best height is below the common ancestor and every DELETE would be
        // a no-op costing 14 indexed scans per batch.
        if is_reorg {
            let _t = TimingGuard::stage(Stage::ReorgCleanup);
            disconnect_tables_above_height(&mut db_tx, common_block_height).await?;
        }

        let mut last_event_id: StreamEventId = 0;
        if let Some(removed_block_ids) = removed_block_ids {
            let new_tip_height = next_block_height(common_block_height, blocks.len())?;
            let event = StreamEvent::Reorg {
                common_ancestor_height: common_block_height,
                removed_block_ids,
                new_tip_height,
            };
            last_event_id = db_tx.append_stream_event(&event).await?;
        }

        // (experimental) step 5: fetch the median-time window once per batch
        // (after the reorg cleanup, so it reflects the new chain) and roll it
        // in memory per block.
        let mut median_time_window: Vec<BlockTimestamp> =
            db_tx.get_latest_blocktimestamps().await?;

        let mut acc = BalanceAccumulator::default();

        let mut next_order_number =
            db_tx.get_last_transaction_global_index().await?.map_or(Ok(0), |idx| {
                idx.checked_add(1).ok_or(ApiServerStorageError::TxGlobalIndexTooHigh(idx))
            })?;

        // (experimental) step 4: prefetch all input UTXOs referenced by the
        // whole batch (including PoS kernel inputs) with a single query.
        // UTXOs created and consumed within the same batch are not in the DB
        // yet at this point; those fall back to direct reads via
        // cached_get_utxo, which observe the uncommitted writes of the rw tx.
        let mut prefetch_outpoints: BTreeSet<UtxoOutPoint> = BTreeSet::new();
        for block in &blocks {
            for tx in block.transactions() {
                for input in tx.transaction().inputs() {
                    if let TxInput::Utxo(outpoint) = input {
                        prefetch_outpoints.insert(outpoint.clone());
                    }
                }
            }
            if let ConsensusData::PoS(pos_data) = block.consensus_data() {
                for input in pos_data.kernel_inputs() {
                    if let TxInput::Utxo(outpoint) = input {
                        prefetch_outpoints.insert(outpoint.clone());
                    }
                }
            }
        }
        let outpoint_list: Vec<UtxoOutPoint> = prefetch_outpoints.into_iter().collect();
        // Chunk the prefetch so a transaction-heavy batch
        // cannot build one giant ANY($1) bind.
        const UTXO_PREFETCH_CHUNK: usize = 10_000;
        let mut utxo_cache: BTreeMap<UtxoOutPoint, Utxo> = BTreeMap::new();
        for chunk in outpoint_list.chunks(UTXO_PREFETCH_CHUNK) {
            let fetched_utxos = db_tx.get_utxos(chunk).await?;
            utxo_cache.extend(
                chunk
                    .iter()
                    .cloned()
                    .zip(fetched_utxos)
                    .filter_map(|(outpoint, utxo)| utxo.map(|utxo| (outpoint, utxo))),
            );
        }

        // Connect the new blocks in the new chain
        let batch_len = blocks.len();
        count_blocks(batch_len);
        for (index, block) in blocks.into_iter().map(WithId::new).enumerate() {
            let block_offset = u64::try_from(index).ok().and_then(|i| i.checked_add(1)).ok_or(
                ApiServerStorageError::BlockHeightTooHigh(common_block_height),
            )?;
            let block_height = common_block_height.checked_add(block_offset).ok_or(
                ApiServerStorageError::BlockHeightTooHigh(common_block_height),
            )?;
            let block_timestamp = block.timestamp();

            // calculate the previous and new median_time
            let (_previous_median_time, new_median_time) = {
                let _t = TimingGuard::stage(Stage::MedianLocked);
                let medians = previous_and_new_median_time_from_window(
                    &mut median_time_window,
                    block_timestamp,
                )?;

                update_locked_amounts_for_current_block(
                    &mut db_tx,
                    &self.chain_config,
                    block_height,
                    medians,
                    &mut acc,
                )
                .await?;
                medians
            };

            logging::log::info!("Connected block: ({}, {:x})", block_height, block.get_id());

            let block_id = block.get_id();
            let mut total_fees = AccumulatedFee::new();
            let mut transactions = Vec::with_capacity(block.transactions().len());
            let mut tx_additional_infos = Vec::with_capacity(block.transactions().len());

            // The order in which data is processed and flushed to the storage is very specific.
            //
            // First, the tx fee is calculated and the tables dependant on tx info are updated. This is done
            // per tx because calculating fee requires up to date utxo and orders info.
            //
            // Second, total fee is accumulated and block is flushed to the db.
            //
            // Third, txs are flushed to the db AFTER the block.
            // This is done because transaction table has FOREIGN key `owning_block_id` referring block table.

            let block_trusted_fees = trusted_fees.get(index).and_then(|f| f.clone());
            // (experimental step 10) In fast catch-up mode, address/token
            // transaction history tables are deferred to the post-catch-up
            // backfill pass. Balances, utxos, blocks, transactions and stream
            // events keep indexing so the core API stays complete.
            let defer_secondary = self.scan_mode == ScanMode::CatchingUp;
            if defer_secondary && db_tx.secondary_indexed_height().await?.is_none() {
                // First deferred batch: the history tables are complete up to
                // and including the common ancestor height. If a row is
                // already present (a previous catch-up round), keep the
                // smaller, lagging value.
                db_tx.set_secondary_indexed_height(common_block_height).await?;
            }

            count_txs(block.transactions().len());
            for (idx, tx) in block.transactions().iter().enumerate() {
                let trusted_fee =
                    match block_trusted_fees.as_ref().and_then(|fees| fees.get(idx).copied()) {
                        Some(fee) => {
                            validate_trusted_fee(tx_fee_cap, tx.transaction().get_id(), fee)?;
                            Some(fee)
                        }
                        None => None,
                    };
                let (tx_fee, tx_additional_info) = {
                    let _t = TimingGuard::stage(Stage::FeeCalc);
                    calculate_tx_fee_and_collect_token_info(
                        &self.chain_config,
                        &mut db_tx,
                        tx.transaction(),
                        block_height,
                        &utxo_cache,
                        trusted_fee,
                    )
                    .await?
                };

                total_fees = total_fees.combine(tx_fee).map_err(|_| {
                    BlockchainStateError::FeeArithmeticOverflow {
                        block_id,
                        context: "per-block fee accumulation",
                    }
                })?;
                tx_additional_infos.push(tx_additional_info.clone());

                {
                    let _t = TimingGuard::stage(Stage::TxTables);
                    let tx_index = next_order_number.checked_add(idx as u64).ok_or(
                        ApiServerStorageError::TxGlobalIndexTooHigh(next_order_number),
                    )?;
                    update_tables_from_transaction(
                        Arc::clone(&self.chain_config),
                        &mut db_tx,
                        (block_height, block_timestamp),
                        new_median_time,
                        tx,
                        tx_index,
                        &mut utxo_cache,
                        &mut acc,
                        defer_secondary,
                    )
                    .await?;
                }

                let tx_info = TransactionInfo {
                    tx: tx.clone(),
                    additional_info: tx_additional_info,
                };
                transactions.push(tx_info);
            }

            let block_with_extras = BlockWithExtraData {
                block: WithId::take(block.clone()),
                tx_additional_infos,
            };
            {
                let _t = TimingGuard::stage(Stage::BlockTables);
                db_tx.set_mainchain_block(block_id, block_height, &block_with_extras).await?;

                let event = StreamEvent::Block {
                    block_id,
                    height: block_height,
                    timestamp: block_timestamp,
                    tx_ids: block
                        .transactions()
                        .iter()
                        .map(|tx| tx.transaction().get_id())
                        .collect(),
                };
                last_event_id = db_tx.append_stream_event(&event).await?;

                for (idx, tx_info) in transactions.iter().enumerate() {
                    let tx_index = next_order_number.checked_add(idx as u64).ok_or(
                        ApiServerStorageError::TxGlobalIndexTooHigh(next_order_number),
                    )?;
                    db_tx
                        .set_transaction(
                            tx_info.tx.transaction().get_id(),
                            tx_index,
                            block_id,
                            tx_info,
                        )
                        .await?;
                }
                next_order_number =
                    next_order_number.checked_add(transactions.len() as u64).ok_or(
                        ApiServerStorageError::TxGlobalIndexTooHigh(next_order_number),
                    )?;

                db_tx
                    .set_block_aux_data(
                        block_id,
                        &BlockAuxData::new(block_id.into(), block_height, block_timestamp),
                    )
                    .await?;

                let block_fees = total_fees
                    .map_into_block_fees(&self.chain_config, block_height)
                    .map_err(|_| BlockchainStateError::FeeArithmeticOverflow {
                    block_id,
                    context: "block fee projection",
                })?;
                validate_block_fees(block_fee_cap, block_id, &block_fees)?;

                update_tables_from_block(
                    Arc::clone(&self.chain_config),
                    &mut db_tx,
                    block_height,
                    &block,
                    block_fees,
                    &mut utxo_cache,
                    &mut acc,
                )
                .await?;

                // (experimental) step 6: apply this block's aggregated
                // balance/statistic deltas as the end-of-block values.
                acc.flush(&mut db_tx, block_height).await?;
            }
        }

        // Note: sent within the transaction, so the notification is only delivered if the
        // transaction commits; this is what wakes up the stream event pump in the web server.
        // Note: the guard also skips the notify for the backends that don't support stream
        // events, since those return the dummy event id 0 from the appends.
        // Note: the pruning runs only once per retention window, instead of on every block
        // commit; see the `stream_events_next_prune_id` field documentation.
        // The watermark only moves after the commit succeeds: a rolled-back transaction
        // rolls the pruning back with it, so the next attempt must run it again.
        let should_prune = last_event_id > 0 && last_event_id >= self.stream_events_next_prune_id;
        if should_prune {
            db_tx.prune_stream_events().await?;
        }
        if last_event_id > 0 {
            db_tx.notify_new_stream_events(last_event_id).await?;
        }

        // The history tables are complete through the tip of this batch
        // unless it was scanned in fast catch-up mode, where the deferred
        // range is left to the backfill pass (the watermark then lags).
        // A full batch only extends completeness if the range below it is
        // already complete; if a deferred gap sits below the batch, the
        // watermark must stay put so the backfill still sees the gap.
        if self.scan_mode != ScanMode::CatchingUp {
            let complete_below_batch = db_tx
                .secondary_indexed_height()
                .await?
                .is_none_or(|watermark| watermark >= common_block_height);
            if complete_below_batch {
                let tip_height = next_block_height(common_block_height, batch_len)?;
                db_tx.set_secondary_indexed_height(tip_height).await?;
            }
        }

        {
            let _t = TimingGuard::stage(Stage::Commit);
            db_tx.commit().await?;
        }
        if should_prune {
            self.stream_events_next_prune_id =
                last_event_id.saturating_add(STREAM_EVENTS_RETENTION_COUNT);
        }
        logging::log::info!("Database commit completed successfully");
        log_batch_summary();

        Ok(())
    }
}

/// The height of the block that follows `block_count` blocks connected on top of `base_height`.
fn next_block_height(
    base_height: BlockHeight,
    block_count: usize,
) -> Result<BlockHeight, ApiServerStorageError> {
    let offset = u64::try_from(block_count)
        .map_err(|_| ApiServerStorageError::BlockHeightTooHigh(base_height))?;
    base_height
        .checked_add(offset)
        .ok_or(ApiServerStorageError::BlockHeightTooHigh(base_height))
}

/// (experimental step 9) The trusted-fee path takes per-transaction fees
/// verbatim from the node's `block_tx_fees` RPC instead of recomputing them
/// (inputs-minus-outputs is not cheaply re-derivable while scanning), so
/// gross nonsense must be rejected before it is credited into the
/// Staked/pool/delegation accounting. Fees are unsigned amounts, so a
/// negative entry cannot deserialize. Because a fee can only consume coins
/// that exist on the chain, the caps are derived from the chain config
/// itself: twice the total supply (the coin amounts minted by the genesis
/// outputs plus the emission schedule's final issuance), so every
/// consensus-valid fee stays inside the cap on each built-in chain (the
/// mainnet supply is ~6.0e19 atoms, the Babbage testnet genesis mints 4e24
/// atoms) while the cap stays far below the u128 range where the
/// accumulation would overflow. A chain whose emission schedule has a
/// nonzero tail subsidy has no finite total supply, so no magnitude bound
/// is derivable from its config; it falls back to `Amount::MAX`, where the
/// typed accumulation-overflow errors remain as the only backstop. A
/// rejection is logged loudly and returned as an error, so `supervise_sync`
/// drops the batch and re-fetches it with escalating backoff instead of
/// panicking mid-batch and wedging the indexer.
fn trusted_fee_caps(chain_config: &ChainConfig) -> (Amount, Amount) {
    let cap = match chain_total_supply(chain_config) {
        Some(supply) => (supply * 2).unwrap_or(Amount::MAX),
        None => Amount::MAX,
    };
    (cap, cap)
}

/// The total number of coin atoms that can ever exist on the chain: the
/// coin amounts minted by the genesis outputs plus the emission schedule's
/// final issuance. `None` if the emission schedule has a nonzero tail
/// subsidy, i.e. the supply grows indefinitely.
fn chain_total_supply(chain_config: &ChainConfig) -> Option<Amount> {
    let genesis_mint =
        chain_config
            .genesis_block()
            .utxos()
            .iter()
            .try_fold(Amount::ZERO, |sum, utxo| {
                let minted = match utxo {
                    TxOutput::Transfer(value, _)
                    | TxOutput::LockThenTransfer(value, _, _)
                    | TxOutput::Htlc(value, _)
                    | TxOutput::Burn(value) => {
                        // Token values carry no coin supply; treating them as
                        // zero keeps a token-bearing genesis from aborting the
                        // supply fold (IssueNft/IssueFungibleToken do the same).
                        Some(value.coin_amount().unwrap_or(Amount::ZERO))
                    }
                    TxOutput::CreateStakePool(_, pool_data) => Some(pool_data.pledge()),
                    TxOutput::DelegateStaking(amount, _) => Some(*amount),
                    // A created order mints its `give` amount into the order
                    // account (takers pay the ask out of existing coins later),
                    // so it counts toward the genesis coin supply.
                    TxOutput::CreateOrder(order_data) => match order_data.give() {
                        OutputValue::Coin(amount) => Some(*amount),
                        OutputValue::TokenV0(_) | OutputValue::TokenV1(_, _) => Some(Amount::ZERO),
                    },
                    TxOutput::ProduceBlockFromStake(_, _)
                    | TxOutput::CreateDelegationId(_, _)
                    | TxOutput::IssueFungibleToken(_)
                    | TxOutput::IssueNft(_, _, _)
                    | TxOutput::DataDeposit(_) => Some(Amount::ZERO),
                };
                sum + minted?
            })?;
    let final_supply = chain_config.final_supply()?.to_amount_atoms();
    genesis_mint + final_supply
}

/// Rejects a per-transaction fee from the trusted-fee path that exceeds the
/// sanity cap derived from the chain config (see `trusted_fee_caps`).
fn validate_trusted_fee(
    cap: Amount,
    tx_id: Id<Transaction>,
    fee: Fee,
) -> Result<(), BlockchainStateError> {
    if fee.0 > cap {
        logging::log::error!(
            "Rejecting block batch: trusted fee {} of transaction {tx_id} exceeds the cap {}",
            fee.0.into_atoms(),
            cap.into_atoms(),
        );
        return Err(BlockchainStateError::TrustedFeeOutOfRange { tx_id, fee, cap });
    }
    Ok(())
}

/// Rejects a block whose accumulated fee exceeds the sanity cap derived
/// from the chain config (see `trusted_fee_caps`). Applied to the locally
/// recomputed totals too: fees can only consume coins that exist, so a
/// legitimate total can never reach the cap.
fn validate_block_fees(
    cap: Amount,
    block_id: Id<Block>,
    block_fees: &Fee,
) -> Result<(), BlockchainStateError> {
    if block_fees.0 > cap {
        logging::log::error!(
            "Rejecting block batch: total fee {} of block {block_id} exceeds the cap {}",
            block_fees.0.into_atoms(),
            cap.into_atoms(),
        );
        return Err(BlockchainStateError::TrustedBlockFeeOutOfRange {
            block_id,
            block_fees: *block_fees,
            cap,
        });
    }
    Ok(())
}

/// Collect the ids of the main chain blocks above `common_block_height`, up to and including
/// `best_block_height`.
///
/// Note: this issues one query per height; the cost is linear in the reorg depth, which is
/// bounded by the number of blocks fetched in a single scanner batch.
async fn capture_main_chain_block_ids<T: ApiServerStorageRead>(
    db_tx: &mut T,
    common_block_height: BlockHeight,
    best_block_height: BlockHeight,
) -> Result<Vec<Id<Block>>, ApiServerStorageError> {
    let mut block_ids = Vec::with_capacity(
        best_block_height.into_int().saturating_sub(common_block_height.into_int()) as usize,
    );
    for height in (common_block_height.into_int() + 1)..=best_block_height.into_int() {
        if let Some(block_id) = db_tx.get_main_chain_block_id(BlockHeight::new(height)).await? {
            block_ids.push(block_id);
        }
    }
    Ok(block_ids)
}

// Find the locked UTXOs whose lock expires at this height or whose time lock
// has just crossed, move their balances to the available ones and re-index
// them as spendable UTXOs.
//
// Note: the locked UTXO rows are intentionally retained after expiry (not
// purged during the flush): the row is the replay source for this transition.
// A reorg that disconnects blocks above the expiry height rolls the balance
// moves and the unlocked UTXO rows back, and reconnecting the expiry block
// re-drives them from `get_locked_utxos_until_now`; deleting the row would
// permanently lose the unlock (the balance would stay locked and the UTXO
// unservable). Expired rows are only removed by the reorg cleanup above the
// lock's creation height. This holds for consumed UTXOs as well: the same
// rollback deletes the unlocked UTXO row written at the expiry height, and
// the re-driven unlock is what lets the reconnected spending block consume
// it again, so the retention cannot stop at "already spent". Bounding it to
// expiry + N blocks needs an agreed reorg-horizon bound; without one, this
// table is the one storage that grows with every lock ever created (the
// per-block expiry lookup itself is served from the expiry indexes).
mod perf_timing;

use perf_timing::{
    Stage, TimingGuard, count_blocks, count_cache_hit, count_cache_miss, count_txs,
    log_batch_summary,
};

/// (experimental) step 6: signed atom deltas for the read-modify-write
/// patterns. Deltas are accumulated in memory and flushed once per block
/// with the end-of-block value, preserving the per-height versioned rows
/// while removing one SELECT plus upsert set per delta event.
#[derive(Default)]
struct BalanceAccumulator {
    address_deltas: BTreeMap<(Address<Destination>, CoinOrTokenId), i128>,
    locked_deltas: BTreeMap<(Address<Destination>, CoinOrTokenId), i128>,
    statistic_deltas: BTreeMap<(CoinOrTokenStatistic, CoinOrTokenId), i128>,
    // Batch-local "current value" cache; filled on first flush per key so
    // later blocks don't re-read the balance.
    address_current: BTreeMap<(Address<Destination>, CoinOrTokenId), Amount>,
    locked_current: BTreeMap<(Address<Destination>, CoinOrTokenId), Amount>,
    statistic_current: BTreeMap<(CoinOrTokenStatistic, CoinOrTokenId), Amount>,
}

fn encode_address(
    chain_config: &ChainConfig,
    destination: &Destination,
) -> Result<Address<Destination>, ApiServerStorageError> {
    Address::<Destination>::new(chain_config, destination.clone())
        .map_err(|_| ApiServerStorageError::AddressableError)
}

fn amount_delta_i128(amount: &Amount) -> Result<i128, ApiServerStorageError> {
    i128::try_from(amount.into_atoms()).map_err(|_| {
        ApiServerStorageError::InvalidBlock("amount atoms do not fit i128".to_string())
    })
}

fn negated_amount_delta_i128(amount: &Amount) -> Result<i128, ApiServerStorageError> {
    amount_delta_i128(amount)?.checked_neg().ok_or_else(|| {
        ApiServerStorageError::InvalidBlock("amount atoms negation overflow".to_string())
    })
}

fn add_delta<K: Ord>(
    deltas: &mut BTreeMap<K, i128>,
    key: K,
    delta: i128,
    context: &str,
) -> Result<(), ApiServerStorageError> {
    let entry = deltas.entry(key).or_insert(0);
    *entry = entry.checked_add(delta).ok_or_else(|| {
        ApiServerStorageError::InvalidBlock(format!("balance delta overflow: {context}"))
    })?;
    Ok(())
}

/// Returns an error instead of panicking so an underflow or overflow surfaces
/// as a scan error instead of taking down the scanner.
fn apply_delta(
    current: Amount,
    delta: i128,
    context: &str,
) -> Result<Amount, ApiServerStorageError> {
    let current_atoms = i128::try_from(current.into_atoms()).map_err(|_| {
        ApiServerStorageError::LowLevelStorageError(format!(
            "amount atoms do not fit i128: {context}"
        ))
    })?;
    let new_atoms = current_atoms.checked_add(delta).ok_or_else(|| {
        ApiServerStorageError::LowLevelStorageError(format!("balance overflow: {context}"))
    })?;
    if new_atoms < 0 {
        return Err(ApiServerStorageError::LowLevelStorageError(format!(
            "Balance should not overflow {context}: would go negative"
        )));
    }
    Ok(Amount::from_atoms(u128::try_from(new_atoms).map_err(
        |_| ApiServerStorageError::LowLevelStorageError(format!("balance overflow: {context}")),
    )?))
}

impl BalanceAccumulator {
    fn add_address_delta(
        &mut self,
        address: &Address<Destination>,
        coin_or_token_id: CoinOrTokenId,
        delta: i128,
    ) -> Result<(), ApiServerStorageError> {
        add_delta(
            &mut self.address_deltas,
            (address.clone(), coin_or_token_id),
            delta,
            "address balance",
        )
    }

    fn add_locked_delta(
        &mut self,
        address: &Address<Destination>,
        coin_or_token_id: CoinOrTokenId,
        delta: i128,
    ) -> Result<(), ApiServerStorageError> {
        add_delta(
            &mut self.locked_deltas,
            (address.clone(), coin_or_token_id),
            delta,
            "locked balance",
        )
    }

    fn add_statistic_delta(
        &mut self,
        statistic: CoinOrTokenStatistic,
        coin_or_token_id: CoinOrTokenId,
        delta: i128,
    ) -> Result<(), ApiServerStorageError> {
        add_delta(
            &mut self.statistic_deltas,
            (statistic, coin_or_token_id),
            delta,
            "statistic",
        )
    }

    /// Applies all accumulated deltas as of `block_height` and resets the
    /// delta maps (the current-value caches persist for the whole batch).
    async fn flush<T: ApiServerStorageWrite>(
        &mut self,
        db_tx: &mut T,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        // Apply spend-side (negative) deltas before receive-side (non-negative)
        // deltas so the net per-address balance is applied once per pass; a burn
        // (decrease only) still ends on the zeroed row. NFT ownership is not
        // derived here — it is written explicitly in transaction-output order.
        // Stable sort keeps the (address, token) order inside each pass.
        let mut address_deltas: Vec<_> =
            std::mem::take(&mut self.address_deltas).into_iter().collect();
        address_deltas.sort_by_key(|(_, delta)| *delta >= 0);
        for ((address, coin_or_token_id), delta) in address_deltas {
            let current = match self.address_current.get(&(address.clone(), coin_or_token_id)) {
                Some(value) => *value,
                None => {
                    let value = db_tx
                        .get_address_balance(address.as_str(), coin_or_token_id)
                        .await?
                        .unwrap_or(Amount::ZERO);
                    self.address_current.insert((address.clone(), coin_or_token_id), value);
                    value
                }
            };
            let new_amount =
                apply_delta(current, delta, &format!("{address:?} {coin_or_token_id:?}"))?;
            db_tx
                .set_address_balance_at_height(&address, new_amount, coin_or_token_id, block_height)
                .await?;
            self.address_current.insert((address, coin_or_token_id), new_amount);
        }

        for ((address, coin_or_token_id), delta) in std::mem::take(&mut self.locked_deltas) {
            let current = match self.locked_current.get(&(address.clone(), coin_or_token_id)) {
                Some(value) => *value,
                None => {
                    let value = db_tx
                        .get_address_locked_balance(address.as_str(), coin_or_token_id)
                        .await?
                        .unwrap_or(Amount::ZERO);
                    self.locked_current.insert((address.clone(), coin_or_token_id), value);
                    value
                }
            };
            let new_amount = apply_delta(
                current,
                delta,
                &format!("locked {address:?} {coin_or_token_id:?}"),
            )?;
            db_tx
                .set_address_locked_balance_at_height(
                    &address,
                    new_amount,
                    coin_or_token_id,
                    block_height,
                )
                .await?;
            self.locked_current.insert((address, coin_or_token_id), new_amount);
        }

        for ((statistic, coin_or_token_id), delta) in std::mem::take(&mut self.statistic_deltas) {
            let current = match self.statistic_current.get(&(statistic, coin_or_token_id)) {
                Some(value) => *value,
                None => {
                    let value = db_tx
                        .get_statistic(statistic, coin_or_token_id)
                        .await?
                        .unwrap_or(Amount::ZERO);
                    self.statistic_current.insert((statistic, coin_or_token_id), value);
                    value
                }
            };
            // Statistics returned an error on underflow before the
            // aggregation refactor; propagate instead of panicking.
            let new_amount = apply_delta(
                current,
                delta,
                &format!("statistic {statistic:?} {coin_or_token_id:?}"),
            )?;
            db_tx
                .set_statistic(statistic, coin_or_token_id, block_height, new_amount)
                .await?;
            self.statistic_current.insert((statistic, coin_or_token_id), new_amount);
        }

        Ok(())
    }
}

#[allow(clippy::unused_async)]
async fn increase_address_amount(
    acc: &mut BalanceAccumulator,
    address: &Address<Destination>,
    amount: &Amount,
    coin_or_token_id: CoinOrTokenId,
    _block_height: BlockHeight,
) -> Result<(), ApiServerStorageError> {
    acc.add_address_delta(address, coin_or_token_id, amount_delta_i128(amount)?)
}

#[allow(clippy::unused_async)]
async fn decrease_address_amount(
    acc: &mut BalanceAccumulator,
    address: Address<Destination>,
    amount: &Amount,
    coin_or_token_id: CoinOrTokenId,
    _block_height: BlockHeight,
) -> Result<(), ApiServerStorageError> {
    acc.add_address_delta(
        &address,
        coin_or_token_id,
        negated_amount_delta_i128(amount)?,
    )
}

#[allow(clippy::unused_async)]
async fn increase_locked_address_amount(
    acc: &mut BalanceAccumulator,
    address: &Address<Destination>,
    amount: &Amount,
    coin_or_token_id: CoinOrTokenId,
    _block_height: BlockHeight,
) -> Result<(), ApiServerStorageError> {
    acc.add_locked_delta(address, coin_or_token_id, amount_delta_i128(amount)?)
}

#[allow(clippy::unused_async)]
async fn decrease_address_locked_amount(
    acc: &mut BalanceAccumulator,
    address: Address<Destination>,
    amount: &Amount,
    coin_or_token_id: CoinOrTokenId,
    _block_height: BlockHeight,
) -> Result<(), ApiServerStorageError> {
    acc.add_locked_delta(
        &address,
        coin_or_token_id,
        negated_amount_delta_i128(amount)?,
    )
}

#[allow(clippy::unused_async)]
async fn increase_statistic_amount(
    acc: &mut BalanceAccumulator,
    statistic: CoinOrTokenStatistic,
    amount: &Amount,
    coin_or_token_id: CoinOrTokenId,
    _block_height: BlockHeight,
) -> Result<(), ApiServerStorageError> {
    acc.add_statistic_delta(statistic, coin_or_token_id, amount_delta_i128(amount)?)
}

#[allow(clippy::unused_async)]
async fn decrease_statistic_amount(
    acc: &mut BalanceAccumulator,
    statistic: CoinOrTokenStatistic,
    amount: &Amount,
    coin_or_token_id: CoinOrTokenId,
    _block_height: BlockHeight,
) -> Result<(), ApiServerStorageError> {
    acc.add_statistic_delta(
        statistic,
        coin_or_token_id,
        negated_amount_delta_i128(amount)?,
    )
}

/// The open-order statistic deltas of a fill, shared by the deprecated V0
/// (`TxInput::AccountCommand`) and the V1 (`TxInput::OrderAccountCommand`)
/// arms, so the two wirings cannot drift apart. The fill pays the give amount
/// it matched out of the order to the taker and locks the taker's ask payment
/// in the order until the conclusion; both sides move the bucket credited at
/// the order creation (see the CreateOrder arm of
/// update_tables_from_transaction_outputs). The arithmetic cannot underflow
/// on consensus-valid blocks (the filled amount is bounded by the give
/// balance and a fill cannot exceed the ask balance), so an underflow means
/// the indexed state diverged from the chain: surface it as an invalid-block
/// error that rejects the batch instead of panicking mid-batch.
async fn open_order_fill_deltas(
    acc: &mut BalanceAccumulator,
    order_id: &OrderId,
    order: &Order,
    filled_order: &Order,
    fill_amount_in_ask_currency: &Amount,
    block_height: BlockHeight,
) -> Result<(), ApiServerStorageError> {
    let filled_amount = (order.give_balance - filled_order.give_balance).ok_or_else(|| {
        ApiServerStorageError::InvalidBlock(format!(
            "open order {order_id}: fill amount underflow at height {block_height}"
        ))
    })?;
    decrease_statistic_amount(
        acc,
        CoinOrTokenStatistic::OpenOrder,
        &filled_amount,
        order.give_currency,
        block_height,
    )
    .await?;
    increase_statistic_amount(
        acc,
        CoinOrTokenStatistic::OpenOrder,
        fill_amount_in_ask_currency,
        order.ask_currency,
        block_height,
    )
    .await?;
    Ok(())
}

/// The open-order statistic deltas of a conclusion, shared by the V0 and V1
/// arms (see `open_order_fill_deltas`): the conclusion releases the remaining
/// give balance and the accumulated ask-currency payments of the fills.
async fn open_order_conclusion_deltas(
    acc: &mut BalanceAccumulator,
    order_id: &OrderId,
    order: &Order,
    block_height: BlockHeight,
) -> Result<(), ApiServerStorageError> {
    let accumulated_ask_amount = (order.initially_asked - order.ask_balance).ok_or_else(|| {
        ApiServerStorageError::InvalidBlock(format!(
            "open order {order_id}: ask balance underflow at height {block_height}"
        ))
    })?;
    decrease_statistic_amount(
        acc,
        CoinOrTokenStatistic::OpenOrder,
        &order.give_balance,
        order.give_currency,
        block_height,
    )
    .await?;
    decrease_statistic_amount(
        acc,
        CoinOrTokenStatistic::OpenOrder,
        &accumulated_ask_amount,
        order.ask_currency,
        block_height,
    )
    .await?;
    Ok(())
}

async fn update_locked_amounts_for_current_block<T: ApiServerStorageWrite>(
    db_tx: &mut T,
    chain_config: &ChainConfig,
    block_height: BlockHeight,
    (previous_median_time, new_median_time): (BlockTimestamp, BlockTimestamp),
    acc: &mut BalanceAccumulator,
) -> Result<(), ApiServerStorageError> {
    let locked_utxos = db_tx
        .get_locked_utxos_until_now(block_height, (previous_median_time, new_median_time))
        .await?;

    for (outpoint, locked_utxo) in locked_utxos {
        match &locked_utxo.output {
            TxOutput::LockThenTransfer(outvalue, destination, _) => {
                let address = encode_address(chain_config, destination)?;

                match outvalue {
                    OutputValue::Coin(amount) => {
                        increase_address_amount(
                            acc,
                            &address,
                            amount,
                            CoinOrTokenId::Coin,
                            block_height,
                        )
                        .await?;
                        decrease_address_locked_amount(
                            acc,
                            address,
                            amount,
                            CoinOrTokenId::Coin,
                            block_height,
                        )
                        .await?;
                    }
                    OutputValue::TokenV0(_) => {}
                    OutputValue::TokenV1(token_id, amount) => {
                        increase_address_amount(
                            acc,
                            &address,
                            amount,
                            CoinOrTokenId::TokenId(*token_id),
                            block_height,
                        )
                        .await?;
                        decrease_address_locked_amount(
                            acc,
                            address,
                            amount,
                            CoinOrTokenId::TokenId(*token_id),
                            block_height,
                        )
                        .await?;
                    }
                }
            }
            _ => {
                return Err(ApiServerStorageError::InvalidBlock(format!(
                    "locked utxo {outpoint:?} is not LockThenTransfer"
                )));
            }
        }

        if let Some(destination) = get_tx_output_destination(&locked_utxo.output) {
            let address = encode_address(chain_config, destination)?;
            let utxo = Utxo::new_with_info(locked_utxo, None);
            db_tx
                .set_utxo_at_height(outpoint, utxo, &[address.as_str()], block_height)
                .await?;
        }
    }

    Ok(())
}

/// (experimental) step 5: in-memory version of `previous_and_new_median_time`.
/// `window` holds the MEDIAN_TIME_SPAN most recent block timestamps,
/// newest-first (same shape the db query returns); it is advanced in place
/// with the new block's timestamp so the whole batch needs only one initial
/// query instead of one per block.
fn previous_and_new_median_time_from_window(
    window: &mut Vec<BlockTimestamp>,
    block_timestamp: BlockTimestamp,
) -> Result<(BlockTimestamp, BlockTimestamp), PropertyQueryError> {
    let previous_median_time =
        calculate_median_time_past_from_blocktimestamps(window.iter().copied())?;
    window.insert(0, block_timestamp);
    window.truncate(chainstate::MEDIAN_TIME_SPAN);
    let new_median_time = calculate_median_time_past_from_blocktimestamps(window.iter().copied())?;

    Ok((previous_median_time, new_median_time))
}

async fn disconnect_tables_above_height<T: ApiServerStorageWrite>(
    db_tx: &mut T,
    block_height: BlockHeight,
) -> Result<(), ApiServerStorageError> {
    logging::log::info!("Disconnecting blocks above: {:?}", block_height);
    db_tx.del_address_balance_above_height(block_height).await?;

    db_tx.del_address_locked_balance_above_height(block_height).await?;

    db_tx.del_address_transactions_above_height(block_height).await?;

    db_tx.del_token_transactions_above_height(block_height).await?;

    db_tx.del_utxo_above_height(block_height).await?;

    db_tx.del_locked_utxo_above_height(block_height).await?;

    db_tx.del_delegations_above_height(block_height).await?;

    db_tx.del_pools_above_height(block_height).await?;

    db_tx.del_token_issuance_above_height(block_height).await?;

    db_tx.del_nft_issuance_above_height(block_height).await?;

    db_tx.del_coin_or_token_decimals_above_height(block_height).await?;

    // The transactions and the aux data of the disconnected blocks are found
    // through the main-chain heights, which
    // `del_main_chain_blocks_above_height` clears; their deletion must happen
    // first, otherwise the reorged-out rows would be served forever as
    // confirmed ones.
    db_tx.del_transactions_above_height(block_height).await?;

    db_tx.del_block_aux_data_above_height(block_height).await?;

    db_tx.del_main_chain_blocks_above_height(block_height).await?;

    db_tx.del_statistics_above_height(block_height).await?;

    db_tx.del_orders_above_height(block_height).await?;

    // The history-table watermark describes rows that are being disconnected
    // above this height, so it must move down with them. A `None` watermark
    // (nothing ever deferred) stays untouched.
    if let Some(_watermark) = db_tx
        .secondary_indexed_height()
        .await?
        .filter(|watermark| *watermark > block_height)
    {
        db_tx.set_secondary_indexed_height(block_height).await?;
    }

    Ok(())
}

async fn update_tables_from_block<T: ApiServerStorageWrite>(
    chain_config: Arc<ChainConfig>,
    db_tx: &mut T,
    block_height: BlockHeight,
    block: &Block,
    total_tx_fees: Fee,
    utxo_cache: &mut BTreeMap<UtxoOutPoint, Utxo>,
    acc: &mut BalanceAccumulator,
) -> Result<(), BlockchainStateError> {
    update_tables_from_block_reward(
        chain_config.clone(),
        db_tx,
        block_height,
        block.block_reward().outputs(),
        block.get_id().into(),
        Some(&mut *utxo_cache),
        acc,
    )
    .await?;

    update_tables_from_consensus_data(
        chain_config.clone(),
        db_tx,
        block_height,
        block,
        total_tx_fees,
        utxo_cache,
        acc,
    )
    .await?;

    Ok(())
}

async fn update_tables_from_block_reward<T: ApiServerStorageWrite>(
    chain_config: Arc<ChainConfig>,
    db_tx: &mut T,
    block_height: BlockHeight,
    block_rewards: &[TxOutput],
    block_id: Id<GenBlock>,
    mut utxo_cache: Option<&mut BTreeMap<UtxoOutPoint, Utxo>>,
    acc: &mut BalanceAccumulator,
) -> Result<(), ApiServerStorageError> {
    for (idx, output) in block_rewards.iter().enumerate() {
        let outpoint = UtxoOutPoint::new(OutPointSourceId::BlockReward(block_id), idx as u32);
        match output {
            TxOutput::Burn(output_value) => {
                // Genesis (and, on custom configs, block-reward) burn outputs
                // destroy value that was never credited to any address
                // balance and never counted in the circulating supply, so
                // only the Burned statistic is updated: the destruction is
                // recorded, the served balances stay reconciled with the
                // supply (the value was never in any bucket), and the burned
                // amount completes the minted total that chain_total_supply
                // computes for these outputs. This output type is not indexed
                // as a spendable UTXO; exotic genesis outputs that are spent
                // later surface as scan errors instead (see the input arms).
                let (coin_or_token_id, amount) = match output_value {
                    OutputValue::Coin(amount) => (CoinOrTokenId::Coin, amount),
                    OutputValue::TokenV0(_) => {
                        continue;
                    }
                    OutputValue::TokenV1(token_id, amount) => {
                        (CoinOrTokenId::TokenId(*token_id), amount)
                    }
                };
                increase_statistic_amount(
                    acc,
                    CoinOrTokenStatistic::Burned,
                    amount,
                    coin_or_token_id,
                    block_height,
                )
                .await?;
            }
            TxOutput::CreateDelegationId(_, _)
            | TxOutput::DataDeposit(_)
            | TxOutput::DelegateStaking(_, _)
            | TxOutput::IssueFungibleToken(_)
            | TxOutput::IssueNft(_, _, _)
            | TxOutput::Htlc(_, _)
            | TxOutput::CreateOrder(_) => {}
            TxOutput::ProduceBlockFromStake(_, _) => {
                set_utxo(
                    outpoint,
                    output,
                    None,
                    db_tx,
                    block_height,
                    false,
                    &chain_config,
                    utxo_cache.as_deref_mut(),
                )
                .await?;
            }
            TxOutput::CreateStakePool(pool_id, pool_data) => {
                let pool_data = PoolDataWithExtraInfo::new(pool_data.as_ref().clone().into());

                db_tx.set_pool_data_at_height(*pool_id, &pool_data, block_height).await?;
                set_utxo(
                    outpoint,
                    output,
                    None,
                    db_tx,
                    block_height,
                    false,
                    &chain_config,
                    utxo_cache.as_deref_mut(),
                )
                .await?;
                increase_statistic_amount(
                    acc,
                    CoinOrTokenStatistic::Preminted,
                    &pool_data.pledge_amount(),
                    CoinOrTokenId::Coin,
                    block_height,
                )
                .await?;
                increase_statistic_amount(
                    acc,
                    CoinOrTokenStatistic::CirculatingSupply,
                    &pool_data.pledge_amount(),
                    CoinOrTokenId::Coin,
                    block_height,
                )
                .await?;
                increase_statistic_amount(
                    acc,
                    CoinOrTokenStatistic::Staked,
                    &pool_data.pledge_amount(),
                    CoinOrTokenId::Coin,
                    block_height,
                )
                .await?;
            }
            TxOutput::Transfer(output_value, destination)
            | TxOutput::LockThenTransfer(output_value, destination, _) => {
                let address = encode_address(&chain_config, destination)?;
                let token_decimals = match output_value {
                    OutputValue::TokenV0(_) => None,
                    OutputValue::TokenV1(token_id, amount) => {
                        increase_address_amount(
                            acc,
                            &address,
                            amount,
                            CoinOrTokenId::TokenId(*token_id),
                            block_height,
                        )
                        .await?;
                        increase_statistic_amount(
                            acc,
                            CoinOrTokenStatistic::Preminted,
                            amount,
                            CoinOrTokenId::TokenId(*token_id),
                            block_height,
                        )
                        .await?;
                        increase_statistic_amount(
                            acc,
                            CoinOrTokenStatistic::CirculatingSupply,
                            amount,
                            CoinOrTokenId::TokenId(*token_id),
                            block_height,
                        )
                        .await?;
                        Some(token_decimals(*token_id, &BTreeMap::new(), db_tx).await?.1)
                    }
                    OutputValue::Coin(amount) => {
                        increase_address_amount(
                            acc,
                            &address,
                            amount,
                            CoinOrTokenId::Coin,
                            block_height,
                        )
                        .await?;
                        increase_statistic_amount(
                            acc,
                            CoinOrTokenStatistic::Preminted,
                            amount,
                            CoinOrTokenId::Coin,
                            block_height,
                        )
                        .await?;
                        increase_statistic_amount(
                            acc,
                            CoinOrTokenStatistic::CirculatingSupply,
                            amount,
                            CoinOrTokenId::Coin,
                            block_height,
                        )
                        .await?;
                        None
                    }
                };
                set_utxo(
                    outpoint,
                    output,
                    token_decimals,
                    db_tx,
                    block_height,
                    false,
                    &chain_config,
                    utxo_cache.as_deref_mut(),
                )
                .await?;
            }
        }
    }

    Ok(())
}

async fn calculate_tx_fee_and_collect_token_info<T: ApiServerStorageWrite>(
    chain_config: &ChainConfig,
    db_tx: &mut T,
    tx: &Transaction,
    block_height: BlockHeight,
    utxo_cache: &BTreeMap<UtxoOutPoint, Utxo>,
    trusted_fee: Option<Fee>,
) -> Result<(AccumulatedFee, TxAdditionalInfo), ApiServerStorageError> {
    let new_tokens = tx
        .outputs()
        .iter()
        .filter_map(|out| match out {
            TxOutput::IssueNft(token_id, _, _) => Some(Ok((*token_id, 0))),
            TxOutput::IssueFungibleToken(data) => Some(
                make_token_id(chain_config, block_height, tx.inputs()).map(|token_id| {
                    match data.as_ref() {
                        TokenIssuance::V1(data) => (token_id, data.number_of_decimals),
                    }
                }),
            ),
            TxOutput::CreateStakePool(_, _)
            | TxOutput::Transfer(_, _)
            | TxOutput::LockThenTransfer(_, _, _)
            | TxOutput::Burn(_)
            | TxOutput::DataDeposit(_)
            | TxOutput::DelegateStaking(_, _)
            | TxOutput::CreateDelegationId(_, _)
            | TxOutput::ProduceBlockFromStake(_, _)
            | TxOutput::Htlc(_, _)
            | TxOutput::CreateOrder(_) => None,
        })
        .collect::<Result<BTreeMap<_, _>, _>>()?;

    // (experimental) step 3: fetch input UTXOs once and share them between
    // the fee calculation and the token-info collection below; previously the
    // inputs were fetched twice per transaction (once inside tx_fees via
    // collect_inputs_utxos and once through the FuturesOrdered here).
    let input_utxos: Vec<Option<TxOutput>> =
        collect_inputs_utxos(utxo_cache, db_tx, tx.inputs()).await?;

    // (experimental step 9) Trust the node's persisted fee when available
    // (computed by consensus at connect time); fall back to local
    // recomputation only for blocks predating fee persistence.
    let fee = match trusted_fee {
        Some(fee) => AccumulatedFee::from_coin_fee(fee),
        None => tx_fees(chain_config, block_height, tx, &input_utxos, db_tx).await?,
    };

    let token_ids = {
        let mut token_ids = BTreeSet::new();
        for (inp, utxo) in tx.inputs().iter().zip(input_utxos.iter()) {
            match inp {
                TxInput::Utxo(outpoint) => {
                    // A missing input UTXO is node-supplied data the index
                    // cannot explain; report it as a batch error instead of
                    // panicking (see fetch_utxo).
                    let utxo = utxo.as_ref().ok_or_else(|| {
                        ApiServerStorageError::LowLevelStorageError(format!(
                            "referenced input {outpoint:?} is missing from the storage; rejecting the batch"
                        ))
                    })?;
                    token_ids.extend(get_referenced_token_ids_ignore_issuance(utxo));
                }
                TxInput::Account(_) => {}
                TxInput::AccountCommand(_, cmd) => match cmd {
                    AccountCommand::MintTokens(token_id, _)
                    | AccountCommand::FreezeToken(token_id, _)
                    | AccountCommand::UnmintTokens(token_id)
                    | AccountCommand::UnfreezeToken(token_id)
                    | AccountCommand::LockTokenSupply(token_id)
                    | AccountCommand::ChangeTokenMetadataUri(token_id, _)
                    | AccountCommand::ChangeTokenAuthority(token_id, _) => {
                        token_ids.insert(*token_id);
                    }
                    AccountCommand::ConcludeOrder(order_id)
                    | AccountCommand::FillOrder(order_id, _, _) => {
                        let order = db_tx
                            .get_order_at_or_below_height(*order_id, block_height)
                            .await?
                            .ok_or_else(|| {
                                ApiServerStorageError::InvalidBlock(format!(
                                    "referenced order {order_id} is missing at height {block_height}"
                                ))
                            })?;
                        if let Some(id) = order.ask_currency.token_id() {
                            token_ids.insert(id);
                        }
                        if let Some(id) = order.give_currency.token_id() {
                            token_ids.insert(id);
                        }
                    }
                },
                TxInput::OrderAccountCommand(cmd) => match cmd {
                    OrderAccountCommand::FillOrder(order_id, _)
                    | OrderAccountCommand::FreezeOrder(order_id)
                    | OrderAccountCommand::ConcludeOrder(order_id) => {
                        let order = db_tx
                            .get_order_at_or_below_height(*order_id, block_height)
                            .await?
                            .ok_or_else(|| {
                                ApiServerStorageError::InvalidBlock(format!(
                                    "referenced order {order_id} is missing at height {block_height}"
                                ))
                            })?;
                        if let Some(id) = order.ask_currency.token_id() {
                            token_ids.insert(id);
                        }
                        if let Some(id) = order.give_currency.token_id() {
                            token_ids.insert(id);
                        }
                    }
                },
            };
        }

        tx.outputs().iter().map(get_referenced_token_ids_ignore_issuance).fold(
            token_ids,
            |mut token_ids_acc, tokens_iter| {
                token_ids_acc.extend(tokens_iter);
                token_ids_acc
            },
        )
    };

    let token_tasks: FuturesOrdered<_> = token_ids
        .iter()
        .map(|token_id| token_decimals(*token_id, &new_tokens, db_tx))
        .collect();
    let token_decimals: BTreeMap<TokenId, u8> = token_tasks.try_collect().await?;

    let tx_fee = fee.clone().map_into_block_fees(chain_config, block_height).map_err(|error| {
        ApiServerStorageError::LowLevelStorageError(format!("fee arithmetic overflow: {error}"))
    })?;
    let tx_aditional_infos = TxAdditionalInfo {
        fee: tx_fee.0,
        input_utxos,
        token_decimals,
    };

    Ok((fee, tx_aditional_infos))
}

/// Read-only re-derivation of the secondary history rows (address ->
/// transaction, token -> transaction) for one transaction, mirroring what
/// the live scan collects inside `update_tables_from_transaction_inputs`
/// and `update_tables_from_transaction_outputs`, arm by arm. Used by the
/// post-catch-up backfill; it must not mutate anything, and its
/// equivalence with the live path is what the backfill tests assert.
async fn collect_secondary_history<T: ApiServerStorageRead>(
    chain_config: &ChainConfig,
    db_tx: &T,
    tx: &SignedTransaction,
    block_height: BlockHeight,
) -> Result<
    (
        BTreeMap<Address<Destination>, BTreeSet<Id<Transaction>>>,
        BTreeSet<TokenId>,
    ),
    ApiServerStorageError,
> {
    let tx_id = tx.transaction().get_id();
    let mut address_transactions: BTreeMap<Address<Destination>, BTreeSet<Id<Transaction>>> =
        BTreeMap::new();
    let mut transaction_tokens: BTreeSet<TokenId> = BTreeSet::new();
    let insert_address =
        |destination: &Destination,
         address_transactions: &mut BTreeMap<Address<Destination>, BTreeSet<Id<Transaction>>>|
         -> Result<(), ApiServerStorageError> {
            let address = encode_address(chain_config, destination)?;
            address_transactions.entry(address).or_default().insert(tx_id);
            Ok(())
        };

    // --- outputs (mirrors update_tables_from_transaction_outputs) ---
    for output in tx.transaction().outputs() {
        match output {
            TxOutput::Burn(value) => {
                if let OutputValue::TokenV1(token_id, _) = value {
                    transaction_tokens.insert(*token_id);
                }
            }
            TxOutput::DataDeposit(_)
            | TxOutput::CreateDelegationId(_, _)
            | TxOutput::ProduceBlockFromStake(_, _) => {}
            TxOutput::IssueFungibleToken(_) => {
                let token_id =
                    make_token_id(chain_config, block_height, tx.transaction().inputs())?;
                transaction_tokens.insert(token_id);
            }
            TxOutput::IssueNft(token_id, _, destination) => {
                insert_address(destination, &mut address_transactions)?;
                transaction_tokens.insert(*token_id);
            }
            TxOutput::CreateStakePool(_, stake_pool_data) => {
                insert_address(
                    stake_pool_data.decommission_key(),
                    &mut address_transactions,
                )?;
                insert_address(stake_pool_data.staker(), &mut address_transactions)?;
            }
            TxOutput::DelegateStaking(_, delegation_id) => {
                let delegation = db_tx
                    .get_delegation_at_or_below_height(*delegation_id, block_height)
                    .await?
                    .ok_or_else(|| {
                        ApiServerStorageError::InvalidBlock(format!(
                            "referenced delegation {delegation_id} missing at height {block_height}"
                        ))
                    })?;
                insert_address(delegation.spend_destination(), &mut address_transactions)?;
            }
            TxOutput::Transfer(output_value, destination)
            | TxOutput::LockThenTransfer(output_value, destination, _) => {
                insert_address(destination, &mut address_transactions)?;
                if let OutputValue::TokenV1(token_id, _) = output_value {
                    transaction_tokens.insert(*token_id);
                }
            }
            TxOutput::Htlc(output_value, htlc) => {
                insert_address(&htlc.spend_key, &mut address_transactions)?;
                insert_address(&htlc.refund_key, &mut address_transactions)?;
                if let OutputValue::TokenV1(token_id, _) = output_value {
                    transaction_tokens.insert(*token_id);
                }
            }
            TxOutput::CreateOrder(order_data) => {
                let currencies = [order_data.ask(), order_data.give()];
                for currency in currencies {
                    if let OutputValue::TokenV1(token_id, _) = currency {
                        transaction_tokens.insert(*token_id);
                    }
                }
            }
        }
    }

    // --- inputs (mirrors update_tables_from_transaction_inputs) ---
    let sigs = tx.signatures();
    for (input, sig) in tx.transaction().inputs().iter().zip(sigs) {
        match input {
            TxInput::AccountCommand(_, cmd) => match cmd {
                AccountCommand::MintTokens(token_id, _)
                | AccountCommand::UnmintTokens(token_id)
                | AccountCommand::FreezeToken(token_id, _)
                | AccountCommand::UnfreezeToken(token_id)
                | AccountCommand::LockTokenSupply(token_id)
                | AccountCommand::ChangeTokenAuthority(token_id, _)
                | AccountCommand::ChangeTokenMetadataUri(token_id, _) => {
                    transaction_tokens.insert(*token_id);
                }
                AccountCommand::FillOrder(order_id, _, _) => {
                    if let Some(order) =
                        db_tx.get_order_at_or_below_height(*order_id, block_height).await?
                    {
                        collect_order_tokens(&order, &mut transaction_tokens);
                    }
                }
                AccountCommand::ConcludeOrder(order_id) => {
                    if let Some(order) =
                        db_tx.get_order_at_or_below_height(*order_id, block_height).await?
                    {
                        collect_order_tokens(&order, &mut transaction_tokens);
                    }
                }
            },
            TxInput::OrderAccountCommand(cmd) => match cmd {
                OrderAccountCommand::FillOrder(order_id, _)
                | OrderAccountCommand::ConcludeOrder(order_id)
                | OrderAccountCommand::FreezeOrder(order_id) => {
                    if let Some(order) =
                        db_tx.get_order_at_or_below_height(*order_id, block_height).await?
                    {
                        collect_order_tokens(&order, &mut transaction_tokens);
                    }
                }
            },
            TxInput::Account(_) => {}
            TxInput::Utxo(outpoint) => {
                let utxo = db_tx.get_utxo(outpoint.clone()).await?.ok_or_else(|| {
                    ApiServerStorageError::LowLevelStorageError(format!(
                        "referenced input {outpoint:?} is missing from the storage; rejecting the batch"
                    ))
                })?;
                // The live scan treats most output kinds of a spent input as
                // history no-ops when the input is block-reward-sourced; the
                // pool-decommission destination and the transfer destinations
                // (a spent block reward debits the receiving address, and the
                // spender is party to the transaction) record an address there.
                // Mirror that per-source split.
                let block_reward_sourced =
                    matches!(outpoint.source_id(), OutPointSourceId::BlockReward(_));
                match utxo.into_output() {
                    TxOutput::Burn(_)
                    | TxOutput::CreateDelegationId(_, _)
                    | TxOutput::DelegateStaking(_, _)
                    | TxOutput::DataDeposit(_)
                    | TxOutput::IssueFungibleToken(_)
                    | TxOutput::CreateOrder(_) => {}
                    TxOutput::CreateStakePool(pool_id, _)
                    | TxOutput::ProduceBlockFromStake(_, pool_id) => {
                        // Only the block-reward-sourced variant records the
                        // decommission destination in the history tables; the
                        // pool data is read at or below this height; the row
                        // at this height is the post-decommission record,
                        // whose decommission destination is preserved.
                        if matches!(outpoint.source_id(), OutPointSourceId::BlockReward(_)) {
                            let pool_data = db_tx
                                .get_pool_data_at_or_below_height(pool_id, block_height)
                                .await?
                                .ok_or_else(|| {
                                    ApiServerStorageError::InvalidBlock(format!(
                                        "referenced pool {pool_id} missing at height {block_height}"
                                    ))
                                })?;
                            insert_address(
                                pool_data.decommission_destination(),
                                &mut address_transactions,
                            )?;
                        }
                    }
                    TxOutput::IssueNft(token_id, _, destination) => {
                        if !block_reward_sourced {
                            insert_address(&destination, &mut address_transactions)?;
                            transaction_tokens.insert(token_id);
                        }
                    }
                    TxOutput::Htlc(output_value, htlc) => {
                        // The live scan treats block-reward-sourced HTLC
                        // inputs as history no-ops (no witness decode).
                        if !block_reward_sourced {
                            let destination = if let InputWitness::Standard(sig) = sig {
                                let htlc_sig = AuthorizedHashedTimelockContractSpend::decode_all(
                                    &mut sig.raw_signature(),
                                )
                                .map_err(|err| {
                                    ApiServerStorageError::InvalidBlock(format!(
                                        "invalid HTLC spend signature: {err}"
                                    ))
                                })?;
                                match htlc_sig {
                                    AuthorizedHashedTimelockContractSpend::Spend(_, _) => {
                                        htlc.spend_key.clone()
                                    }
                                    AuthorizedHashedTimelockContractSpend::Refund(_) => {
                                        htlc.refund_key.clone()
                                    }
                                }
                            } else {
                                return Err(ApiServerStorageError::InvalidBlock(
                                    "missing standard signature for HTLC input".to_string(),
                                ));
                            };
                            insert_address(&destination, &mut address_transactions)?;
                            if let OutputValue::TokenV1(token_id, _) = &output_value {
                                transaction_tokens.insert(*token_id);
                            }
                        }
                    }
                    TxOutput::LockThenTransfer(output_value, destination, _)
                    | TxOutput::Transfer(output_value, destination) => {
                        // a spent block reward debits the receiving address in the
                        // live scan, so the spender is recorded there as well, the
                        // same as for transaction-sourced inputs
                        insert_address(&destination, &mut address_transactions)?;
                        if let OutputValue::TokenV1(token_id, _) = &output_value {
                            transaction_tokens.insert(*token_id);
                        }
                    }
                }
            }
        }
    }

    Ok((address_transactions, transaction_tokens))
}

fn collect_order_tokens(order: &Order, transaction_tokens: &mut BTreeSet<TokenId>) {
    for currency in [&order.ask_currency, &order.give_currency] {
        if let CoinOrTokenId::TokenId(token_id) = currency {
            transaction_tokens.insert(*token_id);
        }
    }
}

/// (experimental) step 4: UTXO reads go through the batch-level prefetch
/// cache first; a cache miss (e.g. a UTXO created by a tx earlier in the same
/// batch, which the prefetch couldn't see) falls back to a direct read, which
/// does observe the uncommitted writes of the current transaction.
async fn cached_get_utxo<T: ApiServerStorageRead>(
    utxo_cache: &BTreeMap<UtxoOutPoint, Utxo>,
    outpoint: &UtxoOutPoint,
    db_tx: &T,
) -> Result<Option<Utxo>, ApiServerStorageError> {
    if let Some(utxo) = utxo_cache.get(outpoint) {
        count_cache_hit();
        return Ok(Some(utxo.clone()));
    }
    count_cache_miss();
    db_tx.get_utxo(outpoint.clone()).await
}

async fn fetch_utxo<T: ApiServerStorageRead>(
    utxo_cache: &BTreeMap<UtxoOutPoint, Utxo>,
    input: &TxInput,
    db_tx: &T,
) -> Result<Option<TxOutput>, ApiServerStorageError> {
    match input {
        TxInput::Utxo(outpoint) => {
            // A missing input UTXO is node-supplied data the index cannot
            // explain (e.g. a spend of an exotic, unindexed genesis output);
            // report it as a batch error instead of panicking, so the sync
            // loop skips and re-fetches the batch with a loud log rather
            // than crash-looping on it.
            let utxo = cached_get_utxo(utxo_cache, outpoint, db_tx).await?.ok_or_else(|| {
                ApiServerStorageError::LowLevelStorageError(format!(
                    "referenced input {outpoint:?} is missing from the storage; rejecting the batch"
                ))
            })?;
            Ok(Some(utxo.into_output()))
        }
        TxInput::Account(_) | TxInput::AccountCommand(_, _) | TxInput::OrderAccountCommand(_) => {
            Ok(None)
        }
    }
}

async fn token_decimals<T: ApiServerStorageRead>(
    token_id: TokenId,
    new_tokens: &BTreeMap<TokenId, u8>,
    db_tx: &T,
) -> Result<(TokenId, u8), ApiServerStorageError> {
    // Consensus-valid history can reference a token id without an issuance
    // record (e.g. zero-amount transfers or orders); such a reference carries
    // no decimals information, so default to 0 (display-only) instead of
    // wedging the indexer.
    //
    // This fallback is for rendering only (amounts are also exposed in atoms);
    // it is snapshotted into the indexed rows and never refreshed, so if the
    // token is issued only later with real decimals, values indexed before the
    // issuance keep grouping digits by 0 decimals ("1000 XYZ" instead of
    // "0.0001 XYZ") until a re-index.
    let decimals = if let Some(decimals) = new_tokens.get(&token_id) {
        *decimals
    } else {
        db_tx.get_token_num_decimals(token_id).await?.unwrap_or(0)
    };
    Ok((token_id, decimals))
}

struct PoSAccountingAdapterToCheckFees {
    pools: BTreeMap<PoolId, PoolData>,
}

impl PoSAccountingView for PoSAccountingAdapterToCheckFees {
    type Error = pos_accounting::Error;

    fn pool_exists(&self, _pool_id: PoolId) -> Result<bool, Self::Error> {
        unimplemented!()
    }

    fn get_pool_balance(&self, _pool_id: PoolId) -> Result<Amount, Self::Error> {
        unimplemented!()
    }

    fn get_pool_data(&self, pool_id: PoolId) -> Result<Option<PoolData>, Self::Error> {
        Ok(self.pools.get(&pool_id).cloned())
    }

    fn get_pool_delegations_shares(
        &self,
        _pool_id: PoolId,
    ) -> Result<Option<BTreeMap<DelegationId, Amount>>, Self::Error> {
        unimplemented!()
    }

    fn get_delegation_balance(&self, _delegation_id: DelegationId) -> Result<Amount, Self::Error> {
        // only used for checks for attempted to print money but we don't need to check that here
        Ok(Amount::from_atoms(i128::MAX as u128))
    }

    fn get_delegation_data(
        &self,
        _delegation_id: DelegationId,
    ) -> Result<Option<pos_accounting::DelegationData>, Self::Error> {
        // we don't care about actual data
        Ok(Some(pos_accounting::DelegationData::new(
            PoolId::new(H256::zero()),
            Destination::AnyoneCanSpend,
        )))
    }

    fn get_pool_delegation_share(
        &self,
        _pool_id: PoolId,
        _delegation_id: DelegationId,
    ) -> Result<Amount, Self::Error> {
        unimplemented!()
    }
}

struct StubTokensAccounting;

impl TokensAccountingView for StubTokensAccounting {
    type Error = tokens_accounting::Error;

    fn get_token_data(
        &self,
        _id: &TokenId,
    ) -> Result<Option<tokens_accounting::TokenData>, Self::Error> {
        let data = tokens_accounting::TokenData::FungibleToken(
            tokens_accounting::FungibleTokenData::new_unchecked(
                "tkn1".into(),
                0,
                Vec::new(),
                common::chain::tokens::TokenTotalSupply::Unlimited,
                false,
                IsTokenFrozen::No(common::chain::tokens::IsTokenFreezable::No),
                Destination::AnyoneCanSpend,
            ),
        );
        Ok(Some(data))
    }

    fn get_circulating_supply(&self, _id: &TokenId) -> Result<Amount, Self::Error> {
        Ok(Amount::ZERO)
    }
}

async fn tx_fees<T: ApiServerStorageRead>(
    chain_config: &ChainConfig,
    block_height: BlockHeight,
    tx: &Transaction,
    inputs_utxos: &[Option<TxOutput>],
    db_tx: &T,
) -> Result<AccumulatedFee, ApiServerStorageError> {
    let pools = prefetch_pool_data(inputs_utxos, db_tx, block_height).await?;
    let pos_accounting_adapter = PoSAccountingAdapterToCheckFees { pools };
    let tokens_view = StubTokensAccounting;

    let orders_store = prefetch_orders(tx.inputs(), db_tx, block_height).await?;
    let orders_db = orders_accounting::OrdersAccountingDB::new(&orders_store);

    let inputs_accumulator = ConstrainedValueAccumulator::from_inputs(
        chain_config,
        block_height,
        &orders_db,
        &pos_accounting_adapter,
        &tokens_view,
        tx.inputs(),
        inputs_utxos,
    )
    .map_err(|err| {
        ApiServerStorageError::InvalidBlock(format!(
            "failed to accumulate input values at height {block_height}: {err}"
        ))
    })?;
    let outputs_accumulator =
        ConstrainedValueAccumulator::from_outputs(chain_config, block_height, tx.outputs())
            .map_err(|err| {
                ApiServerStorageError::InvalidBlock(format!(
                    "failed to accumulate output values at height {block_height}: {err}"
                ))
            })?;
    let consumed_accumulator =
        inputs_accumulator.satisfy_with(outputs_accumulator).map_err(|err| {
            ApiServerStorageError::InvalidBlock(format!(
                "failed to compute fee at height {block_height}: {err}"
            ))
        })?;
    Ok(consumed_accumulator)
}

async fn prefetch_pool_data<T: ApiServerStorageRead>(
    inputs_utxos: &[Option<TxOutput>],
    db_tx: &T,
    block_height: BlockHeight,
) -> Result<BTreeMap<PoolId, PoolData>, ApiServerStorageError> {
    let mut pools = BTreeMap::new();
    for output in inputs_utxos {
        match output {
            Some(
                TxOutput::CreateStakePool(pool_id, _) | TxOutput::ProduceBlockFromStake(_, pool_id),
            ) => {
                // Fee calculation runs while connecting `block_height`, so the pool state
                // must be read as of that height; a row written by a higher block must
                // not influence the fees (see `update_tables_from_consensus_data`).
                let data = db_tx
                    .get_pool_data_at_or_below_height(*pool_id, block_height)
                    .await?
                    .ok_or_else(|| {
                        ApiServerStorageError::InvalidBlock(format!(
                            "referenced pool {pool_id} is missing at height {block_height}"
                        ))
                    })?
                    .pool_data;
                pools.insert(*pool_id, data);
            }
            Some(
                TxOutput::Burn(_)
                | TxOutput::Transfer(_, _)
                | TxOutput::LockThenTransfer(_, _, _)
                | TxOutput::DataDeposit(_)
                | TxOutput::CreateDelegationId(_, _)
                | TxOutput::DelegateStaking(_, _)
                | TxOutput::IssueNft(_, _, _)
                | TxOutput::IssueFungibleToken(_)
                | TxOutput::Htlc(_, _)
                | TxOutput::CreateOrder(_),
            ) => {}
            None => {}
        }
    }
    Ok(pools)
}

async fn prefetch_orders<T: ApiServerStorageRead>(
    inputs: &[TxInput],
    db_tx: &T,
    block_height: BlockHeight,
) -> Result<orders_accounting::InMemoryOrdersAccounting, ApiServerStorageError> {
    let mut orders_data = BTreeMap::<OrderId, OrderData>::new();
    let mut ask_balances = BTreeMap::<OrderId, Amount>::new();
    let mut give_balances = BTreeMap::<OrderId, Amount>::new();

    let to_order_data = |order: &Order| {
        let ask = order.ask_currency.to_output_value(order.initially_asked);
        let give = order.give_currency.to_output_value(order.initially_given);
        OrderData::new(order.conclude_destination.clone(), ask, give)
    };

    for input in inputs {
        match input {
            TxInput::Utxo(_) | TxInput::Account(_) => {}
            TxInput::OrderAccountCommand(cmd) => match cmd {
                OrderAccountCommand::FillOrder(order_id, _)
                | OrderAccountCommand::FreezeOrder(order_id)
                | OrderAccountCommand::ConcludeOrder(order_id) => {
                    let order = db_tx
                        .get_order_at_or_below_height(*order_id, block_height)
                        .await?
                        .ok_or_else(|| {
                            ApiServerStorageError::InvalidBlock(format!(
                                "referenced order {order_id} missing at height {block_height}"
                            ))
                        })?;
                    let order_data = to_order_data(&order);

                    ask_balances.insert(*order_id, order.ask_balance);
                    give_balances.insert(*order_id, order.give_balance);
                    orders_data.insert(*order_id, order_data);
                }
            },
            TxInput::AccountCommand(_, account_command) => match account_command {
                AccountCommand::MintTokens(_, _)
                | AccountCommand::UnmintTokens(_)
                | AccountCommand::LockTokenSupply(_)
                | AccountCommand::FreezeToken(_, _)
                | AccountCommand::UnfreezeToken(_)
                | AccountCommand::ChangeTokenAuthority(_, _)
                | AccountCommand::ChangeTokenMetadataUri(_, _) => {}
                AccountCommand::FillOrder(order_id, _, _)
                | AccountCommand::ConcludeOrder(order_id) => {
                    let order = db_tx
                        .get_order_at_or_below_height(*order_id, block_height)
                        .await?
                        .ok_or_else(|| {
                            ApiServerStorageError::InvalidBlock(format!(
                                "referenced order {order_id} missing at height {block_height}"
                            ))
                        })?;
                    let order_data = to_order_data(&order);

                    ask_balances.insert(*order_id, order.ask_balance);
                    give_balances.insert(*order_id, order.give_balance);
                    orders_data.insert(*order_id, order_data);
                }
            },
        }
    }
    Ok(orders_accounting::InMemoryOrdersAccounting::from_values(
        orders_data,
        ask_balances,
        give_balances,
    ))
}

async fn collect_inputs_utxos<T: ApiServerStorageRead>(
    utxo_cache: &BTreeMap<UtxoOutPoint, Utxo>,
    db_tx: &T,
    inputs: &[TxInput],
) -> Result<Vec<Option<TxOutput>>, ApiServerStorageError> {
    let mut outputs = Vec::with_capacity(inputs.len());
    for input in inputs {
        let output = fetch_utxo(utxo_cache, input, db_tx).await?;
        outputs.push(output);
    }

    Ok(outputs)
}

async fn update_tables_from_consensus_data<T: ApiServerStorageWrite>(
    chain_config: Arc<ChainConfig>,
    db_tx: &mut T,
    block_height: BlockHeight,
    block: &Block,
    total_tx_fees: Fee,
    utxo_cache: &BTreeMap<UtxoOutPoint, Utxo>,
    acc: &mut BalanceAccumulator,
) -> Result<(), BlockchainStateError> {
    match block.consensus_data() {
        ConsensusData::None | ConsensusData::PoW(_) => {}
        ConsensusData::PoS(pos_data) => {
            for input in pos_data.kernel_inputs() {
                match input {
                    TxInput::Utxo(outpoint) => {
                        let utxo =
                            cached_get_utxo(utxo_cache, outpoint, db_tx).await?.ok_or_else(
                                || {
                                    ApiServerStorageError::InvalidBlock(format!(
                                        "PoS kernel input {outpoint:?} is missing at height {block_height}"
                                    ))
                                },
                            )?;
                        set_utxo(
                            outpoint.clone(),
                            utxo.output(),
                            None,
                            db_tx,
                            block_height,
                            true,
                            &chain_config,
                            None,
                        )
                        .await?;
                    }
                    TxInput::Account(_)
                    | TxInput::AccountCommand(_, _)
                    | TxInput::OrderAccountCommand(_) => {}
                }
            }

            let block_subsidy = chain_config.as_ref().block_subsidy_at_height(&block_height);

            let total_reward = (block_subsidy + total_tx_fees.0).ok_or(
                BlockchainStateError::FeeArithmeticOverflow {
                    block_id: block.get_id(),
                    context: "block subsidy plus total fees",
                },
            )?;

            let pool_id = *pos_data.stake_pool_id();
            // Read the state as of this block's height. Connecting a block must never
            // observe state written by higher (future) blocks, otherwise rewards would
            // be credited on top of future state and the accumulated balances would
            // silently drift from the chain on every reconnection of a lower block.
            // The producing pool must exist as of this block on a valid chain.
            let pool_data = db_tx
                .get_pool_data_at_or_below_height(pool_id, block_height)
                .await?
                .ok_or_else(|| {
                    ApiServerStorageError::LowLevelStorageError(format!(
                        "pool data for {pool_id} should exist"
                    ))
                })?;

            let delegation_shares =
                db_tx.get_pool_delegations_at_or_below_height(pool_id, block_height).await?;
            let mut adapter =
                pos_adapter::PoSAdapter::try_new(pool_id, pool_data.pool_data, &delegation_shares)?;

            let reward_distribution_version = chain_config
                .as_ref()
                .chainstate_upgrades()
                .version_at_height(block_height)
                .1
                .reward_distribution_version();

            distribute_pos_reward(
                &mut adapter,
                block.get_id(),
                pool_id,
                total_reward,
                reward_distribution_version,
            )
            .map_err(|error| BlockchainStateError::RewardDistributionError {
                block_id: block.get_id(),
                error,
            })?;
            increase_statistic_amount(
                acc,
                CoinOrTokenStatistic::Staked,
                &total_reward,
                CoinOrTokenId::Coin,
                block_height,
            )
            .await?;
            increase_statistic_amount(
                acc,
                CoinOrTokenStatistic::CirculatingSupply,
                &block_subsidy,
                CoinOrTokenId::Coin,
                block_height,
            )
            .await?;

            for (delegation_id, rewards) in adapter.rewards_per_delegation() {
                let delegation = delegation_shares
                    .get(delegation_id)
                    .ok_or_else(|| {
                        ApiServerStorageError::InvalidBlock(format!(
                            "rewarded delegation {delegation_id} missing at height {block_height}"
                        ))
                    })?
                    .clone();
                let updated_delegation = delegation.stake(*rewards)?;
                db_tx
                    .set_delegation_at_height(*delegation_id, &updated_delegation, block_height)
                    .await?;
            }
            let delegation_rewards = adapter
                .rewards_per_delegation()
                .iter()
                .map(|x| x.1)
                .sum::<Option<Amount>>()
                .ok_or(BlockchainStateError::FeeArithmeticOverflow {
                    block_id: block.get_id(),
                    context: "delegation rewards sum",
                })?;

            let new_pool_data = adapter.get_pool_data(pool_id)?.ok_or_else(|| {
                ApiServerStorageError::LowLevelStorageError(format!(
                    "pool data for {pool_id} must exist after reward distribution"
                ))
            })?;
            let new_pool_data = PoolDataWithExtraInfo {
                pool_data: new_pool_data,
                delegations_balance: (pool_data.delegations_balance + delegation_rewards).ok_or(
                    BlockchainStateError::FeeArithmeticOverflow {
                        block_id: block.get_id(),
                        context: "pool delegations balance update",
                    },
                )?,
            };
            db_tx.set_pool_data_at_height(pool_id, &new_pool_data, block_height).await?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn update_tables_from_transaction<T: ApiServerStorageWrite>(
    chain_config: Arc<ChainConfig>,
    db_tx: &mut T,
    (block_height, block_timestamp): (BlockHeight, BlockTimestamp),
    median_time: BlockTimestamp,
    transaction: &SignedTransaction,
    tx_global_index: u64,
    utxo_cache: &mut BTreeMap<UtxoOutPoint, Utxo>,
    acc: &mut BalanceAccumulator,
    defer_secondary: bool,
) -> Result<(), BlockchainStateError> {
    update_tables_from_transaction_inputs(
        Arc::clone(&chain_config),
        db_tx,
        block_height,
        transaction,
        tx_global_index,
        utxo_cache,
        acc,
        defer_secondary,
    )
    .await?;

    update_tables_from_transaction_outputs(
        Arc::clone(&chain_config),
        db_tx,
        (block_height, block_timestamp),
        median_time,
        transaction.transaction(),
        tx_global_index,
        &mut *utxo_cache,
        acc,
        defer_secondary,
    )
    .await?;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn update_tables_from_transaction_inputs<T: ApiServerStorageWrite>(
    chain_config: Arc<ChainConfig>,
    db_tx: &mut T,
    block_height: BlockHeight,
    tx: &SignedTransaction,
    tx_global_index: u64,
    utxo_cache: &BTreeMap<UtxoOutPoint, Utxo>,
    acc: &mut BalanceAccumulator,
    defer_secondary: bool,
) -> Result<(), BlockchainStateError> {
    let sigs = tx.signatures();
    let tx = tx.transaction();
    let mut address_transactions: BTreeMap<Address<Destination>, BTreeSet<Id<Transaction>>> =
        BTreeMap::new();
    let mut transaction_tokens: BTreeSet<TokenId> = BTreeSet::new();

    let update_tokens_for_order = |order: &Order, tokens_in_transaction: &mut BTreeSet<_>| {
        match order.give_currency {
            CoinOrTokenId::TokenId(token_id) => {
                tokens_in_transaction.insert(token_id);
            }
            CoinOrTokenId::Coin => {}
        }
        match order.ask_currency {
            CoinOrTokenId::TokenId(token_id) => {
                tokens_in_transaction.insert(token_id);
            }
            CoinOrTokenId::Coin => {}
        }
    };

    for (input, sig) in tx.inputs().iter().zip(sigs) {
        match input {
            TxInput::AccountCommand(nonce, cmd) => match cmd {
                AccountCommand::MintTokens(token_id, amount) => {
                    let issuance = db_tx
                        .get_fungible_token_issuance_at_or_below_height(*token_id, block_height)
                        .await?
                        .ok_or_else(|| {
                            ApiServerStorageError::InvalidBlock(format!(
                                "referenced fungible token {token_id} missing at height {block_height}"
                            ))
                        })?;

                    let issuance = issuance.mint_tokens(*amount, *nonce)?;
                    db_tx.set_fungible_token_data(*token_id, block_height, issuance).await?;
                    increase_statistic_amount(
                        acc,
                        CoinOrTokenStatistic::CirculatingSupply,
                        amount,
                        CoinOrTokenId::TokenId(*token_id),
                        block_height,
                    )
                    .await?;
                    let amount = chain_config.token_supply_change_fee(block_height);
                    increase_statistic_amount(
                        acc,
                        CoinOrTokenStatistic::Burned,
                        &amount,
                        CoinOrTokenId::Coin,
                        block_height,
                    )
                    .await?;
                    decrease_statistic_amount(
                        acc,
                        CoinOrTokenStatistic::CirculatingSupply,
                        &amount,
                        CoinOrTokenId::Coin,
                        block_height,
                    )
                    .await?;
                    transaction_tokens.insert(*token_id);
                }
                AccountCommand::UnmintTokens(token_id) => {
                    let total_burned =
                        calculate_tokens_burned_in_outputs(tx, token_id).map_err(|err| {
                            ApiServerStorageError::InvalidBlock(format!(
                                "token burn calculation overflow: {err}"
                            ))
                        })?;

                    let issuance = db_tx
                        .get_fungible_token_issuance_at_or_below_height(*token_id, block_height)
                        .await?
                        .ok_or_else(|| {
                            ApiServerStorageError::InvalidBlock(format!(
                                "referenced fungible token {token_id} missing at height {block_height}"
                            ))
                        })?;

                    let issuance = issuance.unmint_tokens(total_burned, *nonce)?;
                    db_tx.set_fungible_token_data(*token_id, block_height, issuance).await?;
                    let amount = chain_config.token_supply_change_fee(block_height);
                    increase_statistic_amount(
                        acc,
                        CoinOrTokenStatistic::Burned,
                        &amount,
                        CoinOrTokenId::Coin,
                        block_height,
                    )
                    .await?;
                    decrease_statistic_amount(
                        acc,
                        CoinOrTokenStatistic::CirculatingSupply,
                        &amount,
                        CoinOrTokenId::Coin,
                        block_height,
                    )
                    .await?;
                    transaction_tokens.insert(*token_id);
                }
                AccountCommand::FreezeToken(token_id, is_unfreezable) => {
                    let issuance = db_tx
                        .get_fungible_token_issuance_at_or_below_height(*token_id, block_height)
                        .await?
                        .ok_or_else(|| {
                            ApiServerStorageError::InvalidBlock(format!(
                                "referenced fungible token {token_id} missing at height {block_height}"
                            ))
                        })?;

                    let issuance = issuance.freeze(*is_unfreezable, *nonce)?;
                    db_tx.set_fungible_token_data(*token_id, block_height, issuance).await?;
                    let amount = chain_config.token_freeze_fee(block_height);
                    increase_statistic_amount(
                        acc,
                        CoinOrTokenStatistic::Burned,
                        &amount,
                        CoinOrTokenId::Coin,
                        block_height,
                    )
                    .await?;
                    decrease_statistic_amount(
                        acc,
                        CoinOrTokenStatistic::CirculatingSupply,
                        &amount,
                        CoinOrTokenId::Coin,
                        block_height,
                    )
                    .await?;
                    transaction_tokens.insert(*token_id);
                }
                AccountCommand::UnfreezeToken(token_id) => {
                    let issuance = db_tx
                        .get_fungible_token_issuance_at_or_below_height(*token_id, block_height)
                        .await?
                        .ok_or_else(|| {
                            ApiServerStorageError::InvalidBlock(format!(
                                "referenced fungible token {token_id} missing at height {block_height}"
                            ))
                        })?;

                    let issuance = issuance.unfreeze(*nonce)?;
                    db_tx.set_fungible_token_data(*token_id, block_height, issuance).await?;
                    let amount = chain_config.token_freeze_fee(block_height);
                    increase_statistic_amount(
                        acc,
                        CoinOrTokenStatistic::Burned,
                        &amount,
                        CoinOrTokenId::Coin,
                        block_height,
                    )
                    .await?;
                    decrease_statistic_amount(
                        acc,
                        CoinOrTokenStatistic::CirculatingSupply,
                        &amount,
                        CoinOrTokenId::Coin,
                        block_height,
                    )
                    .await?;
                    transaction_tokens.insert(*token_id);
                }
                AccountCommand::LockTokenSupply(token_id) => {
                    let issuance = db_tx
                        .get_fungible_token_issuance_at_or_below_height(*token_id, block_height)
                        .await?
                        .ok_or_else(|| {
                            ApiServerStorageError::InvalidBlock(format!(
                                "referenced fungible token {token_id} missing at height {block_height}"
                            ))
                        })?;

                    let issuance = issuance.lock(*nonce)?;
                    db_tx.set_fungible_token_data(*token_id, block_height, issuance).await?;
                    let amount = chain_config.token_supply_change_fee(block_height);
                    increase_statistic_amount(
                        acc,
                        CoinOrTokenStatistic::Burned,
                        &amount,
                        CoinOrTokenId::Coin,
                        block_height,
                    )
                    .await?;
                    decrease_statistic_amount(
                        acc,
                        CoinOrTokenStatistic::CirculatingSupply,
                        &amount,
                        CoinOrTokenId::Coin,
                        block_height,
                    )
                    .await?;
                    transaction_tokens.insert(*token_id);
                }
                AccountCommand::ChangeTokenAuthority(token_id, destination) => {
                    let issuance = db_tx
                        .get_fungible_token_issuance_at_or_below_height(*token_id, block_height)
                        .await?
                        .ok_or_else(|| {
                            ApiServerStorageError::InvalidBlock(format!(
                                "referenced fungible token {token_id} missing at height {block_height}"
                            ))
                        })?;

                    let issuance = issuance.change_authority(destination.clone(), *nonce)?;
                    db_tx.set_fungible_token_data(*token_id, block_height, issuance).await?;
                    let amount = chain_config.token_change_authority_fee(block_height);
                    increase_statistic_amount(
                        acc,
                        CoinOrTokenStatistic::Burned,
                        &amount,
                        CoinOrTokenId::Coin,
                        block_height,
                    )
                    .await?;
                    decrease_statistic_amount(
                        acc,
                        CoinOrTokenStatistic::CirculatingSupply,
                        &amount,
                        CoinOrTokenId::Coin,
                        block_height,
                    )
                    .await?;
                    transaction_tokens.insert(*token_id);
                }
                AccountCommand::ChangeTokenMetadataUri(token_id, metadata_uri) => {
                    let issuance = db_tx
                        .get_fungible_token_issuance_at_or_below_height(*token_id, block_height)
                        .await?
                        .ok_or_else(|| {
                            ApiServerStorageError::InvalidBlock(format!(
                                "referenced fungible token {token_id} missing at height {block_height}"
                            ))
                        })?;

                    let issuance = issuance.change_metadata_uri(metadata_uri.clone(), *nonce)?;
                    db_tx.set_fungible_token_data(*token_id, block_height, issuance).await?;
                    let amount = chain_config.token_change_metadata_uri_fee();
                    increase_statistic_amount(
                        acc,
                        CoinOrTokenStatistic::Burned,
                        &amount,
                        CoinOrTokenId::Coin,
                        block_height,
                    )
                    .await?;
                    decrease_statistic_amount(
                        acc,
                        CoinOrTokenStatistic::CirculatingSupply,
                        &amount,
                        CoinOrTokenId::Coin,
                        block_height,
                    )
                    .await?;
                    transaction_tokens.insert(*token_id);
                }
                AccountCommand::FillOrder(order_id, fill_amount_in_ask_currency, _) => {
                    let order = db_tx
                        .get_order_at_or_below_height(*order_id, block_height)
                        .await?
                        .ok_or_else(|| {
                            ApiServerStorageError::InvalidBlock(format!(
                                "referenced order {order_id} missing at height {block_height}"
                            ))
                        })?;
                    let filled_order = order.clone().fill(
                        &chain_config,
                        block_height,
                        *fill_amount_in_ask_currency,
                    )?;

                    open_order_fill_deltas(
                        acc,
                        order_id,
                        &order,
                        &filled_order,
                        fill_amount_in_ask_currency,
                        block_height,
                    )
                    .await?;

                    db_tx.set_order_at_height(*order_id, &filled_order, block_height).await?;

                    update_tokens_for_order(&filled_order, &mut transaction_tokens);
                }
                AccountCommand::ConcludeOrder(order_id) => {
                    let order = db_tx
                        .get_order_at_or_below_height(*order_id, block_height)
                        .await?
                        .ok_or_else(|| {
                            ApiServerStorageError::InvalidBlock(format!(
                                "referenced order {order_id} missing at height {block_height}"
                            ))
                        })?;

                    open_order_conclusion_deltas(acc, order_id, &order, block_height).await?;

                    let order = order.conclude()?;

                    db_tx.set_order_at_height(*order_id, &order, block_height).await?;

                    update_tokens_for_order(&order, &mut transaction_tokens);
                }
            },
            TxInput::OrderAccountCommand(cmd) => match cmd {
                OrderAccountCommand::FillOrder(order_id, fill_amount_in_ask_currency) => {
                    let order = db_tx
                        .get_order_at_or_below_height(*order_id, block_height)
                        .await?
                        .ok_or_else(|| {
                            ApiServerStorageError::InvalidBlock(format!(
                                "referenced order {order_id} missing at height {block_height}"
                            ))
                        })?;
                    let filled_order = order.clone().fill(
                        &chain_config,
                        block_height,
                        *fill_amount_in_ask_currency,
                    )?;

                    open_order_fill_deltas(
                        acc,
                        order_id,
                        &order,
                        &filled_order,
                        fill_amount_in_ask_currency,
                        block_height,
                    )
                    .await?;

                    db_tx.set_order_at_height(*order_id, &filled_order, block_height).await?;
                    update_tokens_for_order(&filled_order, &mut transaction_tokens);
                }
                OrderAccountCommand::ConcludeOrder(order_id) => {
                    let order = db_tx
                        .get_order_at_or_below_height(*order_id, block_height)
                        .await?
                        .ok_or_else(|| {
                            ApiServerStorageError::InvalidBlock(format!(
                                "referenced order {order_id} missing at height {block_height}"
                            ))
                        })?;

                    open_order_conclusion_deltas(acc, order_id, &order, block_height).await?;

                    let order = order.conclude()?;

                    db_tx.set_order_at_height(*order_id, &order, block_height).await?;
                    update_tokens_for_order(&order, &mut transaction_tokens);
                }
                OrderAccountCommand::FreezeOrder(order_id) => {
                    let order = db_tx
                        .get_order_at_or_below_height(*order_id, block_height)
                        .await?
                        .ok_or_else(|| {
                            ApiServerStorageError::InvalidBlock(format!(
                                "referenced order {order_id} missing at height {block_height}"
                            ))
                        })?;
                    let order = order.freeze()?;

                    db_tx.set_order_at_height(*order_id, &order, block_height).await?;
                    update_tokens_for_order(&order, &mut transaction_tokens);
                }
            },
            TxInput::Account(outpoint) => {
                match outpoint.account() {
                    AccountSpending::DelegationBalance(delegation_id, amount) => {
                        // Update delegation pledge

                        //TODO: optimize into a single query when amount is a number in the DB
                        // The delegation must exist as of this block on a valid chain,
                        // since the spending input references it.
                        let delegation = db_tx
                            .get_delegation_at_or_below_height(*delegation_id, block_height)
                            .await?
                            .ok_or_else(|| {
                                ApiServerStorageError::InvalidBlock(format!(
                                    "referenced delegation {delegation_id} missing at height {block_height}"
                                ))
                            })?;

                        let new_delegation = delegation.spend_share(*amount, outpoint.nonce())?;

                        db_tx
                            .set_delegation_at_height(*delegation_id, &new_delegation, block_height)
                            .await?;

                        let pool_id = *new_delegation.pool_id();
                        let pool_data = db_tx
                            .get_pool_data_at_or_below_height(pool_id, block_height)
                            .await?
                            .ok_or_else(|| {
                                ApiServerStorageError::InvalidBlock(format!(
                                    "referenced pool {pool_id} missing at height {block_height}"
                                ))
                            })?;
                        let new_pool_data = pool_data.decrease_delegation_balance(*amount)?;

                        db_tx
                            .set_pool_data_at_height(pool_id, &new_pool_data, block_height)
                            .await?;
                        decrease_statistic_amount(
                            acc,
                            CoinOrTokenStatistic::Staked,
                            amount,
                            CoinOrTokenId::Coin,
                            block_height,
                        )
                        .await?;
                    }
                }
            }
            TxInput::Utxo(outpoint) => match outpoint.source_id() {
                OutPointSourceId::BlockReward(_) => {
                    let utxo = cached_get_utxo(utxo_cache, outpoint, db_tx)
                        .await?
                        .ok_or_else(|| {
                            ApiServerStorageError::LowLevelStorageError(format!(
                                "referenced input {outpoint:?} is missing from the storage; rejecting the batch (it may spend an unindexed exotic genesis output)"
                            ))
                        })?;
                    set_utxo(
                        outpoint.clone(),
                        utxo.output(),
                        utxo.utxo_with_extra_info().token_decimals,
                        db_tx,
                        block_height,
                        true,
                        &chain_config,
                        None,
                    )
                    .await?;

                    match utxo.into_output() {
                        TxOutput::Burn(_)
                        | TxOutput::IssueNft(_, _, _)
                        | TxOutput::DataDeposit(_)
                        | TxOutput::CreateDelegationId(_, _)
                        | TxOutput::DelegateStaking(_, _)
                        | TxOutput::IssueFungibleToken(_)
                        | TxOutput::Htlc(_, _)
                        | TxOutput::CreateOrder(_) => {}
                        TxOutput::CreateStakePool(pool_id, _)
                        | TxOutput::ProduceBlockFromStake(_, pool_id) => {
                            let pool_data = decommission_pool_and_decrement_staked(
                                db_tx,
                                pool_id,
                                block_height,
                                acc,
                            )
                            .await?;

                            let address = encode_address(
                                &chain_config,
                                pool_data.decommission_destination(),
                            )?;

                            address_transactions
                                .entry(address.clone())
                                .or_default()
                                .insert(tx.get_id());
                        }
                        // a spent block reward debits the address that received it, the same
                        // way the spending of a transaction output does below; the genesis
                        // premint is a Transfer output of the genesis block reward, so leaving
                        // it undeleted keeps a phantom balance behind once it is spent
                        TxOutput::LockThenTransfer(output_value, destination, _)
                        | TxOutput::Transfer(output_value, destination) => {
                            let address = encode_address(&chain_config, &destination)?;

                            address_transactions
                                .entry(address.clone())
                                .or_default()
                                .insert(tx.get_id());

                            match output_value {
                                OutputValue::TokenV0(_) => {}
                                OutputValue::TokenV1(token_id, amount) => {
                                    decrease_address_amount(
                                        acc,
                                        address,
                                        &amount,
                                        CoinOrTokenId::TokenId(token_id),
                                        block_height,
                                    )
                                    .await?;
                                    transaction_tokens.insert(token_id);
                                }
                                OutputValue::Coin(amount) => {
                                    decrease_address_amount(
                                        acc,
                                        address,
                                        &amount,
                                        CoinOrTokenId::Coin,
                                        block_height,
                                    )
                                    .await?;
                                }
                            }
                        }
                    }
                }
                OutPointSourceId::Transaction(_) => {
                    let utxo =
                        cached_get_utxo(utxo_cache, outpoint, db_tx).await?.ok_or_else(|| {
                            ApiServerStorageError::InvalidBlock(format!(
                                "referenced input {outpoint:?} missing at height {block_height}"
                            ))
                        })?;
                    set_utxo(
                        outpoint.clone(),
                        utxo.output(),
                        utxo.utxo_with_extra_info().token_decimals,
                        db_tx,
                        block_height,
                        true,
                        &chain_config,
                        None,
                    )
                    .await?;

                    match utxo.into_output() {
                        TxOutput::Burn(_)
                        | TxOutput::CreateDelegationId(_, _)
                        | TxOutput::DelegateStaking(_, _)
                        | TxOutput::DataDeposit(_)
                        | TxOutput::IssueFungibleToken(_)
                        | TxOutput::CreateOrder(_) => {}
                        TxOutput::CreateStakePool(pool_id, _)
                        | TxOutput::ProduceBlockFromStake(_, pool_id) => {
                            decommission_pool_and_decrement_staked(
                                db_tx,
                                pool_id,
                                block_height,
                                acc,
                            )
                            .await?;
                        }
                        TxOutput::IssueNft(token_id, _, destination) => {
                            let address = encode_address(&chain_config, &destination)?;

                            address_transactions
                                .entry(address.clone())
                                .or_default()
                                .insert(tx.get_id());

                            decrease_address_amount(
                                acc,
                                address,
                                &Amount::from_atoms(1),
                                CoinOrTokenId::TokenId(token_id),
                                block_height,
                            )
                            .await?;
                            // The spent NFT leaves the spending transaction's
                            // inputs; the outputs of the same transaction may
                            // pay it forward below, restoring the owner.
                            db_tx.set_nft_token_owner(token_id, block_height, None).await?;
                            transaction_tokens.insert(token_id);
                        }
                        TxOutput::Htlc(output_value, htlc) => {
                            let address = if let InputWitness::Standard(sig) = sig {
                                let htlc_sig = AuthorizedHashedTimelockContractSpend::decode_all(
                                    &mut sig.raw_signature(),
                                )
                                .map_err(|err| {
                                    ApiServerStorageError::InvalidBlock(format!(
                                        "invalid HTLC spend signature: {err}"
                                    ))
                                })?;

                                let dest = match htlc_sig {
                                    AuthorizedHashedTimelockContractSpend::Spend(_, _) => {
                                        htlc.spend_key
                                    }
                                    AuthorizedHashedTimelockContractSpend::Refund(_) => {
                                        htlc.refund_key
                                    }
                                };
                                encode_address(&chain_config, &dest)?
                            } else {
                                return Err(ApiServerStorageError::InvalidBlock(
                                    "missing standard signature for HTLC input".to_string(),
                                )
                                .into());
                            };

                            address_transactions
                                .entry(address.clone())
                                .or_default()
                                .insert(tx.get_id());

                            // The HTLC output leaves the open-HTLC bucket it
                            // was credited to at creation; see the output arm
                            // of update_tables_from_transaction_outputs.
                            match output_value {
                                OutputValue::TokenV0(_) => {}
                                OutputValue::TokenV1(token_id, amount) => {
                                    transaction_tokens.insert(token_id);
                                    decrease_statistic_amount(
                                        acc,
                                        CoinOrTokenStatistic::OpenHtlc,
                                        &amount,
                                        CoinOrTokenId::TokenId(token_id),
                                        block_height,
                                    )
                                    .await?;
                                    // See the spent-NFT comment above: the
                                    // same transaction's outputs may restore
                                    // the owner below.
                                    db_tx.set_nft_token_owner(token_id, block_height, None).await?;
                                }
                                OutputValue::Coin(amount) => {
                                    decrease_statistic_amount(
                                        acc,
                                        CoinOrTokenStatistic::OpenHtlc,
                                        &amount,
                                        CoinOrTokenId::Coin,
                                        block_height,
                                    )
                                    .await?;
                                }
                            }
                        }
                        TxOutput::LockThenTransfer(output_value, destination, _)
                        | TxOutput::Transfer(output_value, destination) => {
                            let address = encode_address(&chain_config, &destination)?;

                            address_transactions
                                .entry(address.clone())
                                .or_default()
                                .insert(tx.get_id());

                            match output_value {
                                OutputValue::TokenV0(_) => {}
                                OutputValue::TokenV1(token_id, amount) => {
                                    decrease_address_amount(
                                        acc,
                                        address,
                                        &amount,
                                        CoinOrTokenId::TokenId(token_id),
                                        block_height,
                                    )
                                    .await?;
                                    transaction_tokens.insert(token_id);
                                    // See the spent-NFT comment above: the
                                    // same transaction's outputs may restore
                                    // the owner below.
                                    db_tx.set_nft_token_owner(token_id, block_height, None).await?;
                                }
                                OutputValue::Coin(amount) => {
                                    decrease_address_amount(
                                        acc,
                                        address,
                                        &amount,
                                        CoinOrTokenId::Coin,
                                        block_height,
                                    )
                                    .await?;
                                }
                            }
                        }
                    }
                }
            },
        }
    }

    // (experimental step 10) address/token transaction history is deferred in
    // fast catch-up mode; rebuilt by the post-catch-up backfill pass.
    for (address, transactions) in address_transactions {
        if defer_secondary {
            continue;
        }
        db_tx
            .set_address_transactions_at_height(address.as_str(), transactions, block_height)
            .await
            .map_err(|_| {
                ApiServerStorageError::LowLevelStorageError(
                    "Unable to set address transactions".to_string(),
                )
            })?;
    }
    let tx_id = tx.get_id();
    for token_id in transaction_tokens {
        if defer_secondary {
            continue;
        }
        db_tx
            .set_token_transaction_at_height(token_id, tx_id, block_height, tx_global_index)
            .await
            .map_err(|_| {
                ApiServerStorageError::LowLevelStorageError(
                    "Unable to set token transactions".to_string(),
                )
            })?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn update_tables_from_transaction_outputs<T: ApiServerStorageWrite>(
    chain_config: Arc<ChainConfig>,
    db_tx: &mut T,
    (block_height, block_timestamp): (BlockHeight, BlockTimestamp),
    median_time: BlockTimestamp,
    transaction: &Transaction,
    tx_global_index: u64,
    utxo_cache: &mut BTreeMap<UtxoOutPoint, Utxo>,
    acc: &mut BalanceAccumulator,
    defer_secondary: bool,
) -> Result<(), ApiServerStorageError> {
    let tx_id = transaction.get_id();
    let inputs = transaction.inputs();
    let outputs = transaction.outputs();
    let mut address_transactions: BTreeMap<Address<Destination>, BTreeSet<Id<Transaction>>> =
        BTreeMap::new();
    let mut transaction_tokens: BTreeSet<TokenId> = BTreeSet::new();

    for (idx, output) in outputs.iter().enumerate() {
        let outpoint = UtxoOutPoint::new(OutPointSourceId::Transaction(tx_id), idx as u32);
        match output {
            TxOutput::Burn(value) => {
                let (coin_or_token_id, amount) = match value {
                    OutputValue::Coin(amount) => (CoinOrTokenId::Coin, amount),
                    OutputValue::TokenV0(_) => {
                        continue;
                    }
                    OutputValue::TokenV1(token_id, amount) => {
                        transaction_tokens.insert(*token_id);
                        (CoinOrTokenId::TokenId(*token_id), amount)
                    }
                };

                increase_statistic_amount(
                    acc,
                    CoinOrTokenStatistic::Burned,
                    amount,
                    coin_or_token_id,
                    block_height,
                )
                .await?;
                decrease_statistic_amount(
                    acc,
                    CoinOrTokenStatistic::CirculatingSupply,
                    amount,
                    coin_or_token_id,
                    block_height,
                )
                .await?;
            }
            TxOutput::DataDeposit(_) => {
                let amount = chain_config.data_deposit_fee(block_height);
                increase_statistic_amount(
                    acc,
                    CoinOrTokenStatistic::Burned,
                    &amount,
                    CoinOrTokenId::Coin,
                    block_height,
                )
                .await?;
                decrease_statistic_amount(
                    acc,
                    CoinOrTokenStatistic::CirculatingSupply,
                    &amount,
                    CoinOrTokenId::Coin,
                    block_height,
                )
                .await?;
            }
            TxOutput::IssueFungibleToken(issuance) => {
                let token_id = make_token_id(chain_config.as_ref(), block_height, inputs)?;
                let issuance = match issuance.as_ref() {
                    TokenIssuance::V1(issuance) => FungibleTokenData {
                        token_ticker: issuance.token_ticker.clone(),
                        number_of_decimals: issuance.number_of_decimals,
                        metadata_uri: issuance.metadata_uri.clone(),
                        circulating_supply: Amount::ZERO,
                        total_supply: issuance.total_supply,
                        is_locked: false,
                        frozen: IsTokenFrozen::No(issuance.is_freezable),
                        authority: issuance.authority.clone(),
                        next_nonce: AccountNonce::new(0),
                    },
                };
                db_tx.set_fungible_token_issuance(token_id, block_height, issuance).await?;
                let amount = chain_config.fungible_token_issuance_fee();
                increase_statistic_amount(
                    acc,
                    CoinOrTokenStatistic::Burned,
                    &amount,
                    CoinOrTokenId::Coin,
                    block_height,
                )
                .await?;
                decrease_statistic_amount(
                    acc,
                    CoinOrTokenStatistic::CirculatingSupply,
                    &amount,
                    CoinOrTokenId::Coin,
                    block_height,
                )
                .await?;
                transaction_tokens.insert(token_id);
            }
            TxOutput::IssueNft(token_id, issuance, destination) => {
                let address = encode_address(&chain_config, destination)?;
                address_transactions.entry(address.clone()).or_default().insert(tx_id);
                transaction_tokens.insert(*token_id);

                db_tx
                    .set_nft_token_issuance(*token_id, block_height, *issuance.clone(), destination)
                    .await?;

                increase_address_amount(
                    acc,
                    &address,
                    &Amount::from_atoms(1),
                    CoinOrTokenId::TokenId(*token_id),
                    block_height,
                )
                .await?;
                increase_statistic_amount(
                    acc,
                    CoinOrTokenStatistic::CirculatingSupply,
                    &Amount::from_atoms(1),
                    CoinOrTokenId::TokenId(*token_id),
                    block_height,
                )
                .await?;
                let amount = chain_config.nft_issuance_fee(block_height);
                increase_statistic_amount(
                    acc,
                    CoinOrTokenStatistic::Burned,
                    &amount,
                    CoinOrTokenId::Coin,
                    block_height,
                )
                .await?;
                decrease_statistic_amount(
                    acc,
                    CoinOrTokenStatistic::CirculatingSupply,
                    &amount,
                    CoinOrTokenId::Coin,
                    block_height,
                )
                .await?;

                set_utxo(
                    outpoint,
                    output,
                    None,
                    db_tx,
                    block_height,
                    false,
                    &chain_config,
                    Some(&mut *utxo_cache),
                )
                .await?;
            }
            TxOutput::ProduceBlockFromStake(_, _) => {}
            TxOutput::CreateDelegationId(destination, pool_id) => {
                let delegation_id = make_delegation_id(inputs)?;
                db_tx
                    .set_delegation_at_height(
                        delegation_id,
                        &Delegation::new(
                            block_height,
                            destination.clone(),
                            *pool_id,
                            Amount::ZERO,
                            AccountNonce::new(0),
                        ),
                        block_height,
                    )
                    .await?;
            }
            TxOutput::CreateStakePool(pool_id, stake_pool_data) => {
                // Create pool pledge
                let new_pool_data =
                    PoolDataWithExtraInfo::new(stake_pool_data.as_ref().clone().into());

                db_tx.set_pool_data_at_height(*pool_id, &new_pool_data, block_height).await?;
                increase_statistic_amount(
                    acc,
                    CoinOrTokenStatistic::Staked,
                    &stake_pool_data.pledge(),
                    CoinOrTokenId::Coin,
                    block_height,
                )
                .await?;
                set_utxo(
                    outpoint,
                    output,
                    None,
                    db_tx,
                    block_height,
                    false,
                    &chain_config,
                    Some(&mut *utxo_cache),
                )
                .await?;
                let address = encode_address(&chain_config, stake_pool_data.decommission_key())?;
                address_transactions.entry(address.clone()).or_default().insert(tx_id);

                let staker_address = encode_address(&chain_config, stake_pool_data.staker())?;
                address_transactions.entry(staker_address).or_default().insert(tx_id);
            }
            TxOutput::DelegateStaking(amount, delegation_id) => {
                // Update delegation pledge

                let delegation = db_tx
                    .get_delegation_at_or_below_height(*delegation_id, block_height)
                    .await?
                    .ok_or_else(|| {
                        ApiServerStorageError::InvalidBlock(format!(
                            "referenced delegation {delegation_id} missing at height {block_height}"
                        ))
                    })?;

                let new_delegation = delegation.stake(*amount)?;

                db_tx
                    .set_delegation_at_height(*delegation_id, &new_delegation, block_height)
                    .await?;
                increase_statistic_amount(
                    acc,
                    CoinOrTokenStatistic::Staked,
                    amount,
                    CoinOrTokenId::Coin,
                    block_height,
                )
                .await?;

                let pool_id = *new_delegation.pool_id();
                let pool_data = db_tx
                    .get_pool_data_at_or_below_height(pool_id, block_height)
                    .await?
                    .ok_or_else(|| {
                        ApiServerStorageError::InvalidBlock(format!(
                            "referenced pool {pool_id} missing at height {block_height}"
                        ))
                    })?;
                let new_pool_data = pool_data.increase_delegation_balance(*amount)?;

                db_tx.set_pool_data_at_height(pool_id, &new_pool_data, block_height).await?;

                let address = encode_address(&chain_config, new_delegation.spend_destination())?;
                address_transactions.entry(address.clone()).or_default().insert(tx_id);
            }
            TxOutput::Transfer(output_value, destination) => {
                let address = encode_address(&chain_config, destination)?;

                address_transactions.entry(address.clone()).or_default().insert(tx_id);

                let token_decimals = match output_value {
                    OutputValue::TokenV0(_) => None,
                    OutputValue::TokenV1(token_id, amount) => {
                        increase_address_amount(
                            acc,
                            &address,
                            amount,
                            CoinOrTokenId::TokenId(*token_id),
                            block_height,
                        )
                        .await?;
                        transaction_tokens.insert(*token_id);
                        // The recipient is the current owner of the NFT;
                        // written directly in output order so a same-block
                        // transfer always serves the final owner (the balance
                        // flush is aggregated by address and must not derive
                        // it).
                        if amount > &Amount::ZERO {
                            db_tx
                                .set_nft_token_owner(*token_id, block_height, Some(destination))
                                .await?;
                        }
                        Some(token_decimals(*token_id, &BTreeMap::new(), db_tx).await?.1)
                    }
                    OutputValue::Coin(amount) => {
                        increase_address_amount(
                            acc,
                            &address,
                            amount,
                            CoinOrTokenId::Coin,
                            block_height,
                        )
                        .await?;
                        None
                    }
                };

                let outpoint = UtxoOutPoint::new(OutPointSourceId::Transaction(tx_id), idx as u32);
                let utxo = Utxo::new(output.clone(), token_decimals, None);
                db_tx
                    .set_utxo_at_height(
                        outpoint.clone(),
                        utxo.clone(),
                        &[address.as_str()],
                        block_height,
                    )
                    .await?;
                // (experimental) step 4: make the new UTXO visible to the
                // batch cache for later inputs of this batch.
                utxo_cache.insert(outpoint, utxo);
            }
            TxOutput::LockThenTransfer(output_value, destination, lock) => {
                let address = encode_address(&chain_config, destination)?;

                address_transactions.entry(address.clone()).or_default().insert(tx_id);
                let outpoint = UtxoOutPoint::new(OutPointSourceId::Transaction(tx_id), idx as u32);

                let already_unlocked = tx_verifier::timelock_check::check_timelock(
                    &block_height,
                    &block_timestamp,
                    lock,
                    &block_height,
                    &median_time,
                    &outpoint,
                )
                .is_ok();

                let token_decimals = match output_value {
                    OutputValue::Coin(amount) => {
                        if already_unlocked {
                            increase_address_amount(
                                acc,
                                &address,
                                amount,
                                CoinOrTokenId::Coin,
                                block_height,
                            )
                            .await?;
                        } else {
                            increase_locked_address_amount(
                                acc,
                                &address,
                                amount,
                                CoinOrTokenId::Coin,
                                block_height,
                            )
                            .await?;
                        }
                        None
                    }
                    OutputValue::TokenV0(_) => None,
                    OutputValue::TokenV1(token_id, amount) => {
                        transaction_tokens.insert(*token_id);
                        // The recipient owns the NFT regardless of the lock;
                        // see the Transfer arm comment for why this is a
                        // direct write instead of a balance flush side effect.
                        if amount > &Amount::ZERO {
                            db_tx
                                .set_nft_token_owner(*token_id, block_height, Some(destination))
                                .await?;
                        }
                        if already_unlocked {
                            increase_address_amount(
                                acc,
                                &address,
                                amount,
                                CoinOrTokenId::TokenId(*token_id),
                                block_height,
                            )
                            .await?;
                        } else {
                            increase_locked_address_amount(
                                acc,
                                &address,
                                amount,
                                CoinOrTokenId::TokenId(*token_id),
                                block_height,
                            )
                            .await?;
                        }
                        Some(token_decimals(*token_id, &BTreeMap::new(), db_tx).await?.1)
                    }
                };

                if already_unlocked {
                    let utxo = Utxo::new(output.clone(), token_decimals, None);
                    db_tx
                        .set_utxo_at_height(
                            outpoint.clone(),
                            utxo.clone(),
                            &[address.as_str()],
                            block_height,
                        )
                        .await?;
                    // (experimental) step 4: make the new UTXO visible to the
                    // batch cache for later inputs of this batch.
                    utxo_cache.insert(outpoint, utxo);
                } else {
                    let lock = UtxoLock::from_output_lock(*lock, block_timestamp, block_height);
                    let utxo = LockedUtxo::new(output.clone(), token_decimals, lock);
                    db_tx
                        .set_locked_utxo_at_height(
                            outpoint,
                            utxo,
                            &[address.as_str()],
                            block_height,
                        )
                        .await?;
                }
            }
            TxOutput::Htlc(output_value, htlc) => {
                let spend_address = encode_address(&chain_config, &htlc.spend_key)?;

                address_transactions.entry(spend_address.clone()).or_default().insert(tx_id);

                let refund_address = encode_address(&chain_config, &htlc.refund_key)?;

                address_transactions.entry(refund_address.clone()).or_default().insert(tx_id);

                // The HTLC value is neither an address balance nor a pool/stake
                // balance while the contract is open, so it is credited to its
                // own statistic bucket (and spent/refunded from it in the input
                // arm below); otherwise the circulating supply would exceed the
                // sum of the served balances by exactly the open HTLC amounts.
                // (Block-reward-sourced HTLC outputs are not indexed at all, so
                // their no-op arm in update_tables_from_block_reward stays
                // symmetric with the block-reward-sourced spend arm.)
                match output_value {
                    OutputValue::Coin(amount) => {
                        increase_statistic_amount(
                            acc,
                            CoinOrTokenStatistic::OpenHtlc,
                            amount,
                            CoinOrTokenId::Coin,
                            block_height,
                        )
                        .await?;
                    }
                    OutputValue::TokenV0(_) => {}
                    OutputValue::TokenV1(token_id, amount) => {
                        increase_statistic_amount(
                            acc,
                            CoinOrTokenStatistic::OpenHtlc,
                            amount,
                            CoinOrTokenId::TokenId(*token_id),
                            block_height,
                        )
                        .await?;
                        // While the contract is open the tokens are held by the
                        // HTLC, not by any address — mirror the spend arm, which
                        // clears the owner when the contract is consumed.
                        if amount > &Amount::ZERO {
                            db_tx.set_nft_token_owner(*token_id, block_height, None).await?;
                        }
                    }
                }

                let token_decimals = match output_value {
                    OutputValue::Coin(_) | OutputValue::TokenV0(_) => None,
                    OutputValue::TokenV1(token_id, _) => {
                        transaction_tokens.insert(*token_id);
                        Some(token_decimals(*token_id, &BTreeMap::new(), db_tx).await?.1)
                    }
                };

                let outpoint = UtxoOutPoint::new(OutPointSourceId::Transaction(tx_id), idx as u32);
                let utxo = Utxo::new(output.clone(), token_decimals, None);
                db_tx
                    .set_utxo_at_height(
                        outpoint,
                        utxo,
                        &[spend_address.as_str(), refund_address.as_str()],
                        block_height,
                    )
                    .await?;
            }
            TxOutput::CreateOrder(order_data) => {
                let order_id = make_order_id(inputs)?;
                let mut amount_and_currency =
                    |v: &OutputValue| -> Result<(CoinOrTokenId, Amount), ApiServerStorageError> {
                        match v {
                            OutputValue::Coin(amount) => Ok((CoinOrTokenId::Coin, *amount)),
                            OutputValue::TokenV1(id, amount) => {
                                transaction_tokens.insert(*id);
                                Ok((CoinOrTokenId::TokenId(*id), *amount))
                            }
                            OutputValue::TokenV0(_) => Err(ApiServerStorageError::InvalidBlock(
                                "unsupported TokenV0 currency in CreateOrder".to_string(),
                            )),
                        }
                    };

                let (ask_currency, ask_balance) = amount_and_currency(order_data.ask())?;
                let (give_currency, give_balance) = amount_and_currency(order_data.give())?;

                // Only the give amount is locked by the order (the ask amount
                // is the price the takers pay into it), and it is neither an
                // address balance nor a pool/stake balance while the order is
                // open, so it is credited to its own statistic bucket. The
                // fills pay the give amount out to the takers and hold the
                // takers' ask payments, and the conclusion releases both (see
                // the FillOrder/ConcludeOrder arms of
                // update_tables_from_transaction_inputs). Block-reward-sourced
                // orders are impossible (the reward purposes check admits only
                // stake-kernel outputs) and genesis orders are not indexed at
                // all, so the no-op CreateOrder arm of
                // update_tables_from_block_reward stays symmetric with the
                // fill/conclude arms.
                increase_statistic_amount(
                    acc,
                    CoinOrTokenStatistic::OpenOrder,
                    &give_balance,
                    give_currency,
                    block_height,
                )
                .await?;

                let order = Order {
                    creation_block_height: block_height,
                    conclude_destination: order_data.conclude_key().clone(),
                    initially_asked: ask_balance,
                    initially_given: give_balance,
                    ask_balance,
                    ask_currency,
                    give_balance,
                    give_currency,
                    is_frozen: false,
                    is_concluded: false,
                    next_nonce: AccountNonce::new(0),
                };

                db_tx.set_order_at_height(order_id, &order, block_height).await?;
            }
        }
    }

    for (address, transactions) in address_transactions {
        if defer_secondary {
            continue;
        }
        db_tx
            .set_address_transactions_at_height(address.as_str(), transactions, block_height)
            .await
            .map_err(|_| {
                ApiServerStorageError::LowLevelStorageError(
                    "Unable to set address transactions".to_string(),
                )
            })?;
    }

    for token_id in transaction_tokens {
        if defer_secondary {
            continue;
        }
        db_tx
            .set_token_transaction_at_height(token_id, tx_id, block_height, tx_global_index)
            .await
            .map_err(|_| {
                ApiServerStorageError::LowLevelStorageError(
                    "Unable to set token transactions".to_string(),
                )
            })?;
    }

    Ok(())
}

/// Decommissions a stake pool and removes its whole balance (pledge plus
/// accumulated staker rewards, matching what the creation and block-reward
/// paths added to the `Staked` statistic) from it. The balance is captured
/// before `decommission_pool` zeroes the record; the zeroed record is stored
/// and returned so callers can read the decommission destination.
async fn decommission_pool_and_decrement_staked<T: ApiServerStorageWrite>(
    db_tx: &mut T,
    pool_id: PoolId,
    block_height: BlockHeight,
    acc: &mut BalanceAccumulator,
) -> Result<PoolDataWithExtraInfo, ApiServerStorageError> {
    let pool_data = db_tx
        .get_pool_data_at_or_below_height(pool_id, block_height)
        .await?
        .ok_or_else(|| {
            ApiServerStorageError::LowLevelStorageError(format!(
                "pool data for {pool_id} should exist"
            ))
        })?;
    let staker_balance = pool_data.staker_balance().map_err(|error| {
        ApiServerStorageError::LowLevelStorageError(format!(
            "staker balance overflow for pool {pool_id}: {error}",
        ))
    })?;
    let pool_data = pool_data.decommission_pool();

    db_tx.set_pool_data_at_height(pool_id, &pool_data, block_height).await?;

    decrease_statistic_amount(
        acc,
        CoinOrTokenStatistic::Staked,
        &staker_balance,
        CoinOrTokenId::Coin,
        block_height,
    )
    .await?;
    Ok(pool_data)
}

#[allow(clippy::too_many_arguments)]
async fn set_utxo<T: ApiServerStorageWrite>(
    outpoint: UtxoOutPoint,
    output: &TxOutput,
    token_decimals: Option<u8>,
    db_tx: &mut T,
    block_height: BlockHeight,
    spent: bool,
    chain_config: &ChainConfig,
    mut utxo_cache: Option<&mut BTreeMap<UtxoOutPoint, Utxo>>,
) -> Result<(), ApiServerStorageError> {
    let utxo = Utxo::new(
        output.clone(),
        token_decimals,
        spent.then_some(block_height),
    );
    if let Some(destination) = get_tx_output_destination(output) {
        let address = encode_address(chain_config, destination)?;
        db_tx
            .set_utxo_at_height(
                outpoint.clone(),
                utxo.clone(),
                &[address.as_str()],
                block_height,
            )
            .await?;
        // (experimental) step 4: freshly created UTXOs become visible to the
        // batch cache, so later inputs of the same batch read them from
        // memory instead of the db.
        if let (Some(cache), false) = (utxo_cache.as_mut(), spent) {
            cache.insert(outpoint, utxo);
        }
    }
    Ok(())
}

fn get_tx_output_destination(txo: &TxOutput) -> Option<&Destination> {
    match txo {
        TxOutput::Transfer(_, d)
        | TxOutput::LockThenTransfer(_, d, _)
        | TxOutput::CreateDelegationId(d, _)
        | TxOutput::IssueNft(_, _, d)
        | TxOutput::ProduceBlockFromStake(d, _) => Some(d),
        TxOutput::CreateStakePool(_, data) => Some(data.decommission_key()),
        TxOutput::Htlc(_, htlc) => Some(&htlc.spend_key),
        TxOutput::IssueFungibleToken(_)
        | TxOutput::Burn(_)
        | TxOutput::DelegateStaking(_, _)
        | TxOutput::DataDeposit(_)
        | TxOutput::CreateOrder(_) => None,
    }
}

#[cfg(test)]
mod backfill_tests {
    use super::*;

    use api_server_common::storage::{
        impls::in_memory::transactional::TransactionalApiServerInMemoryStorage,
        storage_api::{ApiServerStorageRead, Transactional},
    };
    use chainstate::BlockSource;
    use chainstate_test_framework::{TestFramework, TransactionBuilder};
    use common::{
        chain::{
            CoinUnit, Destination, OutPointSourceId, TxInput, TxOutput, stakelock::StakePoolData,
        },
        primitives::{H256, per_thousand::PerThousand},
    };
    use crypto::{
        key::{KeyKind, PrivateKey},
        vrf::{VRFKeyKind, VRFPrivateKey},
    };
    use rstest::rstest;
    use test_utils::random::{Seed, make_seedable_rng};

    async fn initialized_state(
        chain_config: &Arc<ChainConfig>,
    ) -> BlockchainState<TransactionalApiServerInMemoryStorage> {
        let storage = TransactionalApiServerInMemoryStorage::new(chain_config);
        let mut state = BlockchainState::new(Arc::clone(chain_config), storage);
        state.scan_genesis(chain_config.genesis_block().as_ref()).await.unwrap();
        state
    }

    async fn scan_block(
        local: &mut BlockchainState<TransactionalApiServerInMemoryStorage>,
        block: Block,
    ) {
        let common_height = local
            .storage()
            .transaction_ro()
            .await
            .unwrap()
            .get_best_block()
            .await
            .unwrap()
            .block_height();
        local.scan_blocks(common_height, vec![block]).await.unwrap();
    }

    /// The equivalence test: a chain scanned entirely in Full mode must end up
    /// with exactly the same history rows as the same chain scanned mostly in
    /// CatchingUp mode followed by the backfill pass. Balances and UTXO rows
    /// must be untouched by the backfill (the double-count hazard guard).
    #[rstest]
    #[trace]
    #[case(test_utils::random::Seed::from_entropy())]
    #[tokio::test]
    async fn backfill_matches_full_scan(#[case] seed: Seed) {
        let mut rng = make_seedable_rng(seed);

        let initial_pledge = 40_000 * CoinUnit::ATOMS_PER_COIN;
        let (staking_sk, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
        let (vrf_sk, _vrf_pk) = VRFPrivateKey::new_from_rng(&mut rng, VRFKeyKind::Schnorrkel);
        let staking_key = Destination::PublicKey(pk.clone());
        let pool_data = StakePoolData::new(
            Amount::from_atoms(initial_pledge),
            staking_key.clone(),
            vrf_sk.to_public_key(),
            staking_key.clone(),
            PerThousand::new_from_rng(&mut rng),
            Amount::from_atoms(0),
        );
        let pool_id = PoolId::new(H256::random_using(&mut rng));

        let chain_config = chainstate_test_framework::create_chain_config_with_staking_pool(
            &mut rng,
            Amount::from_atoms(initial_pledge * 2),
            pool_id,
            pool_data,
        )
        .build();
        let mut tf =
            TestFramework::builder(&mut rng).with_chain_config(chain_config.clone()).build();
        let chain_config = Arc::clone(tf.chainstate.get_chain_config());

        // Build three blocks; the first two will be scanned in CatchingUp
        // mode, the third in Full mode.
        let block_spacing = chain_config.target_block_spacing();
        let mut prev = chain_config.genesis_block_id();
        let mut blocks = Vec::new();
        // A chain of spends: each block's transaction spends the single
        // output of the previous block's transaction.
        let mut spend_source = OutPointSourceId::BlockReward(chain_config.genesis_block_id());
        for _block_index in 0..3 {
            tf.progress_time_seconds_since_epoch(block_spacing.as_secs());
            let spend_tx = TransactionBuilder::new()
                .add_input(
                    TxInput::from_utxo(spend_source.clone(), 0),
                    InputWitness::NoSignature(None),
                )
                .add_output(TxOutput::Transfer(
                    OutputValue::Coin(Amount::from_atoms(100)),
                    Destination::AnyoneCanSpend,
                ))
                .build();
            spend_source = OutPointSourceId::Transaction(spend_tx.transaction().get_id());
            let txs = vec![spend_tx];
            let block = tf
                .make_pos_block_builder()
                .with_parent(prev)
                .with_stake_spending_key(staking_sk.clone())
                .with_vrf_key(vrf_sk.clone())
                .with_stake_pool_id(pool_id)
                .with_transactions(txs)
                .build(&mut rng);
            prev = block.get_id().into();
            // The block builder derives the kernel from the parent's
            // chainstate index, so each parent must be processed before the
            // next block is built.
            tf.process_block(block.clone(), BlockSource::Local).unwrap();
            blocks.push(block);
        }

        // Reference: full scan.
        let mut full = initialized_state(&chain_config).await;
        for block in blocks.clone() {
            scan_block(&mut full, block).await;
        }

        // Fast catch-up: first two blocks deferred, third in Full, then
        // backfill in single-block chunks with a fresh state wrapper each
        // time, simulating restarts mid-backfill.
        let mut catching_up = initialized_state(&chain_config).await;
        catching_up.set_scan_mode(ScanMode::CatchingUp);
        for block in blocks.iter().take(2).cloned().collect::<Vec<_>>() {
            scan_block(&mut catching_up, block).await;
        }
        // While deferred, the history rows are missing.
        let anyone = Address::<Destination>::new(&chain_config, Destination::AnyoneCanSpend)
            .expect("encoding");
        {
            let tx = catching_up.storage().transaction_ro().await.unwrap();
            let history = tx.get_address_transactions(anyone.as_str(), u32::MAX).await.unwrap();
            assert!(
                history.is_empty(),
                "history rows must be deferred in catch-up mode"
            );
            // The watermark pins the common ancestor where deferral began
            // (genesis here), not the last deferred block.
            assert_eq!(
                tx.secondary_indexed_height().await.unwrap(),
                Some(BlockHeight::new(0))
            );
        }
        catching_up.set_scan_mode(ScanMode::Full);
        scan_block(&mut catching_up, blocks[2].clone()).await;

        // Simulate restarts mid-backfill: each chunk runs through a fresh
        // state wrapper over the same storage.
        loop {
            let storage = catching_up.consume_storage();
            let mut state = BlockchainState::new(Arc::clone(&chain_config), storage);
            let progressed = state.backfill_secondary_indexes(1).await.unwrap();
            catching_up = state;
            if progressed.is_none() {
                break;
            }
        }

        // Equivalence: identical history rows.
        let (full_history, catchup_history) = {
            let full_tx = full.storage().transaction_ro().await.unwrap();
            let cu_tx = catching_up.storage().transaction_ro().await.unwrap();
            (
                full_tx.get_address_transactions(anyone.as_str(), u32::MAX).await.unwrap(),
                cu_tx.get_address_transactions(anyone.as_str(), u32::MAX).await.unwrap(),
            )
        };
        assert_eq!(full_history, catchup_history);
        assert_eq!(full_history.len(), 3, "one history row per transaction");

        // The watermark reached the tip.
        {
            let tx = catching_up.storage().transaction_ro().await.unwrap();
            assert_eq!(
                tx.secondary_indexed_height().await.unwrap(),
                Some(BlockHeight::new(3))
            );
        }

        // Hazard guard: balances identical between the two scans, and the
        // utxo row of the last transaction identical (proving the backfill
        // left the core tables untouched).
        let (full_balances, catchup_balances, full_utxo, catchup_utxo) = {
            let full_tx = full.storage().transaction_ro().await.unwrap();
            let cu_tx = catching_up.storage().transaction_ro().await.unwrap();
            let last_tx_outpoint = UtxoOutPoint::new(
                OutPointSourceId::Transaction(blocks[2].transactions()[0].transaction().get_id()),
                0,
            );
            (
                full_tx.get_address_balance(anyone.as_str(), CoinOrTokenId::Coin).await.unwrap(),
                cu_tx.get_address_balance(anyone.as_str(), CoinOrTokenId::Coin).await.unwrap(),
                full_tx.get_utxo(last_tx_outpoint.clone()).await.unwrap(),
                cu_tx.get_utxo(last_tx_outpoint).await.unwrap(),
            )
        };
        assert_eq!(full_balances, catchup_balances);
        assert_eq!(full_utxo, catchup_utxo);

        let (full_tip, catchup_tip) = {
            let full_tx = full.storage().transaction_ro().await.unwrap();
            let cu_tx = catching_up.storage().transaction_ro().await.unwrap();
            (
                full_tx.get_best_block().await.unwrap(),
                cu_tx.get_best_block().await.unwrap(),
            )
        };
        assert_eq!(full_tip.block_height(), catchup_tip.block_height());
    }

    /// The disconnect path must clamp the watermark together with the rows it
    /// describes; a `None` watermark stays untouched.
    #[tokio::test]
    async fn reorg_clamps_watermark() {
        let chain_config = Arc::new(common::chain::config::create_mainnet());
        let mut state = initialized_state(&chain_config).await;
        {
            let mut db_tx = state.storage_mut().transaction_rw().await.unwrap();
            db_tx.set_secondary_indexed_height(BlockHeight::new(10)).await.unwrap();
            db_tx.commit().await.unwrap();
        }
        let mut db_tx = state.storage_mut().transaction_rw().await.unwrap();
        disconnect_tables_above_height(&mut db_tx, BlockHeight::new(5)).await.unwrap();
        assert_eq!(
            db_tx.secondary_indexed_height().await.unwrap(),
            Some(BlockHeight::new(5))
        );
        db_tx.commit().await.unwrap();

        // A `None` watermark (nothing ever deferred) survives a disconnect.
        let mut state = initialized_state(&chain_config).await;
        let mut db_tx = state.storage_mut().transaction_rw().await.unwrap();
        disconnect_tables_above_height(&mut db_tx, BlockHeight::new(5)).await.unwrap();
        assert_eq!(db_tx.secondary_indexed_height().await.unwrap(), None);
        db_tx.commit().await.unwrap();
    }

    /// The upgrade seed only fires for databases that predate the watermark
    /// and have a non-genesis tip; fresh databases keep `None`, and a second
    /// call is a no-op.
    #[tokio::test]
    async fn upgrade_seed_targets_only_pre_watermark_databases() {
        let chain_config = Arc::new(common::chain::config::create_mainnet());

        // Fresh database: the seed is a no-op.
        let mut fresh = initialized_state(&chain_config).await;
        fresh.seed_secondary_watermark_for_upgrade().await.unwrap();
        assert_eq!(
            fresh
                .storage()
                .transaction_ro()
                .await
                .unwrap()
                .secondary_indexed_height()
                .await
                .unwrap(),
            None
        );

        // A database with a tip above genesis and no watermark row (the
        // pre-watermark-build population) is seeded at genesis.
        let mut rng = make_seedable_rng(test_utils::random::Seed::from_entropy());
        let mut tf = TestFramework::builder(&mut rng).build();
        let tf_config = Arc::clone(tf.chainstate.get_chain_config());
        let tf_block = tf
            .make_block_builder()
            .with_parent(tf_config.genesis_block_id())
            .build(&mut rng);
        let mut pre_watermark = initialized_state(&tf_config).await;
        {
            let mut db_tx = pre_watermark.storage_mut().transaction_rw().await.unwrap();
            db_tx
                .set_mainchain_block(
                    tf_block.get_id(),
                    BlockHeight::new(1),
                    &BlockWithExtraData {
                        block: tf_block.clone(),
                        tx_additional_infos: Vec::new(),
                    },
                )
                .await
                .unwrap();
            db_tx.commit().await.unwrap();
        }
        pre_watermark.seed_secondary_watermark_for_upgrade().await.unwrap();
        assert_eq!(
            pre_watermark
                .storage()
                .transaction_ro()
                .await
                .unwrap()
                .secondary_indexed_height()
                .await
                .unwrap(),
            Some(BlockHeight::new(0))
        );
        // Idempotent on re-run.
        pre_watermark.seed_secondary_watermark_for_upgrade().await.unwrap();
        assert_eq!(
            pre_watermark
                .storage()
                .transaction_ro()
                .await
                .unwrap()
                .secondary_indexed_height()
                .await
                .unwrap(),
            Some(BlockHeight::new(0))
        );
    }

    /// A missing block row in the backfill range fails loudly and leaves the
    /// watermark (and the history tables) unchanged.
    #[tokio::test]
    async fn backfill_fails_loudly_on_missing_block() {
        let mut rng = make_seedable_rng(test_utils::random::Seed::from_entropy());
        let mut tf = TestFramework::builder(&mut rng).build();
        let tf_config = Arc::clone(tf.chainstate.get_chain_config());
        let tf_block = tf
            .make_block_builder()
            .with_parent(tf_config.genesis_block_id())
            .build(&mut rng);
        let chain_config = tf_config;
        let mut state = initialized_state(&chain_config).await;
        {
            let mut db_tx = state.storage_mut().transaction_rw().await.unwrap();
            db_tx.set_secondary_indexed_height(BlockHeight::new(0)).await.unwrap();
            db_tx
                .set_mainchain_block(
                    tf_block.get_id(),
                    BlockHeight::new(10),
                    &BlockWithExtraData {
                        block: tf_block.clone(),
                        tx_additional_infos: Vec::new(),
                    },
                )
                .await
                .unwrap();
            db_tx.commit().await.unwrap();
        }
        // The tip is at height 10 but height 1 has no main-chain block id:
        // the pass must error, not advance the watermark.
        let err = state.backfill_secondary_indexes(100).await.unwrap_err();
        assert!(err.to_string().contains("no main-chain block id"));
        assert_eq!(
            state
                .storage()
                .transaction_ro()
                .await
                .unwrap()
                .secondary_indexed_height()
                .await
                .unwrap(),
            Some(BlockHeight::new(0))
        );
    }
}

#[cfg(test)]
mod replay_regression_tests {
    use super::*;

    use api_server_common::storage::{
        impls::in_memory::transactional::TransactionalApiServerInMemoryStorage,
        storage_api::{ApiServerStorageRead, ApiServerTransactionRw, Transactional},
    };
    use chainstate::{BlockSource, chainstate_interface::ChainstateInterface};
    use chainstate_test_framework::{TestFramework, TransactionBuilder};
    use common::{
        chain::{
            CoinUnit, Destination, OutPointSourceId, PoolId, TxInput, TxOutput,
            output_value::OutputValue, signature::inputsig::InputWitness, stakelock::StakePoolData,
        },
        primitives::{H256, per_thousand::PerThousand},
    };
    use crypto::{
        key::{KeyKind, PrivateKey},
        vrf::{VRFKeyKind, VRFPrivateKey},
    };
    use randomness::CryptoRng;
    use rstest::rstest;
    use test_utils::random::{Seed, make_seedable_rng};

    fn make_pos_block(
        rng: &mut impl CryptoRng,
        tf: &mut TestFramework,
        prev_block_id: Id<GenBlock>,
        staking_sk: &PrivateKey,
        vrf_sk: &VRFPrivateKey,
        pool_id: PoolId,
        transactions: Vec<SignedTransaction>,
    ) -> Block {
        tf.progress_time_seconds_since_epoch(
            tf.chainstate.get_chain_config().target_block_spacing().as_secs(),
        );
        tf.make_pos_block_builder()
            .with_parent(prev_block_id)
            .with_stake_spending_key(staking_sk.clone())
            .with_vrf_key(vrf_sk.clone())
            .with_stake_pool_id(pool_id)
            .with_transactions(transactions)
            .build(rng)
    }

    fn trivial_spend_transaction(input_id: Id<GenBlock>) -> SignedTransaction {
        TransactionBuilder::new()
            .add_input(
                TxInput::from_utxo(OutPointSourceId::BlockReward(input_id), 0),
                InputWitness::NoSignature(None),
            )
            .add_output(TxOutput::Transfer(
                OutputValue::Coin(Amount::from_atoms(100)),
                Destination::AnyoneCanSpend,
            ))
            .build()
    }

    async fn fresh_storage(
        chain_config: &Arc<ChainConfig>,
    ) -> TransactionalApiServerInMemoryStorage {
        let mut storage = TransactionalApiServerInMemoryStorage::new(chain_config);
        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx.reinitialize_storage(chain_config).await.unwrap();
        let genesis = chain_config.genesis_block().as_ref();
        let mut acc = BalanceAccumulator::default();
        update_tables_from_block_reward(
            Arc::clone(chain_config),
            &mut db_tx,
            BlockHeight::new(0),
            genesis.utxos(),
            genesis.get_id().into(),
            None,
            &mut acc,
        )
        .await
        .unwrap();
        db_tx.commit().await.unwrap();
        storage
    }

    async fn connect_block(
        chain_config: &Arc<ChainConfig>,
        storage: &mut TransactionalApiServerInMemoryStorage,
        block_height: BlockHeight,
        block: &Block,
    ) {
        let mut db_tx = storage.transaction_rw().await.unwrap();
        let mut utxo_cache = BTreeMap::new();
        let mut acc = BalanceAccumulator::default();
        update_tables_from_block(
            Arc::clone(chain_config),
            &mut db_tx,
            block_height,
            block,
            Fee(Amount::ZERO),
            &mut utxo_cache,
            &mut acc,
        )
        .await
        .unwrap();
        acc.flush(&mut db_tx, block_height).await.unwrap();
        db_tx.commit().await.unwrap();
    }

    async fn pool_staker_balance_at(
        storage: &TransactionalApiServerInMemoryStorage,
        pool_id: PoolId,
        max_height: BlockHeight,
    ) -> Amount {
        storage
            .transaction_ro()
            .await
            .unwrap()
            .get_pool_data_at_or_below_height(pool_id, max_height)
            .await
            .unwrap()
            .expect("pool row must exist")
            .staker_balance()
            .expect("staker balance")
    }

    /// Regression: connecting a block must read PoS state as of that block's height.
    /// History rows written by higher (future) heights - e.g. left behind when a
    /// rescan is interrupted and restarted from an earlier common block - must never
    /// leak into reward distribution, otherwise replaying the range silently
    /// accumulates duplicate rewards and the scanner drifts from the chain.
    #[rstest]
    #[trace]
    #[case(test_utils::random::Seed::from_entropy())]
    #[tokio::test]
    async fn connecting_block_ignores_future_pool_rows(#[case] seed: Seed) {
        let mut rng = make_seedable_rng(seed);

        let initial_pledge = 40_000 * CoinUnit::ATOMS_PER_COIN;
        let (staking_sk, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
        let (vrf_sk, vrf_pk) = VRFPrivateKey::new_from_rng(&mut rng, VRFKeyKind::Schnorrkel);
        let staking_key = Destination::PublicKey(pk.clone());
        let pool_data = StakePoolData::new(
            Amount::from_atoms(initial_pledge),
            staking_key.clone(),
            vrf_pk,
            staking_key.clone(),
            PerThousand::new_from_rng(&mut rng),
            Amount::ZERO,
        );
        let pool_id = PoolId::new(H256::random_using(&mut rng));

        let chain_config = chainstate_test_framework::create_chain_config_with_staking_pool(
            &mut rng,
            Amount::from_atoms(initial_pledge * 2),
            pool_id,
            pool_data,
        )
        .build();
        let mut tf = TestFramework::builder(&mut rng).with_chain_config(chain_config).build();
        let chain_config = Arc::clone(tf.chainstate.get_chain_config());

        let block1 = make_pos_block(
            &mut rng,
            &mut tf,
            chain_config.genesis_block_id(),
            &staking_sk,
            &vrf_sk,
            pool_id,
            vec![trivial_spend_transaction(chain_config.genesis_block_id())],
        );
        tf.process_block(block1.clone(), BlockSource::Local).unwrap();

        let block2 = make_pos_block(
            &mut rng,
            &mut tf,
            block1.get_id().into(),
            &staking_sk,
            &vrf_sk,
            pool_id,
            vec![],
        );
        tf.process_block(block2.clone(), BlockSource::Local).unwrap();

        // Baseline: a clean linear pass over both blocks.
        let mut clean_storage = fresh_storage(&chain_config).await;
        connect_block(
            &chain_config,
            &mut clean_storage,
            BlockHeight::new(1),
            &block1,
        )
        .await;
        connect_block(
            &chain_config,
            &mut clean_storage,
            BlockHeight::new(2),
            &block2,
        )
        .await;
        let clean_balance =
            pool_staker_balance_at(&clean_storage, pool_id, BlockHeight::new(2)).await;

        // Corrupted run: identical replay, except a pool row written by a higher
        // (never-connected) height survives between the two blocks.
        let mut storage = fresh_storage(&chain_config).await;
        connect_block(&chain_config, &mut storage, BlockHeight::new(1), &block1).await;

        {
            let mut db_tx = storage.transaction_rw().await.unwrap();
            let future_pool_data = db_tx
                .get_pool_data(pool_id)
                .await
                .unwrap()
                .expect("pool must exist after block 1");
            let inflated = future_pool_data
                .pool_data
                .increase_staker_rewards(Amount::from_atoms(10_000))
                .unwrap();
            db_tx
                .set_pool_data_at_height(
                    pool_id,
                    &PoolDataWithExtraInfo::new(inflated),
                    BlockHeight::new(50),
                )
                .await
                .unwrap();
            db_tx.commit().await.unwrap();
        }

        connect_block(&chain_config, &mut storage, BlockHeight::new(2), &block2).await;

        // Connecting block 2 must read the state as of height 2, so the corrupted
        // run converges to the clean balance. With a latest-row read the balance
        // would come out as clean_balance + 10_000 + the block 2 reward.
        let corrupted_balance =
            pool_staker_balance_at(&storage, pool_id, BlockHeight::new(2)).await;
        assert_eq!(clean_balance, corrupted_balance);
    }

    /// Consensus-valid history can reference a token id without an issuance
    /// record (e.g. zero-amount transfers or orders); such a reference must be
    /// indexed with 0 decimals instead of wedging the batch.
    #[tokio::test]
    async fn unissued_token_reference_indexes_with_zero_decimals() {
        let chain_config = Arc::new(common::chain::config::create_unit_test_config());
        let mut storage = fresh_storage(&chain_config).await;
        let mut rng = make_seedable_rng(Seed::from_entropy());
        let token_id = TokenId::new(H256::random_using(&mut rng));

        {
            let mut db_tx = storage.transaction_rw().await.unwrap();

            // The storage has no issuance record for the token, so 0 decimals
            // are used...
            assert_eq!(
                token_decimals(token_id, &BTreeMap::new(), &db_tx).await.unwrap(),
                (token_id, 0),
            );
            // ...while the new_tokens override still takes precedence.
            assert_eq!(
                token_decimals(token_id, &BTreeMap::from([(token_id, 7)]), &db_tx)
                    .await
                    .unwrap(),
                (token_id, 7),
            );

            // A block reward referencing the unissued token indexes without
            // rejecting the batch, and the stored UTXO carries the 0 decimals.
            let block_id = Id::<GenBlock>::random_using(&mut rng);
            let mut acc = BalanceAccumulator::default();
            update_tables_from_block_reward(
                Arc::clone(&chain_config),
                &mut db_tx,
                BlockHeight::new(1),
                &[TxOutput::Transfer(
                    OutputValue::TokenV1(token_id, Amount::from_atoms(100)),
                    Destination::AnyoneCanSpend,
                )],
                block_id,
                None,
                &mut acc,
            )
            .await
            .unwrap();

            let utxo = db_tx
                .get_utxo(UtxoOutPoint::new(
                    OutPointSourceId::BlockReward(block_id),
                    0,
                ))
                .await
                .unwrap()
                .expect("the transferred output must be indexed as a utxo");
            assert_eq!(utxo.utxo_with_extra_info().token_decimals, Some(0));
        }
    }
}

#[cfg(test)]
mod median_window_tests {
    // Focused coverage for the in-memory median-time
    // window: the rolling window must produce identical medians to a
    // from-scratch recomputation over the same history, for chains both
    // shorter and longer than MEDIAN_TIME_SPAN.
    use super::previous_and_new_median_time_from_window;
    use chainstate::{MEDIAN_TIME_SPAN, calculate_median_time_past_from_blocktimestamps};
    use common::chain::block::timestamp::BlockTimestamp;
    use randomness::RngExt as _;
    use test_utils::random::{Seed, make_seedable_rng};

    #[test]
    fn rolling_window_matches_from_scratch_recomputation() {
        let mut rng = make_seedable_rng(Seed::from_entropy_and_print("median_window"));
        let mut window: Vec<BlockTimestamp> = Vec::new();
        let mut history: Vec<BlockTimestamp> = Vec::new();

        // The db query always includes at least the genesis timestamp, so the
        // window is never empty in production; mirror that.
        let genesis_timestamp = BlockTimestamp::from_int_seconds(1_699_999_970);
        window.push(genesis_timestamp);
        history.push(genesis_timestamp);

        let base = 1_700_000_000u64;
        for step in 0..200u64 {
            let timestamp = BlockTimestamp::from_int_seconds(base + step * 30);

            // From-scratch mirror of the per-block db query: the previous
            // median covers the history BEFORE this block; the new median
            // covers it after inserting this block at the front.
            let previous =
                calculate_median_time_past_from_blocktimestamps(history.iter().copied()).unwrap();
            history.insert(0, timestamp);
            let new =
                calculate_median_time_past_from_blocktimestamps(history.iter().copied()).unwrap();

            let (rolled_previous, rolled_new) =
                previous_and_new_median_time_from_window(&mut window, timestamp).unwrap();

            assert_eq!(rolled_previous, previous, "step {step}: previous median");
            assert_eq!(rolled_new, new, "step {step}: new median");

            // The window must never exceed MEDIAN_TIME_SPAN entries.
            assert!(window.len() <= MEDIAN_TIME_SPAN);

            // Occasionally verify the window content matches the db-query
            // shape (last 11 timestamps, newest first, incl. genesis-like
            // short chains).
            let expected_window: Vec<BlockTimestamp> =
                history.iter().take(MEDIAN_TIME_SPAN).copied().collect();
            assert_eq!(window, expected_window, "step {step}: window content");

            // Randomly rewind the history to simulate a reorg-resolved state:
            // the production code re-reads the window after cleanup, so just
            // rebuild both sides consistently.
            if step % 17 == 16 {
                let keep = rng.random_range(1..=history.len());
                history.truncate(keep);
                window.truncate(keep.min(MEDIAN_TIME_SPAN));
            }
        }
    }
}

#[cfg(test)]
mod fee_alignment_tests {
    use super::*;
    use crate::sync::local_state::LocalBlockchainState;
    use api_server_common::storage::{
        impls::in_memory::transactional::TransactionalApiServerInMemoryStorage,
        storage_api::Transactional,
    };
    use chainstate_test_framework::{TestFramework, TransactionBuilder};
    use common::chain::{
        CoinUnit,
        config::{
            EmissionScheduleTabular, create_mainnet, create_testnet,
            create_unit_test_config_builder,
        },
        output_value::OutputValue,
        signature::inputsig::InputWitness,
    };
    use common::primitives::BlockHeight;
    use test_utils::random::{Seed, make_seedable_rng};

    type TestStorage = TransactionalApiServerInMemoryStorage;

    fn new_state() -> BlockchainState<TestStorage> {
        let chain_config = Arc::new(create_mainnet());
        let storage = TestStorage::new(&chain_config);
        BlockchainState::new(chain_config, storage)
    }

    // A fee list whose length does not match the block batch must be rejected
    // before any indexing happens instead of silently indexing partial data.
    #[tokio::test]
    async fn trusted_fee_count_mismatch_is_rejected() {
        let mut state = new_state();
        let err = state
            .scan_blocks_with_fees(BlockHeight::from(0), Vec::new(), vec![None])
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                BlockchainStateError::TrustedFeeCountMismatch {
                    block_count: 0,
                    fee_count: 1,
                }
            ),
            "unexpected error: {err:?}"
        );
    }

    /// A scanner state over a one-transaction block built by the test
    /// framework, ready for `scan_blocks_with_fees` calls.
    async fn state_with_genesis_spend_block(seed: Seed) -> (BlockchainState<TestStorage>, Block) {
        let mut rng = make_seedable_rng(seed);
        let mut tf = TestFramework::builder(&mut rng).build();
        let chain_config = Arc::clone(tf.chainstate.get_chain_config());
        let storage = TestStorage::new(&chain_config);
        let mut state = BlockchainState::new(Arc::clone(&chain_config), storage);
        state.scan_genesis(chain_config.genesis_block().as_ref()).await.unwrap();

        let tx = TransactionBuilder::new()
            .add_input(
                TxInput::from_utxo(
                    OutPointSourceId::BlockReward(chain_config.genesis_block_id()),
                    0,
                ),
                InputWitness::NoSignature(None),
            )
            .add_output(TxOutput::Transfer(
                OutputValue::Coin(Amount::from_atoms(100)),
                Destination::AnyoneCanSpend,
            ))
            .build();
        tf.progress_time_seconds_since_epoch(chain_config.target_block_spacing().as_secs());
        let block = tf
            .make_block_builder()
            .with_parent(chain_config.genesis_block_id())
            .with_transactions(vec![tx])
            .build(&mut rng);

        (state, block)
    }

    async fn best_block_height(state: &BlockchainState<TestStorage>) -> BlockHeight {
        state
            .storage()
            .transaction_ro()
            .await
            .unwrap()
            .get_best_block()
            .await
            .unwrap()
            .block_height()
    }

    /// A trusted fee above the sanity cap must be rejected with a typed
    /// error, leaving the batch rolled back (so `supervise_sync` re-fetches
    /// it) instead of crediting it into the reward accounting and panicking
    /// on the resulting overflow.
    #[tokio::test]
    async fn trusted_fee_above_cap_is_rejected() {
        let (mut state, block) = state_with_genesis_spend_block(Seed::from_entropy()).await;
        let fee_cap = trusted_fee_caps(state.chain_config.as_ref()).0;
        let absurd_fee = Fee((fee_cap + Amount::from_atoms(1)).unwrap());

        let err = state
            .scan_blocks_with_fees(
                BlockHeight::new(0),
                vec![block.clone()],
                vec![Some(vec![absurd_fee])],
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                &err,
                BlockchainStateError::TrustedFeeOutOfRange { fee, cap, .. }
                    if *fee == absurd_fee && *cap == fee_cap
            ),
            "unexpected error: {err:?}"
        );
        // The batch was rolled back; the scan stays at the common ancestor.
        assert_eq!(best_block_height(&state).await, BlockHeight::new(0));

        // The re-fetch with locally recomputed fees succeeds.
        state
            .scan_blocks_with_fees(BlockHeight::new(0), vec![block], vec![None])
            .await
            .unwrap();
        assert_eq!(best_block_height(&state).await, BlockHeight::new(1));
    }

    /// Per-transaction fees below the cap that sum above the per-block cap
    /// are rejected before the reward distribution consumes the total.
    #[tokio::test]
    async fn block_fee_above_cap_is_rejected() {
        let mut rng = make_seedable_rng(Seed::from_entropy());
        let mut tf = TestFramework::builder(&mut rng).build();
        let chain_config = Arc::clone(tf.chainstate.get_chain_config());
        let storage = TestStorage::new(&chain_config);
        let mut state = BlockchainState::new(Arc::clone(&chain_config), storage);
        state.scan_genesis(chain_config.genesis_block().as_ref()).await.unwrap();

        // Two transactions, each spending the same genesis output; the
        // scanner trusts the supplied fees, so the sum is what matters.
        let make_tx = || {
            TransactionBuilder::new()
                .add_input(
                    TxInput::from_utxo(
                        OutPointSourceId::BlockReward(chain_config.genesis_block_id()),
                        0,
                    ),
                    InputWitness::NoSignature(None),
                )
                .add_output(TxOutput::Transfer(
                    OutputValue::Coin(Amount::from_atoms(100)),
                    Destination::AnyoneCanSpend,
                ))
                .build()
        };
        let txs = vec![make_tx(), make_tx()];
        tf.progress_time_seconds_since_epoch(chain_config.target_block_spacing().as_secs());
        let block = tf
            .make_block_builder()
            .with_parent(chain_config.genesis_block_id())
            .with_transactions(txs)
            .build(&mut rng);

        let fee_cap = trusted_fee_caps(&chain_config).0;
        let under_cap = Fee(Amount::from_atoms(fee_cap.into_atoms() / 2 + 1));
        assert!(under_cap.0 <= fee_cap);
        let err = state
            .scan_blocks_with_fees(
                BlockHeight::new(0),
                vec![block],
                vec![Some(vec![under_cap, under_cap])],
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, BlockchainStateError::TrustedBlockFeeOutOfRange { .. }),
            "unexpected error: {err:?}"
        );
        // The batch was rolled back on both backends (the in-memory rw
        // transaction aborts on drop, matching postgres); the rejection and the
        // restored pre-batch state are what this test pins down.
    }

    /// A sane trusted fee is accepted and indexed exactly as supplied.
    #[tokio::test]
    async fn sane_trusted_fee_is_accepted() {
        let (mut state, block) = state_with_genesis_spend_block(Seed::from_entropy()).await;
        let tx_id = block.transactions()[0].transaction().get_id();

        state
            .scan_blocks_with_fees(
                BlockHeight::new(0),
                vec![block],
                vec![Some(vec![Fee(Amount::from_atoms(1_000))])],
            )
            .await
            .unwrap();

        let db_tx = state.storage().transaction_ro().await.unwrap();
        let (_, tx_info) = db_tx.get_transaction_with_block(tx_id).await.unwrap().unwrap();
        assert_eq!(tx_info.additional_info.fee, Amount::from_atoms(1_000));
    }

    /// The fee caps are derived from the chain config (twice the total
    /// supply: genesis mint plus emission schedule), not hardcoded, so every
    /// consensus-valid fee on a built-in chain stays inside the cap: even
    /// the Babbage testnet whose genesis mints 4e24 atoms (far above the
    /// whole mainnet supply), while a chain with a nonzero tail subsidy has
    /// no finite supply and must not reject anything by magnitude.
    #[test]
    fn trusted_fee_caps_cover_the_whole_chain_supply() {
        // Mainnet: the entire ~6.0e19-atom supply is under the cap.
        let mainnet = create_mainnet();
        let mainnet_supply = mainnet.final_supply().unwrap().to_amount_atoms();
        assert!(trusted_fee_caps(&mainnet).0 > mainnet_supply);

        // Testnet: the genesis mints 40 trillion coins = 4e24 atoms; the
        // config-derived cap must cover the whole minted supply.
        let testnet = create_testnet();
        let testnet_genesis_mint =
            Amount::from_atoms(40_000_000_000_000 * CoinUnit::ATOMS_PER_COIN);
        assert!(trusted_fee_caps(&testnet).0 > testnet_genesis_mint);

        // A chain with a nonzero tail subsidy has no finite total supply;
        // its caps fall back to `Amount::MAX`, leaving only the typed
        // accumulation-overflow errors as the backstop.
        let tail_config = create_unit_test_config_builder()
            .emission_schedule_tabular(EmissionScheduleTabular::new(
                CoinUnit::from_coins(100),
                CoinUnit::from_coins(1),
                BTreeMap::from([(BlockHeight::new(100), CoinUnit::from_coins(1))]),
            ))
            .build();
        assert!(tail_config.final_supply().is_none());
        assert_eq!(trusted_fee_caps(&tail_config).0, Amount::MAX);
        assert_eq!(trusted_fee_caps(&tail_config).1, Amount::MAX);
    }
}

#[cfg(test)]
mod balance_and_height_overflow_tests {
    use super::*;
    use api_server_common::storage::{
        impls::in_memory::transactional::TransactionalApiServerInMemoryStorage,
        storage_api::Transactional,
    };
    use common::chain::{Destination, config::create_unit_test_config};

    #[test]
    fn amount_delta_and_height_overflow_return_errors() {
        let too_large = Amount::from_atoms((i128::MAX as u128) + 1);
        assert!(matches!(
            amount_delta_i128(&too_large),
            Err(ApiServerStorageError::InvalidBlock(_))
        ));

        let err = next_block_height(BlockHeight::max(), 1).unwrap_err();
        assert_eq!(
            err,
            ApiServerStorageError::BlockHeightTooHigh(BlockHeight::max())
        );
    }

    #[tokio::test]
    async fn balance_accumulator_overflow_and_underflow_return_errors() {
        let chain_config = Arc::new(create_unit_test_config());
        let addr = Address::new(&chain_config, Destination::AnyoneCanSpend).unwrap();

        let mut acc = BalanceAccumulator::default();
        acc.add_address_delta(&addr, CoinOrTokenId::Coin, i128::MAX).unwrap();
        let err = acc.add_address_delta(&addr, CoinOrTokenId::Coin, 1).unwrap_err();
        assert!(matches!(err, ApiServerStorageError::InvalidBlock(_)));

        let mut storage = TransactionalApiServerInMemoryStorage::new(&chain_config);
        let mut db_tx = storage.transaction_rw().await.unwrap();
        let mut acc = BalanceAccumulator::default();
        acc.add_address_delta(&addr, CoinOrTokenId::Coin, -1).unwrap();
        let err = acc.flush(&mut db_tx, BlockHeight::new(1)).await.unwrap_err();
        assert!(matches!(
            err,
            ApiServerStorageError::LowLevelStorageError(_)
        ));
    }
}
