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

mod chainstateref;
pub mod dex_trades;

pub use chainstateref::seal_index::index_block_seal_if_enabled;
mod error;
mod error_classification;
mod info;
mod median_time;
mod orphan_blocks;

pub mod ban_score;
pub mod block_checking;
pub mod block_invalidation;
pub(crate) mod perf_timing;

use std::collections::BTreeMap;
use std::sync::Mutex;
pub mod bootstrap;
pub mod query;
pub mod tx_verification_strategy;

use std::{
    collections::{HashSet, VecDeque},
    sync::Arc,
};

use itertools::Itertools;
use thiserror::Error;
use tokio::sync::{mpsc, watch};

use chainstate_storage::{
    BlockchainStorage, BlockchainStorageRead, BlockchainStorageWrite, TransactionRw, Transactional,
};
use chainstate_types::{
    BlockIndex, BlockStatus, BlockValidationStage, DexTradeInfo, DexTradePairSet, EpochData,
    EpochStorageWrite, GenBlockIndexRef, PropertyQueryError, SealedStorageTag, TipStorageTag,
    pos_randomness::PoSRandomness,
};
use chainstateref::{ChainActivationContext, ChainstateRef, ReorgError};
use common::{
    Uint256,
    chain::{
        Block, GenBlock, PoolId, TxOutput,
        block::{ConsensusData, timestamp::BlockTimestamp},
        config::ChainConfig,
    },
    primitives::{BlockHeight, Compact, Id, Idable, id::WithId},
    time_getter::TimeGetter,
};
use logging::log;
use pos_accounting::{
    FlushablePoSAccountingView, PoSAccountingDB, PoSAccountingDelta, PoSAccountingOperations,
    PoSAccountingUndo,
};
use tx_verifier::transaction_verifier;
use utils::{
    const_value::ConstValue,
    debug_panic_or_log, ensure,
    eventhandler::{EventHandler, EventsController},
    log_error,
    set_flag::SetFlag,
    tap_log::TapLog,
};
use utils_networking::broadcaster;
use utxo::UtxosDB;

use crate::{
    BlockInvalidatorError, BootstrapError, ChainstateConfig, ChainstateError, ChainstateEvent,
    config, detail::bootstrap::import_bootstrap_stream,
};

use self::{
    block_invalidation::BlockInvalidator,
    dex_trades::{DISPATCHER_QUEUE_CAPACITY, DexTradesDispatchError, DexTradesDispatcher},
    orphan_blocks::{OrphanBlocksMut, OrphansProxy},
    query::ChainstateQuery,
    tx_verification_strategy::TransactionVerificationStrategy,
};

pub use self::{
    dex_trades::{DexTradesSubscribeError, MAX_DEX_TRADES_SUBSCRIBERS},
    error::*,
    info::ChainInfo,
    median_time::MEDIAN_TIME_SPAN,
    median_time::calculate_median_time_past,
    median_time::calculate_median_time_past_from_blocktimestamps,
};
pub use chainstate_types::Locator;
pub use chainstateref::{EpochSealError, NonZeroPoolBalances};
pub use error::{
    BlockError, CheckBlockError, CheckBlockTransactionsError, DbCommittingContext,
    InitializationError, OrphanCheckError, StorageCompatibilityCheckError,
};
pub use error_classification::{BlockProcessingErrorClass, BlockProcessingErrorClassification};
pub use orphan_blocks::OrphanBlocksRef;
pub use transaction_verifier::{
    IOPolicyError,
    error::{ConnectTransactionError, SpendStakeError, TokenIssuanceError, TokensError},
    storage::TransactionVerifierStorageError,
};

type TxRw<'a, S> = <S as Transactional<'a>>::TransactionRw;
type TxRo<'a, S> = <S as Transactional<'a>>::TransactionRo;
type ChainstateEventHandler = EventHandler<ChainstateEvent>;

/// The outcome of processing a block: the new best block index, if the block (possibly together
/// with the orphans it unlocked) made the node switch to a chain, and the DEX trades performed by
/// the blocks connected in the process, in connect order.
/// The trades are only meaningful when the best block index is `Some`; blocks connected without
/// the tip advancing never produce trades.
#[derive(Debug, Clone)]
struct ProcessBlockOutcome {
    new_best_block_index: Option<BlockIndex>,
    dex_trades: Vec<DexTradeInfo>,
}

pub type OrphanErrorHandler = dyn Fn(&BlockError) + Send + Sync;

/// A tracing target that forces full block ids to be printed in certain places where they're
/// normally printed in the abbreviated form.
pub const CHAINSTATE_TRACING_TARGET_VERBOSE_BLOCK_IDS: &str = "chainstate_verbose_block_ids";

#[must_use]
pub struct Chainstate<S, V> {
    chain_config: Arc<ChainConfig>,
    chainstate_config: ConstValue<ChainstateConfig>,
    chainstate_storage: S,
    tx_verification_strategy: V,
    orphan_blocks: OrphansProxy,
    custom_orphan_error_hook: Option<Arc<OrphanErrorHandler>>,
    subsystem_events: EventsController<ChainstateEvent>,
    rpc_events: broadcaster::Broadcaster<ChainstateEvent>,
    /// The fan-out of the DEX trades of the blocks that became the best chain, started when the
    /// first subscriber arrives; see [`dex_trades`].
    dex_trades_dispatcher: Option<DexTradesDispatcher>,
    time_getter: TimeGetter,
    is_initial_block_download_finished: SetFlag,
    shutdown_initiated_rx: Option<watch::Receiver<SetFlag>>,
    reckless_mode_counter: DbRecklessModeCounter,
    /// (experimental) step 11: blocks whose `check_block` already passed in
    /// this process (via `preliminary_block_check`), mapped to the tip they
    /// were checked against. Consumed by `integrate_block` to skip the
    /// duplicate check; entries are stale-safe because `integrate_block`
    /// re-verifies both that the recorded tip is still current and that the
    /// parent block still has an ok status before trusting the verdict.
    pre_checked_blocks: Mutex<BTreeMap<Id<Block>, Id<GenBlock>>>,
}

#[derive(Copy, Clone, Eq, Debug, PartialEq)]
pub enum BlockSource {
    Peer,
    Local,
}

impl<S: BlockchainStorage, V: TransactionVerificationStrategy> Chainstate<S, V> {
    #[allow(dead_code)]
    pub fn wait_for_all_events(&self) {
        self.subsystem_events.wait_for_all_events();
    }

    #[log_error]
    fn make_db_tx<'a>(
        &'a mut self,
    ) -> chainstate_storage::Result<ChainstateRef<'a, TxRw<'a, S>, V>> {
        // Note: this is a workaround for log_error's compilation issues, see log_error docs
        // for details.
        let this = self;
        let db_tx = this.chainstate_storage.transaction_rw(None)?;
        Ok(chainstateref::ChainstateRef::new_rw(
            &this.chain_config,
            &this.chainstate_config,
            &this.tx_verification_strategy,
            db_tx,
            &this.time_getter,
        ))
    }

    #[log_error]
    pub(crate) fn make_db_tx_ro(
        &self,
    ) -> chainstate_storage::Result<ChainstateRef<'_, TxRo<'_, S>, V>> {
        let db_tx = self.chainstate_storage.transaction_ro()?;
        Ok(chainstateref::ChainstateRef::new_ro(
            &self.chain_config,
            &self.chainstate_config,
            &self.tx_verification_strategy,
            db_tx,
            &self.time_getter,
        ))
    }

    #[log_error]
    pub fn query(&self) -> Result<ChainstateQuery<'_, TxRo<'_, S>, V>, PropertyQueryError> {
        self.make_db_tx_ro().map(ChainstateQuery::new).map_err(PropertyQueryError::from)
    }

    pub fn subscribe_to_events(&mut self, handler: ChainstateEventHandler) {
        self.subsystem_events.subscribe_to_events(handler);
    }

    pub fn subscribe_to_event_broadcast(&mut self) -> broadcaster::Receiver<ChainstateEvent> {
        self.rpc_events.subscribe()
    }

    /// Subscribe to the DEX trades of the blocks that become the best chain, selecting the
    /// trades of `pairs` (all trades if `None`); see [`dex_trades`] for the delivery policy.
    /// The queue of the subscriber closes when the subscriber is dropped.
    pub fn subscribe_to_dex_trades_broadcast(
        &mut self,
        pairs: Option<DexTradePairSet>,
    ) -> Result<mpsc::Receiver<Arc<DexTradeInfo>>, DexTradesSubscribeError> {
        let dispatcher = match &mut self.dex_trades_dispatcher {
            Some(dispatcher) => dispatcher,
            None => self.dex_trades_dispatcher.insert(DexTradesDispatcher::start()?),
        };
        dispatcher.subscribe(pairs)
    }

    #[log_error]
    pub fn new(
        chain_config: Arc<ChainConfig>,
        chainstate_config: ChainstateConfig,
        chainstate_storage: S,
        tx_verification_strategy: V,
        custom_orphan_error_hook: Option<Arc<OrphanErrorHandler>>,
        time_getter: TimeGetter,
        shutdown_initiated_rx: Option<watch::Receiver<SetFlag>>,
    ) -> Result<Self, ChainstateError> {
        let best_block_id = {
            let db_tx = chainstate_storage.transaction_ro()?;
            db_tx.get_best_block_id()?
        };

        if chainstate_config.pos_seal_activation_gate_enabled(&chain_config)
            && !chainstate_config.pos_seal_duplication_tracking_enabled()
        {
            // The gate classifies activation segments against the index that the
            // seal duplication tracking maintains; without the tracking, the gate
            // has nothing to look up and would silently never fire. Refuse the
            // contradictory combination instead of neutralizing the hardening
            // default with a single unrelated-looking config line.
            return Err(InitializationError::SealActivationGateWithoutTracking.into());
        }

        // Configuration hygiene: alert the operator when consensus-affecting settings
        // deviate from the chain-type defaults, so fleet-wide divergence is at least
        // visible at startup.
        config::warn_on_consensus_affecting_overrides(&chain_config, &chainstate_config);

        let mut chainstate = Self::new_no_genesis(
            chain_config,
            chainstate_config,
            chainstate_storage,
            tx_verification_strategy,
            custom_orphan_error_hook,
            time_getter,
            shutdown_initiated_rx,
        );

        if best_block_id.is_none() {
            chainstate.process_genesis().map_err(ChainstateError::ProcessBlockError)?;
        } else {
            chainstate.check_genesis().map_err(ChainstateError::from)?;
        }

        chainstate
            .check_consistency()
            .map_err(|e| ChainstateError::FailedToInitializeChainstate(e.into()))?;

        let best_block_index = chainstate.make_db_tx_ro()?.get_best_block_index()?;
        chainstate.update_initial_block_download_flag(best_block_index.as_ref(), true)?;

        Ok(chainstate)
    }

    fn new_no_genesis(
        chain_config: Arc<ChainConfig>,
        chainstate_config: ChainstateConfig,
        chainstate_storage: S,
        tx_verification_strategy: V,
        custom_orphan_error_hook: Option<Arc<OrphanErrorHandler>>,
        time_getter: TimeGetter,
        shutdown_initiated_rx: Option<watch::Receiver<SetFlag>>,
    ) -> Self {
        let orphan_blocks = OrphansProxy::new(*chainstate_config.max_orphan_blocks);
        let subsystem_events = EventsController::new();
        let rpc_events = broadcaster::Broadcaster::new();
        Self {
            chain_config,
            chainstate_config: chainstate_config.into(),
            chainstate_storage,
            tx_verification_strategy,
            orphan_blocks,
            custom_orphan_error_hook,
            subsystem_events,
            rpc_events,
            dex_trades_dispatcher: None,
            time_getter,
            is_initial_block_download_finished: SetFlag::new(),
            shutdown_initiated_rx,
            reckless_mode_counter: DbRecklessModeCounter::new(),
            pre_checked_blocks: Mutex::new(BTreeMap::new()),
        }
    }

    #[log_error]
    fn check_genesis(&self) -> Result<(), InitializationError> {
        let dbtx = self.make_db_tx_ro()?;

        let config_geneis_id = self.chain_config.genesis_block_id();
        if config_geneis_id == dbtx.get_best_block_id()? {
            // Best block is genesis, everything fine
            return Ok(());
        }

        // Look up the parent of block 1 to figure out the genesis ID according to storage
        let block1_id = dbtx
            .get_block_id_by_height(BlockHeight::new(1))?
            .ok_or(InitializationError::Block1Missing)?;
        let block1 = dbtx
            .get_block(&Id::new(block1_id.to_hash()))?
            .ok_or(InitializationError::Block1Missing)?;
        let stored_genesis_id = block1.prev_block_id();

        // Check storage genesis ID matches chain config genesis ID
        ensure!(
            config_geneis_id == stored_genesis_id,
            InitializationError::GenesisMismatch(config_geneis_id, stored_genesis_id),
        );

        Ok(())
    }

    fn broadcast_new_tip_event(
        &mut self,
        best_block_index: GenBlockIndexRef<'_>,
        is_initial_block_download: bool,
    ) {
        let event = ChainstateEvent::NewTip {
            id: *best_block_index.block_id(),
            height: best_block_index.block_height(),
            is_initial_block_download,
        };

        self.rpc_events.broadcast(&event);
        self.subsystem_events.broadcast(event);
    }

    /// Announce the new best chain tip together with the DEX trades of the blocks that were
    /// connected to reach it (in connect order, see [`Self::broadcast_dex_trades`]): the trades
    /// are handed to the dispatcher before the tip event is broadcast. The two streams then
    /// travel through different tasks and channels, so a client subscribed to both has no
    /// guarantee of receiving the trades of a tip before the tip event.
    ///
    /// The trades are only announced for the blocks connected once the initial block download is
    /// complete: a node syncing from scratch would otherwise stream the whole history of fills,
    /// at sync speed.
    fn broadcast_new_tip_with_trades(
        &mut self,
        best_block_index: GenBlockIndexRef<'_>,
        dex_trades: Vec<DexTradeInfo>,
    ) {
        let is_initial_block_download = self.is_initial_block_download();
        if !is_initial_block_download {
            self.broadcast_dex_trades(dex_trades);
        }
        self.broadcast_new_tip_event(best_block_index, is_initial_block_download);
    }

    /// Hand the DEX trades of the blocks that just became the best chain to the dispatcher with a
    /// single send, in connect order; see [`dex_trades`] for what happens to them next. The batch
    /// is handed over. A dispatcher that is unrealistically far behind is discarded together with
    /// the trades of the block and the batches still queued in it, which is reported, after its
    /// subscribers were dropped, so that the clients re-derive them; the chainstate never waits
    /// for the subscribers.
    fn broadcast_dex_trades(&mut self, dex_trades: Vec<DexTradeInfo>) {
        let Some(dispatcher) = &self.dex_trades_dispatcher else {
            // nobody ever subscribed
            return;
        };
        if dispatcher.subscriber_count() == 0 {
            return;
        }
        match dispatcher.dispatch(dex_trades) {
            Ok(()) => (),
            Err(DexTradesDispatchError::QueueFull(dex_trades)) => {
                // the subscribers cannot be told which trades they miss: their subscriptions are
                // closed, which has them subscribe again and re-derive the trades from the blocks
                let dropped_subscribers = self.discard_dex_trades_dispatcher();
                log::error!(
                    "The DEX trades dispatcher is more than {DISPATCHER_QUEUE_CAPACITY} blocks behind; \
                     dropping {} trades of {} block(s) from block {:x?} on; closing \
                     {dropped_subscribers} subscription(s) so that the clients re-derive the trades; \
                     a later subscription starts a fresh dispatcher",
                    dex_trades.len(),
                    Self::distinct_block_count(&dex_trades),
                    dex_trades.first().map(|trade| trade.block_id)
                );
            }
            Err(DexTradesDispatchError::Closed(dex_trades)) => {
                log::error!(
                    "The DEX trades dispatcher task is gone; dropping {} trades of {} block(s) from \
                     block {:x?} on; the subscriptions are closed and a later subscription starts a \
                     fresh dispatcher",
                    dex_trades.len(),
                    Self::distinct_block_count(&dex_trades),
                    dex_trades.first().map(|trade| trade.block_id)
                );
                // the subscribers' queues were held by the task and are closed with it
                self.dex_trades_dispatcher = None;
            }
        }
    }

    /// The number of blocks whose trades a batch holds; a batch spans several blocks when a
    /// chain of blocks is connected together, such as a reorg branch.
    fn distinct_block_count(dex_trades: &[DexTradeInfo]) -> usize {
        dex_trades.iter().map(|trade| trade.block_id).collect::<HashSet<_>>().len()
    }

    /// Close every DEX trades subscription and discard the dispatcher together with the batches
    /// still queued in it: the clients subscribe again and re-derive the trades from the blocks,
    /// and a client that subscribes again at once does not receive the batches queued for the
    /// closed subscriptions as if they were current. Used when the trades of some blocks are
    /// lost. Returns the number of subscriptions closed.
    fn discard_dex_trades_dispatcher(&mut self) -> usize {
        let dropped_subscribers = self
            .dex_trades_dispatcher
            .as_ref()
            .map_or(0, |dispatcher| dispatcher.drop_subscribers());
        self.dex_trades_dispatcher = None;
        dropped_subscribers
    }

    /// Create a read-write transaction, call `main_action` on it and commit.
    ///
    /// If a storage failure occurs during execution or committing fails, repeat the whole process
    /// again until it succeeds or the maximum number of commit attempts is reached. If the maximum
    /// number of attempts is reached, use `on_db_err` to create a BlockError and return it. On each
    /// iteration, before doing anything else, call `on_new_attempt` (this can be used for logging).
    #[log_error(level = "trace")]
    fn with_rw_tx<MainAction, OnNewAttempt, OnDbCommitErr, Res, Err>(
        &mut self,
        mut main_action: MainAction,
        mut on_new_attempt: OnNewAttempt,
        on_db_commit_err: OnDbCommitErr,
    ) -> Result<Res, Err>
    where
        MainAction: FnMut(&mut ChainstateRef<TxRw<'_, S>, V>) -> Result<Res, Err>,
        OnNewAttempt: FnMut(/*attempt_number:*/ usize),
        OnDbCommitErr: FnOnce(/*attempts_count:*/ usize, chainstate_storage::Error) -> Err,
        Err: From<chainstate_storage::Error> + std::fmt::Display,
    {
        let mut attempts_count = 0;
        loop {
            attempts_count += 1;
            on_new_attempt(attempts_count);
            let is_last_attempt = attempts_count >= *self.chainstate_config.max_db_commit_attempts;

            let mut chainstate_ref = self.make_db_tx().map_err(Err::from)?;
            let main_action_result = main_action(&mut chainstate_ref).log_lvl(log::Level::Trace);

            let result = match main_action_result {
                Ok(result) => result,
                err @ Err(_) => {
                    match chainstate_ref.check_storage_error() {
                        // There is an error but not related to storage, no point retrying.
                        Ok(()) => (),

                        // Storage error seen, retry unless the attempt limit has been reached.
                        Err(dbtx_err) => {
                            if is_last_attempt {
                                return Err(on_db_commit_err(attempts_count, dbtx_err));
                            } else if dbtx_err.is_intermittent() {
                                continue;
                            }
                        }
                    }
                    return err;
                }
            };

            let db_commit_result = {
                let _t = perf_timing::TimingGuard::stage(perf_timing::Stage::Commit);
                chainstate_ref.commit_db_tx()
            };

            match db_commit_result {
                Ok(()) => return Ok(result),
                Err(dbtx_err) => {
                    if is_last_attempt || !dbtx_err.is_intermittent() {
                        return Err(on_db_commit_err(attempts_count, dbtx_err));
                    }
                }
            }
        }
    }

    /// Integrate the block into the blocktree, performing all the necessary checks.
    /// The returned bool indicates whether a reorg has occurred; the returned DEX trades are
    /// those of the blocks connected by the reorg, in connect order (empty if no reorg occurred).
    #[log_error(level = "trace")]
    fn integrate_block(
        chainstate_ref: &mut ChainstateRef<TxRw<'_, S>, V>,
        block: &WithId<Block>,
        block_index: BlockIndex,
        checked_against_tip: Option<Id<GenBlock>>,
    ) -> Result<(bool, Vec<DexTradeInfo>), BlockIntegrationError> {
        let mut block_status = BlockStatus::new();

        // Re-verify the memoized check verdict against the
        // tip as observed INSIDE this rw transaction: the verdict is only
        // trusted if the recorded tip is still the current one and the
        // block's parent still has an ok status. This keeps the skip
        // stale-safe across retries and batch commits.
        let already_checked = match checked_against_tip {
            Some(checked_tip) => {
                let current_tip = chainstate_ref
                    .get_best_block_id()
                    .map_err(BlockError::PropertyQueryError)
                    .map_err(BlockIntegrationError::OtherNonValidationError)?;
                checked_tip == current_tip
                    // Invalidating a non-mainchain block marks it failed without
                    // moving the best tip, which the tip comparison above cannot
                    // observe. Re-verify the parent so that a block checked before
                    // such an invalidation falls back to the full check instead of
                    // being persisted with an ok status above an invalid parent.
                    && chainstate_ref.check_block_parent(block.header()).is_ok()
            }
            None => false,
        };

        if !already_checked {
            let _t = perf_timing::TimingGuard::stage(perf_timing::Stage::CheckBlock);
            chainstate_ref
                .check_block(block)
                .map_err(BlockError::CheckBlockFailed)
                .map_err(|err| BlockIntegrationError::BlockCheckError(err, block_status))?;
        }

        block_status.advance_validation_stage_to(BlockValidationStage::CheckBlockOk);
        let block_status = block_status;

        // Note: we mark the block as persisted here - if integrate_block eventually
        // succeeds, we'll save both the index and the block itself via the same db tx;
        // and if it fails, neither will be saved.
        let block_index = block_index.with_status(block_status).make_persisted();
        {
            let _t = perf_timing::TimingGuard::stage(perf_timing::Stage::Persist);
            chainstate_ref
                .set_new_block_index(&block_index)
                .and_then(|_| chainstate_ref.persist_block(block))
                .map_err(|err| BlockIntegrationError::BlockCheckError(err, block_status))?;
        }

        // Seal duplication tracking is best-effort: a failed index write (e.g. a
        // storage issue in the seal tables) must not reject an otherwise valid
        // block and harm the liveness of the node. The indexing must still run
        // before `activate_best_chain`, because the PoS seal activation gate
        // classifies the candidate segment against this index; a failed seal
        // read inside the rw transaction aborts the transaction like any other
        // failed read. The gate classifies a block by the other sightings of
        // its seal, so the lost sighting of this block cannot turn a reused
        // seal into a fresh one; the loss is made visible by the logging.
        {
            let _t = perf_timing::TimingGuard::stage(perf_timing::Stage::SealIndex);
            if let Err(err) =
                chainstate_ref.index_block_seal_if_enabled(block, block_index.block_height())
            {
                log::error!(
                    "Failed to index the seal of the block {}: {err}",
                    block.get_id()
                );
            }
        }

        // Note: we don't advance the stage to FullyChecked if activate_best_chain succeeds even
        // if we know that a reorg has occurred, because during a reorg multiple blocks get
        // checked. It's activate_best_chain's responsibility to update their statuses.
        // Likewise, we don't set the failure flag here, because the activation could also fail
        // due to a bad parent. This will be done by the caller code.
        let result = {
            let _t = perf_timing::TimingGuard::stage(perf_timing::Stage::Connect);
            chainstate_ref.activate_best_chain(
                &block_index,
                Some(block),
                ChainActivationContext::BlockProcessing,
            )
        };

        {
            let _t = perf_timing::TimingGuard::stage(perf_timing::Stage::MinHeight);
            chainstate_ref
                .update_min_height_with_allowed_reorg()
                .map_err(BlockIntegrationError::OtherNonValidationError)?;
        };

        result.map_err(|err| match err {
            ReorgError::ConnectTipFailed(block_id, block_err) => {
                BlockIntegrationError::ConnectBlockErrorDuringReorg(
                    block_err,
                    block_status,
                    block_id,
                )
            }
            ReorgError::OtherError(block_err) => {
                BlockIntegrationError::OtherReorgError(block_err, block_status)
            }
        })
    }

    /// Attempt to process the block. On success, return the outcome of the processing, see
    /// [`ProcessBlockOutcome`].
    ///
    /// This is the single place where a block rejected by processing is logged: the layers
    /// below only log the same error at trace, so a rejected block produces one line at the
    /// level of its error class instead of a chain of identical error lines. The preliminary
    /// check (`BlockChecker::preliminary_block_check`) reports its rejections the same way.
    fn attempt_to_process_block(
        &mut self,
        block: WithId<Block>,
        block_source: BlockSource,
    ) -> Result<ProcessBlockOutcome, BlockError> {
        let block_id = block.get_id();
        let pool_id = block_pool_id(&block);

        let result = self.attempt_to_process_block_inner(block, block_source);
        if let Err(err) = &result {
            log_rejected_block(block_id, pool_id, block_source, err);
        }

        // count every processed block, on success and failure
        // alike, so the timing window doesn't drift.
        perf_timing::on_block_processed();
        result
    }

    fn attempt_to_process_block_inner(
        &mut self,
        block: WithId<Block>,
        block_source: BlockSource,
    ) -> Result<ProcessBlockOutcome, BlockError> {
        let _window = perf_timing::WindowGuard::start();
        let block = {
            let _t = perf_timing::TimingGuard::stage(perf_timing::Stage::RoTx);
            self.check_legitimate_orphan(block_source, block)?
        };
        let block_id = block.get_id();

        // Ensure that the block being submitted is new to us. If not, bail out immediately,
        // otherwise create a new block index and continue.
        let block_index = {
            let _t = perf_timing::TimingGuard::stage(perf_timing::Stage::RoTx);
            let chainstate_ref = self.make_db_tx_ro().map_err(BlockError::from)?;
            let existing_block_index = get_block_index(&chainstate_ref, &block_id)?;

            if let Some(block_index) = existing_block_index {
                return if block_index.status().is_ok() {
                    Err(BlockError::BlockAlreadyProcessed(block_id))
                } else {
                    Err(BlockError::InvalidBlockAlreadyProcessed(block_id))
                };
            }

            chainstate_ref.create_block_index_for_new_block(&block, BlockStatus::new())?
        };

        // (experimental) step 11: the block may have been fully checked
        // (preliminary_block_check); take the recorded tip out of the memo.
        // `integrate_block` re-verifies the tip INSIDE the rw transaction and
        // additionally re-checks the parent status, so the verdict can never
        // be applied against a state that no longer matches the one it was
        // validated against - including across with_rw_tx retries and, later,
        // batch commits.
        let checked_against_tip = self
            .pre_checked_blocks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&block_id);

        // Perform block checks; `integrate_block_result` is `Result<bool>`, where the bool
        // indicates whether a reorg has occurred.
        let integrate_block_result = self.with_rw_tx(
            |chainstate_ref| {
                Self::integrate_block(
                    chainstate_ref,
                    &block,
                    block_index.clone(),
                    checked_against_tip,
                )
            },
            |attempt_number| {
                log::info!("Processing block {block_id}, attempt #{attempt_number}");
            },
            |attempts_count, db_err| {
                BlockIntegrationError::BlockCommitError(block_id, attempts_count, db_err)
            },
        );

        match integrate_block_result {
            Ok((reorg_occurred, dex_trades)) => {
                // If the above code has succeeded, then the block_index must be present in the DB.
                // Note that we can't return the initially obtained block_index, because its
                // block status is outdated.
                let chainstate_ref = self.make_db_tx_ro().map_err(BlockError::from)?;
                let saved_block_index = get_existing_block_index(&chainstate_ref, &block_id)?;

                assert!(saved_block_index.status().is_ok());
                Ok(ProcessBlockOutcome {
                    new_best_block_index: reorg_occurred.then_some(saved_block_index),
                    // a block that did not become the tip connected nothing, so it has no trades
                    dex_trades: if reorg_occurred {
                        dex_trades
                    } else {
                        Vec::new()
                    },
                })
            }
            Err(BlockIntegrationError::BlockCommitError(block_id, attempts_count, db_err)) => {
                Err(BlockError::DbCommitError(
                    attempts_count,
                    db_err,
                    DbCommittingContext::Block(block_id),
                ))
            }
            Err(BlockIntegrationError::OtherNonValidationError(err)) => Err(err),
            Err(BlockIntegrationError::ConnectBlockErrorDuringReorg(
                err,
                status,
                first_invalid_parent_id,
            )) => {
                let is_block_in_main_chain = {
                    let chainstate_ref = self.make_db_tx_ro().map_err(BlockError::from)?;
                    is_block_in_main_chain(&chainstate_ref, &first_invalid_parent_id.into())?
                };
                assert!(!is_block_in_main_chain);

                let error_class = err.classify();
                if error_class.block_should_be_invalidated() {
                    log::warn!(
                        "Bad block {} found during reorg, invalidating",
                        first_invalid_parent_id
                    );

                    // Since the failure occurred during reorg, the new block itself is ok.
                    // Update its block status to persist its validation stage.
                    // (Also, invalidate_block needs the block index to exist in order to be able to
                    // set the corresponding failure bit.)
                    debug_assert!(status.is_ok());
                    // Ignore the result, because we already have an error to return.
                    let _result = self.set_new_block_index(&block_index.with_status(status));

                    // Again, we ignore the result here.
                    let _result = BlockInvalidator::new(self).invalidate_block(
                        &first_invalid_parent_id,
                        block_invalidation::IsExplicit::No,
                    );
                } else {
                    log::warn!(
                        "Error occurred during reorg, but the block ({}) may not be invalid; skipping invalidation",
                        first_invalid_parent_id
                    );
                    // Don't save an "ok" status for a block that hasn't been persisted.
                }
                Err(err)
            }
            Err(BlockIntegrationError::OtherReorgError(err, _status)) => {
                log::warn!("An error occurred during reorg, but none of the blocks can be blamed");
                // Don't save an "ok" status for a block that hasn't been persisted.
                Err(err)
            }
            Err(BlockIntegrationError::BlockCheckError(err, status)) => {
                // The failure occurred during the integration of the new block itself.

                let error_class = err.classify();
                if error_class.block_should_be_invalidated() {
                    log::warn!(
                        "Block {} integration failed, marking it as a bad block",
                        block_id
                    );

                    let mut status = status;
                    status.set_validation_failed();
                    // Ignore the result, because we already have an error to return.
                    let _result = self.set_new_block_index(&block_index.with_status(status));
                } else {
                    log::warn!(
                        "Block {} integration failed, but it may not be a bad block",
                        block_id
                    );
                    // Don't save an "ok" status for a block that hasn't been persisted.
                }
                Err(err)
            }
        }
    }

    /// If heavy checks are enabled, perform block index consistency check; panic if it's violated.
    /// An error is only returned if the checks couldn't be performed for some reason.
    #[log_error]
    fn check_consistency(&self) -> Result<(), chainstate_storage::Error> {
        if !self.chainstate_config.heavy_checks_enabled(&self.chain_config) {
            return Ok(());
        }

        let chainstate_ref = self.make_db_tx_ro()?;
        chainstate_ref.check_consistency()
    }

    #[log_error]
    fn set_new_block_index(&mut self, block_index: &BlockIndex) -> Result<(), BlockError> {
        self.with_rw_tx(
            |chainstate_ref| chainstate_ref.set_new_block_index(block_index),
            |attempt_number| {
                log::info!(
                    "Updating status for block {}, attempt #{}",
                    block_index.block_id(),
                    attempt_number
                );
            },
            |attempts_count, db_err| {
                BlockError::DbCommitError(
                    attempts_count,
                    db_err,
                    DbCommittingContext::BlockStatus(*block_index.block_id()),
                )
            },
        )
    }

    /// process orphan blocks that depend on the given block, recursively
    #[log_error]
    fn process_orphans_of(
        &mut self,
        block_id: &Id<Block>,
    ) -> Result<ProcessBlockOutcome, BlockError> {
        let mut outcomes = Vec::new();

        let mut orphan_process_queue: VecDeque<_> = vec![*block_id].into();
        while let Some(block_id) = orphan_process_queue.pop_front() {
            let orphans = self.orphan_blocks.take_all_children_of(&block_id.into());
            // whatever was pulled from orphans should be processed next in the queue
            orphan_process_queue.extend(orphans.iter().map(|b| b.get_id()));
            let (orphan_outcomes, block_errors): (Vec<ProcessBlockOutcome>, Vec<BlockError>) =
                orphans
                    .into_iter()
                    .map(|blk| self.attempt_to_process_block(blk, BlockSource::Local))
                    .partition_result();

            outcomes.extend(orphan_outcomes);

            block_errors.into_iter().for_each(|e| match &self.custom_orphan_error_hook {
                Some(handler) => handler(&e),
                // The rejection itself is logged with its block id and error class by
                // `attempt_to_process_block`; this line only adds the orphan context.
                None => logging::log::debug!("Failed to process a chain of orphan blocks: {}", e),
            });
        }

        // since we processed blocks in order, the last one that advanced the tip is the tip
        let new_best_block_index = outcomes
            .iter()
            .filter_map(|outcome| outcome.new_best_block_index.as_ref())
            .next_back()
            .cloned();
        let dex_trades = outcomes.into_iter().flat_map(|outcome| outcome.dex_trades).collect();

        Ok(ProcessBlockOutcome {
            new_best_block_index,
            dex_trades,
        })
    }

    /// remove orphan blocks that depend on the given block, recursively
    fn remove_orphans_of(&mut self, block_id: &Id<Block>) {
        let mut orphan_process_queue: VecDeque<_> = vec![*block_id].into();
        while let Some(block_id) = orphan_process_queue.pop_front() {
            let orphans = self.orphan_blocks.take_all_children_of(&block_id.into());
            orphan_process_queue.extend(orphans.iter().map(|b| b.get_id()));
        }
    }

    #[log_error(level = "trace")]
    fn process_block_and_related_orphans(
        &mut self,
        block: WithId<Block>,
        block_source: BlockSource,
    ) -> Result<Option<BlockIndex>, BlockError> {
        let block_id = block.get_id();

        let outcome_after_process_block = self.attempt_to_process_block(block, block_source)?;

        let outcome_after_orphans = self.process_orphans_of(&block_id)?;

        // If this is Some, it's the new best block index.
        let best_block_index_opt = outcome_after_orphans
            .new_best_block_index
            .or(outcome_after_process_block.new_best_block_index);
        // The trades of all the blocks connected by this call, in connect order.
        let dex_trades: Vec<_> = outcome_after_process_block
            .dex_trades
            .into_iter()
            .chain(outcome_after_orphans.dex_trades)
            .collect();

        if let Some(best_block_index) = &best_block_index_opt {
            let best_block_index_ref = GenBlockIndexRef::Block(best_block_index);
            // Note: while IBD is finishing, this can fail if the closing reckless-mode
            // switch-off (forced db sync) keeps failing; the `?` then also skips the new
            // tip event for this block. That is conservative degradation on a failing
            // disk: the flag stays unset for retry, and tip events resume (including
            // the pending block) once a sync succeeds.
            self.update_initial_block_download_flag(best_block_index_ref, false)?;
            self.broadcast_new_tip_with_trades(best_block_index_ref, dex_trades);

            let compact_target = match best_block_index.block_header().consensus_data() {
                ConsensusData::None => Compact::from(Uint256::ZERO),
                ConsensusData::PoW(data) => data.bits(),
                ConsensusData::PoS(data) => data.compact_target(),
            };

            log::info!(
                "NEW TIP in chainstate {:x} with height {}, timestamp: {} ({})",
                best_block_index.block_id(),
                best_block_index.block_height(),
                best_block_index.block_timestamp(),
                best_block_index.block_timestamp().into_time(),
            );
            log::debug!(
                "Difficulty target of new tip: {:#x}",
                TryInto::<common::Uint256>::try_into(compact_target).expect("valid target")
            );
        }

        Ok(best_block_index_opt)
    }

    /// returns the block index of the new tip
    #[log_error(level = "trace")]
    pub fn process_block(
        &mut self,
        block: WithId<Block>,
        block_source: BlockSource,
    ) -> Result<Option<BlockIndex>, BlockError> {
        let result = self.process_block_and_related_orphans(block, block_source);
        // Note: we don't ignore the result of check_consistency even though we may already have
        // an error to return (if the checks are enabled but couldn't be done for some reason,
        // we don't want to miss this).
        self.check_consistency()?;
        result
    }

    /// Initialize chainstate with genesis block
    #[log_error]
    pub fn process_genesis(&mut self) -> Result<(), BlockError> {
        // Gather information about genesis.
        let genesis_id = self.chain_config.genesis_block_id();

        // Initialize storage with given info
        let mut db_tx = self.chainstate_storage.transaction_rw(None).map_err(BlockError::from)?;
        db_tx.set_best_block_id(&genesis_id).map_err(BlockError::StorageError)?;
        db_tx
            .set_block_id_at_height(BlockHeight::zero(), &genesis_id)
            .map_err(BlockError::StorageError)?;

        db_tx
            .set_epoch_data(
                0,
                &EpochData::new(PoSRandomness::new(self.chain_config.initial_randomness())),
            )
            .map_err(BlockError::StorageError)?;

        // initialize the utxo-set by adding genesis outputs to it
        UtxosDB::initialize_db(&mut db_tx, &self.chain_config);

        // initialize the pos accounting db by adding genesis pool to it
        {
            let mut pos_db_tip = PoSAccountingDB::<_, TipStorageTag>::new(&mut db_tx);
            let mut delta = PoSAccountingDelta::new(&mut pos_db_tip);
            self.create_pool_in_storage(&mut delta)?;
            let consumed = delta.consume();
            pos_db_tip.batch_write_delta(consumed)?;
        }
        {
            let mut pos_db_sealed = PoSAccountingDB::<_, SealedStorageTag>::new(&mut db_tx);
            let mut delta = PoSAccountingDelta::new(&mut pos_db_sealed);
            self.create_pool_in_storage(&mut delta)?;
            let consumed = delta.consume();
            pos_db_sealed.batch_write_delta(consumed)?;
        }

        db_tx.commit().expect("Genesis database initialization failed");
        Ok(())
    }

    #[log_error]
    pub fn invalidate_block(&mut self, block_id: &Id<Block>) -> Result<(), BlockInvalidatorError> {
        let prev_best_block_id = self
            .make_db_tx_ro()?
            .get_best_block_id()
            .map_err(BlockInvalidatorError::BestBlockIdQueryError)?;

        let mut result = BlockInvalidator::new(self)
            .invalidate_block(block_id, block_invalidation::IsExplicit::Yes);
        // Note: we don't ignore the result of check_consistency even though we may already have
        // an error to return (if the checks are enabled but couldn't be done for some reason,
        // we don't want to miss this).
        self.check_consistency()?;

        let new_best_block_index = self
            .make_db_tx_ro()?
            .get_best_block_index()
            .map_err(BlockInvalidatorError::BestBlockIndexQueryError)?;

        if new_best_block_index.block_id() != prev_best_block_id {
            // The trades of the blocks connected by the reorg caused by the invalidation, if it
            // went through, are announced together with the new tip. Otherwise they are not known:
            // announcing the new tip without them would pass for a reorg without trades, so the
            // subscriptions are closed and the clients re-derive the trades of the new chain.
            let dex_trades = match result.as_mut() {
                Ok(trades) => trades.take().unwrap_or_default(),
                Err(err) => {
                    let dropped_subscribers = self.discard_dex_trades_dispatcher();
                    log::error!(
                        "The tip moved to block {} after invalidating block {block_id} but the DEX \
                         trades of the connected blocks are not known ({err}); closing \
                         {dropped_subscribers} subscription(s) so that the clients re-derive the \
                         trades of the new chain",
                        new_best_block_index.block_id()
                    );
                    Vec::new()
                }
            };
            self.broadcast_new_tip_with_trades(new_best_block_index.as_ref(), dex_trades);
        }

        result.map(|_| ())
    }

    #[log_error]
    pub fn reset_block_failure_flags(
        &mut self,
        block_id: &Id<Block>,
    ) -> Result<(), BlockInvalidatorError> {
        let prev_best_block_id = self
            .make_db_tx_ro()?
            .get_best_block_id()
            .map_err(BlockInvalidatorError::BestBlockIdQueryError)?;

        let dex_trades = BlockInvalidator::new(self).reset_block_failure_flags(block_id)?;

        let new_best_block_index = self
            .make_db_tx_ro()?
            .get_best_block_index()
            .map_err(BlockInvalidatorError::BestBlockIndexQueryError)?;

        if new_best_block_index.block_id() != prev_best_block_id {
            // The trades of the blocks connected by the reorg are announced together with the new tip.
            self.broadcast_new_tip_with_trades(
                new_best_block_index.as_ref(),
                dex_trades.unwrap_or_default(),
            );
        }

        Ok(())
    }

    #[log_error]
    fn create_pool_in_storage(
        &self,
        db: &mut impl PoSAccountingOperations<PoSAccountingUndo>,
    ) -> Result<(), BlockError> {
        for output in self.chain_config.genesis_block().utxos().iter() {
            match output {
                TxOutput::Transfer(_, _)
                | TxOutput::LockThenTransfer(_, _, _)
                | TxOutput::Burn(_)
                | TxOutput::ProduceBlockFromStake(_, _)
                | TxOutput::CreateDelegationId(_, _)
                | TxOutput::DelegateStaking(_, _)
                | TxOutput::IssueFungibleToken(_)
                | TxOutput::IssueNft(_, _, _)
                | TxOutput::DataDeposit(_)
                | TxOutput::Htlc(_, _)
                | TxOutput::CreateOrder(_) => { /* do nothing */ }
                | TxOutput::CreateStakePool(pool_id, data) => {
                    let _ = db
                        .create_pool(*pool_id, data.as_ref().clone().into())
                        .map_err(BlockError::PoSAccountingError)
                        .log_err()?;
                }
            };
        }
        Ok(())
    }

    pub fn chain_config(&self) -> &Arc<ChainConfig> {
        &self.chain_config
    }

    pub fn chainstate_config(&self) -> &ChainstateConfig {
        &self.chainstate_config
    }

    pub fn orphan_blocks_pool(&self) -> &OrphansProxy {
        &self.orphan_blocks
    }

    pub fn subscribers(&self) -> &[EventHandler<ChainstateEvent>] {
        self.subsystem_events.subscribers()
    }

    pub fn is_initial_block_download(&self) -> bool {
        !self.is_initial_block_download_finished.test()
    }

    /// Returns true if the given block timestamp is newer than `ChainstateConfig::max_tip_age`.
    fn is_fresh_block(&self, time: &BlockTimestamp) -> bool {
        let now = self.time_getter.get_time().as_duration_since_epoch();
        time.as_duration_since_epoch()
            .checked_add(self.chainstate_config().max_tip_age.clone().into())
            .is_none_or(|max_tip_time| max_tip_time > now)
    }

    /// Update `is_initial_block_download_finished` when tip changes (can only be set once)
    #[log_error]
    fn update_initial_block_download_flag(
        &mut self,
        best_block_index: GenBlockIndexRef<'_>,
        initial_update: bool,
    ) -> Result<(), chainstate_storage::Error> {
        if self.is_initial_block_download_finished.test() {
            return Ok(());
        }

        let tip_timestamp = best_block_index.block_timestamp();
        let is_fresh_block = self.is_fresh_block(&tip_timestamp);

        if !is_fresh_block {
            if initial_update {
                self.reckless_mode_counter
                    .inc(&self.chainstate_config, &self.chainstate_storage)?;
            }
        } else {
            // Decrement before consuming the set-once flag: if the forced sync inside `dec`
            // fails (e.g. EIO/ENOSPC right after a big IBD), the error propagates and a
            // later tip update will retry the transition. Setting the flag first would
            // strand the node in reckless mode (no fsync on commit) permanently.
            if !initial_update {
                self.reckless_mode_counter
                    .dec(&self.chainstate_config, &self.chainstate_storage)?;
            }
            self.is_initial_block_download_finished.set();
        }

        Ok(())
    }

    #[log_error(level = "trace")]
    fn check_legitimate_orphan(
        &mut self,
        block_source: BlockSource,
        block: WithId<Block>,
    ) -> Result<WithId<Block>, OrphanCheckError> {
        let chainstate_ref = self.make_db_tx_ro().map_err(OrphanCheckError::from)?;

        let prev_block_id = block.prev_block_id();

        let block_index_found = chainstate_ref
            .get_gen_block_index(&prev_block_id)
            .map_err(OrphanCheckError::PropertyQueryError)?
            .is_some();

        drop(chainstate_ref);

        if block_source == BlockSource::Local && !block_index_found {
            self.new_orphan_block(block)?;
            return Err(OrphanCheckError::LocalOrphan);
        }
        Ok(block)
    }

    /// Mark new block as an orphan
    #[log_error]
    fn new_orphan_block(&mut self, block: WithId<Block>) -> Result<(), OrphanCheckError> {
        match self.orphan_blocks.add_block(block) {
            Ok(_) => Ok(()),
            Err(err) => (*err).into(),
        }
    }

    #[log_error]
    pub fn import_bootstrap_stream<'a>(
        &mut self,
        mut reader: std::io::BufReader<Box<dyn std::io::Read + Send + 'a>>,
    ) -> Result<(), BootstrapError> {
        self.reckless_mode_counter
            .inc(&self.chainstate_config, &self.chainstate_storage)?;

        let chain_config = Arc::clone(&self.chain_config);
        let mut block_processor = |block: WithId<Block>| -> Result<_, BootstrapError> {
            // If chainstate is being shutdown, stop immediately.
            // Note that we return an error instead of Ok(false) to avoid an interrupted import
            // being treated as successful.
            if self.shutdown_initiated_rx.as_ref().is_some_and(|rx| rx.borrow().test()) {
                return Err(BootstrapError::Interrupted);
            }

            let block_exists = self.make_db_tx_ro()?.block_exists(&block.get_id())?;

            if !block_exists {
                self.process_block(block, BlockSource::Local)?;
            }

            Ok(true)
        };

        let result = import_bootstrap_stream(&chain_config, &mut reader, &mut block_processor);

        self.reckless_mode_counter
            .dec(&self.chainstate_config, &self.chainstate_storage)?;

        result
    }
}

/// The error type for integrate_block.
#[derive(Error, Debug, PartialEq, Eq, Clone)]
enum BlockIntegrationError {
    #[error(
        "Reorg error during block integration: {0}; resulting block status is {1}; first bad block id is {2}"
    )]
    ConnectBlockErrorDuringReorg(BlockError, BlockStatus, Id<Block>),
    #[error("Reorg error during block integration: {0}; resulting block status is {1}")]
    OtherReorgError(BlockError, BlockStatus),
    #[error("Error checking block during block integration: {0}; resulting block status is {1}")]
    BlockCheckError(BlockError, BlockStatus),
    #[error("Failed to commit block data for block {0} after {1} attempts: {2}")]
    BlockCommitError(Id<Block>, usize, chainstate_storage::Error),
    #[error("Generic error: {0}")]
    OtherNonValidationError(#[from] BlockError),
}

// This is needed by with_rw_tx
impl From<chainstate_storage::Error> for BlockIntegrationError {
    fn from(error: chainstate_storage::Error) -> Self {
        Self::OtherNonValidationError(BlockError::StorageError(error))
    }
}

#[log_error(level = "trace")]
fn get_block_index<S, V>(
    chainstate_ref: &ChainstateRef<S, V>,
    block_id: &Id<Block>,
) -> Result<Option<BlockIndex>, BlockError>
where
    S: BlockchainStorageRead,
    V: TransactionVerificationStrategy,
{
    chainstate_ref
        .get_block_index(block_id)
        .map_err(|err| BlockError::BlockIndexQueryError((*block_id).into(), err))
}

#[log_error(level = "trace")]
fn get_existing_block_index<S, V>(
    chainstate_ref: &ChainstateRef<S, V>,
    block_id: &Id<Block>,
) -> Result<BlockIndex, BlockError>
where
    S: BlockchainStorageRead,
    V: TransactionVerificationStrategy,
{
    chainstate_ref
        .get_existing_block_index(block_id)
        .map_err(|err| BlockError::BlockIndexQueryError((*block_id).into(), err))
}

#[log_error(level = "trace")]
fn is_block_in_main_chain<S, V>(
    chainstate_ref: &ChainstateRef<S, V>,
    block_id: &Id<GenBlock>,
) -> Result<bool, BlockError>
where
    S: BlockchainStorageRead,
    V: TransactionVerificationStrategy,
{
    chainstate_ref
        .is_block_in_main_chain(block_id)
        .map_err(|err| BlockError::IsBlockInMainChainQueryError(*block_id, err))
}

/// The id of the stake pool that produced the block; `None` for blocks of other consensus types.
pub(crate) fn block_pool_id(block: &Block) -> Option<PoolId> {
    match block.header().consensus_data() {
        ConsensusData::PoS(pos_data) => Some(*pos_data.stake_pool_id()),
        ConsensusData::None | ConsensusData::PoW(_) => None,
    }
}

/// Log a block that was rejected by `attempt_to_process_block_inner`.
pub(crate) fn log_rejected_block(
    block_id: Id<Block>,
    pool_id: Option<PoolId>,
    block_source: BlockSource,
    err: &BlockError,
) {
    log_rejected(block_id, pool_id, &format!("from {block_source:?}"), err);
}

/// Log a block that was rejected by the preliminary check, which does not know where the
/// block came from; see [`log_rejected_block`] for the level.
pub(crate) fn log_rejected_preliminary_check(
    block_id: Id<Block>,
    pool_id: Option<PoolId>,
    err: &BlockError,
) {
    log_rejected(block_id, pool_id, "in the preliminary check", err);
}

/// Reports a rejected block once, at the level of its error (see [`rejected_block_report`]).
///
/// The layers below log the same error at trace only, so a rejected block produces one line
/// instead of a chain of identical error lines.
fn log_rejected(block_id: Id<Block>, pool_id: Option<PoolId>, origin: &str, err: &BlockError) {
    // The pool id is only meaningful for PoS blocks; it identifies the pool whose block was
    // rejected, which the error itself usually does not carry.
    let pool = pool_id.map(|pool_id| format!(" of pool {pool_id}")).unwrap_or_default();
    let (level, action, reason) = rejected_block_report(err);
    log::log!(
        level,
        "{action} block {block_id}{pool} {origin} ({reason}): {err}"
    );
}

/// The level and the wording of the report of a rejected block.
///
/// The level follows the error class, so that the log tells a misbehaving peer (`BadBlock`,
/// or `MutatedBlock` for a block whose data doesn't match its id) apart from a block that may
/// become valid later (`TemporarilyBadBlock`, e.g. a block from
/// the future, which is part of normal operation) and from a storage or invariant failure
/// of this node (`General`). Two kinds of errors are special cases of the wording only: a
/// block that this node already knows is a repeated submission rather than a failure of the
/// block or of this node, so it is reported at info, and a local orphan is stored until its
/// parent arrives rather than rejected. The classification itself is untouched, since it
/// drives the invalidation and ban logic.
fn rejected_block_report(err: &BlockError) -> (log::Level, &'static str, &'static str) {
    match err {
        BlockError::BlockAlreadyProcessed(_)
        | BlockError::BlockAlreadyExists(_)
        | BlockError::BlockIndexAlreadyExists(_) => (log::Level::Info, "Rejected", "already known"),
        BlockError::OrphanCheckFailed(OrphanCheckError::LocalOrphan) => {
            (log::Level::Info, "Deferred", "orphan")
        }
        err => match err.classify() {
            BlockProcessingErrorClass::BadBlock => {
                (log::Level::Warn, "Rejected", "error class: BadBlock")
            }
            BlockProcessingErrorClass::TemporarilyBadBlock => (
                log::Level::Info,
                "Rejected",
                "error class: TemporarilyBadBlock",
            ),
            BlockProcessingErrorClass::MutatedBlock => {
                (log::Level::Warn, "Rejected", "error class: MutatedBlock")
            }
            BlockProcessingErrorClass::General => {
                (log::Level::Error, "Rejected", "error class: General")
            }
        },
    }
}

/// A counter that enters the reckless db mode (if enabled) when going from 0 to 1 and exits it
/// when going from 1 to 0, i.e. to exit the reckless mode one has to make as many decrements as
/// there were increments.
///
/// The main purpose is to make sure the reckless mode stays enabled during bootstrapping for
/// the entire duration (i.e. for fresh blocks too).
///
/// Note: it is assumed that inc/dec are only called during bootstrapping or ibd.
struct DbRecklessModeCounter {
    counter: u32,
}

impl DbRecklessModeCounter {
    fn new() -> Self {
        Self { counter: 0 }
    }

    fn inc<S: BlockchainStorage>(
        &mut self,
        config: &ChainstateConfig,
        storage: &S,
    ) -> Result<(), chainstate_storage::Error> {
        if config.db_reckless_mode_in_ibd_enabled() {
            if self.counter == 0 {
                storage.set_reckless_mode(true)?;
            }

            self.counter = self.counter.checked_add(1).unwrap_or_else(|| {
                debug_panic_or_log!("Reckless mode counter overflow");
                self.counter
            });
        }

        Ok(())
    }

    fn dec<S: BlockchainStorage>(
        &mut self,
        config: &ChainstateConfig,
        storage: &S,
    ) -> Result<(), chainstate_storage::Error> {
        if config.db_reckless_mode_in_ibd_enabled() {
            if self.counter == 1 {
                // Switch the mode off first and only decrement on success, so that a
                // failed sync (e.g. EIO/ENOSPC right after a big IBD) can be retried
                // on a later call without underflowing the counter.
                storage.set_reckless_mode(false)?;
            }

            if self.counter > 0 {
                self.counter -= 1;
            } else {
                // Underflow: recover by attempting the switch-off anyway, so that a
                // previously failed switch-off cannot leave the node in reckless mode
                // indefinitely.
                log::warn!("Reckless mode counter underflow; retrying the switch-off");
                storage.set_reckless_mode(false)?;
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod test;
