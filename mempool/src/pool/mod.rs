// Copyright (c) 2022-2023 RBB S.r.l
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

use std::{collections::BTreeSet, num::NonZeroUsize, sync::Arc};

use chainstate::{ChainstateError, ChainstateEvent};
use common::{
    chain::{ChainConfig, GenBlock, SignedTransaction, Transaction},
    primitives::{BlockHeight, Id, time::Time},
    time_getter::TimeGetter,
};
use logging::log;
use utils::{
    debug_assert_or_log, ensure, eventhandler::EventsController, shallow_clone::ShallowClone,
};
use utils_networking::broadcaster;

use crate::{
    MempoolConfig, MempoolMaxSize, TxStatus, config,
    error::{
        BlockConstructionError, Error, MempoolPolicyError, MempoolStoreError, OrphanPoolError,
        TxCollectionError, TxValidationError,
    },
    event::{
        MempoolEvent, NewTipEvent, make_local_duplicate_tx_event, make_new_tx_accepted_event,
        make_tx_rejected_event,
    },
    tx_accumulator::{PackingStrategy, TransactionAccumulator},
    tx_options::{TrustedTrustPolicyUnsupported, TxOptions, TxTrustPolicy},
    tx_origin::TxOrigin,
};

use p2p_types::peer_id::PeerId;

use self::{
    entry::TxEntry,
    fee::Fee,
    memory_usage_estimator::MemoryUsageEstimator,
    orphans::{OrphanType, TxOrphanPool},
    tx_pool::{ReorgTxOutcome, TxAdditionOutcome, TxPool},
};

pub use self::{
    feerate::FeeRate,
    tx_pool::{AncestorScore, feerate_points, memory_usage_estimator, tx_verifier},
};

mod dependency;
mod entry;
pub mod fee;
mod feerate;
mod orphans;
mod tx_pool;
mod work_queue;

pub type WorkQueue = work_queue::WorkQueue<Id<Transaction>>;

/// Top-level mempool object.
///
/// This object co-ordinates between two main mempool components:
/// 1. Transaction pool holds validated transactions ready to be included in a block [TxPool].
/// 2. Orphan pool temporarily holds transactions for which parents are not known [TxOrphanPool].
///
/// The mempool object can exist in two distinct states - "during initial block download" and
/// "after initial block download". During ibd, tx pool and orphans pool don't yet exist and
/// an attempt to add a transaction will result in an error.
/// The main reason for the state separation is that we want to avoid calling chainstate from
/// mempool during ibd, because such calls can be very slow when chainstate is under stress (which
/// is the case during ibd), so they just contribute to mempool's lagging behind the chainstate.
pub struct Mempool<M>(MempoolState<M>);

#[allow(clippy::large_enum_variant)]
enum MempoolState<M> {
    InIbd(MempoolStateInIbd<M>),
    AfterIbd(MempoolStateAfterIbd<M>),
}

struct MempoolStateInIbd<M> {
    chain_config: Arc<ChainConfig>,
    mempool_config: MempoolConfig,
    chainstate_handle: chainstate::ChainstateHandle,
    clock: TimeGetter,
    memory_usage_estimator: M,

    events_broadcast: EventsBroadcast,
    best_block_id: Id<GenBlock>,
    max_size: MempoolMaxSize,
}

struct MempoolStateAfterIbd<M> {
    tx_pool: tx_pool::TxPool<M>,
    orphans: TxOrphanPool,
    work_queue: WorkQueue,
    events_broadcast: EventsBroadcast,
    clock: TimeGetter,
}

impl<M: MemoryUsageEstimator + ShallowClone> Mempool<M> {
    pub fn new(
        chain_config: Arc<ChainConfig>,
        mempool_config: MempoolConfig,
        chainstate_handle: chainstate::ChainstateHandle,
        clock: TimeGetter,
        memory_usage_estimator: M,
    ) -> Result<Self, Error> {
        let blocking_cs_handle =
            subsystem::blocking::BlockingHandle::new(chainstate_handle.shallow_clone());
        let (best_block_id, is_ibd) =
            blocking_cs_handle.call(|c| -> Result<_, ChainstateError> {
                Ok((c.get_best_block_id()?, c.is_initial_block_download()))
            })??;

        let mut this = Self(MempoolState::InIbd(MempoolStateInIbd {
            chain_config,
            mempool_config,
            chainstate_handle,
            clock,
            memory_usage_estimator,
            events_broadcast: EventsBroadcast::new(),
            best_block_id,
            max_size: TxPool::<M>::initial_max_size(),
        }));

        this.switch_state_if_needed(is_ibd)?;

        Ok(this)
    }

    fn switch_state_if_needed(&mut self, is_initial_block_download: bool) -> Result<(), Error> {
        match (&mut self.0, is_initial_block_download) {
            (MempoolState::InIbd(_), true) | (MempoolState::AfterIbd(_), false) => {}

            (MempoolState::InIbd(state), false) => {
                log::debug!("Switching state from InIbd to AfterIbd");

                let MempoolStateInIbd {
                    chain_config,
                    mempool_config,
                    chainstate_handle,
                    clock,
                    memory_usage_estimator,
                    events_broadcast,
                    max_size,
                    best_block_id: _,
                } = state;
                let chain_config = Arc::clone(&*chain_config);
                let mempool_config = std::mem::take(mempool_config);
                let local_orphan_pool_capacity = *mempool_config.local_orphan_pool_capacity;
                let remote_orphan_pool_capacity_per_peer =
                    *mempool_config.remote_orphan_pool_capacity_per_peer;
                let outbound_remote_orphan_pool_capacity_per_peer =
                    *mempool_config.outbound_remote_orphan_pool_capacity_per_peer;
                let chainstate_handle = chainstate_handle.shallow_clone();
                let clock = clock.shallow_clone();
                let memory_usage_estimator = memory_usage_estimator.shallow_clone();
                let events_broadcast = std::mem::replace(events_broadcast, EventsBroadcast::new());

                let mut tx_pool = TxPool::new(
                    chain_config,
                    mempool_config,
                    chainstate_handle,
                    clock.clone(),
                    memory_usage_estimator,
                )?;
                tx_pool.set_max_size(*max_size)?;

                *self = Self(MempoolState::AfterIbd(MempoolStateAfterIbd {
                    tx_pool,
                    orphans: orphans::TxOrphanPool::new(
                        local_orphan_pool_capacity,
                        remote_orphan_pool_capacity_per_peer,
                        outbound_remote_orphan_pool_capacity_per_peer,
                    ),
                    work_queue: WorkQueue::new(),
                    events_broadcast,
                    clock,
                }));
            }
            (MempoolState::AfterIbd(_), true) => {
                log::error!(
                    "Received chainstate's IBD flag is true while mempool has already switched from IBD"
                );
            }
        }

        Ok(())
    }
}

impl<M> Mempool<M> {
    fn events_broadcast_mut(&mut self) -> &mut EventsBroadcast {
        match &mut self.0 {
            MempoolState::InIbd(state) => &mut state.events_broadcast,
            MempoolState::AfterIbd(state) => &mut state.events_broadcast,
        }
    }

    fn clock(&self) -> &TimeGetter {
        match &self.0 {
            MempoolState::InIbd(state) => &state.clock,
            MempoolState::AfterIbd(state) => &state.clock,
        }
    }

    #[cfg(test)]
    fn orphans_count(&self) -> usize {
        match &self.0 {
            MempoolState::InIbd(_) => 0,
            MempoolState::AfterIbd(state) => state.orphans.len(),
        }
    }

    #[cfg(test)]
    fn work_queue_total_len(&self) -> usize {
        match &self.0 {
            MempoolState::InIbd(_) => 0,
            MempoolState::AfterIbd(state) => state.work_queue.total_len(),
        }
    }

    #[cfg(test)]
    fn is_initial_block_download(&self) -> bool {
        match &self.0 {
            MempoolState::InIbd(_) => true,
            MempoolState::AfterIbd(_) => false,
        }
    }

    pub fn subscribe_to_events(&mut self, handler: Arc<dyn Fn(MempoolEvent) + Send + Sync>) {
        self.events_broadcast_mut().subscribe_to_events(handler)
    }

    pub fn subscribe_to_event_broadcast(&mut self) -> broadcaster::Receiver<MempoolEvent> {
        self.events_broadcast_mut().subscribe_to_event_broadcast()
    }

    pub fn on_peer_disconnected(&mut self, peer_id: p2p_types::PeerId) {
        match &mut self.0 {
            MempoolState::InIbd(_) => {}
            MempoolState::AfterIbd(state) => {
                state.orphans.remove_by_peer_id(peer_id);
                state.work_queue.remove_peer(peer_id);
            }
        }
    }

    pub fn get_all_in_insertion_order(&self) -> Vec<SignedTransaction> {
        match &self.0 {
            MempoolState::InIbd(_) => Vec::new(),
            MempoolState::AfterIbd(state) => state.tx_pool.get_all_in_insertion_order(),
        }
    }

    /// Return up to `max_count` transactions in the insertion order, starting strictly
    /// after `after` (from the beginning when `after` is `None`); see the
    /// tx-pool method for the page and the cursor semantics.
    pub fn get_in_insertion_order(
        &self,
        after: Option<&Id<Transaction>>,
        max_count: usize,
    ) -> Result<Vec<SignedTransaction>, crate::rpc::MempoolRpcError> {
        match &self.0 {
            // The pool is empty during IBD, so any supplied cursor is necessarily
            // stale — report it per the documented contract instead of returning
            // a silently empty page.
            MempoolState::InIbd(_) => match after {
                Some(tx_id) => Err(crate::rpc::MempoolRpcError::CursorExpired { tx_id: *tx_id }),
                None => Ok(Vec::new()),
            },
            MempoolState::AfterIbd(state) => state.tx_pool.get_in_insertion_order(after, max_count),
        }
    }

    pub fn get_all_by_descendant_score(&self) -> Vec<SignedTransaction> {
        match &self.0 {
            MempoolState::InIbd(_) => Vec::new(),
            MempoolState::AfterIbd(state) => state.tx_pool.get_all_by_descendant_score(),
        }
    }

    pub fn contains_transaction(&self, tx_id: &Id<Transaction>) -> bool {
        match &self.0 {
            MempoolState::InIbd(_) => false,
            MempoolState::AfterIbd(state) => state.tx_pool.contains_transaction(tx_id),
        }
    }

    pub fn transaction(&self, id: &Id<Transaction>) -> Option<&SignedTransaction> {
        match &self.0 {
            MempoolState::InIbd(_) => None,
            MempoolState::AfterIbd(state) => state.tx_pool.transaction(id),
        }
    }

    pub fn contains_orphan_transaction(&self, id: &Id<Transaction>) -> bool {
        match &self.0 {
            MempoolState::InIbd(_) => false,
            MempoolState::AfterIbd(state) => state.orphans.contains(id),
        }
    }

    pub fn orphan_transaction(&self, id: &Id<Transaction>) -> Option<&SignedTransaction> {
        match &self.0 {
            MempoolState::InIbd(_) => None,
            MempoolState::AfterIbd(state) => state.orphans.get(id).map(TxEntry::transaction),
        }
    }

    pub fn get_all_orphan_transaction_ids(&self) -> Vec<Id<Transaction>> {
        match &self.0 {
            MempoolState::InIbd(_) => Vec::new(),
            MempoolState::AfterIbd(state) => state.orphans.get_all_transaction_ids(),
        }
    }

    pub fn best_block_id(&self) -> Id<GenBlock> {
        match &self.0 {
            MempoolState::InIbd(state) => state.best_block_id,
            MempoolState::AfterIbd(state) => state.tx_pool.best_block_id(),
        }
    }

    pub fn chainstate_handle(&self) -> &chainstate::ChainstateHandle {
        match &self.0 {
            MempoolState::InIbd(state) => &state.chainstate_handle,
            MempoolState::AfterIbd(state) => state.tx_pool.chainstate_handle(),
        }
    }

    pub fn mempool_config(&self) -> &MempoolConfig {
        match &self.0 {
            MempoolState::InIbd(state) => &state.mempool_config,
            MempoolState::AfterIbd(state) => state.tx_pool.mempool_config(),
        }
    }

    pub fn has_work(&self) -> bool {
        match &self.0 {
            MempoolState::InIbd(_) => false,
            MempoolState::AfterIbd(state) => !state.work_queue.is_empty(),
        }
    }
}

impl<M: MemoryUsageEstimator> MempoolStateAfterIbd<M> {
    /// Add transaction to transaction pool if valid or orphan pool if it's a possible orphan.
    pub fn add_transaction(&mut self, transaction: TxEntry) -> Result<TxStatus, Error> {
        match transaction.options().trust_policy() {
            TxTrustPolicy::Trusted => {
                // The policy-check bypass this value describes was never implemented; reject
                // it instead of silently applying the standard checks (which would hide the
                // mismatch between the documented and the actual behavior).
                return Err(TrustedTrustPolicyUnsupported.into());
            }
            TxTrustPolicy::Untrusted => (),
        }

        let mut finalizer = TxFinalizer::new(
            &mut self.orphans,
            &self.clock,
            &mut self.work_queue,
            TxFinalizerEventsMode::Broadcast(&mut self.events_broadcast),
        );

        self.tx_pool.add_transaction(transaction, |outcome, tx_pool| {
            finalizer.finalize_tx(tx_pool, outcome)
        })?
    }
}

// Mempool Interface
impl<M: MemoryUsageEstimator> Mempool<M> {
    /// Add transaction to transaction pool if valid or orphan pool if it's a possible orphan.
    pub fn add_transaction(&mut self, transaction: TxEntry) -> Result<TxStatus, Error> {
        match &mut self.0 {
            MempoolState::InIbd(_) => Err(TxValidationError::AddedDuringIBD.into()),
            MempoolState::AfterIbd(state) => state.add_transaction(transaction),
        }
    }

    /// Make transaction entry out of a signed transaction.
    pub fn make_entry<O: crate::tx_origin::IsOrigin>(
        &self,
        tx: SignedTransaction,
        origin: O,
        options: TxOptions,
    ) -> TxEntry<O> {
        let creation_time = self.clock().get_time();
        TxEntry::new(tx, creation_time, origin, options)
    }

    pub fn perform_work_unit(&mut self) {
        let state = match &mut self.0 {
            MempoolState::InIbd(_) => {
                return;
            }
            MempoolState::AfterIbd(state) => state,
        };

        log::trace!("Performing orphan processing work");

        let orphan = state.work_queue.pick(|peer, orphan_id| {
            log::debug!("Processing orphan tx {orphan_id:x} coming from peer {peer}");

            match state.orphans.entry(&orphan_id) {
                Some(orphan) if orphan.is_ready() => {
                    // Take the transaction out of orphan pool and pass it to the processing code.
                    Some(Ok(orphan.take()))
                }
                Some(_orphan) => {
                    // Not all prerequisites are satisfied. The tx stays in the orphan pool.
                    Some(Err(orphan_id))
                }
                None => {
                    // The orphan may have been kicked out of the pool in the meantime.
                    // Return with `None` in that case to indicate we're not really doing any work.
                    log::debug!("Orphan tx {orphan_id:x} no longer in the pool");
                    None
                }
            }
        });

        match orphan {
            Some(Ok(orphan)) => {
                let orphan_id = *orphan.tx_id();
                log::trace!("Re-processing orphan transaction {orphan_id:x}");
                if let Err(err) = state.add_transaction(orphan) {
                    log::debug!("Orphan transaction {orphan_id:x} evicted: {err}");
                }
            }
            Some(Err(orphan_id)) => log::trace!("Orphan tx {orphan_id:x} not ready"),
            None => log::trace!("No orphan processing work left to do"),
        }
    }

    pub fn max_size(&self) -> MempoolMaxSize {
        match &self.0 {
            MempoolState::InIbd(state) => state.max_size,
            MempoolState::AfterIbd(state) => state.tx_pool.max_size(),
        }
    }

    pub fn set_size_limit(&mut self, max_size: MempoolMaxSize) -> Result<(), Error> {
        match &mut self.0 {
            MempoolState::InIbd(state) => state.max_size = max_size,
            MempoolState::AfterIbd(state) => state.tx_pool.set_max_size(max_size)?,
        };

        Ok(())
    }

    pub fn memory_usage(&self) -> usize {
        match &self.0 {
            MempoolState::InIbd(_) => 0,
            MempoolState::AfterIbd(state) => state.tx_pool.memory_usage(),
        }
    }

    pub fn get_fee_rate(&self, in_top_x_mb: usize) -> FeeRate {
        match &self.0 {
            MempoolState::InIbd(state) => TxPool::<M>::get_initial_fee_rate(&state.mempool_config),
            MempoolState::AfterIbd(state) => state.tx_pool.get_fee_rate(in_top_x_mb),
        }
    }

    pub fn get_fee_rate_points(
        &self,
        num_points: NonZeroUsize,
    ) -> Result<Vec<(usize, FeeRate)>, MempoolPolicyError> {
        match &self.0 {
            MempoolState::InIbd(state) => {
                TxPool::<M>::get_initial_fee_rate_points(&state.mempool_config)
            }
            MempoolState::AfterIbd(state) => state.tx_pool.get_fee_rate_points(num_points),
        }
    }

    pub fn collect_txs(
        &self,
        tx_accumulator: Box<dyn TransactionAccumulator>,
        transaction_ids: Vec<Id<Transaction>>,
        packing_strategy: PackingStrategy,
    ) -> Result<Option<Box<dyn TransactionAccumulator>>, BlockConstructionError> {
        match &self.0 {
            MempoolState::InIbd(_) => Ok(None),
            MempoolState::AfterIbd(state) => {
                state.tx_pool.collect_txs(tx_accumulator, transaction_ids, packing_strategy)
            }
        }
    }

    pub fn get_best_tx_ids_by_score_and_ancestry(
        &self,
        tx_ids: &BTreeSet<Id<Transaction>>,
        tx_count: usize,
    ) -> Result<Vec<Id<Transaction>>, TxCollectionError> {
        match &self.0 {
            MempoolState::InIbd(_) => {
                // The mempool is empty during IBD; return an error if `tx_ids` is non-empty,
                // so that the function's contract is the same in and out of IBD.
                if let Some(tx_id) = tx_ids.first() {
                    Err(MempoolStoreError::TxEntryNotFound(*tx_id).into())
                } else {
                    Ok(Vec::new())
                }
            }
            MempoolState::AfterIbd(state) => {
                state.tx_pool.get_best_tx_ids_by_score_and_ancestry(tx_ids, tx_count)
            }
        }
    }

    pub fn get_tx_score(&self, tx_id: &Id<Transaction>) -> Result<Option<AncestorScore>, Error> {
        match &self.0 {
            MempoolState::InIbd(_) => Ok(None),
            MempoolState::AfterIbd(state) => state.tx_pool.get_tx_score(tx_id),
        }
    }
}

// Mempool Event Reactions
impl<M: MemoryUsageEstimator + ShallowClone> Mempool<M> {
    pub fn process_chainstate_event(&mut self, evt: ChainstateEvent) -> Result<(), Error> {
        log::debug!("Processing chainstate event {evt:?}");
        match evt {
            ChainstateEvent::NewTip {
                id,
                height,
                is_initial_block_download,
            } => self.on_new_tip(id, height, is_initial_block_download)?,
        };
        Ok(())
    }

    fn on_new_tip(
        &mut self,
        block_id: Id<GenBlock>,
        height: BlockHeight,
        is_initial_block_download: bool,
    ) -> Result<(), Error> {
        self.switch_state_if_needed(is_initial_block_download)?;

        match &mut self.0 {
            MempoolState::InIbd(state) => {
                log::debug!("New tip {block_id:x} at height {height} (InIbd)");

                state.best_block_id = block_id;
            }
            MempoolState::AfterIbd(state) => {
                // The rebuild below may enqueue orphans for reprocessing (e.g. parked
                // orphans whose missing parents have just been mined into connected blocks
                // or re-added from disconnected ones). Pump a bounded number of work units
                // afterwards so they don't have to wait for an external trigger, while
                // keeping per-event processing latency bounded; the rest stays in the work
                // queue for the round-based scheduler.
                const MAX_WORK_UNITS_PER_TIP: usize = 64;

                log::debug!("New tip {block_id:x} at height {height} (AfterIbd)");

                let mut finalizer = TxFinalizer::new(
                    &mut state.orphans,
                    &state.clock,
                    &mut state.work_queue,
                    TxFinalizerEventsMode::Silent,
                );

                state.tx_pool.reorg(block_id, height, |outcome, tx_pool| {
                    match outcome {
                        ReorgTxOutcome::Addition(outcome) => {
                            match finalizer.finalize_tx(tx_pool, outcome) {
                                Ok(status) => {
                                    log::debug!("Transaction status after reorg: {status}")
                                }
                                Err(error) => {
                                    log::debug!(
                                        "Transaction no longer validates after reorg: {error}"
                                    )
                                }
                            }
                        }
                        ReorgTxOutcome::ConnectedTransaction(tx) => {
                            // The children of mined transactions may have become promotable.
                            finalizer.enqueue_children(&tx);
                        }
                    }
                })?;

                for _ in 0..MAX_WORK_UNITS_PER_TIP {
                    if !self.has_work() {
                        break;
                    }
                    self.perform_work_unit();
                }
            }
        };

        let event = NewTipEvent::new(block_id, height).into();
        self.events_broadcast_mut().broadcast(event);

        Ok(())
    }
}

struct EventsBroadcast {
    events_controller: EventsController<MempoolEvent>,
    events_broadcaster: broadcaster::Broadcaster<MempoolEvent>,
}

impl EventsBroadcast {
    fn new() -> Self {
        Self {
            events_controller: EventsController::new(),
            events_broadcaster: broadcaster::Broadcaster::new(),
        }
    }

    fn subscribe_to_events(&mut self, handler: Arc<dyn Fn(MempoolEvent) + Send + Sync>) {
        self.events_controller.subscribe_to_events(handler)
    }

    fn subscribe_to_event_broadcast(&mut self) -> broadcaster::Receiver<MempoolEvent> {
        self.events_broadcaster.subscribe()
    }

    fn broadcast(&mut self, event: MempoolEvent) {
        self.events_broadcaster.broadcast(&event);
        self.events_controller.broadcast(event);
    }
}

/// [TxFinalizer] holds data needed to finalize the transaction processing after it's been processed
/// by the transaction pool.
///
/// Here, finalization refers to the part of transaction processing that happens after the
/// transaction has been processed by the transaction pool but is not the responsibility of the
/// transaction pool. Examples include emitting transaction processing events or attempting to
/// place a rejected transaction into the orphan pool.
struct TxFinalizer<'a> {
    orphan_pool: &'a mut TxOrphanPool,
    cur_time: Time,
    work_queue: &'a mut WorkQueue,
    events_mode: TxFinalizerEventsMode<'a>,
}

enum TxFinalizerEventsMode<'a> {
    Silent,
    Broadcast(&'a mut EventsBroadcast),
}

// Sentinel peer ID used to enqueue local-origin orphans for processing. Real peer IDs start
// from 1 (see `PeerId::new`), so the sentinel never collides with an actual peer.
pub(crate) const LOCAL_ORIGIN_PEER_ID: PeerId = PeerId::from_u64(0);

impl<'a> TxFinalizer<'a> {
    pub fn new(
        orphan_pool: &'a mut TxOrphanPool,
        clock: &TimeGetter,
        work_queue: &'a mut WorkQueue,
        events_mode: TxFinalizerEventsMode<'a>,
    ) -> Self {
        Self {
            orphan_pool,
            cur_time: clock.get_time(),
            work_queue,
            events_mode,
        }
    }

    pub fn finalize_tx<M: MemoryUsageEstimator>(
        &mut self,
        tx_pool: &TxPool<M>,
        outcome: TxAdditionOutcome,
    ) -> crate::Result<TxStatus> {
        match outcome {
            TxAdditionOutcome::Added { transaction } => {
                let tx_id = *transaction.tx_id();
                log::trace!("Added transaction {tx_id:x}");

                self.enqueue_children(transaction.tx_entry());

                match &mut self.events_mode {
                    TxFinalizerEventsMode::Silent => {}
                    TxFinalizerEventsMode::Broadcast(events_broadcast) => {
                        let relay_policy = transaction.tx_entry().options().relay_policy();
                        let origin = transaction.tx_entry().origin();
                        let event = make_new_tx_accepted_event(tx_id, relay_policy, origin);

                        events_broadcast.broadcast(event.into());
                    }
                }

                Ok(TxStatus::InMempool)
            }
            TxAdditionOutcome::Duplicate {
                existing_transaction,
                new_transaction,
            } => {
                debug_assert_or_log!(
                    existing_transaction.tx_id() == new_transaction.tx_id(),
                    "Duplicate tx has different id"
                );
                let tx_id = *existing_transaction.tx_id();
                log::trace!("Duplicate transaction {tx_id:x}");

                match &mut self.events_mode {
                    TxFinalizerEventsMode::Silent => {}
                    TxFinalizerEventsMode::Broadcast(events_broadcast) => {
                        let relay_policy = new_transaction.options().relay_policy();
                        let origin = new_transaction.origin();

                        // Even if the new tx is a duplicate, if it has the local origin, broadcast
                        // the event anyway (p2p will want to re-relay it if it's relayable).
                        if let Some(event) =
                            make_local_duplicate_tx_event(tx_id, relay_policy, origin)
                        {
                            events_broadcast.broadcast(event.into());
                        }
                    }
                }

                Ok(TxStatus::InMempoolDuplicate)
            }
            TxAdditionOutcome::Rejected { transaction, error } => {
                let tx_id = *transaction.tx_id();
                let origin = transaction.origin();
                log::trace!(
                    "Rejected transaction {tx_id} with error {error}. Checking orphan status"
                );

                self.try_add_orphan(tx_pool, transaction, error)
                    .inspect_err(|err| match &mut self.events_mode {
                        TxFinalizerEventsMode::Silent => {}
                        TxFinalizerEventsMode::Broadcast(events_broadcast) => {
                            let event = make_tx_rejected_event(tx_id, err.clone(), origin);
                            let event = event.into();
                            events_broadcast.broadcast(event);
                        }
                    })
            }
        }
    }

    /// Enqueue orphan children of given transaction
    pub fn enqueue_children(&mut self, tx: &TxEntry) {
        for orphan in self.orphan_pool.children_of(tx) {
            let orphan_id = *orphan.tx_id();
            // Local-origin orphans have no peer; enqueue them under the sentinel peer ID so
            // that they still get picked up for processing.
            let peer_id = match orphan.origin() {
                TxOrigin::Remote(remote_origin) => remote_origin.peer_id(),
                TxOrigin::Local(_) => LOCAL_ORIGIN_PEER_ID,
            };
            if self.work_queue.insert(peer_id, orphan_id) {
                log::trace!(
                    "Added orphan {orphan_id:x} originating in {} to the work queue",
                    orphan.origin()
                );
            }
        }
    }

    pub fn try_add_orphan<M: MemoryUsageEstimator>(
        &mut self,
        tx_pool: &TxPool<M>,
        transaction: TxEntry,
        error: chainstate::ConnectTransactionError,
    ) -> Result<TxStatus, Error> {
        let orphan_type = OrphanType::from_error(error)?;
        // Reclaim capacity from expired entries before evaluating the policy. The quota
        // checks below read current occupancy; without this sweep a peer whose parked
        // orphans have all expired would be rejected against stale counts until some
        // other event sweeps the pool.
        self.orphan_pool.remove_expired(self.cur_time);
        let transaction = self.check_orphan_pool_policy(transaction, orphan_type, tx_pool)?;
        Ok(self.orphan_pool.insert_and_enforce_limits(transaction, self.cur_time)?)
    }

    /// Evaluate the orphan-pool admission policy. Occupancy must be fresh: expired entries
    /// count against the caps unless swept first, and the only caller
    /// ([`Self::try_add_orphan`]) sweeps immediately before calling this.
    fn check_orphan_pool_policy<M: MemoryUsageEstimator>(
        &self,
        transaction: TxEntry,
        orphan_type: OrphanType,
        tx_pool: &TxPool<M>,
    ) -> Result<TxEntry, OrphanPoolError> {
        // Only remote transactions are allowed in the orphan pool, unless local orphans are
        // explicitly enabled in the mempool config.
        if let TxOrigin::Local(local_origin) = transaction.origin() {
            if !*tx_pool.mempool_config().allow_local_orphans {
                return Err(OrphanPoolError::NotSupportedForLocalOrigin(local_origin));
            }

            // Keep local-origin orphans from crowding out remote peers' orphans. Resubmissions
            // of already-parked transactions bypass the capacity check so that they keep
            // yielding the idempotent `InOrphanPoolDuplicate` status instead of an error.
            let local_capacity = *tx_pool.mempool_config().local_orphan_pool_capacity;
            if !self.orphan_pool.contains(transaction.tx_id())
                && self.orphan_pool.local_len() >= local_capacity
            {
                return Err(OrphanPoolError::LocalCapacityExceeded(local_capacity));
            }
        }

        // Keep any single remote peer from filling the shared orphan pool and starving other
        // peers' orphans out of it. Inbound connections from one IP address count as one peer
        // here (their origins share one key), so opening fresh connections cannot multiply a
        // peer's share of the pool. Outbound (node-selected) peers get a larger share. Same as
        // the local check above, resubmissions of already-parked transactions bypass the
        // capacity check so that they keep yielding the idempotent `InOrphanPoolDuplicate`
        // status instead of an error.
        if let TxOrigin::Remote(remote_origin) = transaction.origin() {
            // Admission and eviction must agree on the origin's tier. The pool records the
            // tier per origin (upgrade-only, see `TxOrphanPoolMaps::insert`); the
            // newcomer's own outbound flag can only raise the admitted tier, and the pool
            // then records that upgrade on insert, so the reservation protecting the
            // origin never lags behind the quota its entries were admitted under.
            let recorded_capacity = self.orphan_pool.origin_reservation(&transaction.origin());
            let entry_tier_capacity = if transaction.options().origin_peer_is_outbound() {
                *tx_pool.mempool_config().outbound_remote_orphan_pool_capacity_per_peer
            } else {
                *tx_pool.mempool_config().remote_orphan_pool_capacity_per_peer
            };
            let per_peer_capacity = recorded_capacity.max(entry_tier_capacity);
            if !self.orphan_pool.contains(transaction.tx_id())
                && self.orphan_pool.origin_len(transaction.origin()) >= per_peer_capacity
            {
                return Err(OrphanPoolError::RemoteCapacityExceeded(
                    remote_origin,
                    per_peer_capacity,
                ));
            }
        }

        // Avoid too large transactions in orphan pool. The orphan pool is limited by the number of
        // transactions but we don't want it to take up too much space due to large txns either.
        let size: usize = transaction.size().into();
        ensure!(
            size <= config::MAX_ORPHAN_TX_SIZE,
            OrphanPoolError::TooLarge(size, config::MAX_ORPHAN_TX_SIZE),
        );

        // Account nonces are supposed to be consecutive. If the distance between the expected and
        // given nonce is too large, the transaction is not accepted into the orphan pool.
        if let OrphanType::AccountNonceGap(gap) = orphan_type {
            ensure!(
                gap <= config::MAX_ORPHAN_ACCOUNT_GAP,
                OrphanPoolError::NonceGapTooLarge(gap),
            );
        }

        tx_pool.orphan_rbf_checks(&transaction)?;

        Ok(transaction)
    }
}

#[cfg(test)]
mod tests;
