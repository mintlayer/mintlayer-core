// Copyright (c) 2021-2023 RBB S.r.l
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
    collections::{BTreeSet, VecDeque},
    time::{Duration, Instant},
};

use tokio::{
    sync::mpsc::{Receiver, UnboundedReceiver, UnboundedSender},
    time::MissedTickBehavior,
};

use common::{
    chain::Transaction,
    primitives::{Id, Idable},
    time_getter::{MonotonicTimeGetter, TimeGetter},
};
use logging::log;
use mempool::{MempoolHandle, TxOptions};
use networking::types::ConnectionDirection;
use randomness::make_pseudo_rng;
use serialization::Encode;
use utils::{const_value::ConstValue, sender_with_id::MpscUnboundedSenderWithId, sync::Arc};

use crate::{
    MessagingService, PeerManagerEvent, Result,
    config::P2pConfig,
    error::{P2pError, ProtocolError},
    message::{TransactionResponse, TransactionSyncMessage},
    net::{
        NetworkingService,
        types::services::{Service, Services},
    },
    sync::{
        BoxedObserver,
        chainstate_handle::ChainstateHandle,
        peer_common::{
            KnownTransactions, disconnect_peer_on_task_failure, handle_message_processing_result,
        },
    },
    types::peer_id::PeerId,
    types::socket_address::SocketAddress,
    utils::rate_limiter::RateLimiter,
};

use super::requested_transactions::RequestedTransactions;

pub const TX_RELAY_DELAY_INTERVAL_INBOUND: Duration = Duration::from_secs(5);
pub const TX_RELAY_DELAY_INTERVAL_OUTBOUND: Duration = Duration::from_secs(2);

/// The rate of unsolicited `TransactionResponse` messages tolerated from a peer without a
/// punishment (in tokens per second).
///
/// We can't punish unsolicited responses outright, because we purge
/// `requested_transactions` from time to time, so a response can be "solicited" but
/// forgotten. This rate bounds the volume of such forgotten responses that is tolerated
/// while keeping a flood of these messages (one per ~40-byte frame) from being processed
/// and logged at an unbounded rate.
const UNSOLICITED_TX_RESPONSES_RATE_PER_SECOND: f64 = 0.1;
/// The initial token count of the unsolicited `TransactionResponse` rate limiter.
pub const UNSOLICITED_TX_RESPONSES_INITIAL_TOKENS: u32 = 10;
/// The bucket size of the unsolicited `TransactionResponse` rate limiter.
const UNSOLICITED_TX_RESPONSES_BUCKET_SIZE: u32 = 10;

/// How often the tx serving budget is re-checked while waiting for it to refill (see
/// `acquire_tx_serving_budget`). The waiting itself is what paces the serving rate to
/// `tx_serving_refill_rate`, so the interval only bounds the extra latency added on top
/// of the theoretical wait.
const TX_SERVING_BUDGET_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Interval between consecutive batches when `transactions_to_announce` exceeds
/// `MAX_TX_ANNOUNCEMENTS_PER_BATCH`.
const TX_ANNOUNCEMENT_BATCH_INTERVAL: Duration = Duration::from_millis(50);

/// Maximum number of `NewTransaction` announcements sent to the backend command channel
/// per batch so a large mempool backlog cannot overflow `BACKEND_CMD_CHAN_BUF_SIZE`.
pub const MAX_TX_ANNOUNCEMENTS_PER_BATCH: usize = 16;

/// Hard cap on queued transaction announcements held per peer.
const MAX_PENDING_TX_ANNOUNCEMENTS: usize = 10_000;

/// Hard bounds on queued transaction responses awaiting serving budget per peer.
const MAX_PENDING_TX_RESPONSES: usize = 128;
const MAX_PENDING_TX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

struct PendingTxResponse {
    tx_id: Id<Transaction>,
    response: TransactionResponse,
    will_send_tx: bool,
    served_weight: u32,
}

/// The number of recently served transaction ids tracked per peer for duplicate request
/// detection; see `RecentlyServedTransactions`.
const RECENTLY_SERVED_TX_IDS_LIMIT: usize = 1000;

/// A bounded FIFO set of the transaction ids recently served to a peer.
///
/// It is used to punish repeated requests for the same transaction: an honest peer
/// requests a transaction at most once per connection (it then has the transaction,
/// and a re-announced id is untracked again; see `announce_transactions`), so a
/// repeated request for a recently served id accrues ban score through
/// `ProtocolError::DuplicatedTransactionRequest`, bounding the request rate of a
/// transaction-flood peer regardless of its serving budget.
///
/// Only ids of transactions actually served (`TransactionResponse::Found`) are tracked.
/// `NotFound` responses are not: they don't amplify (their encoded size is close to
/// the request size), so tracking them would only punish a peer that didn't receive
/// the transaction (e.g. its mempool evicted it) and asked for it again.
///
/// The tracking is exact, unlike the `known_transactions` rolling filter, which may
/// forget ids, because a punishment must not be evadable. The memory use is still
/// bounded: once [`RECENTLY_SERVED_TX_IDS_LIMIT`] ids are tracked, the oldest one is
/// forgotten. Eviction is not cheaply exploitable either: to forget an id it wants to
/// re-request, a peer first has to get that many other transactions served, which is
/// metered by the tx serving budget (see `tx_serve_rate_limiter`).
struct RecentlyServedTransactions {
    /// Fast membership check over `order`.
    ids: BTreeSet<Id<Transaction>>,
    /// The tracked ids in insertion order; bounded to `limit`.
    order: VecDeque<Id<Transaction>>,
    /// The maximum number of tracked ids.
    limit: usize,
}

impl RecentlyServedTransactions {
    fn new(limit: usize) -> Self {
        Self {
            ids: BTreeSet::new(),
            order: VecDeque::with_capacity(limit),
            limit,
        }
    }

    fn contains(&self, tx_id: &Id<Transaction>) -> bool {
        self.ids.contains(tx_id)
    }

    /// Stops tracking `tx_id` (a no-op if it wasn't tracked).
    fn remove(&mut self, tx_id: &Id<Transaction>) {
        if self.ids.remove(tx_id) {
            let index = self
                .order
                .iter()
                .position(|id| id == tx_id)
                .expect("A tracked id must be present in the order queue");
            self.order.remove(index);
        }
    }

    fn insert(&mut self, tx_id: Id<Transaction>) {
        if self.ids.insert(tx_id) {
            if self.order.len() >= self.limit {
                let evicted = self
                    .order
                    .pop_front()
                    .expect("The order length cannot be smaller than the limit");
                self.ids.remove(&evicted);
            }
            self.order.push_back(tx_id);
        }
    }
}

#[cfg(test)]
mod recently_served_transactions_tests {
    use super::*;

    fn tx_id(counter: u8) -> Id<Transaction> {
        let mut id_bytes = [0u8; 32];
        id_bytes[0] = counter;
        common::primitives::H256(id_bytes).into()
    }

    #[test]
    fn tracks_inserted_ids_without_duplicates() {
        let mut served = RecentlyServedTransactions::new(RECENTLY_SERVED_TX_IDS_LIMIT);
        let id = tx_id(1);
        assert!(!served.contains(&id));
        served.insert(id);
        assert!(served.contains(&id));
        // A repeated insert of an already tracked id is a no-op.
        served.insert(id);
        assert!(served.contains(&id));
        assert_eq!(served.order.len(), 1);
    }

    #[test]
    fn forgets_the_oldest_id_once_the_limit_is_reached() {
        let mut served = RecentlyServedTransactions::new(2);
        served.insert(tx_id(1));
        served.insert(tx_id(2));
        assert!(served.contains(&tx_id(1)));
        // Inserting a third id evicts the oldest one.
        served.insert(tx_id(3));
        assert!(!served.contains(&tx_id(1)));
        assert!(served.contains(&tx_id(2)));
        assert!(served.contains(&tx_id(3)));
        assert_eq!(served.order.len(), 2);
    }

    #[test]
    fn forgets_a_removed_id() {
        let mut served = RecentlyServedTransactions::new(2);
        served.insert(tx_id(1));
        served.insert(tx_id(2));
        // Removing an untracked id is a no-op.
        served.remove(&tx_id(3));
        assert!(served.contains(&tx_id(1)));
        assert!(served.contains(&tx_id(2)));

        served.remove(&tx_id(1));
        assert!(!served.contains(&tx_id(1)));
        assert!(served.contains(&tx_id(2)));
        assert_eq!(served.order.len(), 1);

        // The freed slot is reusable without evicting the remaining id.
        served.insert(tx_id(3));
        assert!(served.contains(&tx_id(2)));
        assert!(served.contains(&tx_id(3)));
        assert_eq!(served.order.len(), 2);
    }
}

struct TxAnnouncementSchedule {
    next_announcement_at: Instant,
    next_batch_at: Option<tokio::time::Instant>,
}

impl TxAnnouncementSchedule {
    fn new(next_announcement_at: Instant) -> Self {
        Self {
            next_announcement_at,
            next_batch_at: None,
        }
    }

    fn batch_sleep_deadline(&self) -> Option<tokio::time::Instant> {
        self.next_batch_at
    }

    fn clear_batch_wait(&mut self) {
        self.next_batch_at = None;
    }

    fn expire_batch_wait_if_ready(&mut self, instant_now: tokio::time::Instant) {
        if let Some(deadline) = self.next_batch_at
            && instant_now >= deadline
        {
            self.next_batch_at = None;
        }
    }

    fn should_announce(&self, now: Instant) -> bool {
        self.next_batch_at.is_none() && now >= self.next_announcement_at
    }

    fn on_batch_sent(
        &mut self,
        now: Instant,
        instant_now: tokio::time::Instant,
        has_remaining: bool,
        next_delay: impl FnOnce() -> Duration,
    ) {
        if has_remaining {
            self.next_batch_at = Some(instant_now + TX_ANNOUNCEMENT_BATCH_INTERVAL);
            self.next_announcement_at = now;
        } else {
            self.next_batch_at = None;
            self.next_announcement_at = now + next_delay();
        }
    }
}

#[derive(Debug, Clone)]
pub enum PeerTransactionSyncManagerLocalEvent {
    /// SyncManager got a tx from the mempool that should be relayed to other peers
    /// (the tx is not necessarily a new one).
    MempoolRelayableTx(Id<Transaction>),

    /// There are some unconfirmed local txs that need to be re-announced.
    UnconfirmedLocalTxsReannouncement(Arc<BTreeSet<Id<Transaction>>>),
}

#[derive(Debug, Clone)]
pub enum PeerTransactionSyncManagerLocalNotification {
    /// The transaction has been sent to the peer.
    TransactionSent(Id<Transaction>),
}

type PeerTransactionSyncManagerLocalNotificationSender =
    MpscUnboundedSenderWithId<PeerId, PeerTransactionSyncManagerLocalNotification>;

// TODO: Take into account the chain work when syncing.
/// Transaction sync manager.
///
/// Syncing logic runs in a separate task for each peer.
pub struct PeerTransactionSyncManager<T: NetworkingService> {
    id: ConstValue<PeerId>,
    p2p_config: Arc<P2pConfig>,
    common_services: Services,
    direction: ConnectionDirection,
    chainstate_handle: ChainstateHandle,
    mempool_handle: MempoolHandle,
    peer_mgr_event_sender: UnboundedSender<PeerManagerEvent>,
    messaging_handle: T::MessagingHandle,
    sync_msg_receiver: Receiver<TransactionSyncMessage>,
    local_event_receiver: UnboundedReceiver<PeerTransactionSyncManagerLocalEvent>,
    local_notification_sender: PeerTransactionSyncManagerLocalNotificationSender,
    monotonic_time_getter: MonotonicTimeGetter,
    time_getter: TimeGetter,

    /// A rolling filter of all known transactions (sent to us or sent by us)
    known_transactions: KnownTransactions,

    /// This tracks transactions that we've requested from this peer but for which we haven't
    /// received a response yet.
    requested_transactions: RequestedTransactions,

    /// Token bucket bounding the rate of unsolicited `TransactionResponse` messages that
    /// is tolerated without a ban score penalty; see
    /// `UNSOLICITED_TX_RESPONSES_RATE_PER_SECOND` for details.
    unsolicited_tx_responses_rate_limiter: RateLimiter,

    /// A per-peer token bucket limiting the amount of transaction data served to the peer
    /// in response to its `TransactionRequest` messages.
    ///
    /// The purpose is to prevent bandwidth amplification (a 37-byte request yields a
    /// response that carries a whole transaction, which can be up to about a block size)
    /// and the associated egress memory growth caused by peers that spam requests without
    /// reading the responses. Each response costs its encoded size in bytes; the bucket
    /// accrues at `tx_serving_refill_rate` (see the `TxServing*` protocol config values,
    /// which are only modified by tests and are generous enough for any honest peer). The
    /// bucket starts with at most the sustained rate's worth of data, so that a freshly
    /// connected peer cannot instantly draw the whole bucket into its egress queues
    /// without reading it. When the budget is exhausted, serving is paced to the refill
    /// rate (see `acquire_tx_serving_budget`) instead of being refused, so peers that
    /// honestly relay transactions faster than the refill rate are throttled rather than
    /// punished. Only a response whose cost exceeds the whole bucket can never be served;
    /// it's refused with a ban score (see
    /// `ProtocolError::SyncServingRateLimitExceeded`).
    tx_serve_rate_limiter: RateLimiter,

    /// The ids of the transactions recently served to this peer, used to punish repeated
    /// requests for the same transaction; see `RecentlyServedTransactions`.
    recently_served_transactions: RecentlyServedTransactions,

    /// Bounded queue of transaction responses awaiting tx serving budget.
    pending_tx_responses: VecDeque<PendingTxResponse>,

    /// Total encoded byte weight of entries in `pending_tx_responses`.
    pending_tx_response_bytes: usize,

    /// Txs aren't announced immediately but rather put into a collection. The announcements
    /// happen in batches at random time intervals, this makes tracing transactions' origin harder.
    /// Note that we don't preserve the original order of the announcements, for the same reason.
    transactions_to_announce: BTreeSet<Id<Transaction>>,

    /// Address of the remote endpoint of this connection, as reported by the networking
    /// backend at connect time. Forwarded to the mempool with every submitted transaction:
    /// inbound connections from one IP address then share a single orphan-pool
    /// reservation instead of getting a fresh per-peer quota each.
    remote_address: SocketAddress,

    /// SyncManager's observer for use by tests.
    observer: Option<BoxedObserver>,
}

impl<T> PeerTransactionSyncManager<T>
where
    T: NetworkingService,
    T::MessagingHandle: MessagingService,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: PeerId,
        common_services: Services,
        direction: ConnectionDirection,
        p2p_config: Arc<P2pConfig>,
        chainstate_handle: ChainstateHandle,
        mempool_handle: MempoolHandle,
        peer_mgr_event_sender: UnboundedSender<PeerManagerEvent>,
        sync_msg_receiver: Receiver<TransactionSyncMessage>,
        messaging_handle: T::MessagingHandle,
        local_event_receiver: UnboundedReceiver<PeerTransactionSyncManagerLocalEvent>,
        local_notification_sender: PeerTransactionSyncManagerLocalNotificationSender,
        time_getter: TimeGetter,
        monotonic_time_getter: MonotonicTimeGetter,
        remote_address: SocketAddress,
        observer: Option<BoxedObserver>,
    ) -> Self {
        let known_transactions = KnownTransactions::new();

        // The tx serving rate limiter settings are protocol config values that only tests
        // modify; clamp them so that a misconfiguration (a zero bucket or refill rate)
        // results in deterministic refusals (see `acquire_tx_serving_budget`) instead of a
        // panicking or eternally waiting peer task.
        let tx_serving_bucket_size = (*p2p_config.protocol_config.tx_serving_bucket_size).max(1);
        let tx_serving_refill_rate = (*p2p_config.protocol_config.tx_serving_refill_rate).max(1);
        // The bucket starts with at most the sustained rate's worth of data (see the
        // `tx_serve_rate_limiter` field docs).
        let tx_serving_initial_tokens = tx_serving_bucket_size.min(tx_serving_refill_rate);

        Self {
            id: id.into(),
            p2p_config,
            common_services,
            direction,
            chainstate_handle,
            mempool_handle,
            peer_mgr_event_sender,
            messaging_handle,
            sync_msg_receiver,
            local_event_receiver,
            local_notification_sender,
            monotonic_time_getter,
            known_transactions,
            requested_transactions: RequestedTransactions::new(time_getter.clone()),
            unsolicited_tx_responses_rate_limiter: RateLimiter::new(
                time_getter.get_time(),
                UNSOLICITED_TX_RESPONSES_RATE_PER_SECOND,
                UNSOLICITED_TX_RESPONSES_INITIAL_TOKENS,
                UNSOLICITED_TX_RESPONSES_BUCKET_SIZE,
            ),
            tx_serve_rate_limiter: RateLimiter::new(
                time_getter.get_time(),
                f64::from(tx_serving_refill_rate),
                tx_serving_initial_tokens,
                tx_serving_bucket_size,
            ),
            recently_served_transactions: RecentlyServedTransactions::new(
                RECENTLY_SERVED_TX_IDS_LIMIT,
            ),
            pending_tx_responses: VecDeque::new(),
            pending_tx_response_bytes: 0,
            time_getter,
            transactions_to_announce: BTreeSet::new(),
            remote_address,
            observer,
        }
    }

    /// Returns an identifier of the peer associated with this task.
    pub fn id(&self) -> PeerId {
        *self.id
    }

    #[tracing::instrument(skip_all, name = "", fields(peer_id = %self.id()), level = tracing::Level::ERROR)]
    pub async fn run(&mut self) {
        match self.main_loop().await {
            // The unexpected "channel closed" error will be handled by the sync manager.
            Ok(()) | Err(P2pError::ChannelClosed) => {}
            // An unexpected error must never abort the whole node: the peer task just ends
            // and the peer manager is explicitly asked to disconnect the peer, so the
            // counterparty can be re-queried from another peer later.
            Err(e) => {
                log::error!("{} peer task failed: {e:?}", self.id());
                disconnect_peer_on_task_failure(&self.peer_mgr_event_sender, self.id(), &e).await;
            }
        }
    }

    async fn main_loop(&mut self) -> Result<()> {
        let peer_id = self.id();

        let maintenance_interval_duration = Duration::from_secs(1);
        let mut maintenance_interval = tokio::time::interval_at(
            tokio::time::Instant::now() + maintenance_interval_duration,
            maintenance_interval_duration,
        );
        maintenance_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

        let mut announcement_schedule = TxAnnouncementSchedule::new(
            self.monotonic_time_getter.get_time() + self.make_random_tx_announcement_delay(),
        );

        loop {
            let now = self.time_getter.get_time();
            let next_serve_weight = self.pending_tx_responses.front().map(|r| r.served_weight);
            let has_pending_egress = next_serve_weight.is_some();
            let serve_ready = next_serve_weight
                .is_some_and(|weight| self.tx_serve_rate_limiter.can_accept_weighted(now, weight));
            let batch_sleep_deadline = announcement_schedule.batch_sleep_deadline();

            tokio::select! {
                message = self.sync_msg_receiver.recv() => {
                    let message = message.ok_or(P2pError::ChannelClosed)?;
                    self.handle_message(message).await?;
                }

                _ = futures::future::ready(()), if serve_ready => {
                    let res = self.serve_next_pending_tx_response();
                    handle_message_processing_result(&self.peer_mgr_event_sender, self.id(), res).await?;
                }

                _ = tokio::time::sleep(TX_SERVING_BUDGET_POLL_INTERVAL),
                    if has_pending_egress && !serve_ready => {}

                _ = tokio::time::sleep_until(batch_sleep_deadline.unwrap_or_else(tokio::time::Instant::now)),
                    if batch_sleep_deadline.is_some() =>
                {
                    announcement_schedule.clear_batch_wait();
                }

                event = self.local_event_receiver.recv() => {
                    let event = event.ok_or(P2pError::ChannelClosed)?;
                    self.handle_local_event(event)?;
                }

                _ = maintenance_interval.tick() => {}
            }

            self.requested_transactions.purge_if_needed();

            announcement_schedule.expire_batch_wait_if_ready(tokio::time::Instant::now());
            let now = self.monotonic_time_getter.get_time();

            if announcement_schedule.should_announce(now) {
                self.announce_transactions().await?;

                let has_remaining = !self.transactions_to_announce.is_empty();
                announcement_schedule.on_batch_sent(
                    now,
                    tokio::time::Instant::now(),
                    has_remaining,
                    || self.make_random_tx_announcement_delay(),
                );
            }

            if let Some(o) = self.observer.as_mut() {
                o.on_transaction_sync_mgr_main_loop_iteration_completed(peer_id);
            }
        }
    }

    // TODO: whitelisted peers should get txs without delay,
    // see https://github.com/mintlayer/mintlayer-core/issues/1406.
    fn make_random_tx_announcement_delay(&self) -> Duration {
        let base_delay = match self.direction {
            ConnectionDirection::Inbound => TX_RELAY_DELAY_INTERVAL_INBOUND,
            ConnectionDirection::Outbound => TX_RELAY_DELAY_INTERVAL_OUTBOUND,
        };
        base_delay.mul_f64(utils::exp_rand::exponential_rand(&mut make_pseudo_rng()))
    }

    fn send_message(&mut self, message: TransactionSyncMessage) -> Result<()> {
        self.messaging_handle.send_transaction_sync_message(self.id(), message)
    }

    fn handle_local_event(&mut self, event: PeerTransactionSyncManagerLocalEvent) -> Result<()> {
        log::debug!("Handling local event: {event:?}");

        match event {
            PeerTransactionSyncManagerLocalEvent::MempoolRelayableTx(tx_id) => {
                self.enqueue_transactions_to_announce([tx_id]);
            }

            PeerTransactionSyncManagerLocalEvent::UnconfirmedLocalTxsReannouncement(tx_ids) => {
                // Note: no special handling for this case, i.e. each tx id still has to pass
                // the `known_transactions` filter for the re-announcement attempt to be made
                // (the re-announcement mostly targets peers that were not present when the tx
                // was first announced).
                self.enqueue_transactions_to_announce(tx_ids.iter().cloned());
            }
        }

        Ok(())
    }

    fn enqueue_transactions_to_announce(
        &mut self,
        tx_ids: impl IntoIterator<Item = Id<Transaction>>,
    ) {
        if self.common_services.has_service(Service::Transactions) {
            for tx_id in tx_ids.into_iter() {
                if self.transactions_to_announce.len() >= MAX_PENDING_TX_ANNOUNCEMENTS {
                    break;
                }
                if !self.known_transactions.contains(&tx_id) {
                    self.transactions_to_announce.insert(tx_id);
                }
            }
        }
    }

    async fn announce_transactions(&mut self) -> Result<()> {
        let tx_ids = std::mem::take(&mut self.transactions_to_announce);
        if tx_ids.is_empty() {
            return Ok(());
        }
        log::debug!("Announcing from {} queued transactions", tx_ids.len());

        let (remaining_valid_tx_ids, sorted_tx_ids) = self
            .mempool_handle
            .call(move |m| {
                let mut tx_ids = tx_ids;

                // Remove transactions that are no longer in the mempool, otherwise the next call may fail.
                tx_ids.retain(|tx_id| m.transaction(tx_id).is_some());

                // Sort the txs so that they don't become orphans immediately on the peer's side.
                // Cap each batch so a large backlog does not overflow the shared backend command
                // channel (`BACKEND_CMD_CHAN_BUF_SIZE`).
                m.get_best_tx_ids_by_score_and_ancestry(&tx_ids, MAX_TX_ANNOUNCEMENTS_PER_BATCH)
                    .map(|sorted_batch| (tx_ids, sorted_batch))
            })
            .await??;

        let sent_set: BTreeSet<_> = sorted_tx_ids.iter().copied().collect();
        for tx_id in remaining_valid_tx_ids {
            if !sent_set.contains(&tx_id)
                && self.transactions_to_announce.len() < MAX_PENDING_TX_ANNOUNCEMENTS
            {
                self.transactions_to_announce.insert(tx_id);
            }
        }

        for tx_id in sorted_tx_ids {
            self.add_known_transaction(tx_id);
            // The announcement re-invites the peer to request the transaction, so forget
            // that we've served it before: a peer that lost the transaction (e.g. its
            // mempool evicted it) must be able to request it again after a
            // re-announcement without being punished for a duplicated request (see
            // `RecentlyServedTransactions`). The repeated serving is still metered by
            // the tx serving budget.
            self.recently_served_transactions.remove(&tx_id);
            self.send_message(TransactionSyncMessage::NewTransaction(tx_id))?;
        }

        Ok(())
    }

    async fn handle_message(&mut self, message: TransactionSyncMessage) -> Result<()> {
        log::trace!("Handling tx sync message from the peer: {message:?}");

        let res = match message {
            TransactionSyncMessage::NewTransaction(id) => {
                self.handle_transaction_announcement(id).await
            }
            TransactionSyncMessage::TransactionRequest(id) => {
                self.handle_transaction_request(id).await
            }
            TransactionSyncMessage::TransactionResponse(tx) => {
                self.handle_transaction_response(tx).await
            }
        };
        handle_message_processing_result(&self.peer_mgr_event_sender, self.id(), res).await
    }

    /// Checks whether a transaction response with `weight` can ever fit inside the configured
    /// bucket (`tx_serving_bucket_size`); exceeding the bucket returns
    /// `ProtocolError::SyncServingRateLimitExceeded` immediately.
    fn check_tx_serving_budget_bucket(&self, weight: u32) -> Result<()> {
        if weight > *self.p2p_config.protocol_config.tx_serving_bucket_size {
            return Err(P2pError::ProtocolError(
                ProtocolError::SyncServingRateLimitExceeded(weight),
            ));
        }
        Ok(())
    }

    fn serve_next_pending_tx_response(&mut self) -> Result<()> {
        let now = self.time_getter.get_time();
        let Some(front) = self.pending_tx_responses.front() else {
            return Ok(());
        };
        if !self.tx_serve_rate_limiter.accept_weighted(now, front.served_weight) {
            return Ok(());
        }

        let pending = self
            .pending_tx_responses
            .pop_front()
            .expect("pending tx responses checked non-empty");
        self.pending_tx_response_bytes =
            self.pending_tx_response_bytes.saturating_sub(pending.served_weight as usize);

        self.send_message(TransactionSyncMessage::TransactionResponse(
            pending.response,
        ))?;

        // Only ids of actually served transactions are tracked (see
        // `RecentlyServedTransactions`): a `NotFound` response doesn't amplify, so
        // re-requesting a transaction the peer doesn't have in its mempool must not be
        // punished. The id of a found transaction is tracked only after the response has
        // been queued for sending, so a peer that never receives it (a send failure
        // kills this task) isn't punished for re-requesting it.
        if pending.will_send_tx {
            self.recently_served_transactions.insert(pending.tx_id);
            let _ = self
                .local_notification_sender
                .send(PeerTransactionSyncManagerLocalNotification::TransactionSent(pending.tx_id));
        }

        Ok(())
    }

    async fn handle_transaction_request(&mut self, tx_id: Id<Transaction>) -> Result<()> {
        if !self.common_services.has_service(Service::Transactions) {
            return Err(P2pError::ProtocolError(ProtocolError::UnexpectedMessage(
                "A transaction request is received, but this node doesn't have the corresponding service".to_owned(),
            )));
        }

        // An honest peer requests a transaction at most once per connection, since after
        // the first response it has the transaction (or knows it's not in our mempool),
        // and a re-announced id is untracked again (see `announce_transactions`). A
        // repeated request is refused with a ban score instead of being served again, so
        // that a request loop, which is cheap for the requester (37 bytes) but makes us
        // repeatedly fetch and encode a transaction, cannot drain the serving budget
        // with legitimate-shaped requests.
        if self.recently_served_transactions.contains(&tx_id)
            || self.pending_tx_responses.iter().any(|pending| pending.tx_id == tx_id)
        {
            return Err(P2pError::ProtocolError(
                ProtocolError::DuplicatedTransactionRequest(tx_id),
            ));
        }

        // Only serve requests for transactions this peer plausibly knows about: the ids
        // we announced to it, the ids it announced to us and the ids it sent us. This
        // follows the intent of bitcoin-core's FindTxForGetData, which doesn't answer
        // requests for txs that weren't recently announced, but unlike bitcoin-core we
        // also punish such requests (mirroring the `UnknownBlockRequested` policy of the
        // block sync manager), so that mempool probing by requesting arbitrary tx ids is
        // discouraged. The punishment is safe: our `known_transactions` filter only
        // forgets ids after tens of thousands of insertions, and a peer that missed an
        // announcement must have lost all its tx state (i.e. reconnected, getting a fresh
        // filter on our side), since the connection itself is reliable.
        if !self.known_transactions.contains(&tx_id) {
            return Err(P2pError::ProtocolError(
                ProtocolError::UnknownTransactionRequested(tx_id),
            ));
        }

        let tx = self.mempool_handle.call(move |m| m.transaction(&tx_id)).await?;
        let (response, will_send_tx) = match tx {
            Some(tx) => (TransactionResponse::Found(tx), true),
            None => (TransactionResponse::NotFound(tx_id), false),
        };

        // Meter the served data to bound the amplification a request-spamming peer can
        // cause; see `tx_serve_rate_limiter` for details. Exceeding the bucket returns an
        // error immediately, while in-bucket responses are queued and paced in `main_loop`
        // without blocking incoming messages.
        let served_weight = u32::try_from(response.encoded_size()).unwrap_or(u32::MAX);
        self.check_tx_serving_budget_bucket(served_weight)?;

        if self.pending_tx_responses.len() >= MAX_PENDING_TX_RESPONSES
            || (self.pending_tx_response_bytes > 0
                && self.pending_tx_response_bytes.saturating_add(served_weight as usize)
                    > MAX_PENDING_TX_RESPONSE_BYTES)
        {
            return Err(P2pError::ProtocolError(ProtocolError::UnexpectedMessage(
                "Too many pending transaction responses".to_owned(),
            )));
        }

        self.pending_tx_response_bytes =
            self.pending_tx_response_bytes.saturating_add(served_weight as usize);
        self.pending_tx_responses.push_back(PendingTxResponse {
            tx_id,
            response,
            will_send_tx,
            served_weight,
        });

        Ok(())
    }

    async fn handle_transaction_response(&mut self, resp: TransactionResponse) -> Result<()> {
        let (id, tx) = match resp {
            TransactionResponse::NotFound(id) => (id, None),
            TransactionResponse::Found(tx) => (tx.transaction().get_id(), Some(tx)),
        };

        if self.requested_transactions.remove(&id).is_none() {
            // We don't punish a peer for an unsolicited tx response right away, because we
            // purge "requested_transactions" from time to time. So it's technically possible
            // for such a response to be "solicited" but forgotten later. Instead, the volume
            // of unsolicited responses is bounded by a token bucket: responses that exceed
            // the tolerated rate accrue ban score through the error below, so a peer that
            // keeps sending them is eventually discouraged.
            // (Note that in bitcoin they handle unsolicited tx responses for now, but there
            // was a proposal to start ignoring them, see
            // https://lists.linuxfoundation.org/pipermail/bitcoin-dev/2021-February/018391.html
            // and https://github.com/bitcoin/bitcoin/pull/21224)
            log::debug!("Ignoring unsolicited TransactionResponse for tx {id:x}");
            if !self.unsolicited_tx_responses_rate_limiter.accept(self.time_getter.get_time()) {
                return Err(P2pError::ProtocolError(
                    ProtocolError::UnsolicitedTransactionResponse(id),
                ));
            }
            return Ok(());
        }

        if let Some(transaction) = tx {
            // Inbound connections are grouped by their remote address in the mempool so
            // that reconnects from one address cannot multiply a peer's resource
            // reservations; outbound peers keep their per-peer identity.
            let origin = match self.direction {
                ConnectionDirection::Inbound => mempool::tx_origin::RemoteTxOrigin::inbound(
                    self.id(),
                    self.remote_address.as_bannable(),
                ),
                ConnectionDirection::Outbound => mempool::tx_origin::RemoteTxOrigin::new(self.id()),
            };
            // Outbound peers carry the node's main transaction feed, so their submitted
            // orphans get the larger outbound per-peer capacity in the mempool.
            let options = TxOptions::default_for(origin.into())
                .with_origin_peer_outbound(matches!(self.direction, ConnectionDirection::Outbound));
            let txid = transaction.transaction().get_id();
            let tx_status = self
                .mempool_handle
                .call_mut(move |m| m.add_transaction_remote(transaction, origin, options))
                .await??;
            match tx_status {
                mempool::TxStatus::InMempool => {
                    self.peer_mgr_event_sender.send(
                        PeerManagerEvent::NewValidTransactionReceived {
                            peer_id: self.id(),
                            txid,
                        },
                    )?;
                }
                mempool::TxStatus::InMempoolDuplicate
                | mempool::TxStatus::InOrphanPool
                | mempool::TxStatus::InOrphanPoolDuplicate => {}
            }
        }

        Ok(())
    }

    fn add_known_transaction(&mut self, txid: Id<Transaction>) {
        self.known_transactions.insert(&txid);
    }

    async fn handle_transaction_announcement(&mut self, tx: Id<Transaction>) -> Result<()> {
        log::debug!("Handling transaction announcement: {tx:x}");

        self.add_known_transaction(tx);

        if self.chainstate_handle.is_initial_block_download().await? {
            log::debug!(
                "Ignoring transaction announcement because the node is in initial block download"
            );
            return Ok(());
        }

        if !self.common_services.has_service(Service::Transactions) {
            return Err(P2pError::ProtocolError(ProtocolError::UnexpectedMessage(
                "A transaction announcement is received, but this node doesn't have the corresponding service".to_owned(),
            )));
        }

        if self.requested_transactions.contains(&tx) {
            // Ignore duplicate announcements.
            //
            // Note: in bitcoin-core they also ignore them, because of the following:
            // First of all, they don't download the same tx from multiple peers, to save traffic.
            // And since the peer may not respond to a tx request, they have a timeout
            // (GETDATA_TX_INTERVAL, currently equal to 1 min) after which they ask another peer
            // for the same tx. Because of this, a tx censorship attack is possible, where the
            // attacker sends a tx announcement, but doesn't respond to the tx request, effectively
            // preventing the node from receiving the tx from any peer for 1 min. If duplicate
            // tx announcements were allowed in this scenario, the attacker could potentially
            // extend this "censorship" period indefinitely.
            // They still don't punish the peer though.
            //
            // In our case, this is not that important, at least not until we implement a similar
            // kind of tx request de-duplication.
            // But still, it doesn't make sense to request an already requested tx again.
            // Also, we don't punish the peer, because there are valid scenarios where a node may
            // want to re-broadcast a tx; and since the rolling bloom filter used to track known
            // txs can have false negatives, it's possible for a well-functioning peer to announce
            // the same tx twice.
            log::debug!("Ignoring duplicate announcement for tx {tx:x}");
            return Ok(());
        }

        if self.requested_transactions.count()
            >= *self.p2p_config.protocol_config.max_peer_tx_announcements
        {
            // Note: a peer that sends tx announcements, but doesn't respond to tx requests
            // is behaving in a shady way, so we want to track that.
            // On the other hand, we don't want to punish it for exceeding the limit, because
            // otherwise we'd have to count tx announcements in the sending code as well
            // to prevent peers from banning us when we relay a large number of txs.
            // This seems overly complicated, so we just ignore peer's tx announcements
            // in such a situation. Note that after certain time, older requests will be purged
            // from requested_transactions, after which we'll start to handle peer's tx
            // announcements again.
            log::debug!(
                "Ignoring announcement for tx {tx:x} because requested_transactions is over the limit"
            );
            return Ok(());
        }

        if !(self.mempool_handle.call(move |m| m.contains_transaction(&tx)).await?) {
            self.send_message(TransactionSyncMessage::TransactionRequest(tx))?;
            self.requested_transactions.add(&tx);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tx_announcement_schedule_tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn intermediate_wakeups_do_not_bypass_batch_interval() {
        let t0 = Instant::now();
        let mut schedule = TxAnnouncementSchedule::new(t0);
        assert!(schedule.should_announce(t0));

        // First batch leaves remaining transactions queued.
        schedule.on_batch_sent(t0, tokio::time::Instant::now(), true, || {
            Duration::from_secs(999)
        });
        assert!(schedule.batch_sleep_deadline().is_some());

        // Simulated concurrent events waking the loop before TX_ANNOUNCEMENT_BATCH_INTERVAL
        // must neither fire another batch immediately nor push back the deadline.
        for _ in 0..4 {
            tokio::time::advance(Duration::from_millis(10)).await;
            schedule.expire_batch_wait_if_ready(tokio::time::Instant::now());
            assert!(!schedule.should_announce(t0 + Duration::from_secs(10)));
        }

        // Reaching TX_ANNOUNCEMENT_BATCH_INTERVAL unlocks the next batch cleanly.
        tokio::time::advance(Duration::from_millis(10)).await;
        schedule.expire_batch_wait_if_ready(tokio::time::Instant::now());
        assert!(schedule.should_announce(t0));

        // Final batch drains remaining transactions and schedules the normal random delay.
        schedule.on_batch_sent(t0, tokio::time::Instant::now(), false, || {
            Duration::from_secs(5)
        });
        assert!(schedule.batch_sleep_deadline().is_none());
        assert!(!schedule.should_announce(t0));
        assert!(schedule.should_announce(t0 + Duration::from_secs(5)));
    }
}
