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
    mem,
    time::Duration,
};

use itertools::Itertools;
use tokio::sync::mpsc::{Receiver, UnboundedReceiver, UnboundedSender};

use chainstate::{
    BlockIndex, BlockSource, GenBlockIndex, GenBlockIndexRef, Locator,
    chainstate_interface::ChainstateInterface,
};
use common::{
    chain::{
        Block, ChainConfig, GenBlock,
        block::{signed_block_header::SignedBlockHeader, timestamp::BlockTimestamp},
    },
    primitives::{BlockHeight, Id, Idable, time::Time},
    time_getter::TimeGetter,
};
use logging::log;
use utils::{
    const_value::ConstValue, debug_assert_or_log, displayable_option::DisplayableOption as _,
    sync::Arc,
};

use crate::{
    MessagingService, PeerManagerEvent, Result,
    config::P2pConfig,
    disconnection_reason::DisconnectionReason,
    error::{P2pError, PeerError, ProtocolError, SyncError},
    message::{BlockListRequest, BlockResponse, BlockSyncMessage, HeaderList, HeaderListRequest},
    net::{
        NetworkingService,
        types::services::{Service, Services},
    },
    peer_manager_event::PeerDisconnectionDbAction,
    sync::{
        chainstate_handle::ChainstateHandle,
        peer_activity::PeerActivity,
        peer_common::{
            choose_peers_best_block_by_block_ids, choose_peers_best_block_by_block_indices,
            disconnect_peer_on_task_failure, handle_message_processing_result,
        },
        sync_status::PeerBlockSyncStatus,
    },
    types::peer_id::PeerId,
    utils::{oneshot_nofail, rate_limiter::RateLimiter},
};

use super::fork_download_budget::ForkDownloadBudget;

#[derive(Debug, Clone)]
pub enum PeerBlockSyncManagerLocalEvent {
    /// Chainstate got new tip.
    ChainstateNewTip(Id<GenBlock>),
}

// TODO: Take into account the chain work when syncing.
/// Block syncing manager.
///
/// Syncing logic runs in a separate task for each peer.
pub struct PeerBlockSyncManager<T: NetworkingService> {
    id: ConstValue<PeerId>,
    chain_config: Arc<ChainConfig>,
    p2p_config: Arc<P2pConfig>,
    common_services: Services,
    chainstate_handle: ChainstateHandle,
    peer_mgr_event_sender: UnboundedSender<PeerManagerEvent>,
    messaging_handle: T::MessagingHandle,
    sync_msg_receiver: Receiver<BlockSyncMessage>,
    local_event_receiver: UnboundedReceiver<PeerBlockSyncManagerLocalEvent>,
    time_getter: TimeGetter,
    /// Incoming data state.
    incoming: IncomingDataState,
    /// Outgoing data state.
    outgoing: OutgoingDataState,
    /// Current activity with the peer.
    peer_activity: PeerActivity,
    /// If this is set, it means that we've sent a HeaderList to the peer with the number
    /// of headers less than the maximum. This is the signal to the peer that we have no more
    /// headers, so it may not ask us for more of them in the future.
    have_sent_all_headers: bool,
    /// A per-peer budget limiting the total amount of fork (non-tip) block downloads that
    /// this peer can cause us to perform. See `ForkDownloadBudget` for the rationale.
    fork_download_budget: ForkDownloadBudget,
    /// The number of consecutive header lists that contained no new headers while claiming
    /// (by their size) that the peer may have more of them. Used to stop serving peers that
    /// keep sending already-known header lists, which would otherwise make us issue header
    /// requests forever, at no cost to them.
    consecutive_known_full_header_lists: u32,
    /// If set, a header list has been deferred due to the fork download budget and we
    /// should ask the peer for its headers again once the given time is reached. Without
    /// this, a deferred list would never be fetched unless the peer re-announces, which
    /// cannot be relied upon (e.g. a quiet upstream).
    fork_budget_retry_at: Option<Time>,
    /// A per-peer token bucket limiting the amount of header and block data served to the
    /// peer in response to its requests.
    ///
    /// The purpose is to prevent bandwidth amplification (a tiny request yields a much
    /// larger response) and the associated egress memory growth caused by peers that spam
    /// requests without reading the responses. The bucket starts partially filled: with
    /// one full request's worth of data (`max_request_blocks_count` blocks, i.e.
    /// `max_request_blocks_count * sync_serving_block_cost` tokens, but never less than
    /// the refill rate, and clamped to the bucket size), so that a freshly connected peer
    /// can serve at most one full request instantly and cannot draw the whole bucket into
    /// its egress queues without reading it. The remaining budget accrues over time at
    /// `sync_serving_refill_rate` (the parameters `sync_serving_bucket_size`,
    /// `sync_serving_refill_rate`, `sync_serving_block_cost` are protocol config values
    /// that only tests modify, and they are generous enough for any honest peer). When
    /// the budget is exhausted, serving is paced to the refill rate (see
    /// `acquire_serving_budget`) instead of being refused, so that peers that honestly
    /// synchronize faster than the refill rate are throttled rather than punished. Only a
    /// request whose serving weight exceeds the whole bucket can never be served; it's
    /// refused with a ban score (see `ProtocolError::SyncServingRateLimitExceeded`). Each
    /// served header costs one token; each served block costs `sync_serving_block_cost`
    /// tokens.
    sync_serve_rate_limiter: RateLimiter,
}

/// How often the block sync manager checks whether a fork download budget retry is due.
/// Only the due-ness is checked against the (possibly mocked) clock; the interval itself
/// is fixed so that the check cannot be postponed by other main loop activity.
const FORK_BUDGET_RETRY_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// How often the serving budget is re-checked while waiting for it to refill enough to
/// serve a request (see `acquire_serving_budget`). The waiting itself is what paces the
/// serving rate to `sync_serving_refill_rate`, so the interval only bounds the extra
/// latency added on top of the theoretical wait.
const SERVING_BUDGET_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Maximum number of queued non-empty header lists awaiting serving budget per peer.
const MAX_QUEUED_HEADER_LISTS: usize = 8;

struct IncomingDataState {
    /// A list of headers received via the `HeaderList` message that we haven't yet
    /// requested the blocks for.
    pending_headers: Vec<SignedBlockHeader>,
    /// A list of blocks that we requested from this peer.
    requested_blocks: VecDeque<Id<Block>>,
    /// The id of the best block header that we've received from the peer and that we also have.
    /// This includes headers received by any means, e.g. via HeaderList messages, as part
    /// of a locator during peer's header requests, via block responses.
    peers_best_block_that_we_have: Option<Id<GenBlock>>,
}

struct OutgoingDataState {
    /// A queue of the blocks requested by this peer.
    blocks_queue: VecDeque<Id<Block>>,
    /// A bounded queue of header lists awaiting serving budget.
    header_lists_queue: VecDeque<Vec<SignedBlockHeader>>,
    /// Latest local tip deferred while `header_lists_queue` is still draining, so it
    /// is re-evaluated as soon as queued header lists finish sending.
    pending_new_tip: Option<Id<GenBlock>>,
    /// The index of the best block that we've sent to the peer.
    best_sent_block: Option<BlockIndex>,
    /// The id of the best block header that we've sent to the peer.
    // Note: at this moment this field is only informational, i.e. we only print it to the log.
    best_sent_block_header: Option<Id<GenBlock>>,
}

impl<T> PeerBlockSyncManager<T>
where
    T: NetworkingService,
    T::MessagingHandle: MessagingService,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: PeerId,
        common_services: Services,
        chain_config: Arc<ChainConfig>,
        p2p_config: Arc<P2pConfig>,
        chainstate_handle: ChainstateHandle,
        peer_mgr_event_sender: UnboundedSender<PeerManagerEvent>,
        sync_msg_receiver: Receiver<BlockSyncMessage>,
        messaging_handle: T::MessagingHandle,
        local_event_receiver: UnboundedReceiver<PeerBlockSyncManagerLocalEvent>,
        time_getter: TimeGetter,
    ) -> Self {
        let fork_download_budget = ForkDownloadBudget::new(
            *p2p_config.protocol_config.max_fork_downloads_per_peer,
            *p2p_config.protocol_config.fork_download_refill_interval,
            time_getter.get_time(),
        );
        // The serving rate limiter settings are protocol config values that only tests
        // modify; clamp them so that a misconfiguration (a zero bucket or refill rate)
        // results in deterministic refusals (see `acquire_serving_budget`) instead of a
        // panicking or eternally waiting peer task.
        let sync_serving_bucket_size =
            (*p2p_config.protocol_config.sync_serving_bucket_size).max(1);
        let sync_serving_refill_rate =
            (*p2p_config.protocol_config.sync_serving_refill_rate).max(1);
        // The bucket starts partially filled: with one full request's worth of data at
        // most (see the `sync_serve_rate_limiter` field docs), so that a freshly connected
        // peer cannot instantly draw the whole bucket into its egress queues without
        // reading it. The initial fill is never below the refill rate, so that the
        // sustained serving rate is available to a fresh peer from the start (only the
        // burst capacity above the refill rate has to be earned over time).
        let one_request_serving_weight =
            u32::try_from(*p2p_config.protocol_config.max_request_blocks_count)
                .unwrap_or(u32::MAX)
                .saturating_mul(*p2p_config.protocol_config.sync_serving_block_cost)
                .max(sync_serving_refill_rate);
        let sync_serving_initial_tokens = sync_serving_bucket_size.min(one_request_serving_weight);
        let sync_serve_rate_limiter = RateLimiter::new(
            time_getter.get_time(),
            f64::from(sync_serving_refill_rate),
            sync_serving_initial_tokens,
            sync_serving_bucket_size,
        );
        Self {
            id: id.into(),
            chain_config,
            p2p_config,
            common_services,
            chainstate_handle,
            peer_mgr_event_sender,
            messaging_handle,
            sync_msg_receiver,
            local_event_receiver,
            time_getter,
            incoming: IncomingDataState {
                pending_headers: Vec::new(),
                requested_blocks: VecDeque::new(),
                peers_best_block_that_we_have: None,
            },
            outgoing: OutgoingDataState {
                blocks_queue: VecDeque::new(),
                header_lists_queue: VecDeque::new(),
                pending_new_tip: None,
                best_sent_block: None,
                best_sent_block_header: None,
            },
            peer_activity: PeerActivity::new(),
            have_sent_all_headers: false,
            fork_download_budget,
            consecutive_known_full_header_lists: 0,
            fork_budget_retry_at: None,
            sync_serve_rate_limiter,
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
        let stalling_timeout = *self.p2p_config.sync_stalling_timeout;
        let last_sync_status = self.get_sync_status();

        if self.common_services.has_service(Service::Blocks) {
            log::debug!("Asking for headers initially");
            self.request_headers().await?;
        }

        self.handle_sync_status_change(&last_sync_status)?;

        loop {
            let last_sync_status = self.get_sync_status();
            let now = self.time_getter.get_time();
            let next_serve_weight = if let Some(headers) = self.outgoing.header_lists_queue.front()
            {
                Some(u32::try_from(headers.len()).unwrap_or(u32::MAX))
            } else if !self.outgoing.blocks_queue.is_empty() {
                Some(*self.p2p_config.protocol_config.sync_serving_block_cost)
            } else {
                None
            };
            let has_pending_egress = next_serve_weight.is_some();
            let serve_ready = next_serve_weight.is_some_and(|weight| {
                self.sync_serve_rate_limiter.can_accept_weighted(now, weight)
            });

            tokio::select! {
                message = self.sync_msg_receiver.recv() => {
                    let message = message.ok_or(P2pError::ChannelClosed)?;
                    self.handle_message(message).await?;
                }

                _ = futures::future::ready(()), if serve_ready => {
                    let res = self.serve_next_queued_output().await;
                    handle_message_processing_result(&self.peer_mgr_event_sender, self.id(), res).await?;
                }

                _ = tokio::time::sleep(SERVING_BUDGET_POLL_INTERVAL),
                    if has_pending_egress && !serve_ready => {}

                event = self.local_event_receiver.recv() => {
                    let event = event.ok_or(P2pError::ChannelClosed)?;
                    self.handle_local_event(event).await?;
                }

                _ = tokio::time::sleep(stalling_timeout),
                    if self.peer_activity.earliest_expected_activity_time().is_some() => {}

                // A tick that is only armed while a fork budget retry is pending: it
                // guarantees the loop wakes up at least once per interval even when there
                // is no other activity, so that the retry deadline check below cannot be
                // postponed indefinitely by idle waiting. When the loop is busy, the
                // deadline check runs on every iteration anyway. The branch must stay
                // disabled when no retry is pending: an unconditional wake would also run
                // the stalling checks on clocks that jumped forward (e.g. mocked time in
                // tests), disconnecting peers on stalling deadlines that no other loop
                // activity would have detected.
                _ = tokio::time::sleep(FORK_BUDGET_RETRY_POLL_INTERVAL),
                    if self.fork_budget_retry_at.is_some() => {}
            }

            // A header list deferred due to the fork download budget is retried once the
            // (possibly mocked) clock passes the scheduled retry time. The check lives in
            // the loop body rather than in a select! branch, so that a busy message flow
            // cannot starve it.
            let is_fork_budget_retry_due = match self.fork_budget_retry_at {
                Some(retry_at) => self.time_getter.get_time() >= retry_at,
                None => false,
            };
            if is_fork_budget_retry_due {
                self.fork_budget_retry_at = None;
                if self.common_services.has_service(Service::Blocks) {
                    log::debug!("Retrying a header request after a fork download budget deferral");
                    self.request_headers().await?;
                } else {
                    // Without the Blocks service the retry can never be serviced, so the
                    // schedule is dropped instead of left armed: keeping it set would make
                    // the retry tick wake the loop every poll interval forever without any
                    // progress. A future deferral re-arms the schedule, and the deferred
                    // data is recovered when the peer re-announces it, as before the retry
                    // mechanism existed.
                    log::debug!(
                        "Dropping the fork download budget retry schedule: \
                         the common services don't include Blocks"
                    );
                }
            }

            self.handle_sync_status_change(&last_sync_status)?;

            // Run on each loop iteration, so it's easier to test
            self.handle_stalling_interval().await;
        }
    }

    fn get_sync_status(&self) -> PeerBlockSyncStatus {
        PeerBlockSyncStatus {
            expecting_blocks_since: self.peer_activity.expecting_blocks_since(),
        }
    }

    fn handle_sync_status_change(&self, prev_sync_status: &PeerBlockSyncStatus) -> Result<()> {
        let cur_sync_status = self.get_sync_status();

        if cur_sync_status != *prev_sync_status {
            self.peer_mgr_event_sender.send(PeerManagerEvent::PeerBlockSyncStatusUpdate {
                peer_id: self.id(),
                new_status: cur_sync_status,
            })?;
        }

        Ok(())
    }

    fn send_message(&mut self, message: BlockSyncMessage) -> Result<()> {
        self.messaging_handle.send_block_sync_message(self.id(), message)
    }

    fn send_headers(&mut self, headers: HeaderList) -> Result<()> {
        if let Some(last_header) = headers.headers().last() {
            self.outgoing.best_sent_block_header = Some(last_header.block_id().into());
        }
        self.send_message(BlockSyncMessage::HeaderList(headers))
    }

    async fn handle_new_tip(&mut self, new_tip_id: &Id<GenBlock>) -> Result<()> {
        // This function is not supposed to be called when in IBD.
        debug_assert!(!self.chainstate_handle.is_initial_block_download().await?);

        let best_sent_block_id =
            self.outgoing.best_sent_block.as_ref().map(|index| (*index.block_id()).into());

        log::debug!(
            concat!(
                "In handle_new_tip: have_sent_all_headers = {}, ",
                "best_sent_block_header = {:?}, best_sent_block = {:?}, ",
                "peers_best_block_that_we_have = {:?}"
            ),
            self.have_sent_all_headers,
            self.outgoing.best_sent_block_header,
            best_sent_block_id,
            self.incoming.peers_best_block_that_we_have
        );

        // Note: if we haven't sent all our headers last time, the peer will ask us for more anyway,
        // so no need to send the update just now.
        // Likewise, if the peer has requested blocks, it will send another header request once
        // it gets the blocks, so no need to send the update in this case either.
        if self.have_sent_all_headers && self.outgoing.blocks_queue.is_empty() {
            if !self.outgoing.header_lists_queue.is_empty() {
                // Defer tip advertisement until queued header responses drain, rather than
                // dropping the notification permanently while pacing.
                self.outgoing.pending_new_tip = Some(*new_tip_id);
                return Ok(());
            }
            debug_assert!(self.common_services.has_service(Service::Blocks));

            if self.incoming.peers_best_block_that_we_have.is_some() || best_sent_block_id.is_some()
            {
                let limit = *self.p2p_config.protocol_config.msg_header_count_limit;
                let new_tip_id = *new_tip_id;

                let block_ids: Vec<_> = self
                    .incoming
                    .peers_best_block_that_we_have
                    .iter()
                    .chain(best_sent_block_id.iter())
                    .copied()
                    .collect();

                // Obtain the headers to be sent and also the best block id, which will be
                // needed for a later check.
                let (headers, best_block_id) = self
                    .chainstate_handle
                    .call(move |c| {
                        let best_block_id = c.get_best_block_id()?;

                        let headers =
                            c.get_mainchain_headers_since_latest_fork_point(&block_ids, limit)?;
                        Ok((headers, best_block_id))
                    })
                    .await?;

                if headers.is_empty() {
                    log::debug!(
                        "Got new tip event with block id {}, but there is nothing to send",
                        new_tip_id,
                    );
                } else if best_block_id != new_tip_id {
                    // If we got here, another "new tip" event should be generated soon,
                    // so we may ignore this one (and it makes sense to ignore it to avoid sending
                    // the same header list multiple times).
                    log::debug!(
                        "Got new tip event with block id {}, but the tip has changed since then to {}",
                        new_tip_id,
                        best_block_id
                    );
                } else {
                    log::debug!("Sending header list of length {}", headers.len());
                    return self.send_headers(HeaderList::new(headers));
                }
            } else {
                // Note: if we got here, then we haven't received a single header request or
                // response from the peer yet (otherwise peers_best_block_that_we_have would be
                // set at least to the genesis). There is no point in doing anything specific here.
                log::warn!("Ignoring new tip event, because we don't know what to send");
            }
        }

        Ok(())
    }

    async fn handle_local_event(&mut self, event: PeerBlockSyncManagerLocalEvent) -> Result<()> {
        log::debug!("Handling local event: {event:?}");

        match event {
            PeerBlockSyncManagerLocalEvent::ChainstateNewTip(new_tip_id) => {
                self.handle_new_tip(&new_tip_id).await
            }
        }
    }

    async fn request_headers(&mut self) -> Result<()> {
        log::debug!(
            "Sending header list request, peers_best_block_that_we_have = {:x}",
            self.incoming.peers_best_block_that_we_have.as_displayable()
        );

        // If possible, we create the locator based on `peers_best_block_that_we_have` rather
        // than our own best block.
        //
        // Note that historically we were always sending a best-block-based locator but this could
        // lead to indefinite connection stalling with a peer who is on a fork: the node and the peer
        // would send each other a locator that would only be able to locate a block more than
        // `msg_header_count_limit` blocks below the fork, so the response to this locator would
        // always contain only known headers, which would result in the same locator being sent again.
        //
        // Also note that the stalling prevention depends on the discouragement mechanism and
        // on the node configuration being adequate. I.e. it will only work if:
        // 1) `msg_header_count_limit` is noticeably bigger than `max_depth_for_reorg` (which is
        //    true in production, but may not be true in tests).
        //    If this is not the case, then e.g. the following is possible:
        //    a) `peers_best_block_that_we_have` refers to a stale chain, but the peer has already
        //       reorged to our mainchain;
        //    b) the distance from `peers_best_block_that_we_have` to the fork point can be up to
        //       `max_depth_for_reorg` blocks; but when we ask the peer for headers using the stale
        //       block id, it can only return `msg_header_count_limit` headers, which is smaller
        //       in this scenario, so the last header in the list can have a smaller chain trust
        //       than the stale block, in which case we'll not update `peers_best_block_that_we_have`
        //       after receiving the response and therefore send the same locator again.
        //    (and if we were to change `peers_best_block_that_we_have` so that it only tracks
        //    node's mainchain blocks, then the stalling would happen when the peer is still on
        //    the stale chain).
        // 2) The peer must not be whitelisted (which currently includes addresses in the whitelist
        //    itself and also "manual" and reserved peers).
        let locator = if let Some(peer_best_block_id) = self
            .incoming
            .peers_best_block_that_we_have
            .and_then(|gen_block_id| gen_block_id.classify(&self.chain_config).chain_block_id())
        {
            self.chainstate_handle
                .call(move |this| Ok(this.get_locator_from_block_id(&peer_best_block_id)?))
                .await?
        } else {
            self.chainstate_handle
                .call(|this| Ok(this.get_locator_from_best_block()?))
                .await?
        };

        // TODO: if we consider this situation realistic, then perhaps we should just truncate
        // the locator.
        if locator.len() > *self.p2p_config.protocol_config.msg_max_locator_count {
            log::warn!(
                "Sending locator of the length {}, which exceeds the maximum length {:?}",
                locator.len(),
                self.p2p_config.protocol_config.msg_max_locator_count
            );
        }

        self.send_message(BlockSyncMessage::HeaderListRequest(HeaderListRequest::new(
            locator,
        )))?;

        self.peer_activity
            .set_expecting_headers_since(Some(self.time_getter.get_time()));

        Ok(())
    }

    async fn handle_message(&mut self, message: BlockSyncMessage) -> Result<()> {
        log::trace!("Handling block sync message from the peer: {message:?}");

        let res = match message {
            BlockSyncMessage::HeaderListRequest(r) => {
                self.handle_header_request(r.into_locator()).await
            }
            BlockSyncMessage::BlockListRequest(r) => {
                self.handle_block_request(r.into_block_ids()).await
            }
            BlockSyncMessage::HeaderList(l) => self.handle_header_list(l.into_headers()).await,
            BlockSyncMessage::BlockResponse(r) => self.handle_block_response(r.into_block()).await,

            #[cfg(test)]
            BlockSyncMessage::TestSentinel(id) => {
                self.send_message(BlockSyncMessage::TestSentinel(id))
            }
        };
        handle_message_processing_result(&self.peer_mgr_event_sender, self.id(), res).await
    }

    /// Checks whether a serving request with `weight` can ever fit inside the configured
    /// bucket (`sync_serving_bucket_size`); exceeding the bucket returns
    /// `ProtocolError::SyncServingRateLimitExceeded` immediately.
    fn check_serving_budget_bucket(&self, weight: u32) -> Result<()> {
        if weight > *self.p2p_config.protocol_config.sync_serving_bucket_size {
            return Err(P2pError::ProtocolError(
                ProtocolError::SyncServingRateLimitExceeded(weight),
            ));
        }
        Ok(())
    }

    async fn serve_next_queued_output(&mut self) -> Result<()> {
        let now = self.time_getter.get_time();
        if let Some(headers) = self.outgoing.header_lists_queue.front() {
            let weight = u32::try_from(headers.len()).unwrap_or(u32::MAX);
            if self.sync_serve_rate_limiter.accept_weighted(now, weight) {
                let headers = self
                    .outgoing
                    .header_lists_queue
                    .pop_front()
                    .expect("header list queue checked non-empty");
                self.send_headers(HeaderList::new(headers))?;
                if self.outgoing.header_lists_queue.is_empty()
                    && let Some(pending_tip) = self.outgoing.pending_new_tip.take()
                {
                    return Box::pin(self.handle_new_tip(&pending_tip)).await;
                }
            }
        } else if let Some(&block_id) = self.outgoing.blocks_queue.front() {
            let weight = *self.p2p_config.protocol_config.sync_serving_block_cost;
            if self.sync_serve_rate_limiter.accept_weighted(now, weight) {
                self.outgoing.blocks_queue.pop_front();
                return self.send_block(block_id).await;
            }
        }
        Ok(())
    }

    /// Processes a header request by sending requested data to the peer.
    async fn handle_header_request(&mut self, locator: Locator) -> Result<()> {
        log::debug!("Handling header request");

        if locator.len() > *self.p2p_config.protocol_config.msg_max_locator_count {
            return Err(P2pError::ProtocolError(ProtocolError::LocatorSizeExceeded(
                locator.len(),
                *self.p2p_config.protocol_config.msg_max_locator_count,
            )));
        }

        if self.chainstate_handle.is_initial_block_download().await? {
            log::debug!(
                "Responding with empty headers list because the node is in initial block download"
            );
            // Respond with an empty list to avoid being marked as stalled.
            // Note: sending actual headers when in IBD is in general not a good idea, because
            // we may not be on the correct chain. E.g. the current best block might be below
            // the first checkpoint, so we'd have no way of knowing that the chain is bogus.
            // And if we sent such headers to a peer that have seen a checkpointed block, it
            // would discourage us.
            self.send_headers(HeaderList::new(Vec::new()))?;
            return Ok(());
        }

        // Obtain headers and also determine the new value for peers_best_block_that_we_have.
        let header_count_limit = *self.p2p_config.protocol_config.msg_header_count_limit;
        let old_peers_best_block_that_we_have = self.incoming.peers_best_block_that_we_have;
        let (headers, peers_best_block_that_we_have) = self
            .chainstate_handle
            .call_cancellable(move |c| {
                let headers = c.get_mainchain_headers_by_locator(&locator, header_count_limit)?;
                let peers_best_block_that_we_have = if let Some(header) = headers.first() {
                    // If headers obtained from the locator are non-empty, the parent of
                    // the first one represents the locator's latest block that is present in
                    // this node's main chain (or the genesis).
                    let last_common_block_id = *header.prev_block_id();
                    choose_peers_best_block_by_block_ids(
                        c,
                        old_peers_best_block_that_we_have,
                        Some(last_common_block_id),
                    )?
                } else {
                    // If headers are empty, the peer already has our best block.
                    Some(c.get_best_block_id()?)
                };

                Ok((headers, peers_best_block_that_we_have))
            })
            .await?;
        debug_assert!(headers.len() <= header_count_limit);
        self.incoming.peers_best_block_that_we_have = peers_best_block_that_we_have;
        log::debug!(
            "New peers_best_block_that_we_have: {:x} (handle_header_request)",
            self.incoming.peers_best_block_that_we_have.as_displayable()
        );

        // Sending a below-the-max amount of headers is a signal to the peer that we've sent
        // all headers that were available at the moment.
        self.have_sent_all_headers = headers.len() < header_count_limit;

        // Meter the served data to bound the amplification a request-spamming peer can
        // cause; see `sync_serve_rate_limiter` for details. Non-empty responses are queued
        // and paced in `main_loop` without blocking incoming messages.
        let served_weight = u32::try_from(headers.len()).unwrap_or(u32::MAX);
        if served_weight == 0 {
            return self.send_headers(HeaderList::new(headers));
        }

        self.check_serving_budget_bucket(served_weight)?;
        if self.outgoing.header_lists_queue.len() >= MAX_QUEUED_HEADER_LISTS {
            return Err(P2pError::ProtocolError(ProtocolError::UnexpectedMessage(
                "Too many queued header list responses".to_owned(),
            )));
        }
        self.outgoing.header_lists_queue.push_back(headers);
        Ok(())
    }

    /// Processes the blocks request.
    async fn handle_block_request(&mut self, block_ids: Vec<Id<Block>>) -> Result<()> {
        utils::ensure!(
            !block_ids.is_empty(),
            P2pError::ProtocolError(ProtocolError::ZeroBlocksInRequest)
        );

        log::debug!(
            "Handling block request: {}-{} ({})",
            block_ids.first().expect("block_ids is not empty"),
            block_ids.last().expect("block_ids is not empty"),
            block_ids.len(),
        );

        if self.chainstate_handle.is_initial_block_download().await? {
            // Note: currently this is not a normal situation, because a node in IBD wouldn't
            // send block headers to the peer in the first place, which means that the peer won't
            // be able to ask it for blocks. Requests that keep arriving in this state accrue
            // ban score through the error below, so a peer that keeps spamming them is
            // eventually discouraged instead of being able to produce a warn log per request.
            log::debug!(
                "The node is in initial block download, but the peer is asking us for blocks"
            );
            return Err(P2pError::ProtocolError(
                ProtocolError::BlockRequestDuringInitialBlockDownload,
            ));
        }

        // Check that a peer doesn't exceed the blocks limit.
        self.p2p_config
            .protocol_config
            .max_request_blocks_count
            .checked_sub(block_ids.len())
            .and_then(|n| n.checked_sub(self.outgoing.blocks_queue.len()))
            .ok_or(P2pError::ProtocolError(
                ProtocolError::BlocksRequestLimitExceeded(
                    block_ids.len() + self.outgoing.blocks_queue.len(),
                    *self.p2p_config.protocol_config.max_request_blocks_count,
                ),
            ))?;

        // Check that all the blocks are known and haven't been already requested.
        // First check self.outgoing.blocks_queue
        let already_requested_blocks: BTreeSet<_> = self.outgoing.blocks_queue.iter().collect();
        let doubly_requested_id = block_ids.iter().find(|id| already_requested_blocks.contains(id));
        if let Some(id) = doubly_requested_id {
            return Err(P2pError::ProtocolError(
                ProtocolError::DuplicatedBlockRequest(*id),
            ));
        }

        // Then check the chainstate
        let ids = block_ids.clone();
        let best_sent_block = self.outgoing.best_sent_block.clone();
        self.chainstate_handle
            .call(move |c| {
                for id in ids {
                    // Note: in the future, when/if we implement block purging, it may be possible for a previously
                    // existing block (and therefore its BlockIndex) not to exist anymore; if this happens, the
                    // following check will fail without peer's fault. (But this situation should be rare, so we
                    // probably won't care about it anyway, because its impact - erroneously discourage/or be discouraged
                    // by a peer - is low.)
                    // Also see a similar note in send_block.
                    let index = c.get_block_index_for_persisted_block(&id)?.ok_or(
                        P2pError::ProtocolError(ProtocolError::UnknownBlockRequested(id)),
                    )?;

                    if let Some(ref best_sent_block) = best_sent_block
                        && index.block_height() <= best_sent_block.block_height()
                    {
                        // This can be normal in case of reorg; ensure that the mainchain block
                        // at best_sent_block's height has a different id.
                        // Note that mainchain could have become shorter due to blocks
                        // invalidation, so no block at that height may be present at all.
                        if let Some(mainchain_block_id_at_height) =
                            c.get_block_id_from_height(best_sent_block.block_height())?
                            && &mainchain_block_id_at_height == best_sent_block.block_id()
                        {
                            return Err(P2pError::ProtocolError(
                                ProtocolError::DuplicatedBlockRequest(id),
                            ));
                        }
                    }
                }

                Ok(())
            })
            .await?;

        // Note: we've already checked that the total number of elements in the queue
        // won't exceed max_request_blocks_count.
        // Meter the requested data to bound the amplification a request-spamming peer
        // can cause; see `sync_serve_rate_limiter` for details. Sending from
        // `blocks_queue` is paced in `main_loop` without blocking incoming messages.
        let requested_weight = u32::try_from(block_ids.len())
            .expect("The block request size is limited")
            .saturating_mul(*self.p2p_config.protocol_config.sync_serving_block_cost);
        self.check_serving_budget_bucket(requested_weight)?;

        // TODO: we might want to overwrite the queue here instead of extending it, see
        // https://github.com/mintlayer/mintlayer-core/issues/1324
        // But note that it will complicate the requesting part, which will have to maintain
        // two versions of incoming.requested_blocks, one for the most recent request and
        // another one for the previous request(s), so that it can distinguish previously
        // requested blocks that were "cancelled" in-flight from unsolicited ones.
        self.outgoing.blocks_queue.extend(block_ids);

        Ok(())
    }

    /// Delays the processing of a new block until it can be accepted by the chainstate (but not more than `max_clock_diff`).
    /// This is needed to allow the local or remote node to have slightly inaccurate clocks.
    /// Without it, even a 1 second difference can break block synchronization
    /// because one side may see the new block as invalid.
    // TODO: this must be removed; but at this moment this is not really possible, because
    // blockprod currently creates new blocks in the future, near the maximally allowed mark.
    // Also, see the issue #1024.
    async fn wait_for_clock_diff(
        &self,
        block_timestamp: BlockTimestamp,
        block_height: BlockHeight,
    ) {
        let max_accepted_time = self
            .time_getter
            .get_time()
            .saturating_duration_add(self.chain_config.max_future_block_time_offset(block_height));
        let max_block_timestamp = BlockTimestamp::from_time(max_accepted_time);
        if block_timestamp > max_block_timestamp {
            let block_timestamp = block_timestamp.as_duration_since_epoch();
            let max_block_timestamp = max_block_timestamp.as_duration_since_epoch();

            let clock_diff = block_timestamp.saturating_sub(max_block_timestamp);

            let sleep_time = std::cmp::min(clock_diff, self.p2p_config.effective_max_clock_diff());
            log::debug!(
                "Block timestamp from the future ({} seconds)",
                sleep_time.as_secs()
            );
            tokio::time::sleep(sleep_time).await;
        }
    }

    async fn handle_header_list(&mut self, headers: Vec<SignedBlockHeader>) -> Result<()> {
        log::debug!("Handling header list");

        self.peer_activity.set_expecting_headers_since(None);

        if headers.is_empty() {
            // The peer can send an empty list when it has got a header request but it has no new blocks.
            return Ok(());
        }

        if headers.len() > *self.p2p_config.protocol_config.msg_header_count_limit {
            return Err(P2pError::ProtocolError(
                ProtocolError::HeadersLimitExceeded(
                    headers.len(),
                    *self.p2p_config.protocol_config.msg_header_count_limit,
                ),
            ));
        }

        // Each header must be connected to the previous one.
        if !headers
            .iter()
            .tuple_windows()
            .all(|(left, right)| &left.get_id() == right.prev_block_id())
        {
            return Err(P2pError::ProtocolError(ProtocolError::DisconnectedHeaders));
        }

        // The first header must be connected to the chainstate.
        let first_header_prev_id = *headers
            .first()
            // This is OK because of the `headers.is_empty()` check above.
            .expect("Headers shouldn't be empty")
            .prev_block_id();

        // Downloading and validating the blocks behind announced headers is expensive.
        // To prevent a peer from making us perform an unbounded amount of such work over
        // time (e.g. by repeatedly announcing distinct header chains that don't extend our
        // tip), every header list costs tokens from the peer's download budget, and a list
        // is only processed while the budget can pay for it. Everything sent during the
        // initial block download is exempt, so that the budget cannot stall node bootstrap.
        // Note that this must apply to tip-anchored lists as well: a malicious miner can
        // produce an unlimited number of distinct valid children of our tip, so exempting
        // them would leave the aforementioned attack open. Honest tip announcements are
        // tiny (a few headers per new block) compared to the budget capacity, so they are
        // unaffected in practice.
        if !self.chainstate_handle.call(|c| Ok(c.is_initial_block_download())).await? {
            // A list larger than the budget capacity could never be paid for, not even
            // by a full bucket, so charging its full size would defer it forever. Charging
            // at most the capacity keeps any single list eventually processable, while the
            // total download work per refill interval stays bounded. Note that a capacity
            // of 0 therefore disables the budget: the charge is always payable.
            let headers_count =
                headers.len().min(*self.p2p_config.protocol_config.max_fork_downloads_per_peer);
            if !self.fork_download_budget.try_take(headers_count, self.time_getter.get_time()) {
                // The deferral repeats for every list the peer sends while its budget is
                // exhausted, so the episode is reported once, when the retry is first armed,
                // and the repeats are left at debug.
                let is_first_deferral = self.fork_budget_retry_at.is_none();
                let peer_id = self.id();
                if is_first_deferral {
                    log::info!(
                        "Deferring the processing of a header list of {} headers ({} charged against \
                         the fork budget) from peer {peer_id}: the peer's fork download budget is exhausted",
                        headers.len(),
                        headers_count
                    );
                } else {
                    log::debug!(
                        "Deferring the processing of a header list of {} headers ({} charged against \
                         the fork budget) from peer {peer_id}: the peer's fork download budget is exhausted",
                        headers.len(),
                        headers_count
                    );
                }
                // No error is returned and no ban score is issued: the peer hasn't violated
                // the protocol, it has merely exhausted a resource quota. Also note that
                // `expecting_headers_since` has already been reset at the beginning of this
                // function, so this deferral cannot be mistaken for peer stalling.
                //
                // Schedule a header request retry for when the budget is likely to have
                // recovered. This is what makes the deferral safe for liveness: without it,
                // the deferred data would only be fetched if the peer re-announced it. The
                // retry is a regular header request, so it's rate-limited by the refill
                // interval and is subject to the budget itself.
                //
                // Schedule the retry no later than any retry that was already scheduled: a
                // fresh deferral must not postpone a retry the budget may already have
                // recovered for. This also keeps the schedule sane when the clock doesn't
                // advance (as with a mocked time getter in tests).
                let retry_at_candidate = self.time_getter.get_time().saturating_duration_add(
                    *self.p2p_config.protocol_config.fork_download_refill_interval,
                );
                self.fork_budget_retry_at = Some(match self.fork_budget_retry_at {
                    Some(existing) => existing.min(retry_at_candidate),
                    None => retry_at_candidate,
                });
                // Note: the retry is deliberately left armed here. This charge may be for a
                // list different from the one the pending retry was scheduled for, and a
                // deferred list can only be recovered through that retry.
                return Ok(());
            }
        }

        // Note: we require a peer to send headers starting from a block that we already have
        // in our chainstate. Our header requests are anchored at the last block we processed,
        // which lags behind the download pipeline, so while a download is in flight the list
        // is expected to start with a prefix of headers that we hold in the pipeline: already
        // requested from the peer, or staged in the look-ahead window. That prefix is skipped
        // (see `trim_held_overlap`). The headers that follow may be based on an in-flight or
        // staged header rather than on a chainstate block; they are not requested right away,
        // but staged in the look-ahead window (see `stage_in_lookahead`), bounded by
        // `lookahead_window_target` and by the remaining staging capacity. These bounds are
        // what keeps a malicious peer from flooding the node with headers and exhausting its
        // memory. (The node still shouldn't punish the peer for sending headers that we
        // already hold, because it's possible for it to do so by accident, e.g. a "new tip"
        // event may happen on the peer's side after it has sent us the last requested block
        // but before we've asked it for more.)

        let first_header_prev_block_height = self
            .chainstate_handle
            // Use get_gen_block_index_for_any_block instead of get_gen_block_index_for_persisted_block
            // to avoid bailing out with the DisconnectedHeaders error early (the appropriate error will
            // be generated when checking the header later and its ban score will be bigger).
            .call(move |c| Ok(c.get_gen_block_index_for_any_block(&first_header_prev_id)?))
            .await?
            .ok_or(P2pError::ProtocolError(ProtocolError::DisconnectedHeaders))?
            .block_height();

        let last_header = headers.last().expect("Headers shouldn't be empty");
        let last_header_height = first_header_prev_block_height
            .checked_add(headers.len() as u64)
            .unwrap_or(BlockHeight::max());
        self.wait_for_clock_diff(last_header.timestamp(), last_header_height).await;

        let peer_may_have_more_headers =
            headers.len() == *self.p2p_config.protocol_config.msg_header_count_limit;

        // Filter out any existing headers from "headers" and determine the new value for
        // peers_best_block_that_we_have.
        let old_peers_best_block_that_we_have = self.incoming.peers_best_block_that_we_have;
        let (new_block_headers, peers_best_block_that_we_have) = self
            .chainstate_handle
            .call(move |c| {
                let (existing_block_headers, new_block_headers) =
                    c.split_off_leading_known_headers(headers)?;
                let peers_best_block_that_we_have = choose_peers_best_block_by_block_ids(
                    c,
                    old_peers_best_block_that_we_have,
                    existing_block_headers.last().map(|header| header.get_id().into()),
                )?;

                Ok((new_block_headers, peers_best_block_that_we_have))
            })
            .await?;

        self.incoming.peers_best_block_that_we_have = peers_best_block_that_we_have;
        log::debug!(
            "New peers_best_block_that_we_have: {:x} (handle_header_list)",
            self.incoming.peers_best_block_that_we_have.as_displayable()
        );

        let downloading = !self.incoming.requested_blocks.is_empty();

        // Now use preliminary_headers_check; this can be done because the first header
        // is known to be connected to the chainstate. Note that the check must run on
        // the list before the overlap trimming below: after trimming, the remaining
        // headers are anchored at a header held in the download pipeline rather than at
        // a block in the chainstate, which the check requires. The cost stays bounded:
        // at most one full check per received list, the same bound as for any header
        // list, and the trimming below keeps repeated headers out of the pipeline and
        // out of subsequent requests.
        if !new_block_headers.is_empty() {
            let new_block_headers = new_block_headers.clone();
            self.chainstate_handle
                .call_cancellable(move |c| Ok(c.preliminary_headers_check(&new_block_headers)?))
                .await?;
        }

        // While blocks are in flight, the peer's response is anchored at the last block
        // we processed (the request locator lags the download pipeline), so it may
        // legitimately repeat headers that we are still downloading or that are staged
        // in the look-ahead window. Skip that leading overlap: those headers were
        // checked above, and staging or requesting them again would be wrong. What
        // remains after the skip is by construction a connected suffix of the received
        // list.
        let mut new_block_headers = if downloading {
            self.trim_held_overlap(new_block_headers)
        } else {
            new_block_headers
        };

        if downloading {
            // Stage the genuinely new headers in the look-ahead window, keeping the
            // in-flight headers untouched. An entirely known (or empty) response leaves
            // the window as is: the staged headers are still valid, the peer simply had
            // nothing new for the current anchor.
            //
            // Staging is capped by the remaining look-ahead window capacity: headers
            // that do not fit are dropped and will be received again later, once the
            // window has room, because our locator will still reach them after the
            // anchor advances. This keeps the window, and with it the per-list
            // processing cost, bounded no matter what the peer sends.
            let staging_capacity =
                self.lookahead_window_target().saturating_sub(self.lookahead_window_len());
            let dropped_count = new_block_headers.len().saturating_sub(staging_capacity);
            if dropped_count > 0 {
                // Log the loss, because the locator may never reach the dropped range again.
                // The id of a header is hashed on demand, so it is computed inside the record,
                // which the log crate evaluates only when the record is emitted (debug is off
                // at the default verbosity), and before the truncate that removes the header.
                log::debug!(
                    "Dropping {dropped_count} headers from peer {} that do not fit the look-ahead window \
                     (staged: {}, window target: {}); the first dropped header is {}",
                    self.id(),
                    self.lookahead_window_len(),
                    self.lookahead_window_target(),
                    new_block_headers
                        .get(staging_capacity)
                        .map_or_else(|| "<none>".to_owned(), |header| header.get_id().to_string()),
                );
            }
            new_block_headers.truncate(staging_capacity);
            if !new_block_headers.is_empty() {
                self.stage_in_lookahead(new_block_headers);

                // Keep the look-ahead topped up while downloading: request more headers
                // when the peer indicated it has further ones and the window is not full.
                // This is only reached when the response contained headers that were
                // actually staged, so a peer that keeps answering with headers we
                // already hold cannot make us issue requests in a loop.
                if peer_may_have_more_headers
                    && self.lookahead_window_len() < self.lookahead_window_target()
                {
                    self.request_headers().await?;
                }
            }
            return Ok(());
        }

        if new_block_headers.is_empty() {
            if peer_may_have_more_headers {
                // A peer that keeps sending us already-known header lists while claiming that
                // it may have more of them would otherwise make us issue header requests
                // forever, at no cost to itself. After a few such lists in a row, stop
                // requesting until the peer sends us something actually new. This is not a
                // protocol violation, so the peer isn't punished; any new headers reset the
                // counter.
                const MAX_CONSECUTIVE_KNOWN_FULL_HEADER_LISTS: u32 = 3;
                self.consecutive_known_full_header_lists =
                    self.consecutive_known_full_header_lists.saturating_add(1);
                if self.consecutive_known_full_header_lists
                    <= MAX_CONSECUTIVE_KNOWN_FULL_HEADER_LISTS
                {
                    self.request_headers().await?;
                } else {
                    log::debug!(
                        "Not requesting more headers from peer {}: it keeps sending already-known header lists",
                        self.id()
                    );
                }
            } else {
                self.consecutive_known_full_header_lists = 0;
            }
            return Ok(());
        }

        self.consecutive_known_full_header_lists = 0;
        self.request_blocks(new_block_headers)?;

        // Start the look-ahead window right away: when the peer signalled more headers,
        // request the next list now rather than after the current block batch drains. Note
        // that the request is anchored at the last block we processed, which only advances
        // as the blocks arrive, so an honest single peer normally answers with a list that
        // we already hold in full: nothing is staged and the only cost is one extra header
        // list each time a list starts a download. Staging engages only when an answer
        // extends past the held window, e.g. when this peer lags behind headers obtained
        // from other peers or sends unsolicited lists. The request is only issued when the
        // window is below its target and the received list actually extended our knowledge,
        // so it cannot be turned into a request loop.
        if peer_may_have_more_headers
            && self.lookahead_window_len() < self.lookahead_window_target()
        {
            self.request_headers().await?;
        }
        Ok(())
    }

    async fn handle_block_response(&mut self, block: Block) -> Result<()> {
        let block_id = block.get_id();
        log::debug!("Handling block response, block id = {block_id}");

        if self.incoming.requested_blocks.front() != Some(&block.get_id()) {
            let idx = self.incoming.requested_blocks.iter().position(|id| id == &block.get_id());
            // Note: we treat wrongly ordered blocks in the same way as unsolicited ones, i.e.
            // we don't remove their ids from the list.
            if idx.is_some() {
                return Err(P2pError::ProtocolError(
                    ProtocolError::BlocksReceivedInWrongOrder {
                        expected_block_id: *self
                            .incoming
                            .requested_blocks
                            .front()
                            .expect("The deque is known to be non-empty"),
                        actual_block_id: block.get_id(),
                    },
                ));
            } else {
                return Err(P2pError::ProtocolError(
                    ProtocolError::UnsolicitedBlockReceived(block.get_id()),
                ));
            }
        }

        self.incoming.requested_blocks.pop_front();

        if self.incoming.requested_blocks.is_empty() {
            self.peer_activity.set_expecting_blocks_since(None);
        } else {
            self.peer_activity.set_expecting_blocks_since(Some(self.time_getter.get_time()));
        }

        // Process the block and also determine the new value for peers_best_block_that_we_have.
        {
            let old_peers_best_block_that_we_have = self.incoming.peers_best_block_that_we_have;
            let block_id = block.get_id();

            // Note: having a separate readonly chainstate call to check for block existence reduces
            // the pressure on the chainstate during initial block download, when the same blocks
            // are received from multiple peers at the same time (subsystems can parallelize readonly calls).

            // Check the block and obtain its existing block index, if any, via a separate readonly
            // call to chainstate.
            // Also obtain the block index for `old_peers_best_block_that_we_have`.
            let (
                block,
                new_block_existing_index,
                block_index_for_old_peers_best_block_that_we_have,
            ) = self
                .chainstate_handle
                .call_cancellable(move |c: &dyn ChainstateInterface| -> crate::Result<_> {
                    let block = c.preliminary_block_check(block)?;
                    let new_block_existing_index =
                        c.get_block_index_for_persisted_block(&block_id)?;

                    let block_index_for_old_peers_best_block_that_we_have =
                        old_peers_best_block_that_we_have
                            .map(|id| -> crate::Result<_> {
                                let block_idx = c.get_gen_block_index_for_persisted_block(&id)?;
                                debug_assert!(
                                    block_idx.is_some(),
                                    "old_peers_best_block_that_we_have is not in the chainstate"
                                );
                                Ok(block_idx)
                            })
                            .transpose()?
                            .flatten();

                    Ok((
                        block,
                        new_block_existing_index,
                        block_index_for_old_peers_best_block_that_we_have,
                    ))
                })
                .await?;

            // If the block is new, process it.
            let new_block_index = if new_block_existing_index.is_none() {
                let (new_tip_received, new_block_index) = self
                    .chainstate_handle
                    .call_mut(move |c| {
                        // The block may have been received from another peer in the meantime,
                        // so need to check its existence again (process_block would returns
                        // an error if a block already exists).
                        let new_block_index = c.get_block_index_for_persisted_block(&block_id)?;

                        if new_block_index.is_none() {
                            let new_tip_received =
                                c.process_block(block, BlockSource::Peer)?.is_some();

                            let new_block_index =
                                c.get_block_index_for_persisted_block(&block_id)?;
                            debug_assert_or_log!(
                                new_block_index.is_some(),
                                concat!(
                                    "BlockIndex for block {:x} is None after ",
                                    "the block has been successfully processed"
                                ),
                                block_id
                            );

                            Ok((new_tip_received, new_block_index))
                        } else {
                            log::debug!(
                                "Block {block_id} obtained from another peer in the meantime"
                            );
                            Ok((false, new_block_index))
                        }
                    })
                    .await?;

                if new_tip_received {
                    self.peer_mgr_event_sender.send(PeerManagerEvent::NewTipReceived {
                        peer_id: self.id(),
                        block_id,
                    })?;
                }

                new_block_index
            } else {
                new_block_existing_index
            };

            self.incoming.peers_best_block_that_we_have = choose_peers_best_block_by_block_indices(
                block_index_for_old_peers_best_block_that_we_have
                    .as_ref()
                    .map(GenBlockIndex::as_ref),
                new_block_index.as_ref().map(GenBlockIndexRef::Block),
            );
            log::debug!(
                "New peers_best_block_that_we_have: {:x} (handle_block_response)",
                self.incoming.peers_best_block_that_we_have.as_displayable()
            );
        }

        if self.incoming.requested_blocks.is_empty() {
            let headers = mem::take(&mut self.incoming.pending_headers);
            // Note: we could have received some of these blocks from another peer in the meantime,
            // so filter out any existing blocks from 'headers' first.
            // TODO: we can still request the same block from multiple peers, potentially from all
            // of them, which is sub-optimal. See https://github.com/mintlayer/mintlayer-core/issues/1323
            let headers = if headers.is_empty() {
                headers
            } else {
                self.chainstate_handle
                    .call(|c| Ok(c.split_off_leading_known_headers(headers)?))
                    .await?
                    .1
            };

            if headers.is_empty() {
                // Request more headers.
                self.request_headers().await?;
            } else {
                // Download remaining blocks.
                self.request_blocks(headers)?;
            }
        } else if !self.incoming.pending_headers.is_empty()
            && self.incoming.requested_blocks.len()
                < *self.p2p_config.protocol_config.max_request_blocks_count / 2
        {
            // Keep the peer's send stream continuous across batch boundaries: request the
            // next portion of the staged look-ahead while the current portion is still in
            // flight. The total number of outstanding requested blocks stays within
            // max_request_blocks_count, which is the serving limit that peers enforce on
            // their side, and no block id is ever requested twice.
            //
            // Note that with a very small max_request_blocks_count (1, 2 or 3) the
            // watermark can never be reached while a batch is in flight, so the download
            // proceeds in lockstep batches as before and pipelining is a no-op. This
            // only matters for artificially small test values; production limits are
            // far above it.
            //
            // Note also that the header requests armed by the pipelining logic run
            // concurrently with the block download: the peer is expected to answer
            // header requests while serving blocks, and the header progress deadline
            // (see `disconnect_if_stalling`) applies to them exactly as it applies to a
            // header-only exchange.
            self.top_up_blocks().await?;
        }

        Ok(())
    }

    /// Sends a block list request.
    ///
    /// The number of blocks requested equals `ProtocolConfig::max_request_blocks_count`,
    /// the remaining headers are stored in the peer context.
    fn request_blocks(&mut self, mut headers: Vec<SignedBlockHeader>) -> Result<()> {
        debug_assert!(self.incoming.pending_headers.is_empty());
        debug_assert!(self.incoming.requested_blocks.is_empty());
        debug_assert!(!headers.is_empty());

        if headers.len() > *self.p2p_config.protocol_config.max_request_blocks_count {
            self.incoming.pending_headers =
                headers.split_off(*self.p2p_config.protocol_config.max_request_blocks_count);
        }

        let block_ids: Vec<_> = headers.into_iter().map(|h| h.get_id()).collect();
        log::debug!(
            "Requesting blocks from the peer: {}-{} ({})",
            block_ids.first().expect("block_ids is not empty"),
            block_ids.last().expect("block_ids is not empty"),
            block_ids.len(),
        );
        self.send_message(BlockSyncMessage::BlockListRequest(BlockListRequest::new(
            block_ids.clone(),
        )))?;
        // Even in the hypothetical situation where the "debug_assert!(requested_blocks.is_empty())"
        // above fires, we still don't want to give the peer a chance to cause uncontrollable memory
        // allocations on the node. This is why we assign and not "extend".
        self.incoming.requested_blocks = block_ids.into();

        self.peer_activity.set_expecting_blocks_since(Some(self.time_getter.get_time()));

        Ok(())
    }

    /// The look-ahead window: blocks requested from the peer but not yet received,
    /// plus headers staged for future block requests.
    fn lookahead_window_len(&self) -> usize {
        self.incoming.requested_blocks.len() + self.incoming.pending_headers.len()
    }

    /// The upper bound for the look-ahead window: header requests issued by the pipelining
    /// logic are only sent while the window is below this target, and headers are only
    /// staged up to this bound, so both our own memory usage and the amount of data we may
    /// have outstanding from any single peer stay bounded no matter what the peer sends.
    /// Block top-ups do not grow the window: they move staged headers into requests and are
    /// gated by the half-limit watermark in `handle_block_response` instead. (Every other
    /// header request, namely the initial one, the consecutive-known-lists retry and the
    /// drain-path refill, is issued only while the window is empty; the fork budget retry
    /// can fire at a full window, but is rate-limited by the refill interval and its
    /// response is inert there.)
    fn lookahead_window_target(&self) -> usize {
        2 * *self.p2p_config.protocol_config.msg_header_count_limit
    }

    /// Skips the leading headers that we already hold in the download pipeline: those
    /// requested from the peer but not yet received, and those staged in the look-ahead
    /// window. The peer may legitimately repeat such headers, because our header
    /// requests are anchored at the last block we processed, which lags behind the
    /// download pipeline.
    fn trim_held_overlap(&self, mut headers: Vec<SignedBlockHeader>) -> Vec<SignedBlockHeader> {
        let held: BTreeSet<Id<Block>> = self
            .incoming
            .requested_blocks
            .iter()
            .copied()
            .chain(
                self.incoming
                    .pending_headers
                    .iter()
                    .map(|header: &SignedBlockHeader| header.get_id()),
            )
            .collect();
        let new_headers_count = headers
            .iter()
            .position(|header| !held.contains(&header.get_id()))
            .unwrap_or(headers.len());
        headers.drain(..new_headers_count);
        headers
    }

    /// Adds validated headers to the look-ahead window. After the overlap trimming the
    /// headers anchor at a header of the download pipeline or at a chainstate block:
    /// * if they connect to the staged tail, they extend it (the common case: the
    ///   response continues the chain we are already downloading);
    /// * otherwise, if they branch off a header staged in the middle of the window
    ///   (the peer reorganized away from the staged continuation), the staged headers
    ///   after the branch point are dropped and the new headers are appended there,
    ///   keeping the window a single connected chain;
    /// * otherwise the anchor is an in-flight requested header or a chainstate block:
    ///   in the first case the anchor is requested before the staged headers, so it is
    ///   processed before any of them, in the second case the known prefix is trimmed at
    ///   request time. Either way the previously staged headers can be replaced wholesale,
    ///   since none of them has been requested yet; the caller only passes the new headers
    ///   that fit the remaining look-ahead capacity, the rest is dropped and will be
    ///   received again after the anchor has advanced.
    fn stage_in_lookahead(&mut self, headers: Vec<SignedBlockHeader>) {
        debug_assert!(!headers.is_empty());

        let anchor: Id<GenBlock> = *headers.first().expect("headers is not empty").prev_block_id();

        let connects_to_staged = self.incoming.pending_headers.last().is_some_and(|last| {
            let staged_tail: Id<GenBlock> = last.get_id().into();
            staged_tail == anchor
        });
        if connects_to_staged {
            self.incoming.pending_headers.extend(headers);
            return;
        }

        // The headers branch off a staged header strictly inside the window: keep the
        // staged prefix up to and including the branch point and continue with the new
        // headers. The staged headers after the branch point belong to the abandoned
        // chain and are dropped.
        let branch_position = self.incoming.pending_headers.iter().position(|header| {
            let header_id: Id<GenBlock> = header.get_id().into();
            header_id == anchor
        });
        if let Some(branch_position) = branch_position {
            let dropped_count = self.incoming.pending_headers.len() - branch_position - 1;
            self.incoming.pending_headers.truncate(branch_position + 1);
            self.incoming.pending_headers.extend(headers);
            log::debug!(
                "A diverging header list from peer {} replaces {} staged headers after the branch point {}",
                self.id(),
                dropped_count,
                anchor
            );
            return;
        }

        if !self.incoming.pending_headers.is_empty() {
            log::debug!(
                "A diverging header list of {} headers from peer {} replaces all {} staged headers (anchored at {})",
                headers.len(),
                self.id(),
                self.incoming.pending_headers.len(),
                anchor
            );
        }
        self.incoming.pending_headers = headers;
    }

    /// Sends a block list request for the next portion of the staged look-ahead while
    /// the previous portion is still being downloaded.
    ///
    /// The request size is capped so that the total number of outstanding requested
    /// blocks never exceeds `ProtocolConfig::max_request_blocks_count`, which is also
    /// the serving limit that peers enforce for a single request together with their
    /// pending serving queue. Block ids are moved from the head of the staged window,
    /// so no id is ever requested twice while outstanding. Already-known blocks are
    /// filtered out first, mirroring the drain path: a staged header's block may have
    /// been obtained from another peer in the meantime.
    async fn top_up_blocks(&mut self) -> Result<()> {
        debug_assert!(!self.incoming.requested_blocks.is_empty());
        debug_assert!(!self.incoming.pending_headers.is_empty());

        let limit = *self.p2p_config.protocol_config.max_request_blocks_count;
        let capacity = limit - self.incoming.requested_blocks.len();
        debug_assert!(capacity > 0);

        let take = capacity.min(self.incoming.pending_headers.len());
        let headers: Vec<_> = self.incoming.pending_headers.drain(..take).collect();
        let headers = self
            .chainstate_handle
            .call(|c| Ok(c.split_off_leading_known_headers(headers)?))
            .await?
            .1;
        if headers.is_empty() {
            return Ok(());
        }
        let block_ids: Vec<_> = headers.iter().map(|header| header.get_id()).collect();
        log::debug!(
            "Requesting more blocks from the peer: {}-{} ({})",
            block_ids.first().expect("block_ids is not empty"),
            block_ids.last().expect("block_ids is not empty"),
            block_ids.len(),
        );
        self.send_message(BlockSyncMessage::BlockListRequest(BlockListRequest::new(
            block_ids.clone(),
        )))?;
        self.incoming.requested_blocks.extend(block_ids);

        Ok(())
    }

    async fn send_block(&mut self, id: Id<Block>) -> Result<()> {
        let (block, block_index) = self
            .chainstate_handle
            .call(move |c| {
                let index = c.get_block_index_for_persisted_block(&id);
                let block = c.get_block(&id);
                Ok((block, index))
            })
            .await?;
        // Note: all requested blocks have already been checked for existence in handle_block_request.
        // But in the future, when/if we implement block purging, it will still be possible for a
        // block to become missing by this point. This should be a rare and low impact situation,
        // but at least we should fail gracefully here and not panic.
        // Also see a similar note in handle_block_request.
        let block = block?.ok_or(SyncError::BlockDataMissingInSendBlock(id))?;
        let block_index = block_index?.ok_or(SyncError::BlockIndexMissingInSendBlock(id))?;

        let old_best_sent_block_id = self.outgoing.best_sent_block.as_ref().map(|idx| {
            let id: Id<GenBlock> = (*idx.block_id()).into();
            id
        });
        let new_best_sent_block_id = self
            .chainstate_handle
            .call(move |c| {
                choose_peers_best_block_by_block_ids(c, old_best_sent_block_id, Some(id.into()))
            })
            .await?;

        if new_best_sent_block_id == Some(id.into()) {
            self.outgoing.best_sent_block = Some(block_index);
        }

        log::debug!("Sending block with id = {} to the peer", block.get_id());
        self.send_message(BlockSyncMessage::BlockResponse(BlockResponse::new(block)))
    }

    async fn disconnect_if_stalling(&mut self) -> Result<()> {
        let cur_time = self.time_getter.get_time();
        let is_stalling = |activity_time: Option<Time>| {
            cur_time
                >= activity_time
                    .unwrap_or(cur_time)
                    .saturating_duration_add(*self.p2p_config.sync_stalling_timeout)
        };
        let headers_req_stalling = is_stalling(self.peer_activity.expecting_headers_since());
        let blocks_req_stalling = is_stalling(self.peer_activity.expecting_blocks_since());

        if !(headers_req_stalling || blocks_req_stalling) {
            return Ok(());
        }

        // Nodes can disconnect each other if all of them are in the initial block download state,
        // but this should never occur in a normal network and can be worked around in the tests.
        let (sender, receiver) = oneshot_nofail::channel();
        log::warn!(
            "Disconnecting the peer for ignoring requests, headers_req_stalling = {}, blocks_req_stalling = {}",
            headers_req_stalling,
            blocks_req_stalling
        );
        self.peer_mgr_event_sender.send(PeerManagerEvent::Disconnect(
            self.id(),
            PeerDisconnectionDbAction::Keep,
            Some(DisconnectionReason::SyncRequestsIgnored),
            sender,
        ))?;
        receiver.await?.or_else(|e| match e {
            P2pError::PeerError(PeerError::PeerDoesntExist) => Ok(()),
            e => Err(e),
        })
    }

    async fn handle_stalling_interval(&mut self) {
        let result = self.disconnect_if_stalling().await;
        if let Err(err) = result {
            log::warn!("Disconnecting peer failed: {err}");
        }
    }
}
