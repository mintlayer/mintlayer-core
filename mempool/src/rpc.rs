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

//! Mempool subsystem RPC handler

use std::num::NonZeroUsize;

use common::{
    chain::{GenBlock, SignedTransaction, Transaction},
    primitives::Id,
};
use mempool_types::{TxOptions, tx_options::TxOptionsOverrides, tx_origin::LocalTxOrigin};
use serialization::hex_encoded::HexEncoded;
use utils::tap_log::TapLog;

use crate::{FeeRate, MempoolMaxSize, RpcMempoolConfig, TxStatus, rpc_event::RpcEvent};

use rpc::RpcResult;

/// The number of transactions returned by `mempool.transactions` when `max_count` is
/// omitted.
pub const DEFAULT_MAX_COUNT: usize = 1000;

/// The hard cap on a single `mempool.transactions` response, so one call can never make
/// the mempool event loop clone (and the RPC task encode) an arbitrary part of the pool:
/// a client that needs more than this pages through the pool with the `after` cursor.
pub const MAX_COUNT: usize = 5000;

/// The stable message of [`MempoolRpcError::CursorExpired`]. The RPC transport only
/// carries the error's Display text, so RPC clients detect the case by this message
/// (see also `blockprod::RECOVERABLE_MEMPOOL_ERROR_MSG` for the same convention).
pub const CURSOR_EXPIRED_ERROR_MSG: &str = "Mempool cursor expired";

/// Errors of the paged mempool queries.
#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
pub enum MempoolRpcError {
    /// The cursor transaction is no longer in the pool: it has been confirmed, evicted
    /// or replaced while the client was paging. It is reported as an error (instead of
    /// an empty page) so that a paging client notices the gap instead of silently
    /// missing every transaction inserted after the cursor left the pool.
    #[error("{CURSOR_EXPIRED_ERROR_MSG}: transaction {tx_id:x}")]
    CursorExpired { tx_id: Id<Transaction> },
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, rpc::description::HasValueHint)]
pub struct GetTxResponse {
    pub id: Id<Transaction>,
    pub status: TxStatus,
    pub transaction: HexEncoded<SignedTransaction>,
}

#[rpc::describe]
#[rpc::rpc(server, client, namespace = "mempool")]
trait MempoolRpc {
    /// Returns True if a transaction defined by the given id is found in the mempool.
    #[method(name = "contains_tx")]
    async fn contains_tx(&self, tx_id: Id<Transaction>) -> RpcResult<bool>;

    /// Returns True if a transaction defined by the given id is found in the mempool's orphans.
    ///
    /// An orphan transaction is a transaction with one or more inputs, whose utxos cannot be found.
    #[method(name = "contains_orphan_tx")]
    async fn contains_orphan_tx(&self, tx_id: Id<Transaction>) -> RpcResult<bool>;

    /// Returns the transaction defined by the provided id, given that it is in the pool.
    ///
    /// The returned transaction is returned in an object that contains more information about the transaction.
    /// Returns `None` (null) if the transaction is not found.
    #[method(name = "get_transaction")]
    async fn get_transaction(&self, tx_id: Id<Transaction>) -> RpcResult<Option<GetTxResponse>>;

    /// Get mempool transactions in the insertion order, up to `max_count` of them,
    /// starting strictly after the transaction `after` (or from the beginning when
    /// `after` is `None`).
    ///
    /// The response is bounded so that a single call cannot make the mempool clone and
    /// encode an arbitrary part of the pool on its event loop: when `max_count` is
    /// `None`, up to `mempool::rpc::DEFAULT_MAX_COUNT` transactions are returned, and a
    /// `max_count` above `mempool::rpc::MAX_COUNT` is treated as that cap.
    ///
    /// A client that needs the whole pool pages through it: each page starts at the last
    /// transaction of the previous page, and a page that comes back shorter than the
    /// requested count means the end has been reached. If the cursor transaction has
    /// since left the pool (it has been confirmed, evicted or replaced), the call fails
    /// with the `mempool::rpc::CURSOR_EXPIRED_ERROR_MSG` message; a paging client should
    /// then restart the pagination from the beginning instead of stopping, otherwise it
    /// would silently miss every transaction inserted after the cursor left the pool.
    ///
    /// Note that this call may be expensive.
    #[method(name = "transactions")]
    async fn get_all_transactions_in_insertion_order(
        &self,
        max_count: Option<usize>,
        after: Option<Id<Transaction>>,
    ) -> RpcResult<Vec<HexEncoded<SignedTransaction>>>;

    /// Submit a transaction to the mempool.
    ///
    /// Note that transactions submitted to the mempool this way will not be relayed to the peers.
    /// Use the p2p rpc interface if you need that.
    #[method(name = "submit_transaction")]
    async fn submit_transaction(
        &self,
        tx: HexEncoded<SignedTransaction>,
        options: TxOptionsOverrides,
    ) -> RpcResult<()>;

    /// Return the id of the best block, as seen by the mempool.
    ///
    /// Typically this agrees with chainstate, but there could be some delay in responding to chainstate.
    #[method(name = "local_best_block_id")]
    async fn local_best_block_id(&self) -> RpcResult<Id<GenBlock>>;

    /// The total estimated used memory by the mempool.
    #[method(name = "memory_usage")]
    async fn memory_usage(&self) -> RpcResult<usize>;

    /// Get the maximum allowed size of all transactions in the mempool.
    #[method(name = "get_size_limit")]
    async fn get_size_limit(&self) -> RpcResult<usize>;

    /// Set the maximum allowed size of all transactions in the mempool.
    ///
    /// The parameter is either a string, can be written with proper units, such as "100 MB", or "500 KB", or an integer taken as bytes.
    #[method(name = "set_size_limit")]
    async fn set_size_limit(&self, max_size: MempoolMaxSize) -> RpcResult<()>;

    /// Get the current fee rate of the mempool, that puts the transaction in the top X MBs of the mempool.
    /// X, in this description, is provided as a parameter.
    #[method(name = "get_fee_rate")]
    async fn get_fee_rate(&self, in_top_x_mb: usize) -> RpcResult<FeeRate>;

    /// Get the curve data points that represent the fee rate as a function of transaction size.
    #[method(name = "get_fee_rate_points")]
    async fn get_fee_rate_points(&self) -> RpcResult<Vec<(usize, FeeRate)>>;

    /// Get the mempool config.
    #[method(name = "get_config")]
    async fn get_config(&self) -> RpcResult<RpcMempoolConfig>;

    /// Subscribe to mempool events, such as tx processed.
    ///
    /// After a successful subscription, the node will message the subscriber with a message
    /// on every event.
    ///
    /// Delivery policy: the node keeps up with the events, not with the subscribers. At most
    /// 8 subscriptions are served at a time (a further one is rejected; try again later), and
    /// at most 1024 events are buffered per subscriber. A subscriber that falls behind by a
    /// full buffer loses its subscription, which the client sees as the
    /// "subscription closed by the node: the subscriber fell behind or the stream ended"
    /// error; a client that cannot keep up re-subscribes and re-derives what it missed
    /// through the regular mempool queries.
    #[subscription(name = "subscribe_to_events", item = RpcEvent)]
    async fn subscribe_to_events(&self) -> rpc::subscription::Reply;
}

#[async_trait::async_trait]
impl MempoolRpcServer for super::MempoolHandle {
    async fn contains_tx(&self, tx_id: Id<Transaction>) -> rpc::RpcResult<bool> {
        rpc::handle_result(self.call(move |this| this.contains_transaction(&tx_id)).await)
    }

    async fn contains_orphan_tx(&self, tx_id: Id<Transaction>) -> rpc::RpcResult<bool> {
        rpc::handle_result(self.call(move |this| this.contains_orphan_transaction(&tx_id)).await)
    }

    async fn get_all_transactions_in_insertion_order(
        &self,
        max_count: Option<usize>,
        after: Option<Id<Transaction>>,
    ) -> rpc::RpcResult<Vec<HexEncoded<SignedTransaction>>> {
        let max_count = max_count.unwrap_or(DEFAULT_MAX_COUNT).min(MAX_COUNT);
        let txs: Vec<SignedTransaction> = rpc::handle_result(
            self.call(move |this| {
                this.get_transactions_in_insertion_order(after.as_ref(), max_count)
            })
            .await,
        )?;
        // Note: the hex encoding runs on the RPC task; the mempool event loop only
        // clones the requested page of transactions.
        Ok(txs.into_iter().map(HexEncoded::new).collect())
    }

    async fn get_transaction(
        &self,
        tx_id: Id<Transaction>,
    ) -> rpc::RpcResult<Option<GetTxResponse>> {
        let res: Option<_> = rpc::handle_result(
            self.call(move |this| {
                this.transaction(&tx_id).map(|tx| (tx, TxStatus::InMempool)).or_else(|| {
                    this.orphan_transaction(&tx_id).map(|tx| (tx, TxStatus::InOrphanPool))
                })
            })
            .await,
        )?;

        Ok(res.map(|(transaction, status)| GetTxResponse {
            id: tx_id,
            status,
            transaction: HexEncoded::new(transaction),
        }))
    }

    async fn submit_transaction(
        &self,
        tx: HexEncoded<SignedTransaction>,
        options: TxOptionsOverrides,
    ) -> rpc::RpcResult<()> {
        // The documented-but-unimplemented Trusted policy is rejected at the boundary
        // instead of silently applying the standard checks.
        rpc::handle_result::<_, (), _>(options.reject_unsupported_trust_policy())?;

        let origin = LocalTxOrigin::Mempool;
        // Enforce the trust-policy override rules at the RPC boundary, before the
        // overrides are merged; the mempool admission path enforces the same rule.
        if let Err(trust_policy_error) = options.reject_unsupported_trust_policy() {
            return rpc::handle_result(Err::<(), _>(trust_policy_error));
        }
        let options = TxOptions::default_for(origin.into()).with_overrides(options);
        let res = self
            .call_mut(move |m| m.add_transaction_local(tx.take(), origin, options).map(|_| ()))
            .await
            .log_err();
        rpc::handle_result(res)
    }

    async fn local_best_block_id(&self) -> rpc::RpcResult<Id<GenBlock>> {
        rpc::handle_result(self.call(|this| this.best_block_id()).await)
    }

    async fn memory_usage(&self) -> rpc::RpcResult<usize> {
        rpc::handle_result(self.call(|this| this.memory_usage()).await)
    }

    async fn get_size_limit(&self) -> rpc::RpcResult<usize> {
        rpc::handle_result(self.call(|this| this.get_size_limit().as_bytes()).await)
    }

    async fn set_size_limit(&self, max_size: MempoolMaxSize) -> rpc::RpcResult<()> {
        rpc::handle_result(self.call_mut(move |this| this.set_size_limit(max_size)).await)
    }

    async fn get_fee_rate(&self, in_top_x_mb: usize) -> rpc::RpcResult<FeeRate> {
        rpc::handle_result(self.call(move |this| this.get_fee_rate(in_top_x_mb)).await)
    }

    async fn get_fee_rate_points(&self) -> RpcResult<Vec<(usize, FeeRate)>> {
        // MIN(1) + 9 = 10, to keep it as const
        const NUM_POINTS: NonZeroUsize = NonZeroUsize::MIN.saturating_add(9);
        rpc::handle_result(self.call(move |this| this.get_fee_rate_points(NUM_POINTS)).await)
    }

    async fn get_config(&self) -> RpcResult<RpcMempoolConfig> {
        rpc::handle_result(self.call(move |this| this.config().to_rpc_type()).await)
    }

    async fn subscribe_to_events(
        &self,
        pending: rpc::subscription::Pending,
    ) -> rpc::subscription::Reply {
        let event_rx = self.call_mut(move |this| this.subscribe_to_rpc_events()).await?;
        // Note: the subscription is bounded (a subscriber cap and a per-subscriber event
        // buffer with a slow-subscriber drop policy), so a credential holder reading slower
        // than the events are produced cannot make the node buffer them without bound; see
        // the trait documentation for the delivery policy.
        rpc::subscription::connect_bounded_broadcast_map(event_rx, pending, RpcEvent::from_event)
            .await
    }
}
