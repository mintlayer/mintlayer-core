// Copyright (c) 2026 RBB S.r.l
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

//! Real-time event streaming support: the stream event channel handle used by the web server
//! state, the database event pump, and the bridge from the node's mempool events.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use api_server_common::streaming::{
    DEFAULT_STREAM_EVENTS_BROADCAST_CAPACITY, DEFAULT_STREAM_EVENTS_KEEPALIVE_INTERVAL,
    DEFAULT_STREAM_EVENTS_MAX_SUBSCRIBERS, StreamEvent, StreamEventSource, StreamEventsChannel,
    TxOrigin, run_event_pump,
};
use common::chain::ChainConfig;
use mempool::rpc::MempoolRpcClient;
use mempool::rpc_event::{RpcEvent, RpcTxOrigin};
use node_comm::rpc_client::NodeRpcClient;
use node_comm::{make_rpc_client, rpc_client::NodeRpcError};
use rpc::{ClientErrorExt as _, RpcAuthData};

/// How long to wait for the mempool WebSocket subscription to be established before giving up
/// and retrying (with backoff).
const MEMPOOL_SUBSCRIBE_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the mempool subscription may stay without delivering a single event before the
/// connection is treated as stalled and re-established.
///
/// Note: a quiet mempool on a slow chain can legitimately produce no events for a long time, in
/// which case the re-subscription below is a harmless no-op; the timeout only exists so that a
/// stalled connection (TCP alive, but no frames and no close) cannot wedge the bridge forever.
const MEMPOOL_EVENT_TIMEOUT: Duration = Duration::from_secs(600);

/// How long to wait before the first re-attempt of the subscription to the node's mempool events
/// after it has been lost. The delay doubles on every failed attempt, up to
/// [`MEMPOOL_RESUBSCRIBE_DELAY_MAX`].
const MEMPOOL_RESUBSCRIBE_DELAY: Duration = Duration::from_secs(1);

/// The upper bound of the mempool subscription retry delay.
const MEMPOOL_RESUBSCRIBE_DELAY_MAX: Duration = Duration::from_secs(60);

/// The maximum number of concurrently served stream subscriptions from a single client
/// IP address, in addition to the global [`StreamingConfig::max_subscribers`] cap: without
/// a per-client bound, a single host could hold every global slot with idle connections
/// and lock all other clients out of the stream.
const MAX_STREAM_SUBSCRIBERS_PER_IP: usize = 16;

/// Streaming-related configuration of the web server.
#[derive(Debug, Clone)]
pub struct StreamingConfig {
    pub keepalive_interval: Duration,
    pub max_subscribers: usize,
}

impl Default for StreamingConfig {
    fn default() -> Self {
        Self {
            keepalive_interval: DEFAULT_STREAM_EVENTS_KEEPALIVE_INTERVAL,
            max_subscribers: DEFAULT_STREAM_EVENTS_MAX_SUBSCRIBERS,
        }
    }
}

/// The stream event channel and its configuration, as stored in the web server state.
#[derive(Clone)]
pub struct StreamEventsHandle {
    pub channel: StreamEventsChannel,
    pub config: StreamingConfig,
    subscriber_slots: Arc<tokio::sync::Semaphore>,
    subscribers_per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Default for StreamEventsHandle {
    fn default() -> Self {
        Self::new(
            StreamEventsChannel::new(DEFAULT_STREAM_EVENTS_BROADCAST_CAPACITY),
            StreamingConfig::default(),
        )
    }
}

impl StreamEventsHandle {
    pub fn new(channel: StreamEventsChannel, config: StreamingConfig) -> Self {
        Self {
            channel,
            subscriber_slots: Arc::new(tokio::sync::Semaphore::new(config.max_subscribers)),
            subscribers_per_ip: Arc::new(Mutex::new(HashMap::new())),
            config,
        }
    }

    /// Subscribe to the stream events, unless the configured maximum number of concurrently
    /// served stream clients has been reached, globally or from the given client address;
    /// the returned subscription holds both slots for its whole lifetime.
    pub fn try_subscribe(&self, client_ip: IpAddr) -> Option<StreamEventsSubscription> {
        let _ip_slot = self.try_acquire_ip_slot(client_ip)?;
        let permit = Arc::clone(&self.subscriber_slots).try_acquire_owned().ok()?;
        Some(StreamEventsSubscription {
            receiver: self.channel.subscribe(),
            _permit: permit,
            _ip_slot,
        })
    }

    /// Reserve one per-client-IP subscriber slot, unless
    /// [`MAX_STREAM_SUBSCRIBERS_PER_IP`] subscriptions from this address are already
    /// being served. The reservation is released when the returned slot is dropped.
    fn try_acquire_ip_slot(&self, client_ip: IpAddr) -> Option<SubscriberIpSlot> {
        let mut subscribers_per_ip =
            self.subscribers_per_ip.lock().unwrap_or_else(PoisonError::into_inner);
        let subscriber_count = subscribers_per_ip.entry(client_ip).or_default();
        if *subscriber_count >= MAX_STREAM_SUBSCRIBERS_PER_IP {
            return None;
        }
        *subscriber_count += 1;
        Some(SubscriberIpSlot {
            subscribers_per_ip: Arc::clone(&self.subscribers_per_ip),
            ip: client_ip,
        })
    }
}

/// A stream event subscription: the broadcast receiver paired with the subscriber slot.
///
/// Note: the slots are held (and the subscriber counted) until the subscription is dropped, i.e.
/// until the client disconnects and axum drops the response stream.
pub struct StreamEventsSubscription {
    pub receiver: tokio::sync::broadcast::Receiver<StreamEvent>,
    _permit: tokio::sync::OwnedSemaphorePermit,
    _ip_slot: SubscriberIpSlot,
}

/// The per-client-IP subscriber slot: releases the reservation when dropped.
struct SubscriberIpSlot {
    subscribers_per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl Drop for SubscriberIpSlot {
    fn drop(&mut self) {
        let mut subscribers_per_ip =
            self.subscribers_per_ip.lock().unwrap_or_else(PoisonError::into_inner);
        // Note: the entry is always present here, since the slot's existence keeps it.
        if let Some(subscriber_count) = subscribers_per_ip.get_mut(&self.ip) {
            *subscriber_count -= 1;
            if *subscriber_count == 0 {
                subscribers_per_ip.remove(&self.ip);
            }
        }
    }
}

/// Run the database event pump: forward the stream events committed by the scanner into the
/// broadcast channel of the given handle.
///
/// Note: the pump starts from the most recently committed event, since the events committed
/// before the pump was started are history that is served by the REST endpoints; re-broadcasting
/// them to the currently connected clients would violate the no-replay semantics of the stream.
pub async fn run_database_event_pump(
    mut source: impl StreamEventSource,
    handle: StreamEventsHandle,
) {
    let last_seen_id = source.initial_last_seen_id().await;
    run_event_pump(source, handle.channel, last_seen_id).await;
}

/// Map a node mempool event into a stream event.
///
/// Only successfully processed transactions are of interest; the new tip events and failed
/// transactions are dropped.
fn map_rpc_event_to_tx_seen(event: RpcEvent) -> Option<StreamEvent> {
    match event {
        RpcEvent::NewTip { .. } => None,
        RpcEvent::TransactionProcessed {
            tx_id,
            origin,
            successful,
            ..
        } if successful => {
            let origin = match origin {
                RpcTxOrigin::Local { .. } => TxOrigin::Local,
                RpcTxOrigin::Remote { .. } => TxOrigin::Remote,
            };
            Some(StreamEvent::TxSeen { tx_id, origin })
        }
        RpcEvent::TransactionProcessed { .. } => None,
    }
}

/// The connection parameters of the mempool bridge.
///
/// The bridge establishes and re-establishes its own dedicated WebSocket connection to the node,
/// isolated from the connection shared by the REST endpoints: losing the subscription cannot
/// take the calls down, and vice versa. The connection parameters are kept (instead of a client)
/// because a jsonrpsee WS client whose connection has been closed stays broken forever (every
/// subsequent attempt fails with "The background task closed ...; restart required"), so
/// re-creating the client is the only in-place recovery.
#[derive(Clone)]
pub struct MempoolBridgeConnection {
    chain_config: Arc<ChainConfig>,
    node_rpc_address: String,
    node_rpc_auth: RpcAuthData,
}

impl MempoolBridgeConnection {
    pub fn new(
        chain_config: Arc<ChainConfig>,
        node_rpc_address: String,
        node_rpc_auth: RpcAuthData,
    ) -> Self {
        Self {
            chain_config,
            node_rpc_address,
            node_rpc_auth,
        }
    }

    async fn make_client(&self) -> Result<NodeRpcClient, NodeRpcError> {
        make_rpc_client(
            Arc::clone(&self.chain_config),
            self.node_rpc_address.clone(),
            self.node_rpc_auth.clone(),
        )
        .await
    }
}

/// Bridge the node's mempool events into the stream event channel.
///
/// The bridge maintains a WebSocket connection of its own (see [`MempoolBridgeConnection`]): the
/// subscription is re-established after connection loss, re-connecting from scratch when the
/// client itself is found to be broken, so a node outage or a dropped connection does not
/// permanently stop the stream. Only the successfully processed transactions are forwarded as
/// `TxSeen` events. Note that the events are not hydrated here: a failed hydration must never
/// block the stream, so the stream carries only the transaction ids and the clients are expected
/// to fetch the details through the REST endpoints.
///
/// Note: while the bridge is disconnected (plus the backoff delay before a re-subscription), the
/// transactions seen by the node are lost to the stream; a `lag` advisory event is broadcast to
/// tell the clients that a gap is possible.
pub async fn run_mempool_bridge(connection: MempoolBridgeConnection, handle: StreamEventsHandle) {
    let mut resubscribe_delay = MEMPOOL_RESUBSCRIBE_DELAY;
    // The start of the current outage, if the bridge is not subscribed.
    let mut outage_started: Option<std::time::Instant> = None;
    // The number of failed connection/subscription attempts of the current outage.
    let mut outage_attempts: u64 = 0;
    // The bridge's dedicated client; `None` means "connect (or re-connect) before subscribing".
    let mut client: Option<NodeRpcClient> = None;
    // Note: the outage (its start and the failure counter for the logs) begins at the first
    // failed round, and a `lag` advisory is broadcast once per outage to tell connected clients
    // that a gap in the `tx_seen` events is possible (the events that occurred while the bridge
    // was disconnected cannot be replayed; the clients reconcile through the REST endpoints).
    let mut lag_advertised = false;
    loop {
        // Establish the dedicated connection to the node, if necessary.
        if client.is_none() {
            // Note: the connection attempt is bounded by a timeout so that a stalled
            // TCP/WebSocket handshake cannot wedge a round forever without any log output.
            let connection =
                tokio::time::timeout(MEMPOOL_SUBSCRIBE_TIMEOUT, connection.make_client()).await;
            match connection {
                Ok(Ok(new_client)) => client = Some(new_client),
                Ok(Err(err)) => {
                    // Note: this can only be a temporary connectivity problem (the address is
                    // fixed and validated at startup, where the REST client must connect), so
                    // unlike the scanner daemon, there is no reason to abort; retry with the
                    // same backoff as the re-subscription below.
                    outage_attempts += 1;
                    if outage_started.is_none() {
                        outage_started = Some(std::time::Instant::now());
                    }
                    logging::log::error!(
                        "Failed to connect to the node for the mempool events \
                        (attempt {}, elapsed {:?}): {err}; retrying after a delay",
                        outage_attempts,
                        outage_started.map_or(Duration::ZERO, |started| started.elapsed()),
                    );
                }
                Err(_timed_out) => {
                    outage_attempts += 1;
                    if outage_started.is_none() {
                        outage_started = Some(std::time::Instant::now());
                    }
                    logging::log::error!(
                        "Timed out connecting to the node for the mempool events \
                        (attempt {}, elapsed {:?}); retrying after a delay",
                        outage_attempts,
                        outage_started.map_or(Duration::ZERO, |started| started.elapsed()),
                    );
                }
            }
        }

        // Note: the subscription is bounded by a timeout, so that a node that accepts the
        // connection but never completes the RPC handshake cannot wedge the bridge forever
        // without any log output (the connection attempt above is bounded the same way).
        let subscription = match client.as_ref() {
            Some(active_client) => match tokio::time::timeout(
                MEMPOOL_SUBSCRIBE_TIMEOUT,
                MempoolRpcClient::subscribe_to_events(active_client.ws_client()),
            )
            .await
            {
                Ok(Ok(subscription)) => {
                    logging::log::info!("Subscribed to node mempool events");
                    if let Some(started) = outage_started.take() {
                        logging::log::info!(
                            "Node mempool events were unavailable for {:?} \
                            ({} failed attempt(s))",
                            started.elapsed(),
                            outage_attempts,
                        );
                    }
                    outage_attempts = 0;
                    lag_advertised = false;
                    // Note: the subscription worked, so the next retry does not need to back off.
                    resubscribe_delay = MEMPOOL_RESUBSCRIBE_DELAY;
                    Some(subscription)
                }
                Ok(Err(err)) => {
                    // Note: a connection-level failure means the client itself is broken (its
                    // background task has terminated); drop it so that the next round
                    // re-connects instead of resubscribing on a dead socket.
                    if err.is_connection_error() {
                        client = None;
                    }
                    outage_attempts += 1;
                    outage_started.get_or_insert_with(std::time::Instant::now);
                    logging::log::error!(
                        "Failed to subscribe to node mempool events \
                        (attempt {}, elapsed {:?}): {err}",
                        outage_attempts,
                        outage_started.map_or(Duration::ZERO, |started| started.elapsed()),
                    );
                    None
                }
                Err(_timed_out) => {
                    // The handshake stalled, so the state of the connection is unknown;
                    // re-connect from scratch on the next round.
                    client = None;
                    outage_attempts += 1;
                    outage_started.get_or_insert_with(std::time::Instant::now);
                    logging::log::error!(
                        "Timed out subscribing to node mempool events \
                        (attempt {}, elapsed {:?}); retrying after a delay",
                        outage_attempts,
                        outage_started.map_or(Duration::ZERO, |started| started.elapsed()),
                    );
                    None
                }
            },
            None => None,
        };

        if let Some(mut subscription) = subscription {
            // Note: every receive is bounded by a timeout, so that a stalled connection (the
            // node keeping the TCP connection alive without delivering anything and without
            // closing it) cannot wedge the bridge silently; expiry is treated like any other
            // connection failure and triggers a re-subscription.
            loop {
                let event =
                    match tokio::time::timeout(MEMPOOL_EVENT_TIMEOUT, subscription.next()).await {
                        Ok(event) => event,
                        Err(_timed_out) => {
                            logging::log::error!(
                                "No mempool event traffic for {MEMPOOL_EVENT_TIMEOUT:?}; \
                                re-subscribing"
                            );
                            // Note: the connection is treated as stalled, but re-connecting is
                            // deliberately not forced here: the cheapest recovery is a fresh
                            // subscription on the existing connection, and if the connection
                            // is truly broken, the re-subscription below fails with a
                            // connection-level error and drops the client.
                            outage_started.get_or_insert_with(std::time::Instant::now);
                            break;
                        }
                    };
                match event {
                    Some(Ok(event)) => {
                        if let Some(stream_event) = map_rpc_event_to_tx_seen(event) {
                            // Note: sending fails only when there are no subscribers.
                            let _ = handle.channel.send(stream_event);
                        }
                    }
                    Some(Err(err)) => {
                        // Note: an event decoding failure does not mean that the connection is
                        // broken, so the client is kept and only the subscription is retried.
                        logging::log::warn!("Node mempool subscription error: {err}");
                        outage_started.get_or_insert_with(std::time::Instant::now);
                        break;
                    }
                    None => {
                        logging::log::warn!("Node mempool subscription closed; re-subscribing");
                        // The subscription stream only ends when the connection does.
                        client = None;
                        outage_started.get_or_insert_with(std::time::Instant::now);
                        break;
                    }
                }
            }
        }

        if outage_started.is_some() && !lag_advertised {
            // Note: an outage is ongoing (this round failed to keep or establish a
            // subscription), so tell the clients once per outage that a gap in the `tx_seen`
            // events is possible (the events that occurred while the bridge was disconnected
            // cannot be replayed; the clients reconcile through the REST endpoints).
            lag_advertised = true;
            let _ = handle.channel.send(StreamEvent::Lag { skipped: 0 });
        }

        // Note: the delay doubles on every failed attempt so that a long node outage cannot
        // flood the logs; it is reset as soon as a subscription succeeds again.
        tokio::time::sleep(resubscribe_delay).await;
        resubscribe_delay = std::cmp::min(resubscribe_delay * 2, MEMPOOL_RESUBSCRIBE_DELAY_MAX);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::primitives::{H256, Id};

    fn tx_processed_event(successful: bool, origin: RpcTxOrigin) -> RpcEvent {
        RpcEvent::TransactionProcessed {
            tx_id: Id::new(H256::from_low_u64_be(1)),
            origin,
            relay: mempool::rpc_event::RpcTxRelayPolicy::DoRelay,
            successful,
        }
    }

    #[test]
    fn successful_transaction_maps_to_tx_seen() {
        let origin = RpcTxOrigin::Local {
            origin: mempool::rpc_event::RpcLocalTxOrigin::Mempool,
        };
        let stream_event = map_rpc_event_to_tx_seen(tx_processed_event(true, origin))
            .expect("must map to an event");

        match stream_event {
            StreamEvent::TxSeen { tx_id, origin } => {
                assert_eq!(tx_id, Id::new(H256::from_low_u64_be(1)));
                assert_eq!(origin, TxOrigin::Local);
            }
            _ => panic!("unexpected event type"),
        }
    }

    #[test]
    fn remote_origin_is_preserved() {
        let origin = RpcTxOrigin::Remote {
            peer_id: node_comm::node_traits::PeerId::from_u64(1),
        };
        let stream_event = map_rpc_event_to_tx_seen(tx_processed_event(true, origin))
            .expect("must map to an event");

        match stream_event {
            StreamEvent::TxSeen {
                origin: TxOrigin::Remote,
                ..
            } => {}
            _ => panic!("unexpected event type"),
        }
    }

    #[test]
    fn failed_transactions_and_new_tips_are_dropped() {
        let origin = RpcTxOrigin::Local {
            origin: mempool::rpc_event::RpcLocalTxOrigin::Mempool,
        };
        assert!(map_rpc_event_to_tx_seen(tx_processed_event(false, origin)).is_none());
        assert!(
            map_rpc_event_to_tx_seen(RpcEvent::NewTip {
                id: Id::new(H256::from_low_u64_be(2)),
                height: common::primitives::BlockHeight::new(1),
            })
            .is_none()
        );
    }

    /// The per-client-IP subscriber cap must be enforced alongside the global one, and
    /// the slots must be released when the subscriptions are dropped.
    #[test]
    fn subscriber_ip_slots_are_bounded_and_released() {
        let handle = StreamEventsHandle::default();
        let ip = IpAddr::from([192, 168, 0, 1]);

        let mut subscriptions = Vec::new();
        for _ in 0..MAX_STREAM_SUBSCRIBERS_PER_IP {
            subscriptions.push(handle.try_subscribe(ip).expect("the per-ip cap is not reached"));
        }
        assert!(handle.try_subscribe(ip).is_none());

        // Another address is not affected by the exhausted slots of the first one.
        assert!(handle.try_subscribe(IpAddr::from([192, 168, 0, 2])).is_some());

        // Dropping a subscription releases its slot.
        drop(subscriptions.pop());
        assert!(handle.try_subscribe(ip).is_some());
    }
}
