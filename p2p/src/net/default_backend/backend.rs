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

//! Networking backend
//!
//! Every connected peer gets unique ID (generated locally from a counter).

use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    sync::Arc,
};

use futures::{FutureExt, future::BoxFuture, never::Never, stream::FuturesUnordered};
use tokio::{
    sync::{mpsc, mpsc::error::TrySendError, oneshot},
    time::timeout,
};
use tokio_stream::{StreamExt, StreamMap, wrappers::ReceiverStream};

use common::{
    chain::ChainConfig,
    primitives::{semver::SemVer, user_agent::UserAgent},
    time_getter::TimeGetter,
};
use logging::log;
use networking::{
    transport::{ConnectedSocketInfo, TransportListener, TransportSocket},
    types::ConnectionDirection,
};
use p2p_types::socket_address::SocketAddress;
use randomness::{RngExt as _, make_pseudo_rng};
use serialization::Encode as _;
use utils::{
    atomics::SeqCstAtomicBool, debug_panic_or_log, eventhandler::EventsController,
    set_flag::SetFlag, shallow_clone::ShallowClone, tokio_spawn_in_current_tracing_span,
};

use crate::{
    P2pEvent, P2pEventHandler,
    config::P2pConfig,
    disconnection_reason::DisconnectionReason,
    error::{DialError, P2pError, PeerError, ProtocolError},
    net::{
        default_backend::{
            egress_byte_budget::EgressByteBudget,
            peer,
            types::{BackendEvent, BackendObserver, Command, PeerEvent},
        },
        types::{
            ConnectivityEvent, PeerInfo, PeerManagerMessageExt, SyncingEvent, services::Services,
        },
    },
    protocol::{ProtocolVersion, SupportedProtocolVersion},
    types::{bannable_address::BannableAddress, peer_address::PeerAddress, peer_id::PeerId},
};

use super::{
    peer::ConnectionInfo,
    types::{HandshakeNonce, Message, peer_event},
};

/// Buffer sizes for the channels used by Peer to send peer messages to other parts of p2p.
///
/// If the number of unprocessed messages exceeds this limit, the peer's event loop will be
/// blocked; this is needed to prevent DoS attacks where a peer would overload the node with
/// requests, which may lead to memory exhaustion.
/// Note: the values were chosen pretty much arbitrarily; the block sync messages channel has a lower
/// limit because it's used to send blocks, so its messages can be up to 1Mb in size; peer events
/// and transaction-related messages, on the other hand, are small.
/// Also note that basic tests of initial block download time showed that there is no real
/// difference between 20 and 10000 for any of the limits here. These results, of course, depend
/// on the hardware and internet connection, so we've chosen larger limits.
const BLOCK_SYNC_MSG_CHAN_BUF_SIZE: usize = 100;
const TRANSACTION_SYNC_MSG_CHAN_BUF_SIZE: usize = 1000;
const PEER_EVENT_CHAN_BUF_SIZE: usize = 1000;

/// The capacity of the per-peer channel through which the backend sends events to the peer's
/// task.
///
/// Together with the bounded command channel in `default_networking_service.rs` and the
/// bounded socket writer queue in `peer/mod.rs`, this bounds the amount of memory that can
/// be consumed by the messages waiting to be sent to a single peer. The peer's task consumes
/// events continuously (it never blocks on delivering them further), so the channel only
/// absorbs short bursts of events; if it's ever full, the peer is treated as a slow reader:
/// it's penalized and disconnected instead of being buffered indefinitely.
pub(crate) const BACKEND_PEER_EVENT_CHAN_BUF_SIZE: usize = 128;

/// Maximum concurrent pending inbound connections per canonical IP or IPv6 `/64` prefix.
const MAX_PENDING_INBOUND_CONNECTIONS_PER_IP: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PendingLimitKey {
    V4(std::net::Ipv4Addr),
    V6Prefix([u8; 8]),
}

/// Active peer data
struct PeerContext {
    handle: tokio::task::JoinHandle<()>,

    /// Channel sender for sending messages to the peer's event loop.
    backend_event_sender: mpsc::Sender<BackendEvent>,

    /// True if the peer was accepted by PeerManager and SyncManager was notified
    was_accepted: SetFlag,

    peer_address: SocketAddress,

    direction: ConnectionDirection,

    protocol_version: SupportedProtocolVersion,

    user_agent: UserAgent,

    software_version: SemVer,

    /// Intersection of requested (set by us) and available (set by the peer) services.
    /// All services that will be enabled for this peer if it's accepted.
    /// The Peer Manager can disconnect the peer if some required services are missing.
    common_services: Services,
}

/// Pending peer data (until handshake message is received)
#[derive(Debug)]
struct PendingPeerContext {
    handle: tokio::task::JoinHandle<()>,

    /// Address of the peer.
    peer_address: SocketAddress,

    /// Bind address of this node's side of the connection.
    bind_address: SocketAddress,

    connection_info: ConnectionInfo,

    backend_event_sender: mpsc::Sender<BackendEvent>,
}

pub struct Backend<T: TransportSocket> {
    /// Whether networking is enabled.
    networking_enabled: bool,

    /// Transport of the backend
    transport: T,

    /// Socket for listening to incoming connections
    socket: T::Listener,

    /// A chain configuration.
    chain_config: Arc<ChainConfig>,

    /// A p2p specific configuration.
    p2p_config: Arc<P2pConfig>,

    /// The node-wide budget of the egress bytes queued for the peers.
    ///
    /// Shared with the peers' socket writer tasks, which release the bytes of the messages
    /// they have written out; see `egress_byte_budget` for the accounting rules.
    egress_byte_budget: Arc<EgressByteBudget>,

    time_getter: TimeGetter,

    /// Channel receiver for receiving commands from the frontend
    cmd_receiver: mpsc::Receiver<super::QueuedCommand>,

    /// Active peers
    peers: HashMap<PeerId, PeerContext>,

    /// Pending connections
    pending_peers: HashMap<PeerId, PendingPeerContext>,

    /// The number of inbound peers still handshaking or awaiting acceptance.
    pending_inbound_peer_count: usize,

    /// Per-canonical-IP (or IPv6 `/64` prefix) counts of non-exempt unaccepted inbound peers.
    pending_inbound_per_ip: BTreeMap<PendingLimitKey, usize>,

    /// Map of streams for receiving events from peers.
    peer_event_stream_map: StreamMap<PeerId, ReceiverStream<PeerEvent>>,

    /// Channel sender for sending connectivity events to the frontend
    conn_event_sender: mpsc::UnboundedSender<ConnectivityEvent>,
    peer_message_slots: Arc<tokio::sync::Semaphore>,

    /// Channel sender for sending syncing events
    syncing_event_sender: mpsc::UnboundedSender<SyncingEvent>,

    /// List of incoming commands to the backend; we put them in a queue
    /// to make sure receiving commands can run concurrently with other backend operations
    command_queue: FuturesUnordered<BackendTask<T>>,

    shutdown: Arc<SeqCstAtomicBool>,
    shutdown_receiver: oneshot::Receiver<()>,

    events_controller: EventsController<P2pEvent>,
    subscribers_receiver: mpsc::UnboundedReceiver<P2pEventHandler>,

    /// The protocol version that this node is running. Normally this will be
    /// equal to default_networking_service::PREFERRED_PROTOCOL_VERSION, but it can be
    /// overridden for testing purposes.
    node_protocol_version: ProtocolVersion,

    /// Observer object, used by tests.
    observer: Option<Arc<dyn BackendObserver + Send + Sync>>,
}

impl<T> Backend<T>
where
    T: TransportSocket + 'static,
{
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        networking_enabled: bool,
        transport: T,
        socket: T::Listener,
        chain_config: Arc<ChainConfig>,
        p2p_config: Arc<P2pConfig>,
        time_getter: TimeGetter,
        cmd_receiver: mpsc::Receiver<super::QueuedCommand>,
        conn_event_sender: mpsc::UnboundedSender<ConnectivityEvent>,
        syncing_event_sender: mpsc::UnboundedSender<SyncingEvent>,
        shutdown: Arc<SeqCstAtomicBool>,
        shutdown_receiver: oneshot::Receiver<()>,
        subscribers_receiver: mpsc::UnboundedReceiver<P2pEventHandler>,
        node_protocol_version: ProtocolVersion,
        observer: Option<Arc<dyn BackendObserver + Send + Sync>>,
    ) -> Self {
        Self {
            networking_enabled,
            transport,
            socket,
            cmd_receiver,
            conn_event_sender,
            peer_message_slots: Arc::new(tokio::sync::Semaphore::new(1024)),
            chain_config,
            egress_byte_budget: Arc::new(EgressByteBudget::new(
                // A zero budget would make every non-empty message fail the accounting,
                // disconnecting each peer on its first outbound message and silently
                // making the node unusable, so clamp the value like the sync serving
                // settings are (see `block_manager.rs`).
                (*p2p_config.protocol_config.node_egress_byte_budget).max(1),
            )),
            p2p_config,
            time_getter,
            syncing_event_sender,
            peers: HashMap::new(),
            pending_peers: HashMap::new(),
            pending_inbound_peer_count: 0,
            pending_inbound_per_ip: BTreeMap::new(),
            peer_event_stream_map: StreamMap::new(),
            command_queue: FuturesUnordered::new(),
            shutdown,
            shutdown_receiver,
            events_controller: EventsController::new(),
            subscribers_receiver,
            node_protocol_version,
            observer,
        }
    }

    pub(super) fn peer_message_slots(&self) -> Arc<tokio::sync::Semaphore> {
        Arc::clone(&self.peer_message_slots)
    }

    /// Handle connection result to a remote peer
    fn handle_connect_res(
        &mut self,
        address: SocketAddress,
        local_services_override: Option<Services>,
        connection_res: crate::Result<T::Stream>,
    ) -> crate::Result<()> {
        match connection_res {
            Ok(socket) => {
                let handshake_nonce = make_pseudo_rng().random();

                self.create_pending_peer(
                    socket,
                    PeerId::new(),
                    ConnectionInfo::Outbound {
                        handshake_nonce,
                        local_services_override,
                    },
                    address,
                );
                Ok(())
            }
            Err(err) => {
                // This happens often (for example, if the remote node is behind NAT), and the
                // peer manager reports the failure once with the role of the connection.
                log::debug!("Failed to establish connection to {address:?}: {err}");

                Ok(
                    self.conn_event_sender.send(ConnectivityEvent::ConnectionError {
                        peer_address: address,
                        error: P2pError::DialError(DialError::ConnectionRefusedOrTimedOut),
                    })?,
                )
            }
        }
    }

    /// Allow peer to start reading network messages
    fn accept_peer(&mut self, peer_id: PeerId) -> crate::Result<()> {
        let backend_event_sender = self
            .peers
            .get(&peer_id)
            .ok_or(P2pError::PeerError(PeerError::PeerDoesntExist))?
            .backend_event_sender
            .clone();

        let (block_sync_msg_sender, block_sync_msg_receiver) =
            mpsc::channel(BLOCK_SYNC_MSG_CHAN_BUF_SIZE);
        let (transaction_sync_msg_sender, transaction_sync_msg_receiver) =
            mpsc::channel(TRANSACTION_SYNC_MSG_CHAN_BUF_SIZE);
        if let Err(err) = Self::send_mandatory_backend_event(
            &backend_event_sender,
            BackendEvent::Accepted {
                block_sync_msg_sender,
                transaction_sync_msg_sender,
            },
        ) {
            let _ = self.destroy_peer(peer_id);
            return Err(err);
        }

        let peer = self
            .peers
            .get_mut(&peer_id)
            .ok_or(P2pError::PeerError(PeerError::PeerDoesntExist))?;
        let old_value = peer.was_accepted.test_and_set();
        assert!(!old_value);
        let inbound_address =
            (peer.direction == ConnectionDirection::Inbound).then_some(peer.peer_address);

        Self::send_syncing_event(
            &self.syncing_event_sender,
            SyncingEvent::Connected {
                peer_id,
                common_services: peer.common_services,
                direction: peer.direction,
                protocol_version: peer.protocol_version,
                address: peer.peer_address,
                block_sync_msg_receiver,
                transaction_sync_msg_receiver,
            },
            &self.shutdown,
        );
        self.events_controller.broadcast(P2pEvent::PeerConnected {
            id: peer_id,
            services: peer.common_services,
            address: peer.peer_address.to_string(),
            direction: peer.direction,
            user_agent: peer.user_agent.clone(),
            software_version: peer.software_version,
        });

        if let Some(address) = inbound_address {
            self.release_pending_inbound(address);
        }
        Ok(())
    }

    /// Disconnect remote peer by id. Might fail if the peer is already disconnected.
    fn disconnect_peer(
        &mut self,
        peer_id: PeerId,
        reason: Option<DisconnectionReason>,
    ) -> crate::Result<()> {
        // Note: disconnection is performed by sending an event to Peer rather then calling
        // destroy_peer directly, so that Peer has a chance to handle events that have already
        // been sent to it.
        let backend_event_sender = match self.peers.get(&peer_id) {
            Some(peer) => peer.backend_event_sender.clone(),
            None => return Err(P2pError::PeerError(PeerError::PeerDoesntExist)),
        };
        match backend_event_sender.try_send(BackendEvent::Disconnect { reason }) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                // The peer's event queue is full, which means it's not processing events,
                // most likely because it doesn't read from its socket. Destroy the connection
                // forcefully instead of buffering the disconnection request indefinitely.
                // Note that this path isn't scored, because the disconnection was already
                // initiated by the peer manager for its own reasons, which may have nothing
                // to do with the peer's reading rate.
                log::info!(
                    "The event queue of peer {peer_id} is full; disconnecting it forcefully"
                );
                self.destroy_peer(peer_id)
            }
            Err(TrySendError::Closed(_)) => {
                log::debug!("The event queue of peer {peer_id} is closed; destroying it");
                self.destroy_peer(peer_id)
            }
        }
    }

    /// Sends a message to the remote peer. Might fail if the peer is already disconnected.
    fn send_message(&mut self, peer: PeerId, message: Message) -> crate::Result<()> {
        let backend_event_sender = match self.peers.get(&peer) {
            Some(peer) => peer.backend_event_sender.clone(),
            None => return Err(P2pError::PeerError(PeerError::PeerDoesntExist)),
        };

        // The message's bytes are accounted for from now on (while they sit in the peer's
        // backend event queue, its socket writer queue, or the socket write itself) until
        // the message is written to the peer's socket or dropped along with the connection,
        // which bounds the amount of egress data buffered for all peers node-wide (see the
        // `NodeEgressByteBudget` protocol config value). If the budget is exhausted, the
        // peer holding most of the queued bytes is disconnected, which releases everything
        // queued for it (see `handle_egress_budget_exhaustion`).
        let message_bytes = u64::try_from(message.encoded_size()).unwrap_or(u64::MAX);
        if !self.egress_byte_budget.try_account(peer, message_bytes)
            && !self.handle_egress_budget_exhaustion(peer, message_bytes)?
        {
            // The peer has been disconnected because of the budget exhaustion, so the
            // message is dropped; the peer manager has been notified of the peer's
            // misbehavior, if the disconnected peer has been found at fault.
            return Ok(());
        }

        match backend_event_sender.try_send(BackendEvent::SendMessage(Box::new(message))) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                // The peer's event queue is full, i.e. its peer task consumes the messages
                // slower than they are produced (the peer task itself applies backpressure
                // by awaiting the capacity of the socket writer queue). A peer on a slow
                // link can build up such a backlog while being served a large batch of
                // blocks, so the score is moderate enough to tolerate that; but a peer
                // that repeatedly sends requests without reading the responses gets its
                // connection destroyed this way over and over, so the offense is reported
                // to the peer manager before the connection is closed. The peer manager
                // accrues a ban score for it and remembers it when the connection is
                // closed (see `PeerManager::connection_closed`), which eventually leads to
                // the repeated offender's discouragement. Note the event order: the
                // misbehavior event must reach the peer manager before the disconnection
                // event, so that the score is recorded while the peer is still connected.
                log::info!("The event queue of peer {peer} is full; disconnecting it");
                self.send_misbehavior_event(peer);
                self.destroy_peer(peer)
            }
            Err(TrySendError::Closed(_)) => {
                log::debug!("The event queue of peer {peer} is closed; destroying it");
                self.destroy_peer(peer)
            }
        }
    }

    /// Handle the failure of [`EgressByteBudget::try_account`] for a message to `target`.
    ///
    /// The budget is a shared resource mostly held by the data the peers haven't read
    /// (the messages sit in the peers' queues only while their writes are pending), so
    /// the peer whose message doesn't fit into the remaining budget isn't necessarily
    /// the one at fault. Since the number of the peers is bounded and the peers holding
    /// no more than their fair share of the budget (see
    /// [`Backend::egress_budget_significant_share`]) cannot fill it up together, the
    /// peers over the fair share are the likely culprits: the target itself, if it holds
    /// a significant share, is reported as misbehaving like a peer with an overflown
    /// event queue (see the `EgressQueueFull` handling in [`Backend::send_message`]),
    /// otherwise the peer holding the largest account is disconnected instead of the
    /// target, which frees the budget for the target's message. Only when nobody holds a
    /// significant share (e.g. the message doesn't fit into the remaining budget spread
    /// across many small accounts) is the target disconnected without a score, since it
    /// is no more at fault than the others.
    ///
    /// Returns whether the message has been accounted and may be sent (i.e. `false` when
    /// the target has been disconnected and the message is dropped).
    fn handle_egress_budget_exhaustion(
        &mut self,
        target: PeerId,
        message_bytes: u64,
    ) -> crate::Result<bool> {
        let (target_queued_bytes, largest_account) =
            self.egress_byte_budget.own_and_largest_accounts(target);
        let significant_share = self.egress_budget_significant_share();

        if target_queued_bytes > significant_share {
            // The target holds a significant share of the budget, so it's the likely
            // non-reading culprit; report and disconnect it.
            log::info!(
                "The egress byte budget is exhausted by peer {target} holding {target_queued_bytes} queued bytes (over the significant share of {significant_share} bytes); disconnecting it"
            );
            self.send_misbehavior_event(target);
            self.destroy_peer(target)?;
            return Ok(false);
        }

        if let Some((hoarder, hoarded_bytes)) = largest_account
            .filter(|&(account_peer, bytes)| account_peer != target && bytes > significant_share)
        {
            // Another peer holds a significant share of the budget, so it's the likely
            // culprit; disconnect it instead of the (probably innocent) target, which
            // releases everything queued for the hoarder and frees the budget.
            log::info!(
                "The egress byte budget is exhausted by peer {hoarder} holding {hoarded_bytes} queued bytes (over the significant share of {significant_share} bytes); disconnecting it instead of peer {target}"
            );
            self.send_misbehavior_event(hoarder);
            self.destroy_peer(hoarder)?;

            // The hoarder's bytes are released by `destroy_peer`, so the message usually
            // fits now; if it still doesn't (the budget is also exhausted by the other
            // peers), fall through to the unscored handling below.
            if self.egress_byte_budget.try_account(target, message_bytes) {
                return Ok(true);
            }
        }

        // Nobody holds a significant share of the budget, so nobody can be reasonably
        // blamed for its exhaustion: disconnect the target without a score, which also
        // releases everything queued for it, possibly freeing the budget for the others.
        log::info!(
            "The egress byte budget is exhausted; disconnecting peer {target} without sending the message"
        );
        self.destroy_peer(target)?;
        Ok(false)
    }

    /// The share of the node-wide egress byte budget that a single peer can hold without
    /// being treated as a suspect of the budget exhaustion: the whole budget divided by
    /// the maximum number of peers the node can be connected to, so that not all of the
    /// peers can stay under it while filling the budget up; hence a peer holding more
    /// than that has an unusually large backlog of unread data, i.e. it likely doesn't
    /// read what it asked for.
    fn egress_budget_significant_share(&self) -> u64 {
        let peer_manager_config = &self.p2p_config.peer_manager_config;
        let max_peer_count = u64::try_from(*peer_manager_config.max_inbound_connections)
            .unwrap_or(u64::MAX)
            .saturating_add(*peer_manager_config.outbound_full_relay_count as u64)
            .saturating_add(*peer_manager_config.outbound_full_relay_extra_count as u64)
            .saturating_add(*peer_manager_config.outbound_block_relay_count as u64)
            .saturating_add(*peer_manager_config.outbound_block_relay_extra_count as u64);
        let budget = *self.p2p_config.protocol_config.node_egress_byte_budget;
        budget / max_peer_count.max(1)
    }

    /// Report the peer's egress-related misbehavior to the peer manager. The event must
    /// precede the peer's disconnection event on the same channel, so that the score is
    /// recorded while the peer is still connected and then remembered when the
    /// connection is closed (see `PeerManager::connection_closed`), which eventually
    /// leads to the repeated offender's discouragement.
    fn send_misbehavior_event(&self, peer_id: PeerId) {
        // Ignore a send to a closed channel: the receiver is only dropped on the backend
        // shutdown, in which case the connection destruction by the caller reports the
        // closure anyway.
        let _ = self.conn_event_sender.send(ConnectivityEvent::Misbehaved {
            peer_id,
            error: P2pError::ProtocolError(ProtocolError::EgressQueueFull),
        });
    }

    /// Send an event that the peer's task must receive for the connection to function
    /// (like the `Accepted` event). Unlike ordinary egress messages, failing to deliver
    /// such an event is an error rather than a sign of the peer's misbehavior.
    fn send_mandatory_backend_event(
        sender: &mpsc::Sender<BackendEvent>,
        event: BackendEvent,
    ) -> crate::Result<()> {
        sender.try_send(event).map_err(|err| {
            log::error!("Failed to send a mandatory event to the peer's task: {err}");
            P2pError::ChannelClosed
        })
    }

    /// Runs the backend events loop.
    pub async fn run(mut self) -> crate::Result<Never> {
        loop {
            tokio::select! {
                // Select from the channels in the specified order
                biased;

                // Handle commands.
                command = self.cmd_receiver.recv() => {
                    let super::QueuedCommand { command, _bytes } = command.ok_or(P2pError::ChannelClosed)?;
                    self.handle_command(command);
                },
                // Process pending commands
                Some(callback) = self.command_queue.next() => {
                    callback(&mut self)?;
                },
                // Handle peer events.
                Some((peer_id, event)) = self.peer_event_stream_map.next() => {
                    self.handle_peer_event(peer_id, event)?;
                },
                // Accept a new peer connection.
                res = self.socket.accept() => {
                    match res {
                        Ok((stream, address)) => {
                            self.handle_incoming_connection(stream, address);
                        },
                        Err(err) => {
                            // Note: this execution path is also peer-triggerable, though less reliably than the
                            // successful path above, so we use debug-level logging here too. See also a similar
                            // comment in `AdaptedListener::accept` in the transport layer.
                            // TODO: malicious peers can still flood the default logs making successful connections
                            // and dropping them immediately (though it will be less severe and more costly for the
                            // attacker). Consider:
                            // a) Using debug-level logging specifically for incoming connections (while keeping it
                            //    at "info" for outbound ones) in all (or most) connectivity-related messages (e.g.
                            //    "Peer disconnected", "Assigning peer id", "New peer accepted").
                            // b) Implementing a rate-limiter for the log (e.g. using a custom tracing layer or filter),
                            //    either based on the source code location (Bitcoin does this) or on the specified
                            //    log target.
                            // c) (In the case when some errors have been omitted or printed via debug!), printing
                            //    some kind of info/warn-level summary at regular intervals, e.g. "X incoming connections
                            //    ignored in the last Y seconds".
                            if self.networking_enabled {
                                log::debug!("Accepting a new connection failed unexpectedly: {err}")
                            } else {
                                log::debug!(
                                    "Ignoring failed incoming connection because networking is disabled (err = {err})",
                                );
                            }
                        },
                    }
                }
                handler = self.subscribers_receiver.recv() => {
                    self.events_controller.subscribe_to_events(handler.ok_or(P2pError::ChannelClosed)?);
                }
                _ = &mut self.shutdown_receiver => {
                    return Err(P2pError::ChannelClosed);
                }
            }
        }
    }

    fn handle_incoming_connection(&mut self, stream: T::Stream, address: SocketAddr) {
        // Log at debug level before pending-limit checks.
        if !self.networking_enabled {
            log::debug!(
                "Ignoring incoming connection from {address:?} because networking is disabled"
            );
            return;
        }

        let peer_address = SocketAddress::from(address);
        let limit_key = Self::pending_limit_key(peer_address.as_bannable());
        let max_pending_inbound_conn_count =
            *self.p2p_config.backend_config.max_pending_inbound_connections;
        let per_ip_count = limit_key.map_or(0, |key| {
            self.pending_inbound_per_ip.get(&key).copied().unwrap_or(0)
        });
        let max_pending_per_ip =
            MAX_PENDING_INBOUND_CONNECTIONS_PER_IP.min(max_pending_inbound_conn_count);

        if self.pending_inbound_peer_count >= max_pending_inbound_conn_count {
            log::debug!(
                concat!(
                    "Ignoring incoming connection from {:?} because the maximum number ",
                    "of pending incoming connections has been reached {}"
                ),
                address,
                max_pending_inbound_conn_count
            );
        } else if limit_key.is_some() && per_ip_count >= max_pending_per_ip {
            log::debug!(
                "Ignoring incoming connection from {:?} because the per-IP pending inbound limit ({}) has been reached",
                peer_address,
                max_pending_per_ip
            );
        } else {
            self.create_pending_peer(stream, PeerId::new(), ConnectionInfo::Inbound, peer_address);
        }
    }

    /// Create new pending peer
    ///
    /// Move the connection to `pending` where it stays until either the connection is closed
    /// or the handshake message is received at which point the peer information is moved from
    /// `pending` to `peers` and the front-end is notified about the peer.
    ///
    /// A per-peer socket failure must not abort the connection loop, so this function is
    /// infallible: everything peer-triggerable is handled in place.
    fn create_pending_peer(
        &mut self,
        socket: T::Stream,
        peer_id: PeerId,
        connection_info: ConnectionInfo,
        peer_address: SocketAddress,
    ) {
        let (backend_event_sender, backend_event_receiver) =
            mpsc::channel(BACKEND_PEER_EVENT_CHAN_BUF_SIZE);

        // The line is peer-triggerable for inbound connections, so it's demoted to debug
        // for them (see the logging TODO comment in the connection accept loop), while
        // node-initiated (outbound) connections stay operator-worthy.
        let assign_log_level = match connection_info.as_direction() {
            ConnectionDirection::Inbound => log::Level::Debug,
            ConnectionDirection::Outbound => log::Level::Info,
        };
        log::log!(
            assign_log_level,
            "Assigning peer id {peer_id} to peer at address {peer_address:?}"
        );

        let (peer_event_sender, peer_event_receiver) = mpsc::channel(PEER_EVENT_CHAN_BUF_SIZE);
        let peer_event_stream = ReceiverStream::new(peer_event_receiver);

        // A failed getsockname must not abort the connection loop; the bind address is
        // bookkeeping data, so the peer address stands in for it when the socket doesn't
        // report its local address.
        let bind_address = match socket.local_address() {
            Ok(address) => address.into(),
            Err(err) => {
                log::debug!(
                    "Failed to get the local address of peer {peer_id}: {err}; using {peer_address:?} as the bind address"
                );
                peer_address
            }
        };

        self.peer_event_stream_map.insert(peer_id, peer_event_stream);

        let peer = peer::Peer::<T>::new(
            peer_id,
            peer_address,
            connection_info,
            self.egress_byte_budget.shallow_clone(),
            self.chain_config.shallow_clone(),
            self.p2p_config.shallow_clone(),
            socket,
            peer_event_sender,
            backend_event_receiver,
            self.node_protocol_version,
            self.time_getter.shallow_clone(),
            self.observer.clone(),
        );
        let shutdown = Arc::clone(&self.shutdown);
        let handle = tokio_spawn_in_current_tracing_span(
            async move {
                match peer.run().await {
                    Ok(()) => {}
                    Err(P2pError::ChannelClosed) if shutdown.load() => {}
                    // The peer task reports the failure and the end of the connection with
                    // the peer address itself.
                    Err(_) => {}
                }
            },
            &format!("Peer[id={peer_id}]"),
        );

        self.insert_new_pending_peer(
            peer_id,
            PendingPeerContext {
                handle,
                peer_address,
                bind_address,
                connection_info,
                backend_event_sender,
            },
        );
    }

    fn pending_limit_key(address: BannableAddress) -> Option<PendingLimitKey> {
        let ip = address.ip_addr();
        if ip.is_loopback() || ip.is_unspecified() {
            return None;
        }
        match ip {
            std::net::IpAddr::V4(v4) => Some(PendingLimitKey::V4(v4)),
            std::net::IpAddr::V6(v6) => {
                // IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) share the same first
                // 8 bytes; unwrap them so dual-stack listeners key each IPv4 peer
                // individually instead of collapsing all of them into one prefix.
                if let Some(v4) = v6.to_ipv4_mapped() {
                    Some(PendingLimitKey::V4(v4))
                } else {
                    let mut prefix = [0u8; 8];
                    prefix.copy_from_slice(&v6.octets()[..8]);
                    Some(PendingLimitKey::V6Prefix(prefix))
                }
            }
        }
    }

    /// Create new peer after handshake.
    ///
    /// Try to create a new peer after receiving a handshake.
    fn create_peer(
        &mut self,
        peer_id: PeerId,
        handshake_nonce: HandshakeNonce,
        peer_info: PeerInfo,
        node_address_as_seen_by_peer: Option<PeerAddress>,
    ) -> crate::Result<()> {
        let PendingPeerContext {
            handle,
            peer_address,
            bind_address,
            connection_info,
            backend_event_sender,
        } = match self.remove_pending_peer(peer_id) {
            Some(pending_peer) => pending_peer,
            // Could be removed if self-connection was detected earlier
            None => return Ok(()),
        };

        log::debug!("Creating peer {peer_id} after handshake");

        if self.is_connection_from_self(connection_info, handshake_nonce)? {
            log::debug!("Peer {peer_id} is a connection from self");

            // Note: backend_event_sender will be dropped immediately after this; but the receiver
            // part will still produce messages that were in flight when the sender was dropped,
            // so Peer will be able to receive this event. The peer's task may have already
            // exited though (e.g. the connection dropped right after the handshake), in which
            // case the event cannot be delivered; the peer is gone either way, so the send
            // failure is ignored.
            if let Err(err) = backend_event_sender.try_send(BackendEvent::Disconnect {
                reason: Some(DisconnectionReason::ConnectionFromSelf),
            }) {
                log::debug!("Failed to send the disconnect event to peer {peer_id}: {err}");
            }
            return Ok(());
        }

        let common_services = peer_info.common_services;
        let protocol_version = peer_info.protocol_version;
        let user_agent = peer_info.user_agent.clone();
        let software_version = peer_info.software_version;

        match connection_info {
            ConnectionInfo::Outbound {
                handshake_nonce: _,
                local_services_override: _,
            } => {
                self.conn_event_sender.send(ConnectivityEvent::OutboundAccepted {
                    peer_address,
                    bind_address,
                    peer_info,
                    node_address_as_seen_by_peer,
                })?;
            }
            ConnectionInfo::Inbound => {
                self.conn_event_sender.send(ConnectivityEvent::InboundAccepted {
                    peer_address,
                    bind_address,
                    peer_info,
                    node_address_as_seen_by_peer,
                })?;
            }
        }

        self.peers.insert(
            peer_id,
            PeerContext {
                handle,
                peer_address,
                direction: connection_info.as_direction(),
                protocol_version,
                user_agent,
                software_version,
                common_services,
                backend_event_sender,
                was_accepted: SetFlag::new(),
            },
        );
        // Keep the inbound reservation until the peer manager accepts the peer.
        if connection_info.is_inbound() {
            self.reserve_pending_inbound(peer_address);
        }

        Ok(())
    }

    /// Destroy peer.
    ///
    /// Peer should not be in pending state.
    fn destroy_peer(&mut self, peer_id: PeerId) -> crate::Result<()> {
        // Make sure the peer exists so that `ConnectionClosed` is sent only once
        let peer = self
            .peers
            .remove(&peer_id)
            .ok_or(P2pError::PeerError(PeerError::PeerDoesntExist))?;

        // Release the egress bytes still queued for the peer: the messages that the peer
        // didn't read are dropped along with its queues (the releases of the messages the
        // socket writer has already written out have happened before or happen after this,
        // and they are no-ops for the removed account).
        self.egress_byte_budget.release_all_for_peer(peer_id);
        if !peer.was_accepted.test() && peer.direction == ConnectionDirection::Inbound {
            self.release_pending_inbound(peer.peer_address);
        }

        if peer.was_accepted.test() {
            Self::send_syncing_event(
                &self.syncing_event_sender,
                SyncingEvent::Disconnected { peer_id },
                &self.shutdown,
            );
            self.events_controller.broadcast(P2pEvent::PeerDisconnected(peer_id));
        }

        // Terminate the peer's event loop as soon as possible.
        // It's needed to free used resources if the peer is blocked at some await point
        // (for example, trying to send something big over a slow network connection)
        peer.handle.abort();

        Ok(self.conn_event_sender.send(ConnectivityEvent::ConnectionClosed { peer_id })?)
    }

    fn is_connection_from_self(
        &mut self,
        connection_info: ConnectionInfo,
        incoming_nonce: HandshakeNonce,
    ) -> crate::Result<bool> {
        if connection_info == ConnectionInfo::Inbound {
            // Look for own outbound connection with same nonce
            let pending_outbound_peer_id = self
                .pending_peers
                .iter()
                .find(|(_peer_id, peer_ctx)| match peer_ctx.connection_info {
                    ConnectionInfo::Inbound => false,
                    ConnectionInfo::Outbound {
                        handshake_nonce,
                        local_services_override: _,
                    } => handshake_nonce == incoming_nonce,
                })
                .map(|(peer_id, _pending)| *peer_id);

            if let Some(peer_id) = pending_outbound_peer_id {
                let peer_ctx = self.remove_pending_peer(peer_id).expect("peer must exist");
                peer_ctx.handle.abort();

                log::info!(
                    "self-connection detected on address {:?}",
                    peer_ctx.peer_address
                );

                // Report outbound connection failure
                self.conn_event_sender.send(ConnectivityEvent::ConnectionError {
                    peer_address: peer_ctx.peer_address,
                    error: P2pError::DialError(DialError::AttemptToDialSelf),
                })?;

                // Nothing else to do, just drop inbound connection
                return Ok(true);
            }
        }

        Ok(false)
    }

    fn handle_peer_event(&mut self, peer_id: PeerId, event: PeerEvent) -> crate::Result<()> {
        if !self.networking_enabled {
            log::debug!("Got an event from peer {peer_id} while networking is disabled: {event:?}");
        }

        match event {
            PeerEvent::PeerInfoReceived(peer_event::PeerInfo {
                protocol_version,
                network,
                common_services,
                user_agent,
                software_version,
                node_address_as_seen_by_peer,
                handshake_nonce,
            }) => {
                if self.networking_enabled {
                    self.create_peer(
                        peer_id,
                        handshake_nonce,
                        PeerInfo {
                            peer_id,
                            protocol_version,
                            network,
                            software_version,
                            user_agent,
                            common_services,
                        },
                        node_address_as_seen_by_peer,
                    )?;
                }

                Ok(())
            }

            PeerEvent::MessageReceived(message) => {
                if self.networking_enabled {
                    self.handle_message(peer_id, message)?;
                }

                Ok(())
            }

            PeerEvent::MisbehavedOnHandshake { error } => {
                if let Some(pending_peer) = self.pending_peers.get(&peer_id) {
                    log::debug!(
                        "Sending ConnectivityEvent::MisbehavedOnHandshake for peer {peer_id}"
                    );

                    self.conn_event_sender.send(ConnectivityEvent::MisbehavedOnHandshake {
                        peer_address: pending_peer.peer_address,
                        error,
                    })?;
                } else {
                    log::error!("Cannot find pending peer for peer id {peer_id}");
                }

                Ok(())
            }

            PeerEvent::ConnectionClosed => {
                if let Some(pending_peer) = self.remove_pending_peer(peer_id) {
                    // Note: we'll get here if the handshake has failed; the peer task has
                    // reported the end of the connection with the reason. The peer manager
                    // only needs to know that the attempt is over; it has the role, which
                    // decides whether the failure is worth a line of its own.
                    if let ConnectionInfo::Outbound { .. } = pending_peer.connection_info {
                        self.conn_event_sender.send(ConnectivityEvent::ConnectionError {
                            peer_address: pending_peer.peer_address,
                            error: P2pError::DialError(DialError::HandshakeFailed),
                        })?;
                    }
                }

                // If the peer was previously disconnected by us, the `peers` will be empty.
                // `ConnectionClosed` should be ignored in such case.
                if self.peers.contains_key(&peer_id) {
                    self.destroy_peer(peer_id)?;
                }

                Ok(())
            }

            PeerEvent::Misbehaved { error } => {
                self.conn_event_sender.send(ConnectivityEvent::Misbehaved { peer_id, error })?;

                Ok(())
            }

            PeerEvent::Sync {
                event_received_confirmation_sender,
            } => {
                let _ = event_received_confirmation_sender.send(());
                Ok(())
            }
        }
    }

    fn handle_message(
        &mut self,
        peer_id: PeerId,
        message: PeerManagerMessageExt,
    ) -> crate::Result<()> {
        // Do not process remaining messages if the peer has been forcibly disconnected (for example, after being banned).
        // Without this check, the backend might send messages to the sync and peer managers after sending the disconnect notification.
        if !self.peers.contains_key(&peer_id) {
            // Peer-triggerable once per still-queued message of a peer that has just been
            // disconnected, so debug; see also the logging TODO comment in the connection
            // accept loop.
            log::debug!("ignore received messaged from a disconnected peer {peer_id}");
            return Ok(());
        }

        match self.peer_message_slots().try_acquire_owned() {
            Ok(slot) => {
                self.conn_event_sender.send(ConnectivityEvent::Message { peer_id, message })?;
                // The connectivity handle returns the slot when it dequeues the message.
                slot.forget();
                Ok(())
            }
            Err(_) => {
                log::debug!("Peer manager message queue full; disconnecting peer {peer_id}");
                self.destroy_peer(peer_id)
            }
        }
    }

    fn handle_command(&mut self, command: Command) {
        // All handlings can be separated to two parts:
        // - Async (can't take mutable reference to self because they are run concurrently).
        // - Sync (take mutable reference to self because they are run sequentially).
        // Because the second part depends on result of the first part boxed closures are used.

        match command {
            Command::Connect {
                address,
                local_services_override,
            } => {
                let connection_fut = timeout(
                    *self.p2p_config.backend_config.outbound_connection_timeout,
                    self.transport.connect(address.socket_addr()),
                );

                let backend_task: BackendTask<T> = async move {
                    let connection_res = match connection_fut.await {
                        Err(_) => Err(P2pError::DialError(DialError::ConnectionRefusedOrTimedOut)),
                        Ok(networking_result) => {
                            networking_result.map_err(P2pError::NetworkingError)
                        }
                    };

                    boxed_cb(move |this| {
                        this.handle_connect_res(address, local_services_override, connection_res)
                    })
                }
                .boxed();

                self.command_queue.push(backend_task);
            }
            Command::Accept { peer_id } => {
                let res = self.accept_peer(peer_id);
                if let Err(e) = res {
                    log::debug!("Failed to accept peer {peer_id}: {e}");
                }
            }
            Command::Disconnect { peer_id, reason } => {
                let res = self.disconnect_peer(peer_id, reason);
                if let Err(e) = res {
                    log::debug!("Failed to disconnect peer {peer_id}: {e}");
                }
            }
            Command::SendMessage { peer_id, message } => {
                let res = self.send_message(peer_id, message);
                if let Err(e) = res {
                    log::debug!("Failed to send request to peer {peer_id}: {e}")
                }
            }
            Command::EnableNetworking { enable } => {
                if self.networking_enabled != enable {
                    self.networking_enabled = enable;

                    if !self.networking_enabled {
                        for backend_event_sender in
                            self.peers.values().map(|peer| &peer.backend_event_sender).chain(
                                self.pending_peers.values().map(|peer| &peer.backend_event_sender),
                            )
                        {
                            // Note: as with the ordinary disconnects, a full queue means the peer
                            // doesn't consume events; there's no better option than dropping the
                            // event here, since `EnableNetworking` handling must not block.
                            let _ = backend_event_sender.try_send(BackendEvent::Disconnect {
                                reason: Some(DisconnectionReason::NetworkingDisabled),
                            });
                        }
                    }
                }
            }
        };
    }

    fn send_syncing_event(
        event_sender: &mpsc::UnboundedSender<SyncingEvent>,
        event: SyncingEvent,
        shutdown: &Arc<SeqCstAtomicBool>,
    ) {
        // NOTE: `event_sender` is not connected in some PeerManager tests.
        match event_sender.send(event) {
            Ok(()) => {}
            Err(_) if shutdown.load() => {}
            Err(_) => log::error!("sending syncing event from the backend failed unexpectedly"),
        }
    }

    fn insert_new_pending_peer(&mut self, peer_id: PeerId, peer_context: PendingPeerContext) {
        let inbound_address =
            peer_context.connection_info.is_inbound().then_some(peer_context.peer_address);

        if let Some(old_context) = self.pending_peers.insert(peer_id, peer_context) {
            debug_panic_or_log!(
                "Pending peer context already exists for a new peer {peer_id}: {old_context:?}"
            );
        } else if let Some(address) = inbound_address {
            self.reserve_pending_inbound(address);
        }

        if let Some(observer) = &self.observer {
            observer.on_pending_peer_created(peer_id);
        }
    }

    fn remove_pending_peer(&mut self, peer_id: PeerId) -> Option<PendingPeerContext> {
        let peer_context = self.pending_peers.remove(&peer_id);

        if let Some(peer_context) = &peer_context {
            if peer_context.connection_info.is_inbound() {
                self.release_pending_inbound(peer_context.peer_address);
            }

            if let Some(observer) = &self.observer {
                observer.on_pending_peer_removed(peer_id);
            }
        }

        peer_context
    }

    fn reserve_pending_inbound(&mut self, address: SocketAddress) {
        self.pending_inbound_peer_count += 1;
        if let Some(key) = Self::pending_limit_key(address.as_bannable()) {
            *self.pending_inbound_per_ip.entry(key).or_default() += 1;
        }
        #[cfg(test)]
        self.assert_pending_inbound_peer_count_consistency();
    }

    fn release_pending_inbound(&mut self, address: SocketAddress) {
        self.pending_inbound_peer_count -= 1;
        if let Some(key) = Self::pending_limit_key(address.as_bannable()) {
            let count = self.pending_inbound_per_ip.get_mut(&key).expect("reserved address");
            *count -= 1;
            if *count == 0 {
                self.pending_inbound_per_ip.remove(&key);
            }
        }
        #[cfg(test)]
        self.assert_pending_inbound_peer_count_consistency();
    }

    #[cfg(test)]
    fn assert_pending_inbound_peer_count_consistency(&self) {
        let pending_addresses = self
            .pending_peers
            .values()
            .filter(|context| context.connection_info.is_inbound())
            .map(|context| context.peer_address)
            .chain(
                self.peers
                    .values()
                    .filter(|context| {
                        context.direction == ConnectionDirection::Inbound
                            && !context.was_accepted.test()
                    })
                    .map(|context| context.peer_address),
            );
        let actual_pending_inbound_peer_count = pending_addresses.clone().count();
        assert_eq!(
            self.pending_inbound_peer_count,
            actual_pending_inbound_peer_count
        );

        let mut actual_per_ip = BTreeMap::new();
        for address in pending_addresses {
            if let Some(limit_key) = Self::pending_limit_key(address.as_bannable()) {
                *actual_per_ip.entry(limit_key).or_insert(0) += 1;
            }
        }
        assert_eq!(self.pending_inbound_per_ip, actual_per_ip);
    }
}

// Some boilerplate types and a function for blocking tasks handling

type BackendTask<T> = BoxFuture<'static, BackendTaskCallback<T>>;

type BackendTaskCallback<T> = Box<dyn FnOnce(&mut Backend<T>) -> crate::Result<()> + Send>;

fn boxed_cb<
    T: TransportSocket,
    F: FnOnce(&mut Backend<T>) -> crate::Result<()> + Send + 'static,
>(
    f: F,
) -> BackendTaskCallback<T> {
    Box::new(f)
}

#[cfg(test)]
mod unit_tests {
    use std::{
        io,
        pin::Pin,
        task::{Context, Poll},
    };

    use async_trait::async_trait;
    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

    use common::chain::config::create_unit_test_config;
    use networking::{
        error::NetworkingError,
        transport::{ConnectedSocketInfo, PeerStream, TransportListener, TransportSocket},
    };
    use test_utils::assert_matches;

    use super::*;
    use crate::{
        config::NodeType,
        message::PingRequest,
        test_helpers::{TEST_PROTOCOL_VERSION, test_p2p_config},
    };

    struct MockStream {
        duplex: DuplexStream,
        local_addr: networking::Result<SocketAddr>,
        remote_addr: SocketAddr,
    }

    impl MockStream {
        fn new_pair(
            local_addr: networking::Result<SocketAddr>,
            remote_addr: SocketAddr,
        ) -> (Self, DuplexStream) {
            let (duplex, peer_end) = tokio::io::duplex(64);
            (
                Self {
                    duplex,
                    local_addr,
                    remote_addr,
                },
                peer_end,
            )
        }
    }

    impl AsyncRead for MockStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.duplex).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for MockStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.duplex).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.duplex).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.duplex).poll_shutdown(cx)
        }
    }

    #[async_trait]
    impl PeerStream for MockStream {}

    impl ConnectedSocketInfo for MockStream {
        fn local_address(&self) -> networking::Result<SocketAddr> {
            self.local_addr.clone()
        }

        fn remote_address(&self) -> networking::Result<SocketAddr> {
            Ok(self.remote_addr)
        }
    }

    struct MockListener;

    #[async_trait]
    impl TransportListener for MockListener {
        type Stream = MockStream;

        async fn accept(&mut self) -> networking::Result<(Self::Stream, SocketAddr)> {
            futures::future::pending().await
        }

        fn local_addresses(&self) -> networking::Result<Vec<SocketAddr>> {
            Ok(vec!["127.0.0.1:3031".parse().unwrap()])
        }
    }

    #[derive(Clone)]
    struct MockTransport;

    #[async_trait]
    impl TransportSocket for MockTransport {
        type Listener = MockListener;
        type Stream = MockStream;

        async fn bind(&self, _address: Vec<SocketAddr>) -> networking::Result<Self::Listener> {
            Ok(MockListener)
        }

        fn connect(
            &self,
            _address: SocketAddr,
        ) -> BoxFuture<'static, networking::Result<Self::Stream>> {
            futures::future::pending().boxed()
        }
    }

    struct TestBackendHarness {
        backend: Backend<MockTransport>,
        _cmd_sender: mpsc::Sender<super::super::QueuedCommand>,
        conn_event_receiver: mpsc::UnboundedReceiver<ConnectivityEvent>,
        _syncing_event_receiver: mpsc::UnboundedReceiver<SyncingEvent>,
        _shutdown_sender: oneshot::Sender<()>,
        _subscribers_sender: mpsc::UnboundedSender<P2pEventHandler>,
    }

    fn make_backend() -> TestBackendHarness {
        let (cmd_sender, cmd_receiver) = mpsc::channel(16);
        let (conn_event_sender, conn_event_receiver) = mpsc::unbounded_channel();
        let (syncing_event_sender, syncing_event_receiver) = mpsc::unbounded_channel();
        let shutdown = Arc::new(SeqCstAtomicBool::new(false));
        let (shutdown_sender, shutdown_receiver) = oneshot::channel();
        let (subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();

        let backend = Backend::new(
            true,
            MockTransport,
            MockListener,
            Arc::new(create_unit_test_config()),
            Arc::new(test_p2p_config()),
            TimeGetter::default(),
            cmd_receiver,
            conn_event_sender,
            syncing_event_sender,
            shutdown,
            shutdown_receiver,
            subscribers_receiver,
            TEST_PROTOCOL_VERSION.into(),
            None,
        );

        TestBackendHarness {
            backend,
            _cmd_sender: cmd_sender,
            conn_event_receiver,
            _syncing_event_receiver: syncing_event_receiver,
            _shutdown_sender: shutdown_sender,
            _subscribers_sender: subscribers_sender,
        }
    }

    fn insert_active_peer_with_closed_channel(backend: &mut Backend<MockTransport>) -> PeerId {
        let peer_id = PeerId::new();
        let (backend_event_sender, backend_event_receiver) = mpsc::channel(1);
        drop(backend_event_receiver);
        let handle = tokio::spawn(futures::future::pending());
        let peer_address = "198.51.100.10:3031".parse::<SocketAddr>().unwrap().into();
        backend.peers.insert(
            peer_id,
            PeerContext {
                handle,
                backend_event_sender,
                was_accepted: SetFlag::new(),
                peer_address,
                direction: ConnectionDirection::Inbound,
                protocol_version: TEST_PROTOCOL_VERSION,
                user_agent: "test".try_into().unwrap(),
                software_version: SemVer::new(1, 0, 0),
                common_services: NodeType::Full.into(),
            },
        );
        backend.reserve_pending_inbound(peer_address);
        peer_id
    }

    #[tokio::test]
    async fn inbound_quota_is_held_until_acceptance() {
        let mut harness = make_backend();
        let backend = &mut harness.backend;
        let peer_id = PeerId::new();
        let peer_address = "198.51.100.21:50000".parse::<SocketAddr>().unwrap().into();
        let (sender, mut receiver) = mpsc::channel(1);
        backend.insert_new_pending_peer(
            peer_id,
            PendingPeerContext {
                handle: tokio::spawn(futures::future::pending()),
                peer_address,
                bind_address: peer_address,
                connection_info: ConnectionInfo::Inbound,
                backend_event_sender: sender,
            },
        );
        let peer_info = PeerInfo {
            peer_id,
            protocol_version: TEST_PROTOCOL_VERSION,
            network: *create_unit_test_config().magic_bytes(),
            common_services: NodeType::Full.into(),
            user_agent: "test".try_into().unwrap(),
            software_version: SemVer::new(1, 0, 0),
        };
        backend.create_peer(peer_id, 0, peer_info, None).unwrap();
        assert!(backend.pending_peers.is_empty());
        assert_eq!(backend.pending_inbound_peer_count, 1);
        let key = Backend::<MockTransport>::pending_limit_key(peer_address.as_bannable()).unwrap();
        assert_eq!(backend.pending_inbound_per_ip.get(&key), Some(&1));
        backend.accept_peer(peer_id).unwrap();
        assert_matches!(receiver.try_recv().unwrap(), BackendEvent::Accepted { .. });
        assert_eq!(backend.pending_inbound_peer_count, 0);
        assert!(backend.pending_inbound_per_ip.is_empty());
        backend.destroy_peer(peer_id).unwrap();
    }

    #[tokio::test]
    async fn send_message_on_closed_channel_destroys_peer_and_releases_egress_budget() {
        let mut harness = make_backend();
        let peer_id = insert_active_peer_with_closed_channel(&mut harness.backend);

        harness
            .backend
            .send_message(peer_id, Message::PingRequest(PingRequest { nonce: 42 }))
            .unwrap();

        assert!(!harness.backend.peers.contains_key(&peer_id));
        assert_eq!(
            harness.backend.egress_byte_budget.own_and_largest_accounts(peer_id),
            (0, None)
        );
        assert_matches!(
            harness.conn_event_receiver.try_recv().unwrap(),
            ConnectivityEvent::ConnectionClosed { peer_id: closed_id } if closed_id == peer_id
        );
    }

    #[tokio::test]
    async fn disconnect_peer_on_closed_channel_destroys_peer() {
        let mut harness = make_backend();
        let peer_id = insert_active_peer_with_closed_channel(&mut harness.backend);

        harness.backend.disconnect_peer(peer_id, None).unwrap();

        assert!(!harness.backend.peers.contains_key(&peer_id));
        assert_matches!(
            harness.conn_event_receiver.try_recv().unwrap(),
            ConnectivityEvent::ConnectionClosed { peer_id: closed_id } if closed_id == peer_id
        );
    }

    #[tokio::test]
    async fn create_peer_self_connection_survives_closed_pending_channel() {
        let mut harness = make_backend();
        let chain_config = create_unit_test_config();

        let outbound_id = PeerId::new();
        let (outbound_sender, outbound_receiver) = mpsc::channel(1);
        drop(outbound_receiver);
        let outbound_addr: SocketAddress =
            "198.51.100.20:3031".parse::<SocketAddr>().unwrap().into();
        let nonce = 777;
        harness.backend.insert_new_pending_peer(
            outbound_id,
            PendingPeerContext {
                handle: tokio::spawn(futures::future::pending()),
                peer_address: outbound_addr,
                bind_address: "127.0.0.1:40000".parse::<SocketAddr>().unwrap().into(),
                connection_info: ConnectionInfo::Outbound {
                    handshake_nonce: nonce,
                    local_services_override: None,
                },
                backend_event_sender: outbound_sender,
            },
        );

        let inbound_id = PeerId::new();
        let (inbound_sender, inbound_receiver) = mpsc::channel(1);
        drop(inbound_receiver);
        harness.backend.insert_new_pending_peer(
            inbound_id,
            PendingPeerContext {
                handle: tokio::spawn(futures::future::pending()),
                peer_address: "198.51.100.21:50000".parse::<SocketAddr>().unwrap().into(),
                bind_address: "127.0.0.1:3031".parse::<SocketAddr>().unwrap().into(),
                connection_info: ConnectionInfo::Inbound,
                backend_event_sender: inbound_sender,
            },
        );

        let peer_info = PeerInfo {
            peer_id: inbound_id,
            protocol_version: TEST_PROTOCOL_VERSION,
            network: *chain_config.magic_bytes(),
            software_version: SemVer::new(1, 0, 0),
            user_agent: "test".try_into().unwrap(),
            common_services: NodeType::Full.into(),
        };

        harness.backend.create_peer(inbound_id, nonce, peer_info, None).unwrap();

        assert!(!harness.backend.pending_peers.contains_key(&inbound_id));
        assert!(!harness.backend.pending_peers.contains_key(&outbound_id));
        assert!(!harness.backend.peers.contains_key(&inbound_id));
        assert_matches!(
            harness.conn_event_receiver.try_recv().unwrap(),
            ConnectivityEvent::ConnectionError {
                peer_address,
                error: P2pError::DialError(DialError::AttemptToDialSelf),
            } if peer_address == outbound_addr
        );
    }

    #[tokio::test]
    async fn create_pending_peer_survives_local_address_error() {
        let mut harness = make_backend();
        let inbound_id = PeerId::new();
        let inbound_remote: SocketAddr = "198.51.100.30:40001".parse().unwrap();
        let (inbound_stream, _inbound_end) = MockStream::new_pair(
            Err(NetworkingError::IoError(io::ErrorKind::NotConnected)),
            inbound_remote,
        );
        harness.backend.create_pending_peer(
            inbound_stream,
            inbound_id,
            ConnectionInfo::Inbound,
            inbound_remote.into(),
        );
        let inbound_ctx = harness.backend.pending_peers.get(&inbound_id).unwrap();
        assert_eq!(inbound_ctx.bind_address, inbound_remote.into());
        assert_eq!(harness.backend.pending_inbound_peer_count, 1);

        let outbound_id = PeerId::new();
        let outbound_remote: SocketAddr = "198.51.100.31:3031".parse().unwrap();
        let (outbound_stream, _outbound_end) = MockStream::new_pair(
            Err(NetworkingError::IoError(io::ErrorKind::NotConnected)),
            outbound_remote,
        );
        harness.backend.create_pending_peer(
            outbound_stream,
            outbound_id,
            ConnectionInfo::Outbound {
                handshake_nonce: 9,
                local_services_override: None,
            },
            outbound_remote.into(),
        );
        let outbound_ctx = harness.backend.pending_peers.get(&outbound_id).unwrap();
        assert_eq!(outbound_ctx.bind_address, outbound_remote.into());
        assert!(harness.conn_event_receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn per_ip_pending_inbound_limit_rejects_excess_and_exempts_loopback() {
        let mut harness = make_backend();
        let local_addr: SocketAddr = "127.0.0.1:3031".parse().unwrap();
        let mut _peer_ends = Vec::new();

        for port in 1000..1000 + MAX_PENDING_INBOUND_CONNECTIONS_PER_IP {
            let remote: SocketAddr = format!("198.51.100.1:{port}").parse().unwrap();
            let (stream, peer_end) = MockStream::new_pair(Ok(local_addr), remote);
            _peer_ends.push(peer_end);
            harness.backend.handle_incoming_connection(stream, remote);
        }
        assert_eq!(
            harness.backend.pending_inbound_peer_count,
            MAX_PENDING_INBOUND_CONNECTIONS_PER_IP
        );

        // 9th connection from the same IPv4 and an IPv4-mapped IPv6 representation are ignored.
        let excess_v4: SocketAddr = "198.51.100.1:9998".parse().unwrap();
        let (excess_v4_stream, _excess_v4_end) = MockStream::new_pair(Ok(local_addr), excess_v4);
        harness.backend.handle_incoming_connection(excess_v4_stream, excess_v4);

        let excess_mapped: SocketAddr = "[::ffff:198.51.100.1]:9999".parse().unwrap();
        let (excess_mapped_stream, _excess_mapped_end) =
            MockStream::new_pair(Ok(local_addr), excess_mapped);
        harness.backend.handle_incoming_connection(excess_mapped_stream, excess_mapped);

        assert_eq!(
            harness.backend.pending_inbound_peer_count,
            MAX_PENDING_INBOUND_CONNECTIONS_PER_IP
        );

        // A distinct IPv4 still fits.
        let other_ip: SocketAddr = "198.51.100.2:1000".parse().unwrap();
        let (other_stream, other_end) = MockStream::new_pair(Ok(local_addr), other_ip);
        _peer_ends.push(other_end);
        harness.backend.handle_incoming_connection(other_stream, other_ip);
        assert_eq!(
            harness.backend.pending_inbound_peer_count,
            MAX_PENDING_INBOUND_CONNECTIONS_PER_IP + 1
        );

        // Loopback addresses are exempt from the per-IP cap so local test clusters work.
        for port in 2000..2000 + MAX_PENDING_INBOUND_CONNECTIONS_PER_IP + 2 {
            let loopback: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            let (stream, peer_end) = MockStream::new_pair(Ok(local_addr), loopback);
            _peer_ends.push(peer_end);
            harness.backend.handle_incoming_connection(stream, loopback);
        }
        assert_eq!(
            harness.backend.pending_inbound_peer_count,
            MAX_PENDING_INBOUND_CONNECTIONS_PER_IP * 2 + 3
        );

        // Distinct /128 addresses inside one IPv6 /64 share the per-prefix cap, while a
        // different /64 is still accepted.
        for host in 1..=MAX_PENDING_INBOUND_CONNECTIONS_PER_IP {
            let v6_same_prefix: SocketAddr =
                format!("[2001:db8:0:1::{host}]:3000").parse().unwrap();
            let (stream, peer_end) = MockStream::new_pair(Ok(local_addr), v6_same_prefix);
            _peer_ends.push(peer_end);
            harness.backend.handle_incoming_connection(stream, v6_same_prefix);
        }
        let excess_v6: SocketAddr = "[2001:db8:0:1::999]:3001".parse().unwrap();
        let (excess_v6_stream, _excess_v6_end) = MockStream::new_pair(Ok(local_addr), excess_v6);
        harness.backend.handle_incoming_connection(excess_v6_stream, excess_v6);

        let other_v6: SocketAddr = "[2001:db8:0:2::1]:3002".parse().unwrap();
        let (other_v6_stream, _other_v6_end) = MockStream::new_pair(Ok(local_addr), other_v6);
        harness.backend.handle_incoming_connection(other_v6_stream, other_v6);

        assert_eq!(
            harness.backend.pending_inbound_peer_count,
            MAX_PENDING_INBOUND_CONNECTIONS_PER_IP * 3 + 4
        );
    }
}
