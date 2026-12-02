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

//! Peer manager

mod addr_list_response_cache;
pub mod address_groups;
pub mod config;
pub mod dns_seed;
pub mod peer_context;
pub mod peerdb;
pub mod peerdb_common;
pub mod peers_eviction;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
    ops::DerefMut as _,
    sync::Arc,
    time::Duration,
};

use futures::never::Never;
use tokio::sync::mpsc;

use chainstate::ban_score::BanScore;
use common::{
    chain::ChainConfig,
    primitives::time::{Time, duration_to_int},
    time_getter::TimeGetter,
};
use logging::log;
use networking::types::ConnectionDirection;
use p2p_types::{IsGlobalIp, bannable_address::BannableAddress, socket_address::SocketAddress};
use randomness::{BoxedRngMutexWrapper, Rng, RngExt as _, seq::IteratorRandom};
use utils::{
    bloom_filters::rolling_bloom_filter::RollingBloomFilter, debug_panic_or_log, ensure,
    set_flag::SetFlag,
};
use utils_networking::IpOrSocketAddress;

use crate::{
    PeerManagerEvent,
    config::P2pConfig,
    disconnection_reason::DisconnectionReason,
    error::{ConnectionValidationError, DialError, P2pError, PeerError, ProtocolError},
    interface::types::ConnectedPeer,
    message::{
        AddrListRequest, AddrListResponse, AnnounceAddrRequest, PeerManagerMessage, PingRequest,
        PingResponse, WillDisconnectMessage,
    },
    net::{
        ConnectivityService, NetworkingService,
        types::{
            ConnectivityEvent, PeerInfo, PeerManagerMessageExt, PeerManagerMessageExtTag, PeerRole,
            services::{Service, Services},
        },
    },
    peer_manager_event::PeerDisconnectionDbAction,
    sync::sync_status::PeerBlockSyncStatus,
    types::{
        peer_address::{PeerAddress, PeerAddressIp4, PeerAddressIp6},
        peer_id::PeerId,
    },
    utils::{oneshot_nofail, rate_limiter::RateLimiter},
};

use self::{
    addr_list_response_cache::AddrListResponseCache,
    address_groups::AddressGroup,
    dns_seed::{DefaultDnsSeed, DnsSeed},
    peer_context::{PeerContext, SentPing},
    peerdb::storage::PeerDbStorage,
};

/// Lower bound for how often [`PeerManager::heartbeat()`] is called
pub const HEARTBEAT_INTERVAL_MIN: Duration = Duration::from_secs(5);
/// Upper bound for how often [`PeerManager::heartbeat()`] is called
pub const HEARTBEAT_INTERVAL_MAX: Duration = Duration::from_secs(30);

/// How often resend own address to a specific peer (on average)
const RESEND_OWN_ADDRESS_TO_PEER_PERIOD: Duration = Duration::from_secs(24 * 60 * 60);

/// The minimal interval at which to query DNS seed servers.
pub const DNS_SEED_QUERY_INTERVAL: Duration = Duration::from_secs(60);

/// The maximum rate of address announcements the node will process from a peer (value as in Bitcoin Core).
pub const MAX_ADDR_RATE_PER_SECOND: f64 = 0.1;
/// Bucket size used to rate limit address announcements from a peer.
/// Use 1 to allow peers to send one own address immediately after connecting.
pub const ADDR_RATE_INITIAL_SIZE: u32 = 1;
/// Bucket size used to rate limit address announcements from a peer.
pub const ADDR_RATE_BUCKET_SIZE: u32 = 10;

/// The rate of repeated (or otherwise unexpected) address list requests tolerated from a
/// peer without a punishment (in tokens per second), mirroring `MAX_ADDR_RATE_PER_SECOND`.
/// A peer is allowed only one address list request per connection, but the bucket below
/// absorbs stray repeats, while a sustained flood of these empty-struct messages gets
/// punished instead of being able to produce a log entry per frame.
const REPEATED_ADDR_LIST_REQUESTS_RATE_PER_SECOND: f64 = 0.1;
/// The initial token count of the repeated address list requests rate limiter.
/// Use 1 to tolerate one stray repeated request right after the first one.
const REPEATED_ADDR_LIST_REQUESTS_INITIAL_TOKENS: u32 = 1;
/// The bucket size of the repeated address list requests rate limiter.
const REPEATED_ADDR_LIST_REQUESTS_BUCKET_SIZE: u32 = 10;
/// The ban score of a repeated address list request that exceeds the tolerated rate.
const REPEATED_ADDR_LIST_REQUESTS_BAN_SCORE: u32 = 20;

/// The ban score of a WillDisconnect reason that exceeds the protocol bound (see
/// `WillDisconnectMessage::REASON_MAX_CHARS`), following the soft-limit score convention:
/// a few offenses reach the discouragement threshold, so a reconnecting abuser is
/// discouraged instead of being able to repeat the abuse indefinitely.
const WILL_DISCONNECT_OVERSIZED_REASON_BAN_SCORE: u32 = 20;

/// Token bucket limits for inbound `PingRequest` handling per peer.
const PING_REQUESTS_RATE_PER_SECOND: f64 = 0.5;
const PING_REQUESTS_INITIAL_TOKENS: u32 = 5;
const PING_REQUESTS_BUCKET_SIZE: u32 = 5;
const PING_REQUESTS_BAN_SCORE: u32 = 20;

/// To how many peers resend received address
const PEER_ADDRESS_RESEND_COUNT: usize = 2;

/// Maximum per-tick catch-up iterations when resending local addresses.
const MAX_RESEND_OWN_ADDRESS_PER_TICK: usize = 128;

// Use the same parameters as Bitcoin Core (last 5000 addresses)
const PEER_ADDRESSES_ROLLING_BLOOM_FILTER_SIZE: usize = 5000;
const PEER_ADDRESSES_ROLLING_BLOOM_FPP: f64 = 0.001;

#[derive(Debug)]
enum OutboundConnectType {
    Automatic {
        block_relay_only: bool,
    },
    Reserved,
    Manual {
        response_sender: oneshot_nofail::Sender<crate::Result<()>>,
    },
    Feeler,
}

impl OutboundConnectType {
    fn block_relay_only(&self) -> bool {
        match self {
            OutboundConnectType::Automatic { block_relay_only } => *block_relay_only,
            OutboundConnectType::Reserved
            | OutboundConnectType::Manual { response_sender: _ }
            | OutboundConnectType::Feeler => false,
        }
    }
}

impl From<&OutboundConnectType> for PeerRole {
    fn from(value: &OutboundConnectType) -> Self {
        match value {
            OutboundConnectType::Automatic { block_relay_only } => {
                if *block_relay_only {
                    PeerRole::OutboundBlockRelay
                } else {
                    PeerRole::OutboundFullRelay
                }
            }
            OutboundConnectType::Reserved => PeerRole::OutboundReserved,
            OutboundConnectType::Manual { response_sender: _ } => PeerRole::OutboundManual,
            OutboundConnectType::Feeler => PeerRole::Feeler,
        }
    }
}

#[derive(Debug)]
struct PendingConnect {
    outbound_connect_type: OutboundConnectType,
}

struct PendingDisconnect {
    peerdb_action: PeerDisconnectionDbAction,
    response_sender: Option<oneshot_nofail::Sender<crate::Result<()>>>,
}

pub struct PeerManager<T, S>
where
    T: NetworkingService,
{
    /// Whether networking is enabled.
    networking_enabled: bool,

    /// Chain configuration.
    chain_config: Arc<ChainConfig>,

    /// P2P configuration.
    p2p_config: Arc<P2pConfig>,

    time_getter: TimeGetter,

    /// Handle for sending/receiving connectivity events
    peer_connectivity_handle: T::ConnectivityHandle,

    /// Channel receiver for receiving control events
    peer_mgr_event_receiver: mpsc::UnboundedReceiver<PeerManagerEvent>,

    /// Hashmap of pending outbound connections
    pending_outbound_connects: HashMap<SocketAddress, PendingConnect>,

    /// Hashmap of pending disconnect requests
    pending_disconnects: HashMap<PeerId, PendingDisconnect>,

    /// Map of all connected peers
    peers: BTreeMap<PeerId, PeerContext>,

    /// Peer database
    peerdb: peerdb::PeerDb<S>,

    /// List of connected peers that subscribed to PeerAddresses topic
    subscribed_to_peer_addresses: BTreeSet<PeerId>,

    peer_eviction_random_state: peers_eviction::RandomState,

    /// Cached address list responses.
    addr_list_response_cache: AddrListResponseCache,

    /// PeerManager's observer for use by tests.
    observer: Option<Box<dyn PeerManagerObserver + Send>>,

    /// Normally, this will be DefaultDnsSeed, which performs the actual address lookup, but tests can
    /// substitute it with a mock implementation.
    dns_seed: Box<dyn DnsSeed>,

    /// An RNG used to generate various delays when dealing with peers.
    rng: std::sync::Mutex<Box<dyn Rng + Send>>,

    /// The time when PeerManager was initialized.
    init_time: Time,
    /// Last time when a new tip was added to the chainstate.
    last_chainstate_tip_block_time: Option<Time>,
    /// Last heartbeat time.
    last_heartbeat_time: Option<Time>,
    /// Last time dns seed was queried.
    last_dns_query_time: Option<Time>,
    /// Last time ping check was performed.
    last_ping_check_time: Option<Time>,
    /// The time after which a new feeler connection can be established.
    next_feeler_connection_time: Time,
}

/// Takes IP or socket address and converts it to socket address (adding the default peer port if IP address is used)
pub fn ip_or_socket_address_to_peer_address(
    address: &IpOrSocketAddress,
    chain_config: &ChainConfig,
) -> SocketAddress {
    SocketAddress::new(address.to_socket_address(chain_config.p2p_port()))
}

impl<T, S> PeerManager<T, S>
where
    T: NetworkingService + 'static,
    T::ConnectivityHandle: ConnectivityService<T>,
    S: PeerDbStorage,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        networking_enabled: bool,
        chain_config: Arc<ChainConfig>,
        p2p_config: Arc<P2pConfig>,
        handle: T::ConnectivityHandle,
        peer_mgr_event_receiver: mpsc::UnboundedReceiver<PeerManagerEvent>,
        time_getter: TimeGetter,
        peerdb_storage: S,
        rng: impl Rng + Send + 'static,
    ) -> crate::Result<Self> {
        Self::new_generic(
            networking_enabled,
            chain_config.clone(),
            p2p_config.clone(),
            handle,
            peer_mgr_event_receiver,
            time_getter,
            peerdb_storage,
            None,
            Box::new(DefaultDnsSeed::new(chain_config, p2p_config)),
            rng,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_generic(
        networking_enabled: bool,
        chain_config: Arc<ChainConfig>,
        p2p_config: Arc<P2pConfig>,
        handle: T::ConnectivityHandle,
        peer_mgr_event_receiver: mpsc::UnboundedReceiver<PeerManagerEvent>,
        time_getter: TimeGetter,
        peerdb_storage: S,
        observer: Option<Box<dyn PeerManagerObserver + Send>>,
        dns_seed: Box<dyn DnsSeed + Send>,
        mut rng: impl Rng + Send + 'static,
    ) -> crate::Result<Self> {
        let peerdb = peerdb::PeerDb::new(
            &chain_config,
            Arc::clone(&p2p_config),
            time_getter.clone(),
            peerdb_storage,
            &mut rng,
        )?;
        let salt = peerdb.salt();
        let now = time_getter.get_time();
        let next_feeler_connection_time =
            Self::choose_next_feeler_connection_time(&p2p_config, now, &mut rng);
        assert!(!p2p_config.ping_timeout.is_zero());

        let peer_eviction_random_state = peers_eviction::RandomState::new(&mut rng);

        Ok(PeerManager {
            networking_enabled,
            chain_config,
            p2p_config,
            time_getter,
            peer_connectivity_handle: handle,
            peer_mgr_event_receiver,
            pending_outbound_connects: HashMap::new(),
            pending_disconnects: HashMap::new(),
            peers: BTreeMap::new(),
            peerdb,
            subscribed_to_peer_addresses: BTreeSet::new(),
            peer_eviction_random_state,
            addr_list_response_cache: AddrListResponseCache::new(salt),
            observer,
            dns_seed,
            rng: std::sync::Mutex::new(Box::new(rng)),
            init_time: now,
            last_chainstate_tip_block_time: None,
            last_heartbeat_time: None,
            last_dns_query_time: None,
            last_ping_check_time: None,
            next_feeler_connection_time,
        })
    }

    fn lock_rng(
        rng: &std::sync::Mutex<Box<dyn Rng + Send>>,
    ) -> std::sync::MutexGuard<'_, Box<dyn Rng + Send>> {
        rng.lock().expect("poisoned mutex")
    }

    fn choose_next_feeler_connection_time(
        p2p_config: &P2pConfig,
        now: Time,
        rng: &mut impl Rng,
    ) -> Time {
        let delay = p2p_config
            .peer_manager_config
            .feeler_connections_interval
            .mul_f64(utils::exp_rand::exponential_rand(rng));
        (now + delay).expect("Unexpected time overflow")
    }

    /// Determine whether the address can be sent to peers via AddrListResponse.
    fn is_peer_address_discoverable(address: &PeerAddress, p2p_config: &P2pConfig) -> bool {
        address
            .as_discoverable_socket_address(*p2p_config.allow_discover_private_ips)
            .is_some()
    }

    /// Discover public addresses for this node after a new outbound connection is made
    ///
    /// `node_address_as_seen_by_peer` is this host socket address as seen and reported by remote peer.
    /// This should work for hosts with public IPs and for hosts behind NAT with port forwarding (same port is assumed).
    /// This won't work for majority of nodes but that should be accepted.
    fn discover_own_address(
        &mut self,
        peer_id: PeerId,
        peer_role: PeerRole,
        common_services: Services,
        node_address_as_seen_by_peer: Option<PeerAddress>,
    ) -> Option<SocketAddress> {
        let discover = match peer_role {
            PeerRole::Inbound | PeerRole::OutboundBlockRelay | PeerRole::Feeler => false,
            PeerRole::OutboundFullRelay | PeerRole::OutboundReserved | PeerRole::OutboundManual => {
                common_services.has_service(Service::PeerAddresses)
            }
        };
        if !discover {
            return None;
        }

        let node_address_as_seen_by_peer = node_address_as_seen_by_peer?;

        // Take IP and use port numbers from all listening sockets (with same IP version)
        let discovered_own_addresses = self
            .peer_connectivity_handle
            .local_addresses()
            .iter()
            .map(SocketAddress::as_peer_address)
            .filter_map(|listening_address| {
                match (&node_address_as_seen_by_peer, listening_address) {
                    (PeerAddress::Ip4(seen_by_peer), PeerAddress::Ip4(listening)) => {
                        Some(PeerAddress::Ip4(PeerAddressIp4 {
                            ip: seen_by_peer.ip,
                            port: listening.port,
                        }))
                    }
                    (PeerAddress::Ip6(seen_by_peer), PeerAddress::Ip6(listening)) => {
                        Some(PeerAddress::Ip6(PeerAddressIp6 {
                            ip: seen_by_peer.ip,
                            port: listening.port,
                        }))
                    }
                    _ => None,
                }
            })
            .filter_map(|address| {
                address.as_discoverable_socket_address(*self.p2p_config.allow_discover_private_ips)
            })
            .collect::<Vec<_>>();

        // Send only one address because of the rate limiter (see `ADDR_RATE_INITIAL_SIZE`).
        // Select a random address to give all addresses a chance to be discovered by the network.
        let chosen_discovered_address = discovered_own_addresses
            .iter()
            .choose(Self::lock_rng(&self.rng).deref_mut())
            .cloned();

        log::debug!(
            "Own addresses discovered for peer {peer_id}: {:?}, chosen address: {:?}",
            discovered_own_addresses,
            chosen_discovered_address
        );

        chosen_discovered_address
    }

    /// Send address announcement to the selected peer (if the address is new)
    /// `peer_id` must be from the connected peer.
    fn announce_address(&mut self, peer_id: PeerId, address: SocketAddress) {
        let peer = self.peers.get_mut(&peer_id).expect("peer must be known");
        if !peer.announced_addresses.contains(&address) {
            log::debug!("Announcing address {address} to peer {peer_id}");

            Self::send_peer_message(
                &mut self.peer_connectivity_handle,
                peer_id,
                PeerManagerMessage::AnnounceAddrRequest(AnnounceAddrRequest {
                    address: address.as_peer_address(),
                }),
            );
            peer.announced_addresses.insert(&address, Self::lock_rng(&self.rng).deref_mut());
        }
    }

    fn send_own_address_to_peer(
        peer_connectivity_handle: &mut T::ConnectivityHandle,
        peer: &PeerContext,
    ) {
        if let Some(discovered_addr) = peer.discovered_own_address.as_ref() {
            log::debug!(
                "Sending own address {discovered_addr} to peer {}",
                peer.info.peer_id
            );

            Self::send_peer_message(
                peer_connectivity_handle,
                peer.info.peer_id,
                PeerManagerMessage::AnnounceAddrRequest(AnnounceAddrRequest {
                    address: discovered_addr.as_peer_address(),
                }),
            );
        }
    }

    fn resend_own_address_randomly(&mut self) {
        if let Some(peer) = self
            .peers
            .values_mut()
            .filter(|peer| peer.discovered_own_address.is_some())
            .choose(Self::lock_rng(&self.rng).deref_mut())
        {
            Self::send_own_address_to_peer(&mut self.peer_connectivity_handle, peer);
        }
    }

    fn is_whitelisted_node(&self, peer_role: PeerRole, address: &SocketAddress) -> bool {
        match peer_role {
            PeerRole::Inbound
            | PeerRole::OutboundFullRelay
            | PeerRole::OutboundBlockRelay
            | PeerRole::Feeler => {
                self.p2p_config.whitelisted_addresses.contains(&address.ip_addr())
            }
            PeerRole::OutboundReserved | PeerRole::OutboundManual => true,
        }
    }

    /// Adjust peer score.
    ///
    /// Discourage the peer if the score reaches the corresponding threshold.
    fn adjust_peer_score(
        &mut self,
        peer_id: PeerId,
        score: u32,
        adjustment_reason: &(impl std::fmt::Display + ?Sized),
    ) {
        // Note: adjustments for a peer that is already being disconnected are pointless,
        // so skip them. This also bounds the volume of score adjustment logs and
        // (already pending) disconnection attempts that a message flood can produce after
        // the peer got discouraged.
        if self.pending_disconnects.contains_key(&peer_id) {
            return;
        }

        let peer = match self.peers.get(&peer_id) {
            Some(peer) => peer,
            None => return,
        };

        if self.is_whitelisted_node(peer.peer_role, &peer.peer_address) {
            // Note: this log is at debug level, because a peer can trigger score adjustments
            // at message rate, which would otherwise allow it to produce an info log per
            // message. A whitelisted peer never reaches a state transition worth reporting,
            // since its score adjustments are always ignored.
            log::debug!(
                "[peer id = {}] Ignoring peer score adjustment because the peer is whitelisted (adjustment: {}, reason: {})",
                peer_id,
                score,
                adjustment_reason
            );
            return;
        }

        let peer = match self.peers.get_mut(&peer_id) {
            Some(peer) => peer,
            None => return,
        };

        peer.score = peer.score.saturating_add(score);

        // Note: this log is at debug level, because a peer can trigger score adjustments
        // at message rate (e.g. by spamming messages that carry a ban score each), which
        // would otherwise allow it to produce an info log per message.
        log::debug!(
            "[peer id = {}] Adjusting peer score by {}, new score: {}, reason: {}",
            peer_id,
            score,
            peer.score,
            adjustment_reason
        );

        if let Some(o) = self.observer.as_mut() {
            o.on_peer_ban_score_adjustment(peer.peer_address, peer.score)
        }

        if peer.score >= *self.p2p_config.ban_config.discouragement_threshold {
            let address = peer.peer_address.as_bannable();
            self.discourage(address);
        }
    }

    /// Adjust peer score after a failed connection attempt; discourage the peer if the threshold
    /// has been reached.
    ///
    /// Note:
    /// 1. Since intermediate scores are not stored in the peer db, this function will only
    ///    have any effect if the passed score is bigger than the threshold.
    /// 2. When this function is called, it's likely that `PeerContext` hasn't even been created
    ///    for the peer yet. One implication of this is that the call to `discourage` will not
    ///    be able to disconnect the peer.
    fn adjust_peer_score_on_failed_connection_attempt(
        &mut self,
        peer_address: SocketAddress,
        peer_role: PeerRole,
        failure_type: ConnectionFailureTypeForScoreAdjustment,
        score: u32,
        adjustment_reason: &(impl std::fmt::Display + ?Sized),
    ) {
        let context = match failure_type {
            ConnectionFailureTypeForScoreAdjustment::FailedHandshake => "failed handshake",
            ConnectionFailureTypeForScoreAdjustment::AcceptingConnectionFailed => {
                "connection failure"
            }
        };

        if score < *self.p2p_config.ban_config.discouragement_threshold {
            if self.is_whitelisted_node(peer_role, &peer_address) {
                // Note: this log is at debug level, because a peer can trigger this path at
                // connection attempt rate, which would otherwise allow it to produce an
                // info log per attempt.
                log::debug!(
                    concat!(
                        "Ignoring peer score adjustment on {} for peer at address {} ",
                        "because the peer is whitelisted (adjustment: {}, reason: {})"
                    ),
                    context,
                    peer_address,
                    score,
                    adjustment_reason,
                );
            } else {
                // A single sub-threshold offense doesn't have any immediate effect, but it
                // is remembered, so that repeated offenses (e.g. rapid reconnect attempts
                // after a misbehavior) accumulate into a discouragement instead of being
                // reset over and over. See `PeerDb::record_recent_offense`.
                let address = peer_address.as_bannable();
                let accumulated = self.peerdb.record_recent_offense(address, score);
                // Note: the already-discouraged check bounds the log volume: a discouraged
                // address can keep offending at connection attempt rate (inbound
                // connections from it are still accepted while below the connection cap),
                // so without it the discouragement would be repeated, producing an info
                // log per attempt. This mirrors the same check in the disconnection
                // handler.
                if accumulated >= *self.p2p_config.ban_config.discouragement_threshold
                    && !self.peerdb.is_address_discouraged(&address)
                {
                    log::info!(
                        "Discouraging peer at address {} after repeated offenses (accumulated score: {}, reason: {})",
                        peer_address,
                        accumulated,
                        adjustment_reason,
                    );
                    self.discourage(address);
                } else {
                    // Note: this log is at debug level, because a peer can trigger this
                    // path at connection rate (e.g. by repeating a sub-threshold offense,
                    // by repeating an offense while already discouraged, or by a zero-score
                    // connection rejection like the inbound cap), which would otherwise
                    // allow it to produce an info log per attempt. The discouragement
                    // transition above is the operator-worthy, bounded summary.
                    log::debug!(
                        concat!(
                            "Remembering a peer score adjustment on {} for peer at address {} ",
                            "because it has no immediate effect (the accumulated score is below ",
                            "the threshold or the address is already discouraged) ",
                            "(adjustment: {}, reason: {}, accumulated score: {}, threshold: {})"
                        ),
                        context,
                        peer_address,
                        score,
                        adjustment_reason,
                        accumulated,
                        *self.p2p_config.ban_config.discouragement_threshold
                    );
                }
            }

            return;
        }

        if self.is_whitelisted_node(peer_role, &peer_address) {
            // Note: this log is at debug level, because a peer can trigger this path at
            // connection attempt rate, which would otherwise allow it to produce an info
            // log per attempt.
            log::debug!(
                concat!(
                    "Ignoring peer score adjustment on {} for peer at address {} ",
                    "because the peer is whitelisted (adjustment: {}, reason: {})"
                ),
                context,
                peer_address,
                score,
                adjustment_reason,
            );
        } else {
            // Note: this log is at debug level, because an offense that reaches the
            // threshold can repeat at connection attempt rate (e.g. several handshake
            // offenses carry a ban score equal to the discouragement threshold, and
            // inbound connections from discouraged addresses are still accepted while
            // below the connection cap), which would otherwise allow it to produce an
            // info log per attempt. The discouragement in `discourage` below is logged at
            // info only on the transition into the discouraged state.
            log::debug!(
                "Adjusting peer score of a peer at address {} by {} on {}, reason: {}",
                peer_address,
                score,
                context,
                adjustment_reason
            );

            if let Some(o) = self.observer.as_mut() {
                o.on_peer_ban_score_adjustment(peer_address, score);
            }

            self.discourage(peer_address.as_bannable());
        }
    }

    fn adjust_peer_score_on_failed_handshake(
        &mut self,
        peer_address: SocketAddress,
        score: u32,
        adjustment_reason: &(impl std::fmt::Display + ?Sized),
    ) {
        let peer_role = self
            .pending_outbound_connects
            .get(&peer_address)
            .map_or(PeerRole::Inbound, |pending_connect| {
                (&pending_connect.outbound_connect_type).into()
            });
        self.adjust_peer_score_on_failed_connection_attempt(
            peer_address,
            peer_role,
            ConnectionFailureTypeForScoreAdjustment::FailedHandshake,
            score,
            adjustment_reason,
        );
    }

    fn bannable_peers_for_addr(&self, address: BannableAddress) -> Vec<PeerId> {
        self.peers
            .values()
            .filter_map(|peer| {
                if peer.peer_address.as_bannable() == address {
                    Some(peer.info.peer_id)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
    }

    fn ban(&mut self, address: BannableAddress, duration: Duration) {
        let to_disconnect = self.bannable_peers_for_addr(address);

        log::info!(
            "Banning {:?}, the following peers will be disconnected: {:?}",
            address,
            to_disconnect
        );

        self.peerdb.ban(address, duration);

        if let Some(o) = self.observer.as_mut() {
            o.on_peer_ban(address);
        }

        for peer_id in to_disconnect {
            self.disconnect(
                peer_id,
                PeerDisconnectionDbAction::Keep,
                Some(DisconnectionReason::ban_reason(&self.p2p_config)),
                None,
            );
        }
    }

    /// Discourage the specified address and disconnect all corresponding peers.
    fn discourage(&mut self, address: BannableAddress) {
        let to_disconnect = self.bannable_peers_for_addr(address);

        // Note: an already discouraged address can keep committing offenses that reach
        // the threshold (inbound connections from it are still accepted while below the
        // connection cap), so a repeated discouragement would produce an info log per
        // connection attempt; only the transition into the discouraged state is logged
        // at info. The disconnections and the observer notification below still happen
        // on every call.
        if self.peerdb.is_address_discouraged(&address) {
            log::debug!(
                "Peer address {:?} is already discouraged; the following peers will be disconnected: {:?}",
                address,
                to_disconnect
            );
        } else {
            log::info!(
                "Discouraging {:?}, the following peers will be disconnected: {:?}",
                address,
                to_disconnect
            );
        }

        self.peerdb.discourage_if_needed(address);

        if let Some(o) = self.observer.as_mut() {
            o.on_peer_discouragement(address);
        }

        for peer_id in to_disconnect {
            self.disconnect(
                peer_id,
                PeerDisconnectionDbAction::Keep,
                Some(DisconnectionReason::AddressDiscouraged),
                None,
            );
        }
    }

    /// Try to initiate a new outbound connection
    ///
    /// This function doesn't block on the call but sends a command to the
    /// networking backend which then reports at some point in the future
    /// whether the connection failed or succeeded.
    fn try_connect(
        &mut self,
        address: SocketAddress,
        local_services_override: Option<Services>,
        peer_role: PeerRole,
    ) -> crate::Result<()> {
        ensure!(
            self.networking_enabled,
            P2pError::ConnectionValidationFailed(ConnectionValidationError::NetworkingDisabled),
        );

        ensure!(
            !self.pending_outbound_connects.contains_key(&address),
            P2pError::PeerError(PeerError::ConnectionPending(address.to_string())),
        );

        self.maybe_reject_because_already_connected(&address, peer_role)?;

        let bannable_address = address.as_bannable();
        let is_reserved = self.peerdb.is_reserved_node(&address);
        let is_banned = self.peerdb.is_address_banned(&bannable_address);
        let is_discouraged = self.peerdb.is_address_discouraged(&bannable_address);
        ensure!(
            !is_banned || is_reserved,
            P2pError::ConnectionValidationFailed(ConnectionValidationError::AddressBanned {
                address: address.to_string()
            }),
        );
        ensure!(
            !is_discouraged || is_reserved,
            P2pError::ConnectionValidationFailed(ConnectionValidationError::AddressDiscouraged {
                address: address.to_string()
            }),
        );

        self.peer_connectivity_handle.connect(address, local_services_override)?;

        Ok(())
    }

    /// Initiate a new outbound connection.
    fn connect(&mut self, address: SocketAddress, outbound_connect_type: OutboundConnectType) {
        let block_relay_only = outbound_connect_type.block_relay_only();

        let local_services_override: Option<Services> = if block_relay_only {
            Some([Service::Blocks].as_slice().into())
        } else {
            None
        };

        let peer_role: PeerRole = (&outbound_connect_type).into();
        log::debug!(
            "Trying a new outbound connection, address: {:?}, local_services_override: {:?}, peer_role: {:?}",
            address,
            local_services_override,
            peer_role
        );
        let res = self.try_connect(address, local_services_override, peer_role);

        match res {
            Ok(()) => {
                let old_value = self.pending_outbound_connects.insert(
                    address,
                    PendingConnect {
                        outbound_connect_type,
                    },
                );
                assert!(old_value.is_none());
            }
            Err(e) => {
                log::debug!("Outbound connection to {address:?} failed: {e}");
                match outbound_connect_type {
                    OutboundConnectType::Automatic {
                        block_relay_only: _,
                    }
                    | OutboundConnectType::Reserved
                    | OutboundConnectType::Feeler => {}
                    OutboundConnectType::Manual { response_sender } => {
                        response_sender.send(Err(e));
                    }
                }
            }
        }
    }

    // Try to disconnect a connected peer
    fn try_disconnect(
        &mut self,
        peer_id: PeerId,
        reason: Option<DisconnectionReason>,
    ) -> crate::Result<()> {
        ensure!(
            !self.pending_disconnects.contains_key(&peer_id),
            P2pError::PeerError(PeerError::DisconnectionPending(peer_id.to_string())),
        );

        ensure!(
            self.peers.contains_key(&peer_id),
            P2pError::PeerError(PeerError::PeerDoesntExist),
        );

        self.peer_connectivity_handle.disconnect(peer_id, reason)?;

        Ok(())
    }

    /// Disconnect an existing connection (inbound or outbound)
    ///
    /// The decision to close the connection is made either by the user via RPC
    /// or by the [`PeerManager::heartbeat()`] function which has decided to cull
    /// this connection in favor of another potential connection.
    fn disconnect(
        &mut self,
        peer_id: PeerId,
        peerdb_action: PeerDisconnectionDbAction,
        reason: Option<DisconnectionReason>,
        response_sender: Option<oneshot_nofail::Sender<crate::Result<()>>>,
    ) {
        log::debug!("Disconnect peer {peer_id}");
        let res = self.try_disconnect(peer_id, reason);

        match res {
            Ok(()) => {
                let old_value = self.pending_disconnects.insert(
                    peer_id,
                    PendingDisconnect {
                        peerdb_action,
                        response_sender,
                    },
                );
                assert!(old_value.is_none());
            }
            Err(e) => {
                log::warn!("Disconnecting peer {peer_id} failed: {e}");
                if let Some(response_sender) = response_sender {
                    response_sender.send(Err(e));
                }
            }
        }
    }

    /// Check if the (inbound or outbound) peer connection can be accepted.
    ///
    /// For example, an inbound connection will not be accepted when the limit of inbound connections is reached.
    fn validate_connection(
        &mut self,
        address: &SocketAddress,
        peer_role: PeerRole,
        info: &PeerInfo,
    ) -> crate::Result<()> {
        ensure!(
            self.networking_enabled,
            P2pError::ConnectionValidationFailed(ConnectionValidationError::NetworkingDisabled),
        );

        info.check_compatibility(&self.chain_config)?;

        let is_peer_connected = self.is_peer_connected(info.peer_id);
        // This is a rather strange situation that should never happen.
        debug_assert!(!is_peer_connected);
        ensure!(
            !is_peer_connected,
            P2pError::PeerError(PeerError::PeerAlreadyExists(info.peer_id)),
        );

        // Note: for inbound connections, maybe_reject_because_already_connected always returns
        // Ok and for outbound ones we've already called it in try_connect. But new connections
        // might have appeared since try_connect was called, so the call below is not redundant.
        self.maybe_reject_because_already_connected(address, peer_role)?;

        // Note: for outbound connections, ban and discouragement statuses have already been
        // checked in try_connect, so when we do the checks here, they'll only work for
        // inbound connections. And since inbound connections from discouraged addresses are
        // allowed, we only check the banned status here.
        ensure!(
            !self.peerdb.is_address_banned(&address.as_bannable()),
            P2pError::ConnectionValidationFailed(ConnectionValidationError::AddressBanned {
                address: address.to_string()
            }),
        );

        ensure!(
            !info.common_services.is_empty(),
            P2pError::ConnectionValidationFailed(ConnectionValidationError::NoCommonServices),
        );

        if let Some(min_version) = self.p2p_config.peer_manager_config.min_peer_software_version
            && info.user_agent == self.p2p_config.user_agent
            && info.software_version < min_version
        {
            return Err(P2pError::ConnectionValidationFailed(
                ConnectionValidationError::MinPeerSoftwareVersionNotSatisfied {
                    min_version,
                    actual_version: info.software_version,
                },
            ));
        }

        match peer_role {
            PeerRole::Inbound => {
                // If the maximum number of inbound connections is reached,
                // the new inbound connection cannot be accepted even if it's valid.
                // Outbound peer count is not checked because the node initiates new connections
                // only when needed or from RPC requests.
                // TODO: Always allow connections from the whitelisted IPs
                if self.inbound_peer_count()
                    >= *self.p2p_config.peer_manager_config.max_inbound_connections
                {
                    if self.peerdb.is_address_discouraged(&address.as_bannable()) {
                        // Peer-triggerable (connection rate), so debug; see also the logging
                        // TODO comment in the backend's connection accept loop.
                        log::debug!(
                            "Rejecting inbound connection from a discouraged address - too many peers"
                        );
                        return Err(P2pError::ConnectionValidationFailed(
                            ConnectionValidationError::TooManyInboundPeersAndThisOneIsDiscouraged,
                        ));
                    }

                    if !self.try_evict_random_inbound_connection() {
                        log::debug!(
                            "Rejecting inbound connection - too many peers and none of them can be evicted"
                        );
                        return Err(P2pError::ConnectionValidationFailed(
                            ConnectionValidationError::TooManyInboundPeersAndCannotEvictAnyone,
                        ));
                    }
                }
            }

            PeerRole::OutboundReserved | PeerRole::OutboundManual | PeerRole::Feeler => {}

            PeerRole::OutboundFullRelay => {
                let needed_services: Services = (*self.p2p_config.node_type).into();
                utils::ensure!(
                    info.common_services == needed_services,
                    P2pError::ConnectionValidationFailed(
                        ConnectionValidationError::InsufficientServices {
                            needed_services,
                            available_services: info.common_services,
                        }
                    )
                );
            }

            PeerRole::OutboundBlockRelay => {
                let needed_services: Services = [Service::Blocks].as_slice().into();
                utils::ensure!(
                    info.common_services == needed_services,
                    P2pError::ConnectionValidationFailed(
                        ConnectionValidationError::InsufficientServices {
                            needed_services,
                            available_services: info.common_services,
                        }
                    )
                );
            }
        }

        Ok(())
    }

    fn eviction_candidates(&self, peer_role: PeerRole) -> Vec<peers_eviction::EvictionCandidate> {
        let now = self.time_getter.get_time();
        self.peers
            .values()
            .filter(|peer| {
                peer.peer_role == peer_role
                    && !self.pending_disconnects.contains_key(&peer.info.peer_id)
            })
            .map(|peer| {
                let addr = peer.peer_address.as_bannable();
                peers_eviction::EvictionCandidate::new(
                    peer,
                    &self.peer_eviction_random_state,
                    now,
                    self.peerdb.is_address_banned_or_discouraged(&addr),
                )
            })
            .collect()
    }

    /// Try to disconnect a random inbound peer, making it difficult for attackers to control all inbound peers.
    /// It's called when a new inbound connection is received, but the connection limit has been reached.
    /// Returns true if a random peer has been disconnected.
    fn try_evict_random_inbound_connection(&mut self) -> bool {
        let peer_id_opt = peers_eviction::select_for_eviction_inbound(
            self.eviction_candidates(PeerRole::Inbound),
            &self.p2p_config.peer_manager_config,
            Self::lock_rng(&self.rng).deref_mut(),
        );

        if let Some(peer_id) = peer_id_opt {
            // Peer-triggerable at inbound connection rate (the eviction happens on each
            // rejected attempt at the inbound cap), so debug; see also the logging TODO
            // comment in the backend's connection accept loop.
            log::debug!("Inbound peer {peer_id} is selected for eviction");
            self.disconnect(
                peer_id,
                PeerDisconnectionDbAction::Keep,
                Some(DisconnectionReason::PeerEvicted),
                None,
            );
            true
        } else {
            false
        }
    }

    /// If there are too many outbound block relay peers, find and disconnect the "worst" one.
    fn evict_block_relay_peer(&mut self) {
        let peer_id_opt = peers_eviction::select_for_eviction_block_relay(
            self.eviction_candidates(PeerRole::OutboundBlockRelay),
            &self.p2p_config.peer_manager_config,
            self.time_getter.get_time(),
            Self::lock_rng(&self.rng).deref_mut(),
        );

        if let Some(peer_id) = peer_id_opt {
            log::info!("Block relay peer {peer_id} is selected for eviction");
            self.disconnect(
                peer_id,
                PeerDisconnectionDbAction::Keep,
                Some(DisconnectionReason::PeerEvicted),
                None,
            );
        }
    }

    /// If there are too many outbound full relay peers, find and disconnect the "worst" one.
    fn evict_full_relay_peer(&mut self) {
        let peer_id_opt = peers_eviction::select_for_eviction_full_relay(
            self.eviction_candidates(PeerRole::OutboundFullRelay),
            &self.p2p_config.peer_manager_config,
            self.time_getter.get_time(),
            Self::lock_rng(&self.rng).deref_mut(),
        );

        if let Some(peer_id) = peer_id_opt {
            log::info!("Full relay peer {peer_id} is selected for eviction");
            self.disconnect(
                peer_id,
                PeerDisconnectionDbAction::Keep,
                Some(DisconnectionReason::PeerEvicted),
                None,
            );
        }
    }

    /// Should we load addresses from this peer?
    fn should_load_addresses_from(peer_role: PeerRole) -> bool {
        // Load addresses only from outbound peers, like it's done in Bitcoin Core
        match peer_role {
            PeerRole::OutboundFullRelay | PeerRole::OutboundReserved | PeerRole::OutboundManual => {
                true
            }
            PeerRole::Inbound | PeerRole::OutboundBlockRelay | PeerRole::Feeler => false,
        }
    }

    /// Should we send addresses to this peer if it requests them?
    fn should_send_addresses_to(peer_role: PeerRole) -> bool {
        // Send addresses only to inbound peers, like it's done in Bitcoin Core
        match peer_role {
            PeerRole::Inbound => true,
            PeerRole::OutboundFullRelay
            | PeerRole::OutboundBlockRelay
            | PeerRole::OutboundReserved
            | PeerRole::OutboundManual
            | PeerRole::Feeler => false,
        }
    }

    /// Try accept new connection
    ///
    /// The event is received from the networking backend and it's either a result of an incoming
    /// connection from a remote peer or a response to an outbound connection that was initiated
    /// by the node as result of the peer manager maintenance.
    fn try_accept_connection(
        &mut self,
        peer_address: SocketAddress,
        bind_address: SocketAddress,
        peer_role: PeerRole,
        info: PeerInfo,
        node_address_as_seen_by_peer: Option<PeerAddress>,
    ) -> crate::Result<()> {
        let peer_id = info.peer_id;

        self.validate_connection(&peer_address, peer_role, &info)?;

        self.peer_connectivity_handle.accept(peer_id)?;

        // An inbound acceptance is peer-triggerable at connection rate, so it's reported at
        // debug for inbound peers (see also the logging TODO comment in the backend's
        // connection accept loop), while node-initiated connections stay operator-worthy.
        let log_level = if peer_role == PeerRole::Inbound {
            log::Level::Debug
        } else {
            log::Level::Info
        };
        log::log!(
            log_level,
            "New peer accepted, peer_id: {}, address: {:?}, role: {:?}, protocol_version: {:?}, user agent: {} v{}",
            peer_id,
            peer_address,
            peer_role,
            info.protocol_version,
            info.user_agent,
            info.software_version
        );

        if info.common_services.has_service(Service::PeerAddresses) {
            self.subscribed_to_peer_addresses.insert(info.peer_id);
        }

        if Self::should_load_addresses_from(peer_role) {
            log::debug!("Asking peer {peer_id} for addresses");
            Self::send_peer_message(
                &mut self.peer_connectivity_handle,
                peer_id,
                PeerManagerMessage::AddrListRequest(AddrListRequest {}),
            );
        }

        let address_rate_limiter = RateLimiter::new(
            self.time_getter.get_time(),
            MAX_ADDR_RATE_PER_SECOND,
            ADDR_RATE_INITIAL_SIZE,
            ADDR_RATE_BUCKET_SIZE,
        );

        let repeated_addr_list_requests_rate_limiter = RateLimiter::new(
            self.time_getter.get_time(),
            REPEATED_ADDR_LIST_REQUESTS_RATE_PER_SECOND,
            REPEATED_ADDR_LIST_REQUESTS_INITIAL_TOKENS,
            REPEATED_ADDR_LIST_REQUESTS_BUCKET_SIZE,
        );

        let ping_requests_rate_limiter = RateLimiter::new(
            self.time_getter.get_time(),
            PING_REQUESTS_RATE_PER_SECOND,
            PING_REQUESTS_INITIAL_TOKENS,
            PING_REQUESTS_BUCKET_SIZE,
        );

        // Inherit (part of) the recent offenses of the peer's address, so that a rapid
        // reconnect can't reset the ban score accumulated before the disconnection.
        // See `PeerDb::record_recent_offense`.
        let inherited_score = if self.is_whitelisted_node(peer_role, &peer_address) {
            0
        } else {
            self.peerdb.inherited_recent_offense_score(&peer_address.as_bannable())
        };
        if inherited_score > 0 {
            log::info!(
                "Peer at address {:?} inherits the offense score {} from its recent reconnects",
                peer_address,
                inherited_score,
            );
        }

        let announced_addresses = RollingBloomFilter::new(
            PEER_ADDRESSES_ROLLING_BLOOM_FILTER_SIZE,
            PEER_ADDRESSES_ROLLING_BLOOM_FPP,
            Self::lock_rng(&self.rng).deref_mut(),
        );

        let discovered_own_address = self.discover_own_address(
            peer_id,
            peer_role,
            info.common_services,
            node_address_as_seen_by_peer,
        );

        let peer = PeerContext {
            created_at: self.time_getter.get_time(),
            info,
            peer_address,
            bind_address,
            peer_role,
            score: inherited_score,
            sent_ping: None,
            ping_last: None,
            ping_min: None,
            addr_list_req_received: SetFlag::new(),
            addr_list_resp_received: SetFlag::new(),
            announced_addresses,
            address_rate_limiter,
            ping_requests_rate_limiter,
            repeated_addr_list_requests_rate_limiter,
            discovered_own_address,
            last_tip_block_time: None,
            last_tx_time: None,
            block_sync_status: PeerBlockSyncStatus::new(),
        };

        Self::send_own_address_to_peer(&mut self.peer_connectivity_handle, &peer);

        let old_value = self.peers.insert(peer_id, peer);
        assert!(old_value.is_none());

        if let Some(outbound_peer_role) = peer_role.as_outbound() {
            self.peerdb.outbound_peer_connected(
                peer_address,
                outbound_peer_role,
                Self::lock_rng(&self.rng).deref_mut(),
            );
        }

        if peer_role == PeerRole::OutboundBlockRelay {
            let anchor_addresses = self
                .peers
                .values()
                .filter_map(|peer| match peer.peer_role {
                    PeerRole::Inbound
                    | PeerRole::OutboundFullRelay
                    | PeerRole::OutboundReserved
                    | PeerRole::OutboundManual
                    | PeerRole::Feeler => None,
                    PeerRole::OutboundBlockRelay => Some(peer.peer_address),
                })
                // Note: there may be more than outbound_block_relay_count block relay connections
                // at a given moment, but the extra ones will soon be evicted. Since connections
                // with smaller peer ids are less likely to be evicted, we choose them here.
                .take(*self.p2p_config.peer_manager_config.outbound_block_relay_count)
                .collect();
            self.peerdb.set_anchors(anchor_addresses);
        }

        if let Some(o) = self.observer.as_mut() {
            o.on_connection_accepted(peer_address, peer_id, peer_role)
        }

        Ok(())
    }

    fn accept_connection(
        &mut self,
        peer_address: SocketAddress,
        bind_address: SocketAddress,
        conn_dir: ConnectionDirection,
        info: PeerInfo,
        node_address_as_seen_by_peer: Option<PeerAddress>,
    ) {
        let peer_id = info.peer_id;

        let (peer_role, response_sender) = match conn_dir {
            ConnectionDirection::Inbound => (PeerRole::Inbound, None),
            ConnectionDirection::Outbound => {
                let pending_connect = self.pending_outbound_connects.remove(&peer_address).expect(
                    "the address must be present in pending_outbound_connects (accept_connection)",
                );
                let role = (&pending_connect.outbound_connect_type).into();
                let response_sender = match pending_connect.outbound_connect_type {
                    OutboundConnectType::Automatic {
                        block_relay_only: _,
                    }
                    | OutboundConnectType::Reserved
                    | OutboundConnectType::Feeler => None,
                    OutboundConnectType::Manual { response_sender } => Some(response_sender),
                };

                (role, response_sender)
            }
        };

        let accept_res = self.try_accept_connection(
            peer_address,
            bind_address,
            peer_role,
            info,
            node_address_as_seen_by_peer,
        );

        if let Err(accept_err) = &accept_res {
            log::debug!("Connection rejected for peer {peer_id}: {accept_err}");

            self.adjust_peer_score_on_failed_connection_attempt(
                peer_address,
                peer_role,
                ConnectionFailureTypeForScoreAdjustment::AcceptingConnectionFailed,
                accept_err.ban_score(),
                &accept_err,
            );

            let disconnection_reason =
                DisconnectionReason::from_error(accept_err, &self.p2p_config);

            // Disconnect the peer. Note that we can't call `self.disconnect` here because
            // that function assumes that `PeerContext` has already been created, which is
            // unlikely in the case when `try_accept_connection` has failed.
            // Also note that we do the disconnection unconditionally, even if the peer has been
            // discouraged. This is again due to the fact that `PeerContext` has likely not been
            // created for the peer yet, in which case `discourage` couldn't have performed
            // the disconnection.
            let disconnect_result =
                self.peer_connectivity_handle.disconnect(peer_id, disconnection_reason);
            if let Err(err) = disconnect_result {
                log::warn!("Disconnecting peer {peer_address} failed: {err}");
            }

            if peer_role.is_outbound() {
                self.peerdb
                    .report_outbound_failure(peer_address, Self::lock_rng(&self.rng).deref_mut());
            }
        } else if peer_role == PeerRole::Feeler {
            self.disconnect(
                peer_id,
                PeerDisconnectionDbAction::Keep,
                Some(DisconnectionReason::FeelerConnection),
                None,
            );
        }

        if let Some(response_sender) = response_sender {
            response_sender.send(accept_res);
        }
    }

    /// Handle outbound connection error
    ///
    /// The outbound connection failed: either the dial to the remote did not complete, or
    /// the remote did not respond (at all or in time) or it didn't support the handshaking
    /// which forced the connection closed.
    ///
    /// If the connection was initiated by the user via RPC, inform them that the connection failed.
    /// Inform the [`crate::peer_manager::peerdb::PeerDb`] about the address failure so it knows to
    /// update its own records.
    fn handle_outbound_error(&mut self, address: SocketAddress, error: P2pError) {
        self.peerdb
            .report_outbound_failure(address, Self::lock_rng(&self.rng).deref_mut());

        let PendingConnect {
            outbound_connect_type,
        } = self.pending_outbound_connects.remove(&address).expect(
            "the address must be present in pending_outbound_connects (handle_outbound_error)",
        );

        // The role is only known here. A failure of the dial itself has no peer task to
        // report it, so this is the line that does; a connection closed before the handshake
        // completed is reported by the peer task with the actual error, so that one stays at
        // debug. Feeler connections probe addresses of unknown peers and are expected to
        // fail; the other roles are the ones that an operator waits for.
        let peer_role = PeerRole::from(&outbound_connect_type);
        let level = match (&error, peer_role) {
            (P2pError::DialError(DialError::HandshakeFailed), _) | (_, PeerRole::Feeler) => {
                log::Level::Debug
            }
            (_, _) => log::Level::Info,
        };
        log::log!(
            level,
            "Outbound connection to {address} failed (role: {peer_role:?}): {error}"
        );

        match outbound_connect_type {
            OutboundConnectType::Automatic {
                block_relay_only: _,
            }
            | OutboundConnectType::Reserved
            | OutboundConnectType::Feeler => {}
            OutboundConnectType::Manual { response_sender } => {
                response_sender.send(Err(error.clone()));
            }
        }

        if let Some(o) = self.observer.as_mut() {
            o.outbound_error(address, error)
        }
    }

    /// The connection to a remote peer is reported as closed.
    ///
    /// This can happen when the remote peer has dropped its connection
    /// or if a disconnect request has been sent by PeerManager to the backend.
    fn connection_closed(&mut self, peer_id: PeerId) {
        // The peer will not be in `peers` for rejected connections
        if let Some(peer) = self.peers.remove(&peer_id) {
            // The end of the connection is reported at info by the peer task, with the reason.
            log::debug!(
                "Peer disconnected, peer_id: {}, address: {:?}",
                peer.info.peer_id,
                peer.peer_address
            );

            if peer.peer_role.is_outbound() {
                self.peerdb.outbound_peer_disconnected(
                    peer.peer_address,
                    Self::lock_rng(&self.rng).deref_mut(),
                );
            }

            // Remember the peer's offenses for a while, so that a rapid reconnect from the
            // same address can't reset its ban score. See `PeerDb::record_recent_offense`.
            if peer.score > 0 && !self.is_whitelisted_node(peer.peer_role, &peer.peer_address) {
                let address = peer.peer_address.as_bannable();
                let accumulated = self.peerdb.record_recent_offense(address, peer.score);
                if accumulated >= *self.p2p_config.ban_config.discouragement_threshold
                    && !self.peerdb.is_address_discouraged(&address)
                {
                    log::info!(
                        "Discouraging peer at address {:?} after repeated offenses (accumulated score: {})",
                        peer.peer_address,
                        accumulated,
                    );
                    self.discourage(address);
                }
            }

            if let Some(PendingDisconnect {
                peerdb_action,
                response_sender,
            }) = self.pending_disconnects.remove(&peer_id)
            {
                match peerdb_action {
                    PeerDisconnectionDbAction::Keep => {}
                    PeerDisconnectionDbAction::RemoveIfOutbound => {
                        if peer.peer_role.is_outbound() {
                            self.peerdb.remove_address(&peer.peer_address);
                        }
                    }
                }

                if let Some(response_sender) = response_sender {
                    response_sender.send(Ok(()));
                }
            }

            self.subscribed_to_peer_addresses.remove(&peer_id);

            if let Some(o) = self.observer.as_mut() {
                o.connection_closed(peer_id)
            }
        }
    }

    fn send_peer_message(
        peer_connectivity_handle: &mut T::ConnectivityHandle,
        peer_id: PeerId,
        message: PeerManagerMessage,
    ) {
        // `send_message` should not fail, but even if it does, the error can be ignored
        // because sending messages over the network does not guarantee that they will be received
        let res = peer_connectivity_handle.send_peer_manager_message(peer_id, message);
        if let Err(err) = res {
            log::error!("send_message failed unexpectedly: {err:?}");
        }
    }

    /// Fill PeerDb with addresses from the DNS seed servers
    async fn query_dns_seed(&mut self) {
        // Note: can't pass the result of `Self::lock_rng(&self.rng).deref_mut()` to `obtain_addresses`,
        // like it's done in other places, because it's an async function and `MutexGuard` is not `Send`.
        let addresses =
            self.dns_seed.obtain_addresses(&mut BoxedRngMutexWrapper::new(&self.rng)).await;

        let mut new_addr_count = 0;
        for addr in &addresses {
            if self.peerdb.peer_discovered(*addr) {
                new_addr_count += 1;
            }
        }

        log::info!(
            "Dns seed queried, {} total addresses obtained, {} of which are new",
            addresses.len(),
            new_addr_count
        );
        log::debug!("Addresses from the dns server: {addresses:?}");

        self.last_dns_query_time = Some(self.time_getter.get_time());
    }

    fn peer_addresses_iter(&self) -> impl Iterator<Item = (SocketAddress, PeerRole)> + '_ {
        let pending = self.pending_outbound_connects.iter().map(|(addr, pending_conn)| {
            let role = (&pending_conn.outbound_connect_type).into();
            (*addr, role)
        });
        let connected =
            self.peers.values().map(|peer_ctx| (peer_ctx.peer_address, peer_ctx.peer_role));
        connected.chain(pending)
    }

    /// Maintains the peer manager state.
    ///
    /// `PeerManager::heartbeat()` is called every time a network/control event is received
    /// or the heartbeat timer of the event loop expires. In other words, the peer manager state
    /// is checked and updated at least once every 30 seconds. In high-traffic scenarios the
    /// update interval is clamped to a sensible lower bound. `PeerManager` will keep track of
    /// when it last updated its own state and if the time since last update is less than the
    /// configured lower bound, *heartbeat* won't be called.
    ///
    /// This function maintains the overall connectivity state of peers by culling
    /// low-reputation peers and establishing new connections with peers that have higher
    /// reputation. It also updates peer scores and forgets those peers that are no longer needed.
    ///
    /// The process starts by first checking if the number of active connections is less than
    /// the number of desired connections and there are available peers, the function tries to
    /// establish new connections. After that it updates the peer scores and discards any records
    /// that no longer need to be stored.
    fn heartbeat(&mut self) {
        // Expired banned and discouraged addresses are dropped here.
        self.peerdb.heartbeat();

        if self.networking_enabled {
            self.establish_new_connections();

            self.evict_block_relay_peer();
            self.evict_full_relay_peer();
        }

        self.last_heartbeat_time = Some(self.time_getter.get_time());

        if let Some(o) = self.observer.as_mut() {
            o.on_heartbeat();
        }
    }

    fn establish_new_connections(&mut self) {
        let mut cur_outbound_full_relay_conn_count = 0;
        let mut cur_outbound_block_relay_conn_count = 0;
        let mut cur_feeler_conn_count = 0;
        let mut cur_outbound_conn_addr_groups = BTreeSet::new();
        let mut cur_conn_ip_port_to_role_map = BTreeMap::new();

        for (addr, role) in self.peer_addresses_iter() {
            let addr_group = AddressGroup::from_peer_address(&addr.as_peer_address());

            match role {
                PeerRole::Inbound => {}
                PeerRole::OutboundReserved | PeerRole::OutboundManual => {
                    cur_outbound_conn_addr_groups.insert(addr_group);
                }
                PeerRole::OutboundFullRelay => {
                    cur_outbound_full_relay_conn_count += 1;
                    cur_outbound_conn_addr_groups.insert(addr_group);
                }
                PeerRole::OutboundBlockRelay => {
                    cur_outbound_block_relay_conn_count += 1;
                    cur_outbound_conn_addr_groups.insert(addr_group);
                }
                PeerRole::Feeler => {
                    cur_feeler_conn_count += 1;
                }
            }

            let socket_addr = addr.socket_addr();
            // SocketAddress is canonical by construction, so a mapped form
            // (::ffff:a.b.c.d) counts towards the same per-ip connection limit as the
            // plain ipv4 form.
            cur_conn_ip_port_to_role_map.insert((socket_addr.ip(), socket_addr.port()), role);
        }

        let needed_outbound_full_relay_conn_count = {
            let extra_conn_count = if self.tip_is_stale() {
                *self.p2p_config.peer_manager_config.outbound_full_relay_extra_count
            } else {
                0
            };

            (*self.p2p_config.peer_manager_config.outbound_full_relay_count + extra_conn_count)
                .saturating_sub(cur_outbound_full_relay_conn_count)
        };

        let new_full_relay_conn_addresses = self.peerdb.select_non_reserved_outbound_addresses(
            &cur_outbound_conn_addr_groups,
            &|addr| {
                self.allow_new_outbound_connection(
                    &cur_conn_ip_port_to_role_map,
                    addr,
                    PeerRole::OutboundFullRelay,
                )
            },
            needed_outbound_full_relay_conn_count,
            Self::lock_rng(&self.rng).deref_mut(),
        );

        log::debug!(
            "Need to establish {} full relay connection(s); selected addresses: {:?}",
            needed_outbound_full_relay_conn_count,
            new_full_relay_conn_addresses
        );

        // TODO: in bitcoin they also try to create an extra outbound full relay connection
        // to an address in a reachable network in which there are no outbound full relay or
        // manual connections (see CConnman::MaybePickPreferredNetwork for reference).
        // See https://github.com/mintlayer/mintlayer-core/issues/1433

        for address in &new_full_relay_conn_addresses {
            let addr_group = AddressGroup::from_peer_address(&address.as_peer_address());
            cur_outbound_conn_addr_groups.insert(addr_group);

            self.connect(
                *address,
                OutboundConnectType::Automatic {
                    block_relay_only: false,
                },
            );
        }

        let needed_outbound_block_relay_conn_count =
            (*self.p2p_config.peer_manager_config.outbound_block_relay_count
                + *self.p2p_config.peer_manager_config.outbound_block_relay_extra_count)
                .saturating_sub(cur_outbound_block_relay_conn_count);

        let new_block_relay_conn_addresses = self.peerdb.select_non_reserved_outbound_addresses(
            &cur_outbound_conn_addr_groups,
            &|addr| {
                self.allow_new_outbound_connection(
                    &cur_conn_ip_port_to_role_map,
                    addr,
                    PeerRole::OutboundBlockRelay,
                )
            },
            needed_outbound_block_relay_conn_count,
            Self::lock_rng(&self.rng).deref_mut(),
        );

        log::debug!(
            "Need to establish {} block relay connection(s); selected addresses: {:?}",
            needed_outbound_block_relay_conn_count,
            new_block_relay_conn_addresses
        );

        for address in &new_block_relay_conn_addresses {
            self.connect(
                *address,
                OutboundConnectType::Automatic {
                    block_relay_only: true,
                },
            );
        }

        let cur_pending_outbound_conn_addresses =
            self.pending_outbound_connects.keys().cloned().collect::<BTreeSet<_>>();
        let new_reserved_conn_addresses = self.peerdb.select_reserved_outbound_addresses(&|addr| {
            !cur_pending_outbound_conn_addresses.contains(addr)
                && self.allow_new_outbound_connection(
                    &cur_conn_ip_port_to_role_map,
                    addr,
                    PeerRole::OutboundReserved,
                )
        });

        log::debug!(
            "Need to establish connections to these reserved addresses: {:?}",
            new_reserved_conn_addresses
        );

        for address in &new_reserved_conn_addresses {
            self.connect(*address, OutboundConnectType::Reserved);
        }

        let now = self.time_getter.get_time();
        if *self.p2p_config.peer_manager_config.enable_feeler_connections
            && new_full_relay_conn_addresses.is_empty()
            && cur_feeler_conn_count == 0
            && now >= self.next_feeler_connection_time
        {
            let address_opt = self.peerdb.select_non_reserved_outbound_address_from_new_addr_table(
                Self::lock_rng(&self.rng).deref_mut(),
            );
            if let Some(address) = address_opt {
                log::debug!("Need to establish a feeler connection to address {address}");

                self.connect(address, OutboundConnectType::Feeler);
                self.next_feeler_connection_time = Self::choose_next_feeler_connection_time(
                    &self.p2p_config,
                    now,
                    Self::lock_rng(&self.rng).deref_mut(),
                );
            }
        }
    }

    fn handle_incoming_message(&mut self, peer_id: PeerId, message: PeerManagerMessageExt) {
        let is_disconnection_message = match &message {
            PeerManagerMessageExt::PeerManagerMessage(msg) => match msg {
                PeerManagerMessage::WillDisconnect(_) => true,

                PeerManagerMessage::AddrListRequest(_)
                | PeerManagerMessage::AnnounceAddrRequest(_)
                | PeerManagerMessage::PingRequest(_)
                | PeerManagerMessage::AddrListResponse(_)
                | PeerManagerMessage::PingResponse(_) => false,
            },
            PeerManagerMessageExt::FirstSyncMessageReceived => false,
        };

        // Note: `PeerContext` must always exist when an incoming message arrives, and the individual
        // "handle_" methods called below `expect` on this fact. Here we do an explicit check
        // just in case, so that if things go horribly wrong, only the debug build will panic.
        if let Some(peer) = self.peers.get(&peer_id) {
            if !is_disconnection_message && peer.peer_role.is_outbound() {
                self.peerdb.outbound_peer_had_activity(
                    peer.peer_address,
                    Self::lock_rng(&self.rng).deref_mut(),
                );
            }
        } else {
            debug_panic_or_log!(
                "Peer context for {peer_id} not found when handling incoming message {message:?}"
            );
            return;
        }

        let message_tag: PeerManagerMessageExtTag = (&message).into();

        match message {
            PeerManagerMessageExt::PeerManagerMessage(msg) => match msg {
                PeerManagerMessage::AddrListRequest(_) => {
                    self.handle_addr_list_request(peer_id);
                }
                PeerManagerMessage::AnnounceAddrRequest(msg) => {
                    self.handle_announce_addr_request(peer_id, msg.address);
                }
                PeerManagerMessage::PingRequest(msg) => {
                    self.handle_ping_request(peer_id, msg.nonce);
                }
                PeerManagerMessage::AddrListResponse(msg) => {
                    self.handle_addr_list_response(peer_id, msg.addresses);
                }
                PeerManagerMessage::PingResponse(msg) => {
                    self.handle_ping_response(peer_id, msg.nonce);
                }
                PeerManagerMessage::WillDisconnect(msg) => {
                    self.handle_will_disconnect_messgae(peer_id, msg);
                }
            },
            PeerManagerMessageExt::FirstSyncMessageReceived => {}
        };

        if let Some(o) = self.observer.as_mut() {
            o.message_received(peer_id, message_tag)
        }
    }

    fn handle_announce_addr_request(&mut self, peer_id: PeerId, address: PeerAddress) {
        if let Some(address) =
            address.as_discoverable_socket_address(*self.p2p_config.allow_discover_private_ips)
        {
            let peer = self
                .peers
                .get_mut(&peer_id)
                .expect("peer sending AnnounceAddrRequest must be known");
            if !peer.address_rate_limiter.accept(self.time_getter.get_time()) {
                log::debug!("Address announcement is rate limited from peer {peer_id}");
                return;
            }

            peer.announced_addresses.insert(&address, Self::lock_rng(&self.rng).deref_mut());

            self.peerdb.peer_discovered(address);

            if !self.peerdb.is_address_banned_or_discouraged(&address.as_bannable()) {
                let peer_ids = self.subscribed_to_peer_addresses.iter().cloned().sample(
                    Self::lock_rng(&self.rng).deref_mut(),
                    PEER_ADDRESS_RESEND_COUNT,
                );
                for new_peer_id in peer_ids {
                    self.announce_address(new_peer_id, address);
                }
            }
        }
    }

    fn handle_addr_list_request(&mut self, peer_id: PeerId) {
        let peer = self.peers.get_mut(&peer_id).expect("peer must be known");
        // Only one request allowed to reduce load in case of DoS attacks
        if !Self::should_send_addresses_to(peer.peer_role)
            || peer.addr_list_req_received.test_and_set()
        {
            // The volume of such requests is bounded by a token bucket: requests that
            // exceed the tolerated rate accrue ban score, so a peer that keeps spamming
            // this message is eventually discouraged.
            log::debug!("Ignore unexpected address list request from peer {peer_id}");
            let over_rate = !peer
                .repeated_addr_list_requests_rate_limiter
                .accept(self.time_getter.get_time());
            if over_rate {
                self.adjust_peer_score(
                    peer_id,
                    REPEATED_ADDR_LIST_REQUESTS_BAN_SCORE,
                    "Too many unexpected address list requests",
                );
            }
            return;
        }

        let max_addr_count = *self.p2p_config.protocol_config.max_addr_list_response_address_count;

        let now = self.time_getter.get_time();
        let addresses = self
            .addr_list_response_cache
            .get_or_create(
                peer,
                now,
                || {
                    self.peerdb
                        .known_addresses()
                        .filter_map(|address| {
                            let peer_addr = address.as_peer_address();
                            let bannable_addr = address.as_bannable();
                            if Self::is_peer_address_discoverable(&peer_addr, &self.p2p_config)
                                && !self.peerdb.is_address_banned_or_discouraged(&bannable_addr)
                            {
                                Some(peer_addr)
                            } else {
                                None
                            }
                        })
                        .sample(&mut BoxedRngMutexWrapper::new(&self.rng), max_addr_count)
                },
                &mut BoxedRngMutexWrapper::new(&self.rng),
            )
            // Note: some of the addresses may have become banned or discouraged after they've been
            // cached. It's not clear whether it's better to filter them out here, which will
            // reveal to peers what addresses we've banned or discouraged, or keep them as is.
            // But it's probably not that important.
            .clone();

        assert!(addresses.len() <= max_addr_count);

        Self::send_peer_message(
            &mut self.peer_connectivity_handle,
            peer_id,
            PeerManagerMessage::AddrListResponse(AddrListResponse { addresses }),
        );
    }

    fn try_handle_addr_list_response(
        &mut self,
        peer_id: PeerId,
        addresses: Vec<PeerAddress>,
    ) -> crate::Result<()> {
        log::debug!(
            "[peer id = {peer_id}] Handling addr list response, address count = {}",
            addresses.len()
        );

        let peer = self
            .peers
            .get_mut(&peer_id)
            .ok_or(P2pError::PeerError(PeerError::PeerDoesntExist))?;
        ensure!(
            addresses.len()
                <= *self.p2p_config.protocol_config.max_addr_list_response_address_count,
            P2pError::ProtocolError(ProtocolError::AddressListLimitExceeded)
        );
        ensure!(
            Self::should_load_addresses_from(peer.peer_role)
                && !peer.addr_list_resp_received.test_and_set(),
            P2pError::ProtocolError(ProtocolError::UnexpectedMessage(
                "AddrListResponse".to_owned()
            ))
        );

        for address in &addresses {
            if let Some(address) =
                address.as_discoverable_socket_address(*self.p2p_config.allow_discover_private_ips)
            {
                self.peerdb.peer_discovered(address);
            }
        }

        Ok(())
    }

    fn handle_addr_list_response(&mut self, peer_id: PeerId, addresses: Vec<PeerAddress>) {
        let res = self.try_handle_addr_list_response(peer_id, addresses);
        if let Err(err) = res {
            self.adjust_peer_score(peer_id, err.ban_score(), &err);
        }
    }

    fn handle_ping_request(&mut self, peer_id: PeerId, nonce: u64) {
        let now = self.time_getter.get_time();
        let peer = self.peers.get_mut(&peer_id).expect("peer must be known");
        if !peer.ping_requests_rate_limiter.accept(now) {
            log::debug!("Ping request rate limit exceeded for peer {peer_id}");
            self.adjust_peer_score(peer_id, PING_REQUESTS_BAN_SCORE, "Too many ping requests");
            return;
        }

        Self::send_peer_message(
            &mut self.peer_connectivity_handle,
            peer_id,
            PeerManagerMessage::PingResponse(PingResponse { nonce }),
        );
    }

    fn handle_ping_response(&mut self, peer_id: PeerId, nonce: u64) {
        if let Some(peer) = self.peers.get_mut(&peer_id) {
            if let Some(sent_ping) = peer.sent_ping.as_mut() {
                if sent_ping.nonce == nonce {
                    // Correct reply received, clear pending request and update ping times

                    let ping_time_last =
                        (self.time_getter.get_time() - sent_ping.timestamp).unwrap_or_default();

                    let ping_time_min = peer.ping_min.map_or(ping_time_last, |ping_time_min| {
                        std::cmp::min(ping_time_min, ping_time_last)
                    });

                    peer.sent_ping = None;
                    peer.ping_last = Some(ping_time_last);
                    peer.ping_min = Some(ping_time_min);
                } else {
                    log::debug!(
                        "Wrong nonce in ping response from peer {}, received: {}, expected: {}",
                        peer_id,
                        nonce,
                        sent_ping.nonce,
                    );
                }
            } else {
                log::debug!("Unexpected ping response received from peer {}", peer_id);
            }
        }
    }

    fn handle_will_disconnect_messgae(&mut self, peer_id: PeerId, msg: WillDisconnectMessage) {
        // The reason is attacker-controlled and only bounded by the message size limit, so
        // a reason longer than the protocol bound is a protocol abuse that accrues a ban
        // score. This must happen while the peer is still connected, so that the score is
        // remembered for the peer's address when the disconnection is completed by
        // `connection_closed`.
        if msg.oversized_reason() {
            self.adjust_peer_score(
                peer_id,
                WILL_DISCONNECT_OVERSIZED_REASON_BAN_SCORE,
                "Oversized WillDisconnect reason",
            );
        }

        // The reason is peer-supplied and now both punished and truncated, so the
        // per-connection log entry is kept out of the default verbosity (a peer can
        // produce one line per connection otherwise; see the logging TODO comment in the
        // backend's connection accept loop).
        log::debug!(
            "Peer {peer_id} is going to disconnect us with the reason: {}",
            msg.reason_for_log()
        );

        // Initiate the disconnection as well, to prevent malfunctioning/malicious peers from
        // flooding us with "WillDisconnect", while not actually disconnecting.
        // Skip it if the score adjustment above has already initiated a disconnection
        // (i.e. by discouraging the peer).
        if !self.pending_disconnects.contains_key(&peer_id) {
            self.disconnect(peer_id, PeerDisconnectionDbAction::Keep, None, None);
        }
    }

    /// Handle control event.
    ///
    /// Handle events from an outside controller (rpc, for example) that sets/gets values for PeerManager.
    fn handle_control_event(&mut self, event: PeerManagerEvent) {
        match event {
            PeerManagerEvent::Connect(address, response_sender) => {
                let address = ip_or_socket_address_to_peer_address(&address, &self.chain_config);
                self.connect(address, OutboundConnectType::Manual { response_sender });
            }
            PeerManagerEvent::Disconnect(peer_id, peerdb_action, reason, response_sender) => {
                self.disconnect(peer_id, peerdb_action, reason, Some(response_sender));
            }
            PeerManagerEvent::AdjustPeerScore {
                peer_id,
                adjust_by,
                reason,
                response_sender,
            } => {
                self.adjust_peer_score(peer_id, adjust_by, &reason);
                response_sender.send(Ok(()));
            }
            PeerManagerEvent::NewTipReceived { peer_id, block_id } => {
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    log::debug!("New tip {block_id} received from peer {peer_id}");
                    peer.last_tip_block_time = Some(self.time_getter.get_time());
                }
            }
            PeerManagerEvent::NewChainstateTip(block_id) => {
                log::debug!("New tip {block_id} added to chainstate");
                self.last_chainstate_tip_block_time = Some(self.time_getter.get_time());
            }
            PeerManagerEvent::NewValidTransactionReceived { peer_id, txid } => {
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    log::debug!("New transaction {txid} received from peer {peer_id}");
                    peer.last_tx_time = Some(self.time_getter.get_time());
                }
            }
            PeerManagerEvent::PeerBlockSyncStatusUpdate {
                peer_id,
                new_status: status,
            } => {
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    log::debug!(
                        "Block sync status update received from peer {peer_id}, new status is {status:?}"
                    );
                    peer.block_sync_status = status;
                }
            }
            PeerManagerEvent::GetPeerCount(response_sender) => {
                response_sender.send(self.active_peer_count());
            }
            PeerManagerEvent::GetBindAddresses(response_sender) => {
                let addr = self.peer_connectivity_handle.local_addresses().to_vec();
                response_sender.send(addr);
            }
            PeerManagerEvent::GetConnectedPeers(response_sender) => {
                let peers = self.get_connected_peers();
                response_sender.send(peers);
            }
            PeerManagerEvent::GetReserved(response_sender) => {
                response_sender.send(self.peerdb.get_reserved_nodes().collect())
            }
            PeerManagerEvent::AddReserved(address, response_sender) => {
                let address = ip_or_socket_address_to_peer_address(&address, &self.chain_config);
                self.peerdb.add_reserved_node(address, Self::lock_rng(&self.rng).deref_mut());
                if self.networking_enabled {
                    // Initiate new outbound connection without waiting for `heartbeat`
                    self.connect(address, OutboundConnectType::Reserved);
                }
                response_sender.send(Ok(()));
            }
            PeerManagerEvent::RemoveReserved(address, response_sender) => {
                let address = ip_or_socket_address_to_peer_address(&address, &self.chain_config);
                self.peerdb.remove_reserved_node(address, Self::lock_rng(&self.rng).deref_mut());
                response_sender.send(Ok(()));
            }
            PeerManagerEvent::ListBanned(response_sender) => {
                response_sender.send(self.peerdb.list_banned().collect())
            }
            PeerManagerEvent::Ban(address, duration, response_sender) => {
                self.ban(address, duration);
                response_sender.send(Ok(()));
            }
            PeerManagerEvent::Unban(address, response_sender) => {
                self.peerdb.unban(&address);
                response_sender.send(Ok(()));
            }
            PeerManagerEvent::ListDiscouraged(response_sender) => {
                response_sender.send(self.peerdb.list_discouraged().collect())
            }
            PeerManagerEvent::Undiscourage(address, response_sender) => {
                self.peerdb.undiscourage(&address);
                response_sender.send(Ok(()));
            }
            PeerManagerEvent::EnableNetworking {
                enable,
                response_sender,
            } => {
                response_sender.send(self.enable_networking(enable));
            }
            PeerManagerEvent::GenericQuery(query_func) => {
                query_func(self);
            }

            #[cfg(test)]
            PeerManagerEvent::GenericMut(mut_func) => {
                mut_func(self);
            }
        }
    }

    /// Handle connectivity event
    fn handle_connectivity_event(&mut self, event: ConnectivityEvent) {
        match event {
            ConnectivityEvent::Message { peer_id, message } => {
                self.handle_incoming_message(peer_id, message);
            }
            ConnectivityEvent::InboundAccepted {
                peer_address,
                bind_address,
                peer_info,
                node_address_as_seen_by_peer,
            } => {
                self.accept_connection(
                    peer_address,
                    bind_address,
                    ConnectionDirection::Inbound,
                    peer_info,
                    node_address_as_seen_by_peer,
                );
            }
            ConnectivityEvent::OutboundAccepted {
                peer_address,
                bind_address,
                peer_info,
                node_address_as_seen_by_peer,
            } => {
                self.accept_connection(
                    peer_address,
                    bind_address,
                    ConnectionDirection::Outbound,
                    peer_info,
                    node_address_as_seen_by_peer,
                );
            }
            ConnectivityEvent::ConnectionClosed { peer_id } => {
                self.connection_closed(peer_id);
            }
            ConnectivityEvent::ConnectionError {
                peer_address,
                error,
            } => {
                self.handle_outbound_error(peer_address, error);
            }
            ConnectivityEvent::Misbehaved { peer_id, error } => {
                self.adjust_peer_score(peer_id, error.ban_score(), &error);
            }
            ConnectivityEvent::MisbehavedOnHandshake {
                peer_address,
                error,
            } => {
                self.adjust_peer_score_on_failed_handshake(peer_address, error.ban_score(), &error);
            }
        }
    }

    /// Get the number of active peers
    fn active_peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Returns short info about all connected peers
    fn get_connected_peers(&self) -> Vec<ConnectedPeer> {
        let now = self.time_getter.get_time();
        self.peers
            .values()
            .map(|context| ConnectedPeer {
                peer_id: context.info.peer_id,
                address: context.peer_address,
                peer_role: context.peer_role,
                ban_score: context.score,
                user_agent: context.info.user_agent.to_string(),
                software_version: context.info.software_version.to_string(),
                ping_wait: context.sent_ping.as_ref().map(|sent_ping| {
                    duration_to_int(&(now - sent_ping.timestamp).unwrap_or_default())
                        .unwrap_or(u64::MAX)
                }),
                ping_last: context.ping_last.map(|time| duration_to_int(&time).unwrap_or(u64::MAX)),
                ping_min: context.ping_min.map(|time| duration_to_int(&time).unwrap_or(u64::MAX)),
                last_tip_block_time: context
                    .last_tip_block_time
                    .map(|time| time.as_secs_since_epoch()),
            })
            .collect()
    }

    /// Checks if the peer is in active state
    fn is_peer_connected(&self, peer_id: PeerId) -> bool {
        self.peers.contains_key(&peer_id)
    }

    // Return an error if a connection to the specified address already exists and it prevents us
    // from establishing another connection to the same address with the connection type determined
    // by `new_peer_role`.
    fn maybe_reject_because_already_connected(
        &self,
        new_peer_addr: &SocketAddress,
        new_peer_role: PeerRole,
    ) -> crate::Result<()> {
        match new_peer_role {
            // Don't reject inbound connections. The address will have a random port number anyway,
            // so we won't be able to tell whether the connections come from the same node or not.
            PeerRole::Inbound
            // Don't reject feeler connections either.
            | PeerRole::Feeler => {
                return Ok(());
            }
            PeerRole::OutboundFullRelay
            | PeerRole::OutboundBlockRelay
            | PeerRole::OutboundReserved
            | PeerRole::OutboundManual => {}
        }

        let conflicting_connection =
            self.peer_addresses_iter().find(|(existing_peer_addr, existing_peer_role)| {
                // If the ip addresses are different, allow the connection.
                if existing_peer_addr.ip_addr() != new_peer_addr.ip_addr() {
                    return false;
                }

                !self.may_allow_outbound_connection_to_existing_ip(
                    existing_peer_addr.socket_addr().port(),
                    *existing_peer_role,
                    new_peer_addr.socket_addr().port(),
                    new_peer_role,
                )
            });

        if let Some((existing_peer_addr, existing_peer_role)) = conflicting_connection {
            Err(P2pError::PeerError(PeerError::AlreadyConnected {
                existing_peer_addr,
                existing_peer_role,
                new_peer_addr: *new_peer_addr,
                new_peer_role,
            }))
        } else {
            Ok(())
        }
    }

    /// Return true if the specified `new_peer_addr` can be used for a new outbound connection.
    ///
    /// This is basically a replacement for `maybe_reject_because_already_connected` that
    /// is used when selecting addresses for new automatic outbound connections; it will be
    /// called for every address in peerdb, so we want to avoid the linear complexity of
    /// `maybe_reject_because_already_connected`.
    /// Note that calling this function mainly serves as an optimization - we don't want to select
    /// addresses that will be rejected anyway when we'll try to connect to them.
    fn allow_new_outbound_connection(
        &self,
        // Note: we use the (ip_addr, port) pair as a key instead of SocketAddress to ensure
        // that the keys are always sorted first by the ip and then by port.
        existing_connections: &BTreeMap<(IpAddr, /*port:*/ u16), PeerRole>,
        new_peer_addr: &SocketAddress,
        new_peer_role: PeerRole,
    ) -> bool {
        assert!(new_peer_role.is_outbound());

        let new_peer_addr_socket = new_peer_addr.socket_addr();
        let new_peer_ip = new_peer_addr_socket.ip();
        let new_peer_port = new_peer_addr_socket.port();
        existing_connections.range((new_peer_ip, 0)..=(new_peer_ip, u16::MAX)).all(
            |((_, existing_peer_port), existing_peer_role)| {
                self.may_allow_outbound_connection_to_existing_ip(
                    *existing_peer_port,
                    *existing_peer_role,
                    new_peer_port,
                    new_peer_role,
                )
            },
        )
    }

    /// This function is supposed to be called for every existing peer whose ip address
    /// equals the ip address of some "new peer"; it returns true if a connection to the new peer
    /// *may* be allowed. If it returns true for all such existing peers, then the connection
    /// will be allowed.
    fn may_allow_outbound_connection_to_existing_ip(
        &self,
        existing_peer_port: u16,
        existing_peer_role: PeerRole,
        new_peer_port: u16,
        new_peer_role: PeerRole,
    ) -> bool {
        assert!(new_peer_role.is_outbound());

        if existing_peer_port == new_peer_port {
            // Can't have multiple connections to the same socket address.
            return false;
        }

        // Allow the connection if explicitly told to do so.
        if *self.p2p_config.peer_manager_config.allow_same_ip_connections {
            return true;
        }

        if existing_peer_role.is_outbound() {
            // Outbound connections to different socket addresses are ok.
            return true;
        }

        // The existing connection is inbound, the new one is outbound and the ip addresses
        // are the same. We assume that the connections are to different nodes (and therefore
        // allow the new connection) if the new connection is a manual one (because the user
        // should know better; also, functional tests use manual connections for test nodes
        // and those nodes do share the same ip address).
        new_peer_role.is_outbound_manual()
    }

    /// The number of active inbound peers (all inbound connected peers that are not in `pending_disconnects`)
    fn inbound_peer_count(&self) -> usize {
        self.peers
            .iter()
            .filter(|(peer_id, peer)| {
                !peer.peer_role.is_outbound() && !self.pending_disconnects.contains_key(peer_id)
            })
            .count()
    }

    /// Sends ping requests and disconnects peers that do not respond in time
    fn ping_check(&mut self) {
        let now = self.time_getter.get_time();
        let mut dead_peers = Vec::new();
        for (peer_id, peer) in self.peers.iter_mut() {
            // If a ping has already been sent, wait for a reply first, do not send another ping request!
            match &peer.sent_ping {
                Some(sent_ping) => {
                    let timeout_time = (sent_ping.timestamp + *self.p2p_config.ping_timeout)
                        .expect("Both times are local, so this can't happen");
                    if now >= timeout_time {
                        log::info!("Ping check: dead peer detected: {peer_id}");
                        dead_peers.push(*peer_id);
                    } else {
                        log::debug!("Ping check: slow peer detected: {peer_id}");
                    }
                }
                None => {
                    let nonce = Self::lock_rng(&self.rng).random();
                    Self::send_peer_message(
                        &mut self.peer_connectivity_handle,
                        *peer_id,
                        PeerManagerMessage::PingRequest(PingRequest { nonce }),
                    );
                    peer.sent_ping = Some(SentPing {
                        nonce,
                        timestamp: now,
                    });
                }
            }
        }

        for peer_id in dead_peers {
            self.disconnect(
                peer_id,
                PeerDisconnectionDbAction::Keep,
                Some(DisconnectionReason::PingIgnored),
                None,
            );
        }

        self.last_ping_check_time = Some(now);
    }

    fn tip_is_stale(&self) -> bool {
        let now = self.time_getter.get_time();
        let last_tip_time = self.last_chainstate_tip_block_time.unwrap_or(self.init_time);
        let time_since_last_tip = (now - last_tip_time).unwrap_or(Duration::ZERO);

        time_since_last_tip > *self.p2p_config.peer_manager_config.stale_tip_time_diff
    }

    fn heartbeat_needed(&self, is_early_heartbeat: bool) -> bool {
        let now = self.time_getter.get_time();
        let last_heartbeat_time = self.last_heartbeat_time.unwrap_or(self.init_time);

        let next_heartbeat_min_time =
            (last_heartbeat_time + HEARTBEAT_INTERVAL_MIN).expect("Cannot happen");
        let next_heartbeat_max_time =
            (last_heartbeat_time + HEARTBEAT_INTERVAL_MAX).expect("Cannot happen");

        (now >= next_heartbeat_min_time && is_early_heartbeat) || now >= next_heartbeat_max_time
    }

    /// Determine whether we need to query the dns seed.
    ///
    /// Note that we avoid querying dns seeds unless really necessary in order to reduce their
    /// influence on the network topology (which can be bad if one of the seeds is compromised).
    fn dns_seed_query_needed(&self) -> bool {
        if self.last_dns_query_time.is_none() {
            // If the peer db is empty, it makes sense to perform the first query immediately,
            // instead of waiting for DNS_SEED_QUERY_INTERVAL to pass.
            if self.peerdb.known_addresses_count() == 0 {
                return true;
            }

            // Check whether the dns query should be forced.
            if *self.p2p_config.peer_manager_config.force_dns_query_if_no_global_addresses_known {
                let have_global_addrs =
                    self.peerdb.known_addresses().any(|addr| addr.ip_addr().is_global_unicast_ip());

                if !have_global_addrs {
                    return true;
                }
            }
        }

        let last_time = self.last_dns_query_time.unwrap_or(self.init_time);

        let now = self.time_getter.get_time();
        let next_time = (last_time + DNS_SEED_QUERY_INTERVAL).expect("Cannot happen");

        // Query the dns seed if some time has passed, but we still don't have peers
        // or if the tip is stale.
        now >= next_time
            && self.pending_outbound_connects.is_empty()
            && (self.peers.is_empty() || self.tip_is_stale())
    }

    fn ping_check_needed(&self) -> bool {
        let ping_check_enabled = !self.p2p_config.ping_check_period.is_zero();

        if ping_check_enabled {
            let now = self.time_getter.get_time();
            let last_time = self.last_ping_check_time.unwrap_or(self.init_time);
            let next_time =
                (last_time + *self.p2p_config.ping_check_period).expect("Cannot happen");

            now >= next_time
        } else {
            false
        }
    }

    /// Return true if we need to load predefined addresses into peerdb.
    fn need_load_predefined_addresses(&self) -> bool {
        if self.chain_config.predefined_peer_addresses().is_empty() {
            return false;
        }

        // Predefined addressed are only loaded after we've queried the dns seed.
        if self.last_dns_query_time.is_none() {
            return false;
        }

        // Before iterating the entire peerdb looking for a reachable address, first check if
        // we have peers (if we have a peer, we have a reachable address).
        if !(self.pending_outbound_connects.is_empty() && self.peers.is_empty()) {
            return false;
        }

        // Now check if we have a potentially reachable address. If not, the predefined addresses
        // should be loaded.
        // Note: the check for reachability is a protection against a misconfigured dns seed,
        // which may return bogus addresses.
        self.peerdb.reachable_addresses().next().is_none()
    }

    fn load_predefined_addresses(&mut self) {
        log::info!("Loading predefined peer addresses");

        for addr in self.chain_config.predefined_peer_addresses() {
            self.peerdb.peer_discovered(SocketAddress::new(*addr));
        }
    }

    fn enable_networking(&mut self, enable: bool) -> crate::Result<()> {
        if self.networking_enabled == enable {
            return Ok(());
        }

        self.networking_enabled = enable;

        if self.networking_enabled {
            log::info!("Networking is enabled");
        } else {
            log::warn!("Networking is disabled");
        }

        self.peer_connectivity_handle.enable_networking(enable)?;

        if self.networking_enabled {
            // Perform a heartbeat immediately
            self.heartbeat();
        }

        Ok(())
    }

    /// Runs the `PeerManager` event loop.
    ///
    /// The event loop has these main responsibilities:
    /// - listening to and handling control events from [`crate::sync::SyncManager`]/RPC
    /// - listening to network events
    /// - updating internal state
    /// - sending and checking ping requests
    ///
    /// After handling an event from one of the aforementioned sources, the event loop
    /// handles the error (if any) and runs the [`PeerManager::heartbeat()`] function
    /// to perform the peer manager maintenance. If the `PeerManager` doesn't receive any events,
    /// [`HEARTBEAT_INTERVAL_MIN`] and [`HEARTBEAT_INTERVAL_MAX`] defines how
    /// often the heartbeat function is called.
    /// This is done to prevent the `PeerManager` from stalling in case the network doesn't
    /// have any events.
    ///
    /// `loop_started_sender` is a helper channel for unit testing (it notifies when it's safe to change the time with `time_getter`).
    async fn run_internal(
        &mut self,
        loop_started_sender: Option<oneshot_nofail::Sender<()>>,
    ) -> crate::Result<Never> {
        if self.networking_enabled {
            let anchor_peers = self.peerdb.anchors().clone();
            if anchor_peers.is_empty() {
                // Run heartbeat immediately to start outbound connections, but only if there are no stored anchor peers.
                self.heartbeat();
            } else {
                // Skip heartbeat to give the stored anchor peers more time to connect to prevent churn!
                // The stored anchor peers should be the first connected block relay peers.
                for anchor_address in anchor_peers {
                    log::debug!("Try to connect to anchor peer {anchor_address}");
                    // The first peers should become anchor peers
                    self.connect(
                        anchor_address,
                        OutboundConnectType::Automatic {
                            block_relay_only: true,
                        },
                    );
                }
            }
        } else {
            log::warn!("Starting with networking disabled");
        }

        // TODO: switch to using MonotonicTimeGetter for calculating delays.
        let mut last_time = self.time_getter.get_time();
        let mut next_time_resend_own_address = self.time_getter.get_time();

        // If true, the next heartbeat will be an "early one" (i.e. it will be triggered once
        // the "min" heartbeat interval has elapsed rather than the "max").
        let mut early_heartbeat_needed = false;

        let mut periodic_interval =
            tokio::time::interval(*self.p2p_config.peer_manager_config.main_loop_tick_interval);

        if let Some(chan) = loop_started_sender {
            chan.send(());
        }

        loop {
            tokio::select! {
                event_res = self.peer_mgr_event_receiver.recv() => {
                    self.handle_control_event(event_res.ok_or(P2pError::ChannelClosed)?);
                    early_heartbeat_needed = true;
                }

                event_res = self.peer_connectivity_handle.poll_next() => {
                    self.handle_connectivity_event(event_res?);
                    early_heartbeat_needed = true;
                },

                _ = periodic_interval.tick() => {}
            }

            // Changing the clock time can cause various problems, log such events to make it easier to find the source of the problems
            let now = self.time_getter.get_time();
            if now < last_time {
                log::warn!(
                    "Backward time adjustment detected ({} seconds)",
                    (last_time - now).unwrap_or_default().as_secs_f64()
                );
            } else if now
                > (last_time + Duration::from_secs(60)).expect("All from local clock; cannot fail")
            {
                log::warn!(
                    "Forward time jump detected ({} seconds)",
                    (now - last_time).unwrap_or_default().as_secs_f64()
                );
            }
            last_time = now;

            if self.networking_enabled && self.tip_is_stale() {
                early_heartbeat_needed = true;
            }

            // Periodic heartbeat call where new outbound connections are made
            if self.heartbeat_needed(early_heartbeat_needed) {
                self.heartbeat();
                early_heartbeat_needed = false;
            }

            if self.networking_enabled {
                // Query dns seed
                if self.dns_seed_query_needed() {
                    self.query_dns_seed().await;
                    early_heartbeat_needed = true;
                }

                if self.need_load_predefined_addresses() {
                    self.load_predefined_addresses();
                    early_heartbeat_needed = true;
                }

                // Send ping requests and disconnect dead peers
                if self.ping_check_needed() {
                    self.ping_check();
                }

                // Cap per-tick address resend catch-up after large forward clock steps.
                let mut resends = 0;
                while next_time_resend_own_address <= now {
                    self.resend_own_address_randomly();
                    resends += 1;

                    // Pick a random outbound peer to resend the listening address to.
                    // The delay has this value because normally there are at most
                    // `outbound_full_relay_count` peers that can have `discovered_own_address`.
                    // Note that in tests `outbound_full_relay_count` may be zero, so we have to
                    // adjust it for this case.
                    let delay_divisor = std::cmp::max(
                        *self.p2p_config.peer_manager_config.outbound_full_relay_count,
                        1,
                    );
                    let delay = (RESEND_OWN_ADDRESS_TO_PEER_PERIOD / delay_divisor as u32).mul_f64(
                        utils::exp_rand::exponential_rand(Self::lock_rng(&self.rng).deref_mut()),
                    );
                    if resends >= MAX_RESEND_OWN_ADDRESS_PER_TICK {
                        next_time_resend_own_address = now.saturating_duration_add(delay);
                        break;
                    }
                    next_time_resend_own_address =
                        next_time_resend_own_address.saturating_duration_add(delay);
                }
            }
        }
    }

    pub async fn run(mut self) -> crate::Result<Never> {
        self.run_internal(None).await
    }

    // A variant of 'run' to use in tests.
    #[cfg(test)]
    pub async fn run_without_consuming_self(&mut self) -> crate::Result<Never> {
        self.run_internal(None).await
    }

    #[cfg(test)]
    pub fn peerdb(&self) -> &peerdb::PeerDb<S> {
        &self.peerdb
    }
}

pub trait PeerManagerObserver {
    fn on_peer_ban_score_adjustment(&mut self, address: SocketAddress, new_score: u32);

    fn on_peer_ban(&mut self, address: BannableAddress);

    fn on_peer_discouragement(&mut self, address: BannableAddress);

    // This will be called at the end of "heartbeat" function.
    fn on_heartbeat(&mut self);

    // This will be called for both incoming and outgoing connections.
    fn on_connection_accepted(
        &mut self,
        address: SocketAddress,
        peer_id: PeerId,
        peer_role: PeerRole,
    );

    // This will be called after `ConnectivityEvent::ConnectionError` has been handled by
    // the peer manager.
    fn outbound_error(&mut self, address: SocketAddress, error: P2pError);

    // This will be called after `ConnectivityEvent::ConnectionClosed` has been handled by
    // the peer manager.
    fn connection_closed(&mut self, peer_id: PeerId);

    // This will be called after `ConnectivityEvent::Message` has been handled by
    // the peer manager.
    fn message_received(&mut self, peer_id: PeerId, message_tag: PeerManagerMessageExtTag);
}

pub trait PeerManagerInterface {
    #[cfg(test)]
    fn peers(&self) -> &BTreeMap<PeerId, PeerContext>;

    #[cfg(test)]
    fn pending_outbound_conn_addrs(&self) -> Vec<SocketAddress>;

    #[cfg(test)]
    fn peer_db(&self) -> &dyn peerdb::PeerDbInterface;

    #[cfg(test)]
    fn peer_db_mut(&mut self) -> &mut dyn peerdb::PeerDbInterface;

    #[cfg(test)]
    fn next_feeler_connection_time(&self) -> Time;
}

impl<T, S> PeerManagerInterface for PeerManager<T, S>
where
    T: NetworkingService + 'static,
    T::ConnectivityHandle: ConnectivityService<T>,
    S: PeerDbStorage,
{
    #[cfg(test)]
    fn peers(&self) -> &BTreeMap<PeerId, PeerContext> {
        &self.peers
    }

    #[cfg(test)]
    fn pending_outbound_conn_addrs(&self) -> Vec<SocketAddress> {
        self.pending_outbound_connects.keys().copied().collect()
    }

    #[cfg(test)]
    fn peer_db(&self) -> &dyn peerdb::PeerDbInterface {
        &self.peerdb
    }

    #[cfg(test)]
    fn peer_db_mut(&mut self) -> &mut dyn peerdb::PeerDbInterface {
        &mut self.peerdb
    }

    #[cfg(test)]
    fn next_feeler_connection_time(&self) -> Time {
        self.next_feeler_connection_time
    }
}

#[derive(Copy, Clone, Debug)]
enum ConnectionFailureTypeForScoreAdjustment {
    FailedHandshake,
    AcceptingConnectionFailed,
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub mod test_utils {
    pub use super::tests::utils::*;
}
