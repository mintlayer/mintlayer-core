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

//! # Mintlayer P2P network crawler
//!
//! To keep things simple, the server will try to keep connections open to all reachable nodes.
//! When a new outbound connection is made, a new DNS record is added (but only for nodes on default ports).
//! When the connection is closed, the DNS record is removed.
//! When a connection fails, the server increases the backoff time between connection attempts.
//! If the number of failed connection attempts exceeds the limit, the address is removed from the list.
//! Once-reachable and newer-reachable addresses have different connection failure limits
//! (equivalent to about 1 month and about 1 hour, respectively).
//!
//! The crawler is deterministic (and therefore can't do IO operations itself).
//! All input comes in the form of `Event` messages and all output comes in the form of `Command` messages.

pub mod address_data;

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};

use chainstate::ban_score::BanScore;
use common::{chain::ChainConfig, primitives::time::Time};
use logging::log;
use p2p::{
    error::P2pError,
    net::types::PeerInfo,
    peer_manager::{ADDR_RATE_BUCKET_SIZE, ADDR_RATE_INITIAL_SIZE, MAX_ADDR_RATE_PER_SECOND},
    types::{
        IsGlobalIp, bannable_address::BannableAddress, peer_address::PeerAddress, peer_id::PeerId,
        socket_address::SocketAddress,
    },
    utils::rate_limiter::RateLimiter,
};
use randomness::{Rng, seq::IteratorRandom};
use utils::make_config_setting;

use crate::crawler_p2p::crawler::address_data::{AddressStateTransitionTo, SoftwareInfo};

use self::address_data::{AddressData, AddressState, ConnectionInfo};

use super::crawler_manager::storage::AddressInfo;

/// How many outbound connection attempts can be made per heartbeat
const MAX_CONNECTS_PER_HEARTBEAT: usize = 25;

/// Maximum simultaneous non-reserved outbound connections (connecting + connected + disconnecting).
const MAX_OUTBOUND_PEERS: usize = 256;

/// Maximum simultaneous non-reserved outbound connections per host or IPv6 `/64` prefix.
const MAX_NON_RESERVED_OUTBOUND_PER_PREFIX: usize = 2;

/// Maximum number of tracked addresses retained in memory.
const MAX_CRAWLER_ADDRESSES: usize = 65_536;

/// Maximum number of banned addresses retained in memory.
const MAX_CRAWLER_BANNED_ADDRESSES: usize = 65_536;

/// Hold duration for non-reserved peers that are not eligible for DNS records.
const NON_DNS_PEER_HOLD_DURATION: Duration = Duration::from_secs(60);

/// Minimum connection age before rotating non-reserved peers when `MAX_OUTBOUND_PEERS` is full.
const MIN_PEER_ROTATION_AGE: Duration = Duration::from_secs(180);

/// Maximum number of non-reserved peers rotated per heartbeat when `MAX_OUTBOUND_PEERS` is full.
const MAX_ROTATIONS_PER_HEARTBEAT: usize = 8;

/// Maximum per-tick timer step; larger steps are clamped.
const MAX_TIMER_STEP: Duration = Duration::from_secs(24 * 3600);

fn is_dns_eligible(address: &SocketAddress, default_p2p_port: u16) -> bool {
    match address.as_peer_address() {
        PeerAddress::Ip4(addr) => {
            Ipv4Addr::from(addr.ip).is_global_unicast_ip() && addr.port == default_p2p_port
        }
        PeerAddress::Ip6(addr) => {
            Ipv6Addr::from(addr.ip).is_global_unicast_ip() && addr.port == default_p2p_port
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CrawlerPrefixKey {
    V4(Ipv4Addr),
    V6Prefix([u8; 8]),
    V6Exact(Ipv6Addr),
}

fn crawler_prefix_key(addr: &SocketAddress) -> CrawlerPrefixKey {
    match addr.ip_addr() {
        IpAddr::V4(v4) => CrawlerPrefixKey::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                CrawlerPrefixKey::V4(v4)
            } else if v6.is_loopback() || v6.is_unspecified() {
                CrawlerPrefixKey::V6Exact(v6)
            } else {
                let octets = v6.octets();
                CrawlerPrefixKey::V6Prefix([
                    octets[0], octets[1], octets[2], octets[3], octets[4], octets[5], octets[6],
                    octets[7],
                ])
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum EvictionPriority {
    /// Never-reachable `Disconnected` entries (oldest `disconnected_at` first).
    Untried { disconnected_at: Time },
    /// Previously reachable `Disconnected` entries (most-failed, then oldest first).
    StalePersistent {
        fail_count: Reverse<u32>,
        disconnected_at: Time,
    },
    /// Negative-cache `Unreachable` entries (earliest expiry first), evicted last.
    Unreachable { erase_after: Time },
}

make_config_setting!(BanThreshold, u32, 100);
make_config_setting!(BanDuration, Duration, Duration::from_secs(60 * 60 * 24));
make_config_setting!(
    AddrListRequestInterval,
    Duration,
    Duration::from_secs(60 * 60 * 24)
);

/// How many unsolicited address-list-response log lines a peer may produce per
/// second: the first lines of a burst (up to the bucket size below) are logged,
/// the rest is demoted to the debug level, so that a hostile peer cannot flood
/// the crawler log with one line per unsolicited message.
const MAX_UNSOLICITED_ADDR_LIST_RESPONSE_LOGS_PER_SECOND: f64 = 1.0 / 60.0;
const UNSOLICITED_ADDR_LIST_RESPONSE_LOG_INITIAL_SIZE: u32 = 2;
const UNSOLICITED_ADDR_LIST_RESPONSE_LOG_BUCKET_SIZE: u32 = 2;

#[derive(Default, Clone)]
pub struct CrawlerConfig {
    pub ban_threshold: BanThreshold,
    pub ban_duration: BanDuration,
    /// How often should we ask peers for addresses.
    pub addr_list_request_interval: AddrListRequestInterval,
}

/// The `Crawler` is the component that communicates with Mintlayer peers using p2p,
/// and based on the results, commands the DNS server to add/remove ip addresses.
/// The `Crawler` emits events that communicate whether addresses were reached or,
/// are unreachable anymore.
pub struct Crawler {
    /// Current time. This value is advanced explicitly by the caller code.
    now: Time,

    /// Chain config
    chain_config: Arc<ChainConfig>,

    /// Crawler config
    config: CrawlerConfig,

    /// Map of all known addresses (including currently unreachable); these addresses
    /// will be periodically tested, and reachable addresses will be handed
    /// to the DNS server to be returned to the user on DNS queries,
    /// and unreachable addresses will be removed from the DNS server
    addresses: BTreeMap<SocketAddress, AddressData>,

    /// Banned addresses.
    banned_addresses: BTreeMap<BannableAddress, Time>,

    /// Map of all currently connected outbound peers that we successfully
    /// reached and are still connected to (generally speaking,
    /// we don't have to stay connected to those peers, but this is an implementation detail)
    outbound_peers: BTreeMap<PeerId, Peer>,
}

struct Peer {
    address: SocketAddress,
    address_rate_limiter: RateLimiter,
    /// Rate limiter of the unsolicited address-list-response log lines (see
    /// [`handle_address_list_response`]).
    unsolicited_addr_list_log_rate_limiter: RateLimiter,
    ban_score: u32,
    connected_at: Time,
    expecting_address_list_response: bool,
    disconnecting: bool,
}

#[derive(Clone)]
pub enum CrawlerEvent {
    Timer {
        period: Duration,
    },
    AddressAnnouncement {
        address: SocketAddress,
        sender: PeerId,
    },
    AddressListResponse {
        addresses: Vec<SocketAddress>,
        sender: PeerId,
    },
    Connected {
        address: SocketAddress,
        peer_info: PeerInfo,
    },
    Disconnected {
        peer_id: PeerId,
    },
    // Note: same as ConnectivityEvent::ConnectionError, this error is not supposed to be
    // bannable. An additional MisbehavedOnHandshake event will be generated if the peer misbehaves
    // during handshake.
    ConnectionError {
        address: SocketAddress,
        error: P2pError,
    },
    Misbehaved {
        peer_id: PeerId,
        error: P2pError,
    },
    MisbehavedOnHandshake {
        address: SocketAddress,
        error: P2pError,
    },
}

pub enum CrawlerCommand {
    Connect {
        address: SocketAddress,
    },
    RequestAddresses {
        peer_id: PeerId,
    },
    Disconnect {
        peer_id: PeerId,
    },
    UpdateAddress {
        address: SocketAddress,
        old_state: AddressState,
        new_state: AddressState,
    },
    MarkAsBanned {
        address: BannableAddress,
        ban_until: Time,
    },
    RemoveBannedStatus {
        address: BannableAddress,
    },
}

impl Crawler {
    pub fn new(
        now: Time,
        chain_config: Arc<ChainConfig>,
        config: CrawlerConfig,
        mut loaded_addresses: BTreeMap<SocketAddress, AddressInfo>,
        loaded_banned_addresses: BTreeMap<BannableAddress, Time>,
        reserved_addresses: BTreeSet<SocketAddress>,
    ) -> Self {
        let addresses = {
            let mut addresses = BTreeMap::new();

            for reserved_addr in reserved_addresses {
                let last_connection_info =
                    loaded_addresses.remove(&reserved_addr).map(|addr_info| ConnectionInfo {
                        peer_software_info: addr_info.software_info,
                        last_addr_list_request_time: addr_info
                            .last_addr_list_request_time
                            .map(Time::from_duration_since_epoch),
                    });
                addresses.insert(
                    reserved_addr,
                    AddressData {
                        state: AddressState::Disconnected {
                            fail_count: 0,
                            last_connection_info,
                            disconnected_at: now,
                        },
                        reserved: true.into(),
                    },
                );
            }

            let non_reserved_budget = MAX_CRAWLER_ADDRESSES.saturating_sub(addresses.len());
            let mut non_reserved: Vec<(SocketAddress, AddressInfo)> =
                loaded_addresses.into_iter().collect();
            if non_reserved.len() > non_reserved_budget && non_reserved_budget > 0 {
                non_reserved.select_nth_unstable_by_key(non_reserved_budget, |(_, info)| {
                    Reverse(info.last_addr_list_request_time.unwrap_or(Duration::ZERO))
                });
                non_reserved.truncate(non_reserved_budget);
            } else if non_reserved_budget == 0 {
                non_reserved.clear();
            }

            for (addr, addr_info) in non_reserved {
                addresses.insert(
                    addr,
                    AddressData {
                        state: AddressState::Disconnected {
                            fail_count: 0,
                            last_connection_info: Some(ConnectionInfo {
                                peer_software_info: addr_info.software_info,
                                last_addr_list_request_time: addr_info
                                    .last_addr_list_request_time
                                    .map(Time::from_duration_since_epoch),
                            }),
                            disconnected_at: now,
                        },
                        reserved: false.into(),
                    },
                );
            }

            addresses
        };

        let banned_addresses = if loaded_banned_addresses.len() > MAX_CRAWLER_BANNED_ADDRESSES {
            let mut active_bans: Vec<(BannableAddress, Time)> = loaded_banned_addresses
                .into_iter()
                .filter(|(_addr, till)| now < *till)
                .collect();
            if active_bans.len() > MAX_CRAWLER_BANNED_ADDRESSES {
                let excess = active_bans.len() - MAX_CRAWLER_BANNED_ADDRESSES;
                active_bans.select_nth_unstable_by_key(excess, |(_addr, till)| *till);
                active_bans.drain(..excess);
            }
            active_bans.into_iter().collect()
        } else {
            loaded_banned_addresses
        };

        Self {
            now,
            chain_config,
            config,
            addresses,
            banned_addresses,
            outbound_peers: BTreeMap::new(),
        }
    }

    fn handle_connected(
        &mut self,
        address: SocketAddress,
        peer_info: PeerInfo,
        callback: &mut impl FnMut(CrawlerCommand),
    ) {
        log::info!("Connection opened, peer_id: {}", peer_info.peer_id);
        self.create_outbound_peer(peer_info.peer_id, address, peer_info, callback);
    }

    fn handle_connection_error(
        &mut self,
        address: SocketAddress,
        error: P2pError,
        callback: &mut impl FnMut(CrawlerCommand),
    ) {
        log::debug!("Connection to {} failed: {}", address, error);

        let Some(address_data) = self.addresses.get_mut(&address) else {
            log::debug!("Ignoring connection error for unknown address {address}");
            return;
        };

        if !matches!(
            address_data.state,
            AddressState::Connecting { .. }
                | AddressState::Connected { .. }
                | AddressState::Disconnecting { .. }
        ) {
            log::debug!(
                "Ignoring connection error for address {address} in state {:?}",
                address_data.state
            );
            return;
        }

        Self::change_address_state(
            self.now,
            &address,
            address_data,
            AddressStateTransitionTo::Disconnected,
            callback,
        );
    }

    fn handle_misbehavior_on_handshake(
        &mut self,
        address: SocketAddress,
        error: P2pError,
        callback: &mut impl FnMut(CrawlerCommand),
    ) {
        log::debug!("Handling misbehavior on handshake for {address}: {error}");

        self.handle_new_ban_score(&address, error.ban_score(), callback);
    }

    fn handle_misbehaved_peer(
        &mut self,
        peer_id: PeerId,
        error: P2pError,
        callback: &mut impl FnMut(CrawlerCommand),
    ) {
        let ban_score = error.ban_score();

        if ban_score > 0 {
            log::debug!("Handling misbehaved peer, peer_id: {peer_id}");

            let Some(peer) = self.outbound_peers.get_mut(&peer_id) else {
                log::debug!("Ignoring misbehavior for unknown peer {peer_id}");
                return;
            };
            peer.ban_score = peer.ban_score.saturating_add(ban_score);

            log::info!(
                "Adjusting peer ban score for peer {peer_id}, adjustment: {ban_score}, new score: {}",
                peer.ban_score
            );

            let address = peer.address;
            let new_score = peer.ban_score;
            self.handle_new_ban_score(&address, new_score, callback);
        }
    }

    fn handle_new_ban_score(
        &mut self,
        address: &SocketAddress,
        new_ban_score: u32,
        callback: &mut impl FnMut(CrawlerCommand),
    ) {
        let ban_until = self.now.saturating_duration_add(*self.config.ban_duration);

        if new_ban_score >= *self.config.ban_threshold {
            let address = address.as_bannable();

            log::info!("Ban threshold for address {address} reached");

            self.disconnect_all(&address, callback);

            if !self.banned_addresses.contains_key(&address)
                && self.banned_addresses.len() >= MAX_CRAWLER_BANNED_ADDRESSES
            {
                self.banned_addresses.retain(|addr, till| {
                    let keep = self.now < *till;
                    if !keep {
                        callback(CrawlerCommand::RemoveBannedStatus { address: *addr });
                    }
                    keep
                });
                while self.banned_addresses.len() >= MAX_CRAWLER_BANNED_ADDRESSES {
                    if let Some(oldest) = self
                        .banned_addresses
                        .iter()
                        .min_by_key(|(_, till)| *till)
                        .map(|(addr, _)| *addr)
                    {
                        self.banned_addresses.remove(&oldest);
                        callback(CrawlerCommand::RemoveBannedStatus { address: oldest });
                    } else {
                        break;
                    }
                }
            }

            callback(CrawlerCommand::MarkAsBanned { address, ban_until });
            self.banned_addresses.insert(address, ban_until);
        }
    }

    fn disconnect_all(
        &mut self,
        address: &BannableAddress,
        callback: &mut impl FnMut(CrawlerCommand),
    ) {
        let to_disconnect = self
            .outbound_peers
            .iter()
            .filter_map(|(peer_id, peer)| {
                if peer.address.as_bannable() == *address {
                    Some((*peer_id, peer.address))
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();

        for (peer_id, peer_address) in to_disconnect {
            self.disconnect_peer(peer_id, &peer_address, callback);
        }
    }

    fn handle_disconnected(&mut self, peer_id: PeerId, callback: &mut impl FnMut(CrawlerCommand)) {
        log::debug!("Connection closed, peer_id: {peer_id}");
        self.remove_outbound_peer(peer_id, callback);
    }

    fn eviction_priority(data: &AddressData) -> Option<EvictionPriority> {
        if *data.reserved {
            return None;
        }
        match &data.state {
            AddressState::Connecting { .. }
            | AddressState::Connected { .. }
            | AddressState::Disconnecting { .. } => None,
            AddressState::Disconnected {
                fail_count,
                last_connection_info: Some(_),
                disconnected_at,
            } => Some(EvictionPriority::StalePersistent {
                fail_count: Reverse(*fail_count),
                disconnected_at: *disconnected_at,
            }),
            AddressState::Disconnected {
                last_connection_info: None,
                disconnected_at,
                ..
            } => Some(EvictionPriority::Untried {
                disconnected_at: *disconnected_at,
            }),
            AddressState::Unreachable { erase_after, .. } => Some(EvictionPriority::Unreachable {
                erase_after: *erase_after,
            }),
        }
    }

    fn add_new_address(
        &mut self,
        address: SocketAddress,
        callback: &mut impl FnMut(CrawlerCommand),
    ) {
        self.add_new_addresses_batch(std::iter::once(address), callback);
    }

    #[cfg(test)]
    fn add_new_address_with_max(&mut self, address: SocketAddress, max_entries: usize) {
        self.add_new_addresses_batch_with_max(std::iter::once(address), max_entries, &mut |_| {});
    }

    #[cfg(test)]
    fn add_new_addresses_batch_with_callback(
        &mut self,
        incoming: impl IntoIterator<Item = SocketAddress>,
        max_entries: usize,
        callback: &mut impl FnMut(CrawlerCommand),
    ) {
        self.add_new_addresses_batch_with_max(incoming, max_entries, callback);
    }

    fn add_new_addresses_batch(
        &mut self,
        incoming: impl IntoIterator<Item = SocketAddress>,
        callback: &mut impl FnMut(CrawlerCommand),
    ) {
        self.add_new_addresses_batch_with_max(incoming, MAX_CRAWLER_ADDRESSES, callback);
    }

    fn add_new_addresses_batch_with_max(
        &mut self,
        incoming: impl IntoIterator<Item = SocketAddress>,
        max_entries: usize,
        callback: &mut impl FnMut(CrawlerCommand),
    ) {
        if max_entries == 0 {
            return;
        }

        let mut novel = Vec::new();
        let mut seen = BTreeSet::new();
        for address in incoming {
            // Peer-supplied addresses are untrusted: drop private, loopback and
            // other non-global-unicast targets before they can enter the table
            // (the crawler would otherwise dial bogons fed by a hostile peer).
            let globally_reachable = match address.as_peer_address() {
                PeerAddress::Ip4(addr) => Ipv4Addr::from(addr.ip).is_global_unicast_ip(),
                PeerAddress::Ip6(addr) => Ipv6Addr::from(addr.ip).is_global_unicast_ip(),
            };
            if !globally_reachable {
                continue;
            }
            if !self.addresses.contains_key(&address) && seen.insert(address) {
                novel.push(address);
            }
        }
        if novel.is_empty() {
            return;
        }

        if self.addresses.len().saturating_add(novel.len()) > max_entries {
            self.addresses.retain(|_addr, address_data| address_data.retain(self.now));
        }

        let overflow = self.addresses.len().saturating_add(novel.len()).saturating_sub(max_entries);
        if overflow > 0 {
            // Evict non-reserved, non-active entries in one pass: untried `Disconnected`
            // first, stale persistent `Disconnected` second, and `Unreachable` negative cache last.
            let mut candidates: Vec<(SocketAddress, EvictionPriority)> = self
                .addresses
                .iter()
                .filter_map(|(addr, data)| {
                    Self::eviction_priority(data).map(|priority| (*addr, priority))
                })
                .collect();

            let evict_count = overflow.min(candidates.len());
            if evict_count > 0 {
                if evict_count < candidates.len() {
                    candidates.select_nth_unstable_by_key(evict_count, |(_, priority)| *priority);
                    candidates.truncate(evict_count);
                }
                for (victim, _) in candidates {
                    if let Some(victim_data) = self.addresses.remove(&victim)
                        && victim_data.state.is_persistent()
                    {
                        let fail_count = victim_data.state.fail_count();
                        callback(CrawlerCommand::UpdateAddress {
                            address: victim,
                            old_state: victim_data.state,
                            new_state: AddressState::Unreachable {
                                fail_count,
                                last_connection_info: None,
                                erase_after: self.now,
                            },
                        });
                    }
                }
            }
        }

        let available = max_entries.saturating_sub(self.addresses.len());
        let dropped = novel.len().saturating_sub(available);
        for address in novel.into_iter().take(available) {
            if let Entry::Vacant(vacant) = self.addresses.entry(address) {
                log::debug!("New address {address} added");
                vacant.insert(AddressData {
                    state: AddressState::Disconnected {
                        fail_count: 0,
                        last_connection_info: None,
                        disconnected_at: self.now,
                    },
                    reserved: false.into(),
                });
            }
        }
        if dropped > 0 {
            log::debug!("Dropped {dropped} discovered address(es): crawler address table is full");
        }
    }

    fn handle_address_announcement(
        &mut self,
        address: SocketAddress,
        sender: PeerId,
        callback: &mut impl FnMut(CrawlerCommand),
    ) {
        let Some(peer) = self.outbound_peers.get_mut(&sender) else {
            log::debug!("Ignoring address announcement from unknown peer {sender}");
            return;
        };
        if peer.disconnecting {
            log::debug!("Ignoring address announcement from disconnecting peer {sender}");
            return;
        }
        if !peer.address_rate_limiter.accept(self.now) {
            log::debug!("Address announcement is rate limited from peer {sender} ({address})");
            return;
        }
        self.add_new_address(address, callback);
    }

    fn handle_address_list_response(
        &mut self,
        addresses: Vec<SocketAddress>,
        sender: PeerId,
        callback: &mut impl FnMut(CrawlerCommand),
    ) {
        let Some(peer) = self.outbound_peers.get_mut(&sender) else {
            log::debug!("Ignoring address list response from unknown peer {sender}");
            return;
        };
        if peer.disconnecting {
            log::debug!("Ignoring address list response from disconnecting peer {sender}");
            return;
        }
        let expecting_address_list_response = peer.expecting_address_list_response;
        peer.expecting_address_list_response = false;

        if expecting_address_list_response {
            self.add_new_addresses_batch(addresses, callback);
        } else {
            // Note: this is a misbehavior signal a hostile peer can produce in a
            // tight loop, so the log line is rate limited per peer (the suppressed
            // lines are demoted to the debug level) to keep it from flooding the log.
            if peer.unsolicited_addr_list_log_rate_limiter.accept(self.now) {
                log::info!("Ignoring unsolicited address list response from peer {sender}");
            } else {
                log::debug!(
                    "Ignoring unsolicited address list response from peer {sender} (rate limited)"
                );
            }
        }
    }

    /// Update address state.
    ///
    /// The only place where the address state can be updated.
    fn change_address_state(
        now: Time,
        address: &SocketAddress,
        address_data: &mut AddressData,
        transition: AddressStateTransitionTo,
        callback: &mut impl FnMut(CrawlerCommand),
    ) {
        log::debug!("Change address {address} state to {transition:?}");

        let old_state = address_data.state.clone();

        address_data.transition_to(transition, now);

        callback(CrawlerCommand::UpdateAddress {
            address: *address,
            old_state,
            new_state: address_data.state.clone(),
        });
    }

    /// Return a map "peer version info" -> "number of peers of that version", so that it
    /// can be printed to the log.
    fn current_peers_version_summary(&self) -> BTreeMap<String, usize> {
        let mut result = BTreeMap::new();

        for peer in self.outbound_peers.values() {
            if let Some(conn_info) =
                self.addresses.get(&peer.address).and_then(|data| data.state.connection_info())
            {
                let software_info = &conn_info.peer_software_info;
                let version_str = format!("{}-{}", software_info.user_agent, software_info.version);
                *result.entry(version_str).or_insert(0) += 1;
            }
        }

        result
    }

    /// Create new outbound peer
    fn create_outbound_peer(
        &mut self,
        peer_id: PeerId,
        address: SocketAddress,
        peer_info: PeerInfo,
        callback: &mut impl FnMut(CrawlerCommand),
    ) {
        if self.outbound_peers.contains_key(&peer_id) {
            log::debug!("Ignoring duplicate Connected event for peer {peer_id} at {address}");
            return;
        }

        let Some(address_data) = self.addresses.get(&address) else {
            log::debug!("Ignoring Connected event for unknown address {address} (peer {peer_id})");
            callback(CrawlerCommand::Disconnect { peer_id });
            return;
        };

        if !matches!(address_data.state, AddressState::Connecting { .. }) {
            log::debug!(
                "Ignoring Connected event for peer {peer_id} at {address} in unexpected state {:?}",
                address_data.state
            );
            callback(CrawlerCommand::Disconnect { peer_id });
            return;
        }

        let address_rate_limiter = RateLimiter::new(
            self.now,
            MAX_ADDR_RATE_PER_SECOND,
            ADDR_RATE_INITIAL_SIZE,
            ADDR_RATE_BUCKET_SIZE,
        );

        let unsolicited_addr_list_log_rate_limiter = RateLimiter::new(
            self.now,
            MAX_UNSOLICITED_ADDR_LIST_RESPONSE_LOGS_PER_SECOND,
            UNSOLICITED_ADDR_LIST_RESPONSE_LOG_INITIAL_SIZE,
            UNSOLICITED_ADDR_LIST_RESPONSE_LOG_BUCKET_SIZE,
        );

        let peer = Peer {
            address,
            address_rate_limiter,
            unsolicited_addr_list_log_rate_limiter,
            ban_score: 0,
            connected_at: self.now,
            expecting_address_list_response: false,
            disconnecting: false,
        };

        self.outbound_peers.insert(peer_id, peer);

        log::debug!(
            "Outbound peer inserted, address: {}, peer_id: {} (total peer count: {})",
            address,
            peer_id,
            self.outbound_peers.len()
        );

        let peer_compatibility_check_result = peer_info.check_compatibility(&self.chain_config);

        match peer_compatibility_check_result {
            Ok(()) => {
                log::info!("New outbound peer created, address: {address}, peer_id: {peer_id}");

                let Some(address_data) = self.addresses.get_mut(&address) else {
                    log::debug!(
                        "Address {address} disappeared before marking peer {peer_id} connected"
                    );
                    return;
                };

                let last_addr_list_request_time = address_data
                    .state
                    .connection_info()
                    .and_then(|conn_info| conn_info.last_addr_list_request_time)
                    .unwrap_or(Time::from_duration_since_epoch(Duration::ZERO));

                let need_request_addr_list = last_addr_list_request_time
                    .saturating_duration_add(*self.config.addr_list_request_interval)
                    <= self.now;

                Self::change_address_state(
                    self.now,
                    &address,
                    address_data,
                    AddressStateTransitionTo::Connected {
                        peer_software_info: SoftwareInfo {
                            user_agent: peer_info.user_agent,
                            version: peer_info.software_version,
                        },
                        will_request_addr_list_now: need_request_addr_list,
                    },
                    callback,
                );

                log::trace!(
                    "Current peer version summary: {:?}",
                    self.current_peers_version_summary()
                );

                if need_request_addr_list && let Some(peer) = self.outbound_peers.get_mut(&peer_id)
                {
                    peer.expecting_address_list_response = true;
                    callback(CrawlerCommand::RequestAddresses { peer_id });
                }
            }
            Err(err) => {
                log::info!("Rejecting incompatible peer {peer_id} with address {address}: {err}",);

                self.disconnect_peer(peer_id, &address, callback);
            }
        }
    }

    fn disconnect_peer(
        &mut self,
        peer_id: PeerId,
        address: &SocketAddress,
        callback: &mut impl FnMut(CrawlerCommand),
    ) {
        let Some(peer) = self.outbound_peers.get_mut(&peer_id) else {
            log::debug!("Ignoring disconnect for unknown peer {peer_id}");
            return;
        };

        if peer.disconnecting {
            log::debug!("Ignoring duplicate disconnect for disconnecting peer {peer_id}");
            return;
        }

        let Some(address_data) = self.addresses.get_mut(address) else {
            log::debug!("Ignoring disconnect for unknown address {address}");
            return;
        };

        if !matches!(
            address_data.state,
            AddressState::Connecting { .. } | AddressState::Connected { .. }
        ) {
            log::debug!(
                "Ignoring disconnect for peer {peer_id} at {address} in state {:?}",
                address_data.state
            );
            return;
        }

        peer.disconnecting = true;
        callback(CrawlerCommand::Disconnect { peer_id });

        Self::change_address_state(
            self.now,
            address,
            address_data,
            AddressStateTransitionTo::Disconnecting,
            callback,
        );
    }

    /// Remove existing outbound peer
    fn remove_outbound_peer(&mut self, peer_id: PeerId, callback: &mut impl FnMut(CrawlerCommand)) {
        let Some(peer) = self.outbound_peers.remove(&peer_id) else {
            log::debug!("Ignoring removal of unknown outbound peer {peer_id}");
            return;
        };

        log::debug!(
            "Outbound peer removed, peer_id: {} (total peer count: {})",
            peer_id,
            self.outbound_peers.len()
        );
        log::trace!(
            "Current peer version summary: {:?}",
            self.current_peers_version_summary()
        );

        let Some(address_data) = self.addresses.get_mut(&peer.address) else {
            log::debug!(
                "Ignoring missing address data for removed peer {}",
                peer.address
            );
            return;
        };

        if !matches!(
            address_data.state,
            AddressState::Connecting { .. }
                | AddressState::Connected { .. }
                | AddressState::Disconnecting { .. }
        ) {
            log::debug!(
                "Ignoring disconnect transition for removed peer {peer_id} at {} in state {:?}",
                peer.address,
                address_data.state
            );
            return;
        }

        Self::change_address_state(
            self.now,
            &peer.address,
            address_data,
            AddressStateTransitionTo::Disconnected,
            callback,
        );
    }

    /// Peer and address list maintenance.
    ///
    /// Select random addresses to connect to, rotate long-lived peers when slots are full,
    /// retire non-DNS-eligible peers after querying their address list, and purge expired rows.
    fn heartbeat(&mut self, callback: &mut impl FnMut(CrawlerCommand), rng: &mut impl Rng) {
        self.banned_addresses.retain(|address, banned_until| {
            let banned = self.now < *banned_until;

            if !banned {
                callback(CrawlerCommand::RemoveBannedStatus { address: *address });
            }

            banned
        });

        let mut active_outbound: usize = 0;
        let mut disconnecting_non_reserved: usize = 0;
        let mut active_non_reserved_per_prefix: BTreeMap<CrawlerPrefixKey, usize> = BTreeMap::new();
        let mut reserved_candidates = Vec::new();
        let mut non_reserved_by_prefix: BTreeMap<CrawlerPrefixKey, Vec<SocketAddress>> =
            BTreeMap::new();

        for (address, address_data) in &self.addresses {
            let is_active = matches!(
                address_data.state,
                AddressState::Connecting { .. }
                    | AddressState::Connected { .. }
                    | AddressState::Disconnecting { .. }
            );
            if is_active {
                active_outbound = active_outbound.saturating_add(1);
                if !*address_data.reserved {
                    if matches!(address_data.state, AddressState::Disconnecting { .. }) {
                        disconnecting_non_reserved = disconnecting_non_reserved.saturating_add(1);
                    }
                    let count = active_non_reserved_per_prefix
                        .entry(crawler_prefix_key(address))
                        .or_insert(0);
                    *count = count.saturating_add(1);
                }
                continue;
            }

            if !address_data.connect_now(self.now)
                || self.banned_addresses.contains_key(&address.as_bannable())
            {
                continue;
            }

            if *address_data.reserved {
                reserved_candidates.push(*address);
            } else {
                non_reserved_by_prefix
                    .entry(crawler_prefix_key(address))
                    .or_default()
                    .push(*address);
            }
        }

        let mut per_prefix_samples = Vec::new();
        for (prefix, addrs) in non_reserved_by_prefix {
            let already_active = active_non_reserved_per_prefix.get(&prefix).copied().unwrap_or(0);
            let prefix_slots = MAX_NON_RESERVED_OUTBOUND_PER_PREFIX.saturating_sub(already_active);
            if prefix_slots > 0 {
                per_prefix_samples.extend(addrs.into_iter().sample(rng, prefix_slots));
            }
        }

        // Retire finished non-DNS peers and rotate oldest peers when outbound slots are full.
        let default_p2p_port = self.chain_config.p2p_port();
        let mut to_disconnect: Vec<(PeerId, SocketAddress)> = Vec::new();
        let mut rotation_candidates: Vec<(Time, PeerId, SocketAddress)> = Vec::new();
        for (&peer_id, peer) in &self.outbound_peers {
            if peer.disconnecting {
                continue;
            }
            let Some(address_data) = self.addresses.get(&peer.address) else {
                continue;
            };
            if *address_data.reserved
                || !matches!(address_data.state, AddressState::Connected { .. })
            {
                continue;
            }
            if !is_dns_eligible(&peer.address, default_p2p_port)
                && self.now >= peer.connected_at.saturating_duration_add(NON_DNS_PEER_HOLD_DURATION)
            {
                to_disconnect.push((peer_id, peer.address));
            } else if self.now >= peer.connected_at.saturating_duration_add(MIN_PEER_ROTATION_AGE) {
                rotation_candidates.push((peer.connected_at, peer_id, peer.address));
            }
        }

        let remaining_outbound = MAX_OUTBOUND_PEERS.saturating_sub(active_outbound);
        if remaining_outbound == 0 && !per_prefix_samples.is_empty() {
            let rotations_needed = per_prefix_samples
                .len()
                .min(MAX_ROTATIONS_PER_HEARTBEAT)
                .saturating_sub(disconnecting_non_reserved);
            if rotations_needed > 0 && !rotation_candidates.is_empty() {
                rotation_candidates
                    .sort_unstable_by_key(|(connected_at, peer_id, _)| (*connected_at, *peer_id));
                to_disconnect.extend(
                    rotation_candidates
                        .into_iter()
                        .take(rotations_needed)
                        .map(|(_, peer_id, addr)| (peer_id, addr)),
                );
            }
        }

        for (peer_id, address) in to_disconnect {
            self.disconnect_peer(peer_id, &address, callback);
        }

        let mut to_connect: Vec<SocketAddress> =
            reserved_candidates.into_iter().sample(rng, MAX_CONNECTS_PER_HEARTBEAT);

        let remaining_connects = MAX_CONNECTS_PER_HEARTBEAT.saturating_sub(to_connect.len());
        let non_reserved_budget = remaining_connects.min(remaining_outbound);

        if non_reserved_budget > 0 && !per_prefix_samples.is_empty() {
            to_connect.extend(per_prefix_samples.into_iter().sample(rng, non_reserved_budget));
        }

        for address in to_connect {
            let Some(address_data) = self.addresses.get_mut(&address) else {
                continue;
            };
            if !matches!(address_data.state, AddressState::Disconnected { .. }) {
                continue;
            }
            Self::change_address_state(
                self.now,
                &address,
                address_data,
                AddressStateTransitionTo::Connecting,
                callback,
            );

            callback(CrawlerCommand::Connect { address });
        }

        self.addresses.retain(|_address, address_data| address_data.retain(self.now));
    }

    /// Process one input event and receive any number of output commands
    pub fn step(
        &mut self,
        event: CrawlerEvent,
        callback: &mut impl FnMut(CrawlerCommand),
        rng: &mut impl Rng,
    ) {
        match event {
            CrawlerEvent::Timer { period } => {
                let clamped_period = if period > MAX_TIMER_STEP {
                    log::warn!(
                        "Clamping unusually large crawler timer step {:?} to {:?}",
                        period,
                        MAX_TIMER_STEP
                    );
                    MAX_TIMER_STEP
                } else {
                    period
                };

                self.now = self.now.saturating_duration_add(clamped_period);

                self.heartbeat(callback, rng);
            }
            CrawlerEvent::AddressAnnouncement { address, sender } => {
                self.handle_address_announcement(address, sender, callback);
            }
            CrawlerEvent::AddressListResponse { addresses, sender } => {
                self.handle_address_list_response(addresses, sender, callback);
            }
            CrawlerEvent::Connected { peer_info, address } => {
                self.handle_connected(address, peer_info, callback);
            }
            CrawlerEvent::Disconnected { peer_id } => {
                self.handle_disconnected(peer_id, callback);
            }
            CrawlerEvent::ConnectionError { address, error } => {
                self.handle_connection_error(address, error, callback);
            }
            CrawlerEvent::MisbehavedOnHandshake { address, error } => {
                self.handle_misbehavior_on_handshake(address, error, callback);
            }
            CrawlerEvent::Misbehaved { peer_id, error } => {
                self.handle_misbehaved_peer(peer_id, error, callback)
            }
        }
    }
}

#[cfg(test)]
mod tests;
