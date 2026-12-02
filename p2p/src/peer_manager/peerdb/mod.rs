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

//! Peer database
//!
//! The peer database stores:
//! - all outbound peer addresses
//! - banned addresses
//!
//! Connected peers are those peers that the [`crate::peer_manager::PeerManager`] has an active
//! connection with. Available addresses are discovered through various peer discovery mechanisms and they are
//! used by [`crate::peer_manager::PeerManager::heartbeat()`] to establish new outbound connections
//! if the actual number of active connection is less than the desired number of connections.

pub mod address_data;
pub mod address_tables;
pub mod config;
pub mod salt;
pub mod storage;
pub mod storage_impl;
mod storage_load;

use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    sync::Arc,
    time::Duration,
};

use common::{chain::ChainConfig, primitives::time::Time, time_getter::TimeGetter};
use logging::log;
use p2p_types::{bannable_address::BannableAddress, socket_address::SocketAddress};
use randomness::{Rng, RngExt as _, SliceRandom, seq::IteratorRandom};

use crate::{config::P2pConfig, net::types::OutboundPeerRole};

use self::{
    address_data::{AddressData, AddressStateTransitionTo},
    address_tables::AddressTables,
    salt::Salt,
    storage::{KnownAddressState, PeerDbStorage, PeerDbStorageWrite},
    storage_load::LoadedStorage,
};

use super::{
    address_groups::AddressGroup, ip_or_socket_address_to_peer_address,
    peerdb_common::storage::update_db,
};

pub use storage_load::{CURRENT_STORAGE_VERSION, open_storage};

/// The duration for which the recent offenses of an address are remembered across
/// reconnects. The window only needs to cover the rapid reconnects of a misbehaving peer,
/// so it's much shorter than the default discouragement duration.
const RECENT_OFFENSE_MEMORY_DURATION: Duration = Duration::from_secs(10 * 60);

/// A newly established connection inherits this fraction (as `score / divisor`) of the
/// accumulated recent offense score of its address, so that a single short-lived offense
/// isn't carried over in full, while repeated offenses still ramp up quickly.
const RECENT_OFFENSE_INHERITANCE_DIVISOR: u32 = 2;

/// Maximum discouraged addresses retained in memory and storage.
const MAX_DISCOURAGED_ADDRESSES: usize = 65_536;

/// Maximum recent-offense records retained over `RECENT_OFFENSE_MEMORY_DURATION`.
const MAX_RECENT_OFFENSES: usize = 65_536;

/// Maximum entries retained per global IPv6 `/64` prefix in discouragement and offense tables.
const MAX_ENTRIES_PER_IPV6_PREFIX: usize = 8;

fn ipv6_prefix_64(address: &BannableAddress) -> Option<[u8; 8]> {
    match address.ip_addr() {
        std::net::IpAddr::V6(v6) if !v6.is_loopback() && !v6.is_unspecified() => {
            let mut prefix = [0u8; 8];
            prefix.copy_from_slice(&v6.octets()[..8]);
            Some(prefix)
        }
        _ => None,
    }
}

fn upsert_recent_offense<K: Ord + Copy>(
    map: &mut BTreeMap<K, RecentOffense>,
    key: K,
    score: u32,
    now: Time,
    max_entries: usize,
    prefix_match: impl Fn(&K) -> bool,
    max_per_prefix: usize,
) -> u32 {
    if !map.contains_key(&key) {
        if max_per_prefix > 0 {
            let prefix_count = map.keys().filter(|existing| prefix_match(existing)).count();
            if prefix_count >= max_per_prefix
                && let Some(oldest_in_prefix) = map
                    .iter()
                    .filter(|(existing, _)| prefix_match(existing))
                    .min_by_key(|(_, offense)| offense.last_offense_time)
                    .map(|(k, _)| *k)
            {
                map.remove(&oldest_in_prefix);
            }
        }

        if map.len() >= max_entries {
            map.retain(|_, offense| {
                now.saturating_sub(offense.last_offense_time) <= RECENT_OFFENSE_MEMORY_DURATION
            });
            while map.len() >= max_entries {
                let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, offense)| offense.last_offense_time)
                    .map(|(k, _)| *k)
                else {
                    break;
                };
                map.remove(&oldest);
            }
        }
    }

    match map.entry(key) {
        Entry::Occupied(mut occupied) => {
            let offense = occupied.get_mut();
            let within_window =
                now.saturating_sub(offense.last_offense_time) <= RECENT_OFFENSE_MEMORY_DURATION;
            offense.accumulated_score = if within_window {
                offense.accumulated_score.saturating_add(score)
            } else {
                score
            };
            offense.last_offense_time = now;
            offense.accumulated_score
        }
        Entry::Vacant(vacant) => {
            vacant.insert(RecentOffense {
                accumulated_score: score,
                last_offense_time: now,
            });
            score
        }
    }
}

/// A recent offense record of a single address; see `PeerDb::recent_offenses`.
#[derive(Debug, Clone, Copy)]
struct RecentOffense {
    accumulated_score: u32,
    last_offense_time: Time,
}

pub struct PeerDb<S> {
    /// P2P configuration
    p2p_config: Arc<P2pConfig>,

    /// Map of all outbound peer addresses
    addresses: BTreeMap<SocketAddress, AddressData>,

    /// Set of addresses that have the `reserved` flag set.
    /// Used as an optimization to not iterate over the entire `addresses` map.
    /// Every listed address must exist in the `addresses` map.
    reserved_nodes: BTreeSet<SocketAddress>,

    /// Tables of "new" and "tried" addresses that control when and how the contents
    /// of the `addresses` map should be purged.
    ///
    /// Note that the number of addresses in the tables may be smaller than in the `addresses` map,
    /// because the latter always contains reserved nodes, while the tables may miss some of them.
    address_tables: AddressTables,

    /// Banned addresses along with the ban expiration time.
    banned_addresses: BTreeMap<BannableAddress, Time>,

    /// Discouraged addresses along with the discouragement expiration time.
    discouraged_addresses: BTreeMap<BannableAddress, Time>,

    /// Recent offenses (accumulated ban scores) of disconnected peers, keyed by address.
    ///
    /// Ban scores are otherwise stored per connected peer only, so without this memory a
    /// misbehaving peer could reset its ban score at will by reconnecting. Within the
    /// `RECENT_OFFENSE_MEMORY_DURATION` window, a newly established connection from the
    /// same address inherits (a part of) the accumulated score and further offenses keep
    /// accumulating, eventually leading to the address being discouraged.
    ///
    /// Like bans and discouragements this follows the address-keyed storage pattern, but
    /// unlike them it's intentionally not persisted: it only needs to cover the rapid
    /// reconnects of a running node, which don't survive a restart anyway.
    recent_offenses: BTreeMap<BannableAddress, RecentOffense>,

    /// Recent offenses aggregated per global IPv6 `/64` prefix.
    recent_ipv6_prefix_offenses: BTreeMap<[u8; 8], RecentOffense>,

    /// Anchor addresses
    anchor_addresses: BTreeSet<SocketAddress>,

    time_getter: TimeGetter,

    storage: S,

    salt: Salt,
}

impl<S: PeerDbStorage> PeerDb<S> {
    pub fn new(
        chain_config: &ChainConfig,
        p2p_config: Arc<P2pConfig>,
        time_getter: TimeGetter,
        storage: S,
        rng: &mut impl Rng,
    ) -> crate::Result<Self> {
        // Node won't start if DB loading fails!
        let LoadedStorage {
            known_addresses,
            banned_addresses,
            discouraged_addresses,
            anchor_addresses,
            salt,
        } = LoadedStorage::load_storage(
            &storage,
            &p2p_config.peer_manager_config.peerdb_config,
            rng,
        )?;

        let reserved_nodes = p2p_config
            .reserved_nodes
            .iter()
            .map(|addr| ip_or_socket_address_to_peer_address(addr, chain_config))
            .collect::<BTreeSet<_>>();
        let boot_nodes = p2p_config
            .boot_nodes
            .iter()
            .map(|addr| ip_or_socket_address_to_peer_address(addr, chain_config))
            .filter(|addr| !reserved_nodes.contains(addr))
            .collect::<BTreeSet<_>>();

        let now = time_getter.get_time();
        let mut addresses = BTreeMap::new();
        let mut address_tables =
            AddressTables::new(salt, &p2p_config.peer_manager_config.peerdb_config);

        for (addr, state) in &known_addresses {
            match *state {
                // Note: discarded_addr below will be `None` normally, but it can be `Some` if
                // address hashing logic has been changed without upping the storage version.
                // Also note that we don't update the db in such a case; this will lead to
                // some inconsistency between the db/known_addresses and the addr tables, but it
                // should resolve by itself eventually.
                KnownAddressState::Tried => {
                    let discarded_addr = address_tables.force_add_to_tried(addr);
                    if let Some(discarded_addr) = discarded_addr {
                        log::warn!("Tried address {discarded_addr} discarded when loading PeerDb");
                    }
                }
                KnownAddressState::New => {
                    let discarded_addr = address_tables.force_add_to_new(addr);
                    if let Some(discarded_addr) = discarded_addr {
                        log::warn!("New address {discarded_addr} discarded when loading PeerDb");
                    }
                }
            }

            let addr_data = AddressData::new(
                *state == KnownAddressState::Tried,
                reserved_nodes.contains(addr),
                now,
            );
            addresses.insert(*addr, addr_data);
        }

        for addr in &boot_nodes {
            if let Entry::Vacant(entry) = addresses.entry(*addr) {
                let discarded_addr = address_tables.force_add_to_new(addr);
                if let Some(discarded_addr) = discarded_addr {
                    log::info!(
                        "Previously loaded 'new' address {discarded_addr} replaced with boot address {addr} when loading PeerDb"
                    );
                }

                entry.insert(AddressData::new(false, false, now));
            }
        }

        // Note: no need to add reserved addresses to "new", because they are likely to get into
        // "tried" soon anyway (though doing so wouldn't hurt either).
        for addr in &reserved_nodes {
            if let Entry::Vacant(entry) = addresses.entry(*addr) {
                entry.insert(AddressData::new(false, true, now));
            }
        }

        Ok(Self {
            addresses,
            reserved_nodes,
            address_tables,
            banned_addresses,
            discouraged_addresses,
            recent_offenses: BTreeMap::new(),
            recent_ipv6_prefix_offenses: BTreeMap::new(),
            anchor_addresses,
            p2p_config,
            time_getter,
            storage,
            salt,
        })
    }

    pub fn salt(&self) -> Salt {
        self.salt
    }

    /// Iterator of all known addresses.
    ///
    /// Result could be shared with remote peers over network.
    pub fn known_addresses(&self) -> impl Iterator<Item = &SocketAddress> {
        self.addresses.keys()
    }

    /// Iterator of all reachable addresses.
    pub fn reachable_addresses(&self) -> impl Iterator<Item = &SocketAddress> {
        self.addresses
            .iter()
            .filter_map(|(addr, addr_data)| (!addr_data.is_unreachable()).then_some(addr))
    }

    /// Selects peer addresses for outbound connections, excluding reserved ones.
    /// Only one outbound connection is allowed per address group.
    pub fn select_non_reserved_outbound_addresses(
        &self,
        cur_outbound_conn_addr_groups: &BTreeSet<AddressGroup>,
        additional_filter: &impl Fn(&SocketAddress) -> bool,
        count: usize,
        rng: &mut impl Rng,
    ) -> Vec<SocketAddress> {
        if count == 0 {
            return Vec::new();
        }

        let now = self.time_getter.get_time();

        let filter = |addr: &&SocketAddress| match self.addresses.get(addr) {
            Some(addr_data) => {
                addr_data.connect_now(now)
                    && !addr_data.reserved()
                    && !cur_outbound_conn_addr_groups
                        .contains(&AddressGroup::from_peer_address(&addr.as_peer_address()))
                    && !self.banned_addresses.contains_key(&addr.as_bannable())
                    && !self.discouraged_addresses.contains_key(&addr.as_bannable())
                    && additional_filter(addr)
            }
            None => {
                debug_assert!(false, "Address {addr} not found in self.addresses");
                false
            }
        };

        // Note: here we want to select "new" and "tried" addresses with roughly equal probability.
        // To do so, we first select "count" addresses of each kind, shuffle the results and then
        // iteratively choose addresses from one of the vectors based on a randomly generated value.
        let mut selected_new =
            self.address_tables.new_addresses().filter(filter).sample(rng, count);
        selected_new.shuffle(rng);
        let mut selected_tried =
            self.address_tables.tried_addresses().filter(filter).sample(rng, count);
        selected_tried.shuffle(rng);

        let mut selected_new_iter = selected_new.into_iter().peekable();
        let mut selected_tried_iter = selected_tried.into_iter().peekable();
        // Only one address per address group should be returned.
        let mut addr_group_to_addr_map = BTreeMap::new();

        while addr_group_to_addr_map.len() < count {
            let have_new = selected_new_iter.peek().is_some();
            let have_tried = selected_tried_iter.peek().is_some();
            let use_new = match (have_new, have_tried) {
                (false, false) => {
                    break;
                }
                (true, true) => rng.random_bool(0.5),
                _ => have_new,
            };

            let addr = *if use_new {
                selected_new_iter.next()
            } else {
                selected_tried_iter.next()
            }
            .expect("Iterator must not be exhausted");

            addr_group_to_addr_map.insert(
                AddressGroup::from_peer_address(&addr.as_peer_address()),
                addr,
            );
        }

        addr_group_to_addr_map.values().copied().collect()
    }

    pub fn select_non_reserved_outbound_address_from_new_addr_table(
        &self,
        rng: &mut impl Rng,
    ) -> Option<SocketAddress> {
        let now = self.time_getter.get_time();

        self.address_tables
            .new_addresses()
            .filter(|addr| match self.addresses.get(addr) {
                Some(addr_data) => {
                    addr_data.connect_now(now)
                        && !addr_data.reserved()
                        && !self.is_address_banned_or_discouraged(&addr.as_bannable())
                }
                None => {
                    debug_assert!(false, "Address {addr} not found in self.addresses");
                    false
                }
            })
            .copied()
            .choose(rng)
    }

    /// Selects reserved peer addresses for outbound connections
    pub fn select_reserved_outbound_addresses(
        &self,
        additional_filter: &impl Fn(&SocketAddress) -> bool,
    ) -> Vec<SocketAddress> {
        let now = self.time_getter.get_time();
        self.reserved_nodes
            .iter()
            .filter_map(|addr| {
                let address_data = self
                    .addresses
                    .get(addr)
                    .expect("reserved nodes must always be in the addresses map");
                (address_data.connect_now(now) && additional_filter(addr)).then_some(*addr)
            })
            .collect()
    }

    /// Perform the PeerDb maintenance
    pub fn heartbeat(&mut self) {
        let now = self.time_getter.get_time();

        let mut expired_known = Vec::new();
        self.addresses.retain(|addr, address_data| {
            let retain = address_data.retain(now);
            if !retain {
                self.address_tables.remove(addr);
                expired_known.push(*addr);
            }
            retain
        });

        let mut expired_banned = Vec::new();
        self.banned_addresses.retain(|addr, banned_till| {
            let banned = now < *banned_till;
            if !banned {
                expired_banned.push(*addr);
            }
            banned
        });

        let mut expired_discouraged = Vec::new();
        self.discouraged_addresses.retain(|addr, discouraged_till| {
            let discouraged = now < *discouraged_till;
            if !discouraged {
                expired_discouraged.push(*addr);
            }
            discouraged
        });

        let has_expired = !expired_known.is_empty()
            || !expired_banned.is_empty()
            || !expired_discouraged.is_empty();
        if has_expired
            && let Err(err) = update_db(&self.storage, |tx| {
                for addr in &expired_known {
                    tx.del_known_address(addr)?;
                }
                for addr in &expired_banned {
                    tx.del_banned_address(addr)?;
                }
                for addr in &expired_discouraged {
                    tx.del_discouraged_address(addr)?;
                }
                crate::Result::Ok(())
            })
        {
            log::error!("DB failure during PeerDb heartbeat cleanup: {err}");
        }

        self.recent_offenses.retain(|_addr, offense| {
            now.saturating_sub(offense.last_offense_time) <= RECENT_OFFENSE_MEMORY_DURATION
        });
        self.recent_ipv6_prefix_offenses.retain(|_prefix, offense| {
            now.saturating_sub(offense.last_offense_time) <= RECENT_OFFENSE_MEMORY_DURATION
        });
    }

    /// Add a new peer address
    pub fn peer_discovered(&mut self, address: SocketAddress) -> bool {
        let is_new = !self.addresses.contains_key(&address);

        if is_new {
            log::debug!("New address discovered: {address}");

            debug_assert!(
                !self.address_tables.have_addr(&address),
                "Address {address} is in 'address_tables' but not in 'addresses'"
            );

            if self.add_addr_to_new(&address) {
                self.addresses.insert(
                    address,
                    AddressData::new(false, false, self.time_getter.get_time()),
                );
            }
        }

        is_new
    }

    /// Report outbound connection failure
    ///
    /// When [`crate::peer_manager::PeerManager::heartbeat()`] has initiated an outbound connection
    /// and the connection is refused, it's reported back to the `PeerDb` so it marks the address as unreachable.
    pub fn report_outbound_failure(&mut self, address: SocketAddress, rng: &mut impl Rng) {
        self.change_address_state(address, AddressStateTransitionTo::ConnectionFailed, rng);

        // Note: if the failed connection is a manual one, the address won't be in the addr tables,
        // but the 'change_address_state' call above will insert it into self.addresses.
        // We don't consider this a problem though.
        // The same happens in outbound_peer_disconnected too.
    }

    /// Mark peer as connected
    ///
    /// After `PeerManager` has established an outbound connection, it informs `PeerDb` about it.
    pub fn outbound_peer_connected(
        &mut self,
        address: SocketAddress,
        peer_role: OutboundPeerRole,
        rng: &mut impl Rng,
    ) {
        self.change_address_state(
            address,
            AddressStateTransitionTo::Connected { peer_role },
            rng,
        );
        self.move_addr_to_tried(&address);
    }

    /// Handle peer disconnect event with unspecified reason
    pub fn outbound_peer_disconnected(&mut self, address: SocketAddress, rng: &mut impl Rng) {
        self.change_address_state(address, AddressStateTransitionTo::Disconnected, rng);
    }

    /// Report that the peer has sent us a message other than the one indicating an intent to disconnect.
    pub fn outbound_peer_had_activity(&mut self, address: SocketAddress, rng: &mut impl Rng) {
        self.change_address_state(address, AddressStateTransitionTo::HadActivity, rng);
    }

    pub fn remove_address(&mut self, address: &SocketAddress) {
        if !self.reserved_nodes.contains(address) {
            self.addresses.remove(address);
        }
        self.address_tables.remove(address);

        if let Err(err) = update_db(&self.storage, |tx| tx.del_known_address(address)) {
            log::error!("DB failure when removing known address {address}: {err}");
        }
    }

    fn move_addr_to_tried(&mut self, address: &SocketAddress) {
        let move_result = self.address_tables.move_to_tried(address);
        let (addr_moved_to_new, discarded_addr) = match move_result {
            None => (None, None),
            Some(address_tables::MoveToTriedSideEffects {
                addr_moved_to_new,
                discarded_new_addr,
            }) => (Some(addr_moved_to_new), discarded_new_addr),
        };

        debug_assert!(discarded_addr != Some(*address));

        if let Err(err) = update_db(&self.storage, |tx| {
            tx.add_known_address(address, KnownAddressState::Tried)?;

            if let Some(addr_moved_to_new) = addr_moved_to_new {
                tx.add_known_address(&addr_moved_to_new, KnownAddressState::New)?;
            }

            crate::Result::Ok(())
        }) {
            log::error!("DB failure when updating known addresses for {address}: {err}");
        }

        self.remove_from_addresses_if_some_non_reserved(discarded_addr);
    }

    fn add_addr_to_new(&mut self, address: &SocketAddress) -> bool {
        let outcome = self.address_tables.move_to_new(address, |existing_addr| {
            Self::can_discard_addr_in_new(&self.addresses, &existing_addr)
        });

        match outcome {
            address_tables::MoveToNewOutcome::Succeeded { prev_addr } => {
                if let Err(err) = update_db(&self.storage, |tx| {
                    tx.add_known_address(address, KnownAddressState::New)
                }) {
                    log::error!("DB failure when updating known address {address}: {err}");
                }

                self.remove_from_addresses_if_some_non_reserved(prev_addr);
                true
            }
            address_tables::MoveToNewOutcome::Cancelled => false,
        }
    }

    fn can_discard_addr_in_new(
        cur_addresses: &BTreeMap<SocketAddress, AddressData>,
        address: &SocketAddress,
    ) -> bool {
        if let Some(existing_addr_data) = cur_addresses.get(address) {
            // TODO:
            // 1) also allow removing addresses with next_connect_after too far in
            // the future?
            // 2) also store last_seen_time in AddressData to be able to remove addresses
            // that haven't been advertised in a while?
            // 3) also store last_connect_time in AddressData to avoid removing addresses
            // that we've recently connected to?
            // 4) Allow removing banned/discouraged addresses?
            existing_addr_data.reserved() || existing_addr_data.is_unreachable()
        } else {
            debug_assert!(
                false,
                "Address {address} is assumed to be in 'address_tables' but it's not in 'addresses'"
            );
            true
        }
    }

    // Note: this function assumes that the address has already been removed from `address_tables`.
    fn remove_from_addresses_if_some_non_reserved(&mut self, address: Option<SocketAddress>) {
        if let Some(address) = address
            && !self.reserved_nodes.contains(&address)
        {
            self.addresses.remove(&address);

            if let Err(err) = update_db(&self.storage, |tx| tx.del_known_address(&address)) {
                log::error!("DB failure when deleting known address {address}: {err}");
            }
        }
    }

    fn change_address_state(
        &mut self,
        address: SocketAddress,
        transition: AddressStateTransitionTo,
        rng: &mut impl Rng,
    ) {
        let now = self.time_getter.get_time();

        // Make sure the address always exists.
        // It's needed because unknown addresses may be reported after RPC connect requests.
        let address_data = self
            .addresses
            .entry(address)
            .or_insert_with(|| AddressData::new(false, false, now));

        let old_state = address_data.state().clone();

        address_data.transition_to(transition, now, rng);

        log::debug!(
            "Address {} state changed: {:?}, old state = {:?}, new state = {:?}",
            address,
            transition,
            old_state,
            address_data.state()
        );
    }

    pub fn is_reserved_node(&self, address: &SocketAddress) -> bool {
        self.reserved_nodes.contains(address)
    }

    pub fn get_reserved_nodes(&self) -> impl Iterator<Item = SocketAddress> + '_ {
        self.reserved_nodes.iter().copied()
    }

    pub fn add_reserved_node(&mut self, address: SocketAddress, rng: &mut impl Rng) {
        self.change_address_state(address, AddressStateTransitionTo::SetReserved, rng);
        self.reserved_nodes.insert(address);
    }

    pub fn remove_reserved_node(&mut self, address: SocketAddress, rng: &mut impl Rng) {
        self.change_address_state(address, AddressStateTransitionTo::UnsetReserved, rng);
        self.reserved_nodes.remove(&address);
    }

    /// Checks if the given address is banned
    pub fn is_address_banned(&self, address: &BannableAddress) -> bool {
        self.banned_addresses.contains_key(address)
    }

    pub fn list_banned(&self) -> impl Iterator<Item = (BannableAddress, Time)> + '_ {
        self.banned_addresses.iter().map(|(addr, time)| (*addr, *time))
    }

    /// Changes the address state to banned
    pub fn ban(&mut self, address: BannableAddress, duration: Duration) {
        let ban_till = self.time_getter.get_time().saturating_duration_add(duration);

        if let Err(err) = update_db(&self.storage, |tx| {
            tx.add_banned_address(&address, ban_till)
        }) {
            log::error!("DB failure when adding banned address {address}: {err}");
        }

        self.banned_addresses.insert(address, ban_till);
    }

    pub fn unban(&mut self, address: &BannableAddress) -> crate::Result<()> {
        update_db(&self.storage, |tx| tx.del_banned_address(address))?;
        self.banned_addresses.remove(address);
        Ok(())
    }

    /// Checks if the given address is discouraged
    pub fn is_address_discouraged(&self, address: &BannableAddress) -> bool {
        self.discouraged_addresses.contains_key(address)
    }

    pub fn list_discouraged(&self) -> impl Iterator<Item = (BannableAddress, Time)> + '_ {
        self.discouraged_addresses.iter().map(|(addr, time)| (*addr, *time))
    }

    /// Changes the address state to discouraged
    pub fn discourage(&mut self, address: BannableAddress) {
        self.discourage_with_max(address, MAX_DISCOURAGED_ADDRESSES);
    }

    /// Changes the address state to discouraged only if it is not already actively
    /// discouraged, avoiding redundant storage writes on repeat offenses.
    pub fn discourage_if_needed(&mut self, address: BannableAddress) {
        let now = self.time_getter.get_time();
        if self.discouraged_addresses.get(&address).is_some_and(|till| now < *till) {
            return;
        }
        self.discourage(address);
    }

    fn discourage_with_max(&mut self, address: BannableAddress, max_entries: usize) {
        let now = self.time_getter.get_time();
        let discourage_till =
            now.saturating_duration_add(*self.p2p_config.ban_config.discouragement_duration);

        let mut evicted = BTreeSet::new();
        if !self.discouraged_addresses.contains_key(&address) {
            // Cap per-`/64` slots for global IPv6 first so one `/64` allocation cannot crowd
            // out unrelated IPv4/IPv6 discouragements.
            if let Some(target_prefix) = ipv6_prefix_64(&address) {
                let max_per_prefix = MAX_ENTRIES_PER_IPV6_PREFIX.min(max_entries.max(1));
                for (addr, till) in &self.discouraged_addresses {
                    if *till <= now && ipv6_prefix_64(addr) == Some(target_prefix) {
                        evicted.insert(*addr);
                    }
                }
                while self
                    .discouraged_addresses
                    .keys()
                    .filter(|addr| {
                        ipv6_prefix_64(addr) == Some(target_prefix) && !evicted.contains(addr)
                    })
                    .count()
                    >= max_per_prefix
                {
                    let Some(oldest_in_prefix) = self
                        .discouraged_addresses
                        .iter()
                        .filter(|(addr, _)| {
                            ipv6_prefix_64(addr) == Some(target_prefix) && !evicted.contains(addr)
                        })
                        .min_by_key(|(_, till)| *till)
                        .map(|(addr, _)| *addr)
                    else {
                        break;
                    };
                    evicted.insert(oldest_in_prefix);
                }
            }

            if self.discouraged_addresses.len().saturating_sub(evicted.len()) >= max_entries {
                for (addr, till) in &self.discouraged_addresses {
                    if *till <= now {
                        evicted.insert(*addr);
                    }
                }
                while self.discouraged_addresses.len().saturating_sub(evicted.len()) >= max_entries
                {
                    let Some(oldest) = self
                        .discouraged_addresses
                        .iter()
                        .filter(|(addr, _)| !evicted.contains(addr))
                        .min_by_key(|(_, till)| *till)
                        .map(|(addr, _)| *addr)
                    else {
                        break;
                    };
                    evicted.insert(oldest);
                }
            }
        }

        if let Err(err) = update_db(&self.storage, |tx| {
            for old in &evicted {
                tx.del_discouraged_address(old)?;
            }
            tx.add_discouraged_address(&address, discourage_till)
        }) {
            log::error!("DB failure when updating discouraged addresses for {address}: {err}");
        }

        for old in evicted {
            self.discouraged_addresses.remove(&old);
        }
        self.discouraged_addresses.insert(address, discourage_till);
    }

    pub fn undiscourage(&mut self, address: &BannableAddress) -> crate::Result<()> {
        update_db(&self.storage, |tx| tx.del_discouraged_address(address))?;
        self.discouraged_addresses.remove(address);
        Ok(())
    }

    /// Record an offense of a peer at `address` with the given ban score.
    ///
    /// The scores accumulate within the `RECENT_OFFENSE_MEMORY_DURATION` window since the
    /// last recorded offense (a stale record is replaced); the total accumulated score is
    /// returned, so the caller can discourage the address once it reaches the threshold.
    /// Peers are discouraged while connected, so this is only meant for the scores of
    /// disconnected peers and for the offenses observed outside of connections (like
    /// failed handshakes); see also `inherited_recent_offense_score`.
    pub fn record_recent_offense(&mut self, address: BannableAddress, score: u32) -> u32 {
        self.record_recent_offense_with_max(address, score, MAX_RECENT_OFFENSES)
    }

    fn record_recent_offense_with_max(
        &mut self,
        address: BannableAddress,
        score: u32,
        max_entries: usize,
    ) -> u32 {
        if score == 0 {
            return 0;
        }

        let now = self.time_getter.get_time();
        let target_prefix = ipv6_prefix_64(&address);
        let max_per_prefix = MAX_ENTRIES_PER_IPV6_PREFIX.min(max_entries.max(1));
        let addr_score = upsert_recent_offense(
            &mut self.recent_offenses,
            address,
            score,
            now,
            max_entries,
            |existing| target_prefix.is_some() && ipv6_prefix_64(existing) == target_prefix,
            if target_prefix.is_some() {
                max_per_prefix
            } else {
                0
            },
        );
        let prefix_score = target_prefix.map_or(0, |prefix| {
            upsert_recent_offense(
                &mut self.recent_ipv6_prefix_offenses,
                prefix,
                score,
                now,
                max_entries,
                |_| false,
                0,
            )
        });
        addr_score.max(prefix_score)
    }

    /// Returns (a part of) the accumulated recent offense score of the address that a
    /// newly established connection from this address should inherit, or 0 if there is no
    /// fresh offense memory for it. See also `record_recent_offense`.
    pub fn inherited_recent_offense_score(&self, address: &BannableAddress) -> u32 {
        let now = self.time_getter.get_time();
        let inherited = |offense: &RecentOffense| {
            if now.saturating_sub(offense.last_offense_time) <= RECENT_OFFENSE_MEMORY_DURATION {
                offense.accumulated_score / RECENT_OFFENSE_INHERITANCE_DIVISOR
            } else {
                0
            }
        };

        let addr_score = self.recent_offenses.get(address).map_or(0, inherited);
        let prefix_score = ipv6_prefix_64(address)
            .and_then(|prefix| self.recent_ipv6_prefix_offenses.get(&prefix))
            .map_or(0, inherited);
        addr_score.max(prefix_score)
    }

    pub fn is_address_banned_or_discouraged(&self, address: &BannableAddress) -> bool {
        self.is_address_banned(address) || self.is_address_discouraged(address)
    }

    pub fn anchors(&self) -> &BTreeSet<SocketAddress> {
        &self.anchor_addresses
    }

    pub fn set_anchors(&mut self, anchor_addresses: BTreeSet<SocketAddress>) {
        if self.anchor_addresses == anchor_addresses {
            return;
        }
        if let Err(err) = update_db(&self.storage, |tx| {
            for address in self.anchor_addresses.difference(&anchor_addresses) {
                log::debug!("Remove anchor peer {address}");
                tx.del_anchor_address(address)?;
            }
            for address in anchor_addresses.difference(&self.anchor_addresses) {
                log::debug!("Add anchor peer {address}");
                tx.add_anchor_address(address)?;
            }
            crate::Result::Ok(())
        }) {
            log::error!("DB failure when updating anchor addresses: {err}");
        }
        self.anchor_addresses = anchor_addresses;
    }

    pub fn known_addresses_count(&self) -> usize {
        self.addresses.len()
    }

    #[cfg(test)]
    pub fn address_tables(&self) -> &AddressTables {
        &self.address_tables
    }

    #[cfg(test)]
    pub fn address_tables_mut(&mut self) -> &mut AddressTables {
        &mut self.address_tables
    }
}

pub trait PeerDbInterface {
    fn is_address_banned(&self, address: &BannableAddress) -> bool;
    fn is_address_discouraged(&self, address: &BannableAddress) -> bool;

    /// See `PeerDb::record_recent_offense`
    fn record_recent_offense(&mut self, address: BannableAddress, score: u32) -> u32;

    /// See `PeerDb::inherited_recent_offense_score`
    fn inherited_recent_offense_score(&self, address: &BannableAddress) -> u32;

    fn peer_discovered(&mut self, address: SocketAddress);

    fn address_data(&self, address: &SocketAddress) -> Option<&AddressData>;
    fn address_data_mut(&mut self, address: &SocketAddress) -> Option<&mut AddressData>;
}

impl<S: PeerDbStorage> PeerDbInterface for PeerDb<S> {
    fn is_address_banned(&self, address: &BannableAddress) -> bool {
        self.is_address_banned(address)
    }

    fn is_address_discouraged(&self, address: &BannableAddress) -> bool {
        self.is_address_discouraged(address)
    }

    fn record_recent_offense(&mut self, address: BannableAddress, score: u32) -> u32 {
        PeerDb::record_recent_offense(self, address, score)
    }

    fn inherited_recent_offense_score(&self, address: &BannableAddress) -> u32 {
        PeerDb::inherited_recent_offense_score(self, address)
    }

    fn peer_discovered(&mut self, address: SocketAddress) {
        self.peer_discovered(address);
    }

    fn address_data(&self, address: &SocketAddress) -> Option<&AddressData> {
        self.addresses.get(address)
    }

    fn address_data_mut(&mut self, address: &SocketAddress) -> Option<&mut AddressData> {
        self.addresses.get_mut(address)
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub mod test_utils {
    pub use super::address_tables::test_utils::*;

    use super::*;

    pub fn make_non_colliding_addresses_for_peer_db<S: PeerDbStorage>(
        peer_db: &PeerDb<S>,
        count: usize,
        rng: &mut impl Rng,
    ) -> Vec<SocketAddress> {
        make_non_colliding_addresses(
            &[
                peer_db.address_tables().new_addr_table(),
                peer_db.address_tables().tried_addr_table(),
            ],
            count,
            rng,
        )
    }

    pub fn make_non_colliding_addresses_for_peer_db_in_distinct_addr_groups<S: PeerDbStorage>(
        peer_db: &PeerDb<S>,
        count: usize,
        rng: &mut impl Rng,
    ) -> Vec<SocketAddress> {
        make_non_colliding_addresses_in_distinct_addr_groups(
            &[
                peer_db.address_tables().new_addr_table(),
                peer_db.address_tables().tried_addr_table(),
            ],
            count,
            rng,
        )
    }
}
