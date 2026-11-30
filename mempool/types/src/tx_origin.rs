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

use p2p_types::{bannable_address::BannableAddress, peer_id::PeerId};

/// Tracks where a transaction originates
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
pub enum TxOrigin {
    /// Transaction originates locally
    Local(LocalTxOrigin),

    /// Transaction was received from a peer.
    Remote(RemoteTxOrigin),
}

impl From<LocalTxOrigin> for TxOrigin {
    fn from(value: LocalTxOrigin) -> Self {
        Self::Local(value)
    }
}

impl From<RemoteTxOrigin> for TxOrigin {
    fn from(value: RemoteTxOrigin) -> Self {
        Self::Remote(value)
    }
}

/// Signifies transaction originates in our local node
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
pub enum LocalTxOrigin {
    /// Transaction was submitted directly to local node's mempool.
    /// It should not be propagated further.
    Mempool,

    /// Transaction was submitted to the mempool via local node's P2P subsystem.
    /// It should be propagated if valid.
    P2p,

    /// Transaction was in a block but moved into the mempool upon a reorg.
    /// It should not be propagated further.
    PastBlock,
}

/// Transaction was received from a peer.
///
/// If it eventually turns out to be valid, it should be propagated further to other peers.
/// If it's not valid, the original peer should be penalized as appropriate.
///
/// Identity note: equality and ordering treat an inbound origin as the remote *address*
/// (see [`RemoteTxOrigin::inbound_addr`]), not as the connection. Inbound peers get a fresh
/// [`PeerId`] per connection, so keying per-peer resource reservations (the orphan pool
/// quota) by connection identity would let an adversary multiply the quota by opening more
/// connections from one address. Grouping by the canonical address keeps the quota bounded
/// per network endpoint, mirroring how [`BannableAddress`] keys bans. The [`PeerId`] is
/// still stored and shown for every origin: punishment, event reporting and disconnect
/// cleanup operate on the connection.
#[derive(Debug, Clone, Copy)]
pub struct RemoteTxOrigin {
    peer_id: PeerId,
    /// The canonical remote IP of an inbound connection; `None` for outbound peers, which
    /// stay keyed by [`PeerId`] (they carry the node's chosen, larger transaction feed).
    inbound_addr: Option<BannableAddress>,
}

impl RemoteTxOrigin {
    /// Origin of a transaction submitted by an outbound (node-selected) peer, or by a
    /// peer whose connection address is not tracked.
    pub const fn new(peer_id: PeerId) -> Self {
        Self {
            peer_id,
            inbound_addr: None,
        }
    }

    /// Origin of a transaction submitted over an inbound connection at `addr`. All
    /// inbound origins from one address compare equal (see the `Ord`/`Eq` impls), so the
    /// mempool's per-peer reservations count them as one peer.
    pub const fn inbound(peer_id: PeerId, addr: BannableAddress) -> Self {
        Self {
            peer_id,
            inbound_addr: Some(addr),
        }
    }

    pub const fn peer_id(self) -> PeerId {
        self.peer_id
    }

    /// The canonical remote IP for inbound connections; `None` for outbound peers.
    pub const fn inbound_addr(self) -> Option<BannableAddress> {
        self.inbound_addr
    }
}

// Not derived: two inbound origins from the same address must compare equal even though
// their connections (and thus peer IDs) differ; see the struct docs.
impl PartialEq for RemoteTxOrigin {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == std::cmp::Ordering::Equal
    }
}

impl Eq for RemoteTxOrigin {}

impl PartialOrd for RemoteTxOrigin {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for RemoteTxOrigin {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Group inbound origins by address and outbound origins by peer. The relation is a
        // total order: origins of different classes compare by class first, so `Eq` and
        // `Ord` agree and map/set keys stay consistent.
        match (self.inbound_addr, other.inbound_addr) {
            (Some(a), Some(b)) => a.cmp(&b),
            (None, None) => self.peer_id.cmp(&other.peer_id),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
        }
    }
}

impl std::fmt::Display for TxOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TxOrigin::Local(origin) => origin.fmt(f),
            TxOrigin::Remote(origin) => origin.fmt(f),
        }
    }
}

impl std::fmt::Display for LocalTxOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mempool => write!(f, "local node mempool"),
            Self::P2p => write!(f, "local node p2p"),
            Self::PastBlock => write!(f, "reorged-out block"),
        }
    }
}

impl std::fmt::Display for RemoteTxOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "peer node {}", self.peer_id)
    }
}

/// Marker for origin types
pub trait IsOrigin: Copy + Eq + Ord + std::fmt::Debug + seal::IsOrigin {}
impl IsOrigin for TxOrigin {}
impl IsOrigin for LocalTxOrigin {}
impl IsOrigin for RemoteTxOrigin {}

mod seal {
    pub trait IsOrigin {}
    impl IsOrigin for super::TxOrigin {}
    impl IsOrigin for super::LocalTxOrigin {}
    impl IsOrigin for super::RemoteTxOrigin {}
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::{IpAddr, Ipv4Addr};

    use super::RemoteTxOrigin;
    use crate::tx_origin::TxOrigin;
    use p2p_types::{bannable_address::BannableAddress, peer_id::PeerId};

    fn ip(octets: [u8; 4]) -> BannableAddress {
        BannableAddress::new(IpAddr::V4(Ipv4Addr::from(octets)))
    }

    fn inbound(peer: u64, addr: BannableAddress) -> TxOrigin {
        TxOrigin::Remote(RemoteTxOrigin::inbound(PeerId::from_u64(peer), addr))
    }

    fn outbound(peer: u64) -> TxOrigin {
        TxOrigin::Remote(RemoteTxOrigin::new(PeerId::from_u64(peer)))
    }

    /// Two connections from one address must land on one reservation key, whatever peer
    /// IDs the connections were assigned, or fresh connections would multiply the quota.
    #[test]
    fn inbound_origins_from_one_ip_share_one_key() {
        assert_eq!(
            inbound(1, ip([192, 0, 2, 1])),
            inbound(2, ip([192, 0, 2, 1]))
        );
        assert_eq!(
            inbound(1, ip([192, 0, 2, 1])),
            inbound(1, ip([192, 0, 2, 1]))
        );
        assert_ne!(
            inbound(1, ip([192, 0, 2, 1])),
            inbound(1, ip([192, 0, 2, 2]))
        );
        assert_ne!(
            inbound(1, ip([192, 0, 2, 1])),
            inbound(2, ip([192, 0, 2, 2]))
        );
    }

    #[test]
    fn outbound_origins_stay_keyed_by_peer_id() {
        assert_ne!(outbound(1), outbound(2));
        assert_eq!(outbound(1), outbound(1));
    }

    /// An inbound and an outbound origin must never collapse onto one key, even for the
    /// same address/peer combination, so an outbound peer's larger quota cannot be
    /// reached through an inbound connection and vice versa.
    #[test]
    fn inbound_and_outbound_origins_never_collide() {
        assert_ne!(inbound(1, ip([192, 0, 2, 1])), outbound(1));
        assert_ne!(inbound(2, ip([192, 0, 2, 1])), outbound(1));
        assert_ne!(inbound(1, ip([192, 0, 2, 1])), outbound(2));
    }

    /// The peer ID and address are still carried, for punishment, event reporting and
    /// disconnect cleanup, which operate on the connection.
    #[test]
    fn origins_keep_the_connection_identity() {
        let origin = RemoteTxOrigin::inbound(PeerId::from_u64(7), ip([192, 0, 2, 1]));
        assert_eq!(origin.peer_id(), PeerId::from_u64(7));
        assert_eq!(origin.inbound_addr(), Some(ip([192, 0, 2, 1])));

        let origin = RemoteTxOrigin::new(PeerId::from_u64(7));
        assert_eq!(origin.peer_id(), PeerId::from_u64(7));
        assert_eq!(origin.inbound_addr(), None);
    }

    /// Map/set keys rely on `Eq` and `Ord` agreeing; a mismatch would corrupt the
    /// orphan pool's per-origin accounting.
    #[test]
    fn ordering_agrees_with_equality_across_classes() {
        let origins = [
            inbound(1, ip([192, 0, 2, 2])),
            inbound(2, ip([192, 0, 2, 2])), // same key as the first
            inbound(1, ip([192, 0, 2, 1])),
            outbound(1),
            outbound(2),
        ];
        for a in &origins {
            for b in &origins {
                let equal = a == b;
                assert_eq!(equal, a.cmp(b) == std::cmp::Ordering::Equal);
                assert_eq!(equal, b.cmp(a) == std::cmp::Ordering::Equal);
            }
        }

        // One key per distinct address/peer, deduplicated by the set.
        let set: BTreeSet<_> = origins.into_iter().collect();
        assert_eq!(set.len(), 4);
    }
}
