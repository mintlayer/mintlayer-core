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

//! Node-wide accounting of the egress bytes queued for the connected peers.
//!
//! The egress path bounds the data buffered per peer in message counts (the backend event
//! queue and the socket writer queue), which lets the aggregate buffered data scale with
//! the number of peer slots. This budget adds a node-wide bound in bytes: the backend
//! accounts the encoded size of every message it enqueues for a peer
//! ([`EgressByteBudget::try_account`]; the handshake and disconnection-control writes
//! bypass the budget, being small, bounded, and infrequent) and the socket writer task
//! releases the bytes once the message has been written out
//! ([`EgressByteBudget::release`]); whatever is still queued for a peer is released when
//! the connection is torn down ([`EgressByteBudget::release_all_for_peer`]). A message
//! that doesn't fit into the remaining budget is not enqueued; see
//! `Backend::send_message` for the handling.

use std::{collections::HashMap, sync::Mutex};

use utils::debug_panic_or_log;

use crate::types::peer_id::PeerId;

#[derive(Debug, Default)]
struct EgressByteBudgetState {
    /// The total number of egress bytes currently queued for all peers.
    total_bytes: u64,
    /// The number of egress bytes currently queued for each peer, i.e. the bytes of the
    /// messages accounted for the peer that haven't been written to its socket yet.
    /// A peer's entry is removed once all of its bytes are released.
    per_peer_bytes: HashMap<PeerId, u64>,
}

/// See the [module documentation](self).
#[derive(Debug)]
pub(crate) struct EgressByteBudget {
    /// The maximum of `total_bytes` in the state.
    max_total_bytes: u64,
    state: Mutex<EgressByteBudgetState>,
}

impl EgressByteBudget {
    pub(crate) fn new(max_total_bytes: u64) -> Self {
        Self {
            max_total_bytes,
            state: Mutex::new(EgressByteBudgetState::default()),
        }
    }

    /// Account `bytes` of a message queued for `peer_id` against the budget.
    ///
    /// Returns `false` (accounting nothing) if the bytes don't fit into the remaining
    /// budget, i.e. if the total queued bytes would exceed the budget.
    pub(crate) fn try_account(&self, peer_id: PeerId, bytes: u64) -> bool {
        let mut state = self.state.lock().expect("Mutex is not poisoned");

        if state.total_bytes.saturating_add(bytes) > self.max_total_bytes {
            return false;
        }

        state.total_bytes += bytes;
        *state.per_peer_bytes.entry(peer_id).or_default() += bytes;
        true
    }

    /// Release `bytes` of a message for `peer_id` that has left the queues, i.e. that has
    /// been written to the peer's socket.
    ///
    /// A no-op if the peer has no accounted bytes left, which happens when the connection
    /// has already been torn down (see `release_all_for_peer`).
    pub(crate) fn release(&self, peer_id: PeerId, bytes: u64) {
        let mut state = self.state.lock().expect("Mutex is not poisoned");

        let new_peer_bytes = match state.per_peer_bytes.get_mut(&peer_id) {
            Some(peer_bytes) => {
                // Every released byte must have been accounted for this peer before.
                let new_peer_bytes = peer_bytes.checked_sub(bytes).unwrap_or_else(|| {
                    debug_panic_or_log!("Egress byte accounting underflow for peer {peer_id}");
                    0
                });
                *peer_bytes = new_peer_bytes;
                new_peer_bytes
            }
            None => return,
        };

        state.total_bytes = state.total_bytes.saturating_sub(bytes);

        if new_peer_bytes == 0 {
            state.per_peer_bytes.remove(&peer_id);
        }
    }

    /// Release all the bytes still queued for `peer_id`; called on the connection teardown,
    /// when the messages that haven't been written out are dropped along with the
    /// connection. Repeated calls are no-ops.
    pub(crate) fn release_all_for_peer(&self, peer_id: PeerId) {
        let mut state = self.state.lock().expect("Mutex is not poisoned");

        if let Some(peer_bytes) = state.per_peer_bytes.remove(&peer_id) {
            state.total_bytes = state.total_bytes.saturating_sub(peer_bytes);
        }
    }

    /// A consistent snapshot of the accounts used by the budget-exhaustion handling in
    /// `Backend::send_message`: the bytes currently queued for `peer_id` (zero if the
    /// peer has no account) and the peer that has the most bytes queued (which may be
    /// `peer_id` itself), used to tell the likely non-reading culprit of the budget
    /// exhaustion from an innocent peer whose message just doesn't fit into the remaining
    /// budget.
    pub(crate) fn own_and_largest_accounts(&self, peer_id: PeerId) -> (u64, Option<(PeerId, u64)>) {
        let state = self.state.lock().expect("Mutex is not poisoned");

        let own_bytes = state.per_peer_bytes.get(&peer_id).copied().unwrap_or(0);
        let largest_account = state
            .per_peer_bytes
            .iter()
            .map(|(peer, bytes)| (*peer, *bytes))
            .max_by_key(|(_, bytes)| *bytes);

        (own_bytes, largest_account)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Check that the accounting stops at the budget boundary and that the per-peer
    // accounts add up to the total.
    #[test]
    fn accounting_stops_at_the_limit() {
        let budget = EgressByteBudget::new(100);

        assert!(budget.try_account(PeerId::new(), 60));
        assert!(budget.try_account(PeerId::new(), 40));
        // The budget is exhausted; neither the old nor a new peer can queue more.
        assert!(!budget.try_account(PeerId::new(), 1));
        assert!(!budget.try_account(PeerId::new(), 100));

        let state = budget.state.lock().expect("Mutex is not poisoned");
        assert_eq!(state.total_bytes, 100);
        assert_eq!(state.per_peer_bytes.values().copied().sum::<u64>(), 100);
    }

    // Check that releasing the bytes of written messages frees the budget for new
    // messages.
    #[test]
    fn release_frees_the_budget() {
        let peer1 = PeerId::new();
        let peer2 = PeerId::new();
        let budget = EgressByteBudget::new(100);

        assert!(budget.try_account(peer1, 100));
        assert!(!budget.try_account(peer2, 1));

        // One of peer1's messages is written out, making room for peer2's message.
        budget.release(peer1, 40);
        assert!(budget.try_account(peer2, 40));
        // Still no room for more.
        assert!(!budget.try_account(peer1, 21));

        let state = budget.state.lock().expect("Mutex is not poisoned");
        assert_eq!(state.total_bytes, 100);
        assert_eq!(state.per_peer_bytes[&peer1], 60);
        assert_eq!(state.per_peer_bytes[&peer2], 40);
    }

    // Check that the connection teardown releases everything still queued for the peer
    // and that it's idempotent.
    #[test]
    fn release_all_for_peer_frees_the_whole_account() {
        let peer1 = PeerId::new();
        let peer2 = PeerId::new();
        let budget = EgressByteBudget::new(100);

        assert!(budget.try_account(peer1, 60));
        assert!(budget.try_account(peer2, 40));
        assert!(!budget.try_account(peer1, 1));

        // Peer1's connection is torn down while some of its messages are written out.
        budget.release(peer1, 20);
        budget.release_all_for_peer(peer1);
        // Repeated calls and releases of already released bytes must be no-ops.
        budget.release_all_for_peer(peer1);
        budget.release(peer1, 40);

        {
            let state = budget.state.lock().expect("Mutex is not poisoned");
            assert_eq!(state.total_bytes, 40);
            assert!(!state.per_peer_bytes.contains_key(&peer1));
        }

        // The freed account is usable again.
        assert!(budget.try_account(peer1, 60));
    }

    // Check that a release for a peer without an account (e.g. one whose connection has
    // already been torn down) doesn't change the accounting.
    #[test]
    fn release_of_an_unknown_peer_is_a_no_op() {
        let peer1 = PeerId::new();
        let budget = EgressByteBudget::new(100);

        assert!(budget.try_account(peer1, 60));
        budget.release(PeerId::new(), 100);
        budget.release_all_for_peer(peer1);
        budget.release(peer1, 1);
        budget.release_all_for_peer(PeerId::new());

        let state = budget.state.lock().expect("Mutex is not poisoned");
        assert_eq!(state.total_bytes, 0);
        assert!(state.per_peer_bytes.is_empty());
    }

    // Check the account snapshot used by the budget-exhaustion handling (see
    // `Backend::handle_egress_budget_exhaustion`).
    #[test]
    fn own_and_largest_accounts_snapshot() {
        let peer1 = PeerId::new();
        let peer2 = PeerId::new();
        let budget = EgressByteBudget::new(100);

        // No accounts yet.
        assert_eq!(budget.own_and_largest_accounts(peer1), (0, None));

        budget.try_account(peer1, 30);
        budget.try_account(peer2, 50);
        assert_eq!(
            budget.own_and_largest_accounts(peer1),
            (30, Some((peer2, 50)))
        );
        assert_eq!(
            budget.own_and_largest_accounts(peer2),
            (50, Some((peer2, 50)))
        );
        // An unknown peer owns no bytes, but the largest account is still reported.
        assert_eq!(
            budget.own_and_largest_accounts(PeerId::new()),
            (0, Some((peer2, 50)))
        );

        // The releases are reflected in the snapshot.
        budget.release(peer2, 50);
        assert_eq!(
            budget.own_and_largest_accounts(peer1),
            (30, Some((peer1, 30)))
        );
    }
}
