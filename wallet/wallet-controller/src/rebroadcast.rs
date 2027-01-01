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

//! Chain-aware repush planning and mempool reconciliation.
//!
//! This module contains the pure decision logic used by the controller's
//! periodic reconcile-and-rebroadcast pass:
//!
//! - [`topological_order`] orders pending transactions so that parents are
//!   always submitted before their children;
//! - [`RepushTracker`] keeps the per-transaction retry state (attempts,
//!   backoff, stuck flag);
//! - [`reconcile`] classifies pending transactions against their mempool
//!   presence into "submit now" and "dead, prune" sets.
//!
//! The imperative shell (RPC calls, wallet access) lives in `lib.rs`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::time::Duration;

use common::chain::Transaction;
use common::primitives::Id;
use common::primitives::time::Time;

/// Backoff before the first retry of a failed submission.
pub const INITIAL_BACKOFF: Duration = Duration::from_secs(30);

/// Upper bound for the exponential backoff.
pub const MAX_BACKOFF: Duration = Duration::from_secs(15 * 60);

/// Give up retrying (mark as stuck) after this many failed submission attempts.
pub const MAX_ATTEMPTS: u32 = 10;

/// Give up retrying (mark as stuck) once a transaction has been pending for this long.
pub const MAX_PENDING_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// Consecutive reconcile passes showing "parent present, transaction missing"
/// (with a node-observed submission) required before a transaction is treated
/// as deterministically rejected and pruned.
pub const PRUNE_ABSENCE_THRESHOLD: u32 = 3;

/// How long a recorded node rejection stays valid as prune evidence. A
/// rejection older than this no longer supports pruning: the transaction is
/// resubmitted instead, which either refreshes the evidence (another
/// rejection) or clears it (an acceptance). This bounds how long a single
/// historic rejection — e.g. a transient "server busy" reply — can contribute
/// to a prune after the transaction's situation has changed (mempool churn,
/// node restart, load-balancer rotation).
pub const REJECTION_EVIDENCE_MAX_AGE: Duration = Duration::from_secs(60 * 60);

/// A pending (unconfirmed) transaction with the information needed to plan its submission.
#[derive(Debug, Clone)]
pub struct PendingTx {
    pub id: Id<Transaction>,
    /// IDs of pending transactions whose outputs this transaction spends
    /// (block-reward and confirmed sources are not included).
    pub pending_parents: Vec<Id<Transaction>>,
    /// The account nonce of the transaction, if it has nonce-bearing inputs.
    /// Used as a tie-breaker for transactions without pending UTXO parents,
    /// since account nonces must be submitted consecutively.
    pub nonce: Option<u64>,
}

/// Per-transaction retry state.
#[derive(Debug, Clone, Copy)]
struct EntryState {
    attempts: u32,
    next_attempt: Time,
    first_seen: Time,
    stuck: bool,
    /// Set when the node itself observed a submission (i.e. a submission
    /// failed with a node rejection response, not with a delivery failure).
    node_observed: bool,
    /// When the last node rejection was recorded, if any. Prune evidence must
    /// be recent (see [`REJECTION_EVIDENCE_MAX_AGE`]): a single historic
    /// rejection must not support a prune after the transaction's situation
    /// has changed.
    last_rejection: Option<Time>,
}

/// Tracks submission attempts of pending transactions.
#[derive(Debug, Default)]
pub struct RepushTracker {
    entries: BTreeMap<Id<Transaction>, EntryState>,
    /// Consecutive reconcile passes in which a transaction was missing from the
    /// mempool while its parent was present (the deterministic-rejection
    /// signature). See [`Self::bump_absence`].
    absence_streaks: BTreeMap<Id<Transaction>, u32>,
}

/// The result of a failed submission attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureVerdict {
    /// Retry after the returned delay.
    Retry(Time),
    /// The retry budget is exhausted; the transaction is skipped until it is
    /// abandoned manually or the wallet restarts.
    Stuck,
}

impl RepushTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_stuck(&self, tx_id: &Id<Transaction>) -> bool {
        self.entries.get(tx_id).is_some_and(|state| state.stuck)
    }

    /// Record one reconcile pass in which the transaction was missing from the
    /// mempool while its parent was present, and return the consecutive-pass
    /// count. Any pass that does not match that signature resets the count.
    pub fn bump_absence(&mut self, tx_id: &Id<Transaction>) -> u32 {
        let streak = self.absence_streaks.entry(*tx_id).or_insert(0);
        *streak += 1;
        *streak
    }

    /// Reset the consecutive-absence count (e.g. the transaction was seen in
    /// the mempool again, or the observation signature did not match).
    pub fn reset_absence(&mut self, tx_id: &Id<Transaction>) {
        self.absence_streaks.remove(tx_id);
    }

    pub fn absence_streak(&self, tx_id: &Id<Transaction>) -> u32 {
        self.absence_streaks.get(tx_id).copied().unwrap_or(0)
    }

    /// Whether the node observed a submission of this transaction (a
    /// submission that failed with a node rejection response; delivery
    /// failures do not count — the node may never have seen the transaction)
    /// *and* the recorded rejection is recent enough to count as prune
    /// evidence (see [`REJECTION_EVIDENCE_MAX_AGE`]).
    pub fn has_recent_rejection(&self, tx_id: &Id<Transaction>, now: Time) -> bool {
        self.entries.get(tx_id).is_some_and(|state| {
            state.node_observed
                && state
                    .last_rejection
                    .is_some_and(|at| now.saturating_sub(at) <= REJECTION_EVIDENCE_MAX_AGE)
        })
    }

    /// A different node or a restarted mempool cannot corroborate old prune evidence.
    /// Keep the retry budget, backoff and stuck markers intact.
    pub fn forget_node_observations(&mut self) {
        self.absence_streaks.clear();
        for state in self.entries.values_mut() {
            state.node_observed = false;
            state.last_rejection = None;
        }
    }

    /// Drops state for transactions that are no longer pending, so that the
    /// tracker does not accumulate entries for confirmed/pruned transactions.
    pub fn retain_where(&mut self, mut keep: impl FnMut(&Id<Transaction>) -> bool) {
        self.entries.retain(|id, _| keep(id));
        self.absence_streaks.retain(|id, _| keep(id));
    }

    /// Drops all state except stuck markers (which persist until they are
    /// abandoned or the wallet restarts, as documented in the Stuck log line).
    pub fn clear_except_stuck(&mut self) {
        let stuck: BTreeSet<Id<Transaction>> = self
            .entries
            .iter()
            .filter(|(_, state)| state.stuck)
            .map(|(id, _)| *id)
            .collect();
        self.entries.retain(|id, _| stuck.contains(id));
        self.absence_streaks.retain(|id, _| stuck.contains(id));
    }

    /// The earliest time any tracked transaction becomes due again, if any.
    /// Used to time the reconcile pass so that backoff delays shorter than the
    /// regular pass interval are honored.
    pub fn next_wake(&self) -> Option<Time> {
        self.entries
            .iter()
            .filter(|(_, state)| !state.stuck)
            .map(|(_, state)| state.next_attempt)
            .min()
    }

    /// Whether the transaction should be (re)submitted now. Transactions that
    /// were never attempted are always due.
    pub fn is_due(&self, tx_id: &Id<Transaction>, now: Time) -> bool {
        !self.is_stuck(tx_id)
            && self.entries.get(tx_id).is_none_or(|state| state.next_attempt <= now)
    }

    /// A successful (or idempotent) submission; the rejection budget is
    /// reset, so a transaction that later drops out of the mempool gets a
    /// fresh budget. The first-seen timestamp is kept, so the total pending
    /// age — and the [`MAX_PENDING_AGE`] stuck limit — still applies across
    /// resubmission cycles instead of restarting with every acceptance.
    /// `node_observed` is cleared: a successful submission invalidates any
    /// earlier rejection evidence.
    pub fn on_success(&mut self, tx_id: &Id<Transaction>, now: Time) {
        let first_seen = self.entries.get(tx_id).map_or(now, |state| state.first_seen);
        self.entries.insert(
            *tx_id,
            EntryState {
                attempts: 0,
                next_attempt: now,
                first_seen,
                stuck: false,
                node_observed: false,
                last_rejection: None,
            },
        );
    }

    /// The node received the submission and rejected it; counts against the
    /// retry budget and marks the transaction as node-observed.
    pub fn on_rejected(&mut self, tx_id: &Id<Transaction>, now: Time) -> FailureVerdict {
        let entry = self.entries.entry(*tx_id).or_insert(EntryState {
            attempts: 0,
            next_attempt: now,
            first_seen: now,
            stuck: false,
            node_observed: false,
            last_rejection: None,
        });

        entry.attempts += 1;
        entry.node_observed = true;
        entry.last_rejection = Some(now);

        if entry.attempts >= MAX_ATTEMPTS || now.saturating_sub(entry.first_seen) >= MAX_PENDING_AGE
        {
            entry.stuck = true;
            return FailureVerdict::Stuck;
        }

        let backoff = INITIAL_BACKOFF
            .checked_mul(2u32.saturating_pow(entry.attempts.saturating_sub(1)))
            .unwrap_or(MAX_BACKOFF)
            .min(MAX_BACKOFF);

        entry.next_attempt = now.saturating_duration_add(backoff);

        FailureVerdict::Retry(entry.next_attempt)
    }

    /// The submission could not be delivered (transport error, timeout, node
    /// unavailable). This does not count against the rejection budget and does
    /// not mark the transaction as node-observed, since the node may never
    /// have seen it. Only the age limit can turn such a transaction stuck.
    pub fn on_delivery_failure(&mut self, tx_id: &Id<Transaction>, now: Time) -> FailureVerdict {
        let entry = self.entries.entry(*tx_id).or_insert(EntryState {
            attempts: 0,
            next_attempt: now,
            first_seen: now,
            stuck: false,
            node_observed: false,
            last_rejection: None,
        });

        if now.saturating_sub(entry.first_seen) >= MAX_PENDING_AGE {
            entry.stuck = true;
            return FailureVerdict::Stuck;
        }

        entry.next_attempt = now.saturating_duration_add(INITIAL_BACKOFF);

        FailureVerdict::Retry(entry.next_attempt)
    }

    /// Forget a transaction entirely (e.g. it was pruned or confirmed).
    pub fn forget(&mut self, tx_id: &Id<Transaction>) {
        self.entries.remove(tx_id);
        self.absence_streaks.remove(tx_id);
    }
}

/// Ordering key used to break ties between transactions without pending
/// parents: nonce-bearing transactions first (in nonce order), then by
/// transaction ID.
fn tie_break_key(
    by_id: &BTreeMap<Id<Transaction>, &PendingTx>,
    id: &Id<Transaction>,
) -> (u64, Id<Transaction>) {
    let nonce = by_id.get(id).and_then(|tx| tx.nonce).unwrap_or(u64::MAX);
    (nonce, *id)
}

/// Order the pending transactions so that every transaction comes after all of
/// its pending parents (connected through [`PendingTx::pending_parents`]).
/// Cycles (which should not occur for valid transaction graphs) are broken
/// deterministically by the tie-break key, so this function always terminates
/// and returns all given transactions.
pub fn topological_order(pending: &[PendingTx]) -> Vec<Id<Transaction>> {
    let by_id: BTreeMap<Id<Transaction>, &PendingTx> =
        pending.iter().map(|tx| (tx.id, tx)).collect();

    let mut remaining_parents: BTreeMap<Id<Transaction>, usize> = pending
        .iter()
        .map(|tx| {
            let count =
                tx.pending_parents.iter().filter(|parent| by_id.contains_key(parent)).count();
            (tx.id, count)
        })
        .collect();

    // Children by parent ID, for decreasing the parent counters.
    let mut children: BTreeMap<Id<Transaction>, Vec<Id<Transaction>>> = BTreeMap::new();
    for tx in pending {
        for parent in &tx.pending_parents {
            if by_id.contains_key(parent) {
                children.entry(*parent).or_default().push(tx.id);
            }
        }
    }

    let mut ready: Vec<Id<Transaction>> = remaining_parents
        .iter()
        .filter(|(_, count)| **count == 0)
        .map(|(id, _)| *id)
        .collect();

    let mut ordered = Vec::with_capacity(pending.len());
    while !ready.is_empty() {
        // Deterministic order within a batch of ready transactions.
        ready.sort_by_key(|id| tie_break_key(&by_id, id));

        for id in std::mem::take(&mut ready) {
            ordered.push(id);
            if let Some(tx_children) = children.get(&id) {
                for child in tx_children {
                    let count = remaining_parents
                        .get_mut(child)
                        .expect("child registered in remaining_parents");
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        ready.push(*child);
                    }
                }
            }
        }
    }

    // Anything left is part of a cycle; append it in tie-break order so that we
    // neither lose transactions nor loop forever.
    if ordered.len() < pending.len() {
        logging::log::warn!(
            "dependency cycle among pending transactions; appending {} transaction(s) \
             in tie-break order, children may be submitted before their parents",
            pending.len() - ordered.len(),
        );
        let ordered_set: HashSet<Id<Transaction>> = ordered.iter().copied().collect();
        let mut leftovers: Vec<Id<Transaction>> =
            remaining_parents.into_keys().filter(|id| !ordered_set.contains(id)).collect();
        leftovers.sort_by_key(|id| tie_break_key(&by_id, id));
        ordered.extend(leftovers);
    }

    ordered
}

/// The outcome of a reconciliation pass.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReconcileOutcome {
    /// Transactions to (re)submit, in topological order.
    pub to_submit: Vec<Id<Transaction>>,
    /// Transactions deterministically rejected by the node (present parent +
    /// missing child), plus their pending descendants. They must be pruned.
    pub to_prune: Vec<Id<Transaction>>,
}

/// Classify pending transactions against their mempool presence.
///
/// - A transaction present in the mempool is alive and left alone.
/// - A transaction missing from the mempool while its parent is present there
///   is considered deterministically rejected, but it is only marked for
///   pruning if the node has actually observed a submission attempt of it
///   ([`RepushTracker::has_recent_rejection`] — the rejection must be recent,
///   see [`REJECTION_EVIDENCE_MAX_AGE`]) and the signature held for
///   [`PRUNE_ABSENCE_THRESHOLD`] consecutive passes in which the transaction
///   was actually due. Once that evidence is established, the transaction
///   stays in `to_prune` — a failed wallet-side prune is retried on the next
///   pass instead of the transaction being resubmitted — until the
///   transaction is seen in the mempool again (evidence reset) or the prune
///   succeeds. Pruned transactions take all of their pending descendants
///   with them.
/// - Any other missing transaction is a candidate for (re)submission; stuck
///   transactions are skipped.
///
/// `presence` should contain an entry for every transaction in `pending`; if
/// it does not (e.g. duplicate ids in the input data), the affected
/// transactions are skipped and a default (empty) outcome is returned for the
/// malformed part of the input instead of panicking.
/// `now` is the pass time, used to decide whether a transaction is actually
/// due (in backoff) this pass: the rejection-evidence streak only advances on
/// passes in which a retry was actually possible, so a transaction in a long
/// backoff is never pruned before its retry budget had a chance to run.
pub fn reconcile(
    pending: &[PendingTx],
    presence: &BTreeMap<Id<Transaction>, bool>,
    tracker: &mut RepushTracker,
    now: Time,
) -> ReconcileOutcome {
    if pending.len() != presence.len() {
        logging::log::error!(
            "presence map ({} entries) does not cover all pending transactions ({}); \
             skipping this reconcile pass",
            presence.len(),
            pending.len(),
        );
        return ReconcileOutcome::default();
    }

    let mut outcome = ReconcileOutcome::default();

    for tx in pending {
        let Some(present) = presence.get(&tx.id).copied() else {
            logging::log::warn!("presence missing for transaction {:x}; skipping it", tx.id);
            continue;
        };

        if present {
            // Alive again: the consecutive-absence evidence no longer applies.
            tracker.reset_absence(&tx.id);
            continue;
        }

        // Established rejection evidence survives every change that does not
        // involve the transaction itself being seen in the mempool: the node
        // deterministically rejected it, so it must never be resubmitted —
        // not even after its (dead) parent has already left the wallet after
        // a successful prune. A prune that previously failed is re-attempted.
        // The evidence must be recent: a rejection older than
        // REJECTION_EVIDENCE_MAX_AGE no longer supports pruning, and the
        // transaction is resubmitted for a fresh verdict instead.
        if tracker.has_recent_rejection(&tx.id, now)
            && tracker.absence_streak(&tx.id) >= PRUNE_ABSENCE_THRESHOLD
        {
            outcome.to_prune.push(tx.id);
            continue;
        }

        if tx.pending_parents.is_empty() {
            // No pending parents: the absence says nothing about rejection.
            tracker.reset_absence(&tx.id);
        } else {
            let all_parents_present = tx
                .pending_parents
                .iter()
                .all(|parent| presence.get(parent).copied().unwrap_or(false));

            if all_parents_present {
                // Only accumulate evidence while the node has actually
                // observed a submission of this transaction, and only on
                // passes in which the transaction was actually due (a
                // transaction in backoff is not being retried, so its
                // continued absence proves nothing new). A stale rejection
                // does not count: the transaction is resubmitted instead,
                // which refreshes the evidence.
                if tracker.has_recent_rejection(&tx.id, now) && tracker.is_due(&tx.id, now) {
                    let streak = tracker.bump_absence(&tx.id);
                    if streak >= PRUNE_ABSENCE_THRESHOLD {
                        outcome.to_prune.push(tx.id);
                        continue;
                    }
                } else {
                    tracker.reset_absence(&tx.id);
                }
            } else {
                // Only some pending parents are present: the signature is
                // incomplete, and the missing parents are about to be
                // resubmitted. The evidence chain restarts.
                tracker.reset_absence(&tx.id);
            }
        }

        if !tracker.is_stuck(&tx.id) {
            outcome.to_submit.push(tx.id);
        }
    }

    // Pruned transactions take their pending descendants with them.
    let children: BTreeMap<Id<Transaction>, Vec<Id<Transaction>>> = {
        let mut children: BTreeMap<Id<Transaction>, Vec<Id<Transaction>>> = BTreeMap::new();
        for tx in pending {
            for parent in &tx.pending_parents {
                children.entry(*parent).or_default().push(tx.id);
            }
        }
        children
    };

    let mut pruned: HashSet<Id<Transaction>> = outcome.to_prune.iter().copied().collect();
    let mut queue: Vec<Id<Transaction>> = std::mem::take(&mut outcome.to_prune);
    while let Some(pruned_id) = queue.pop() {
        if let Some(tx_children) = children.get(&pruned_id) {
            for child in tx_children {
                if pruned.insert(*child) {
                    queue.push(*child);
                }
            }
        }
    }
    outcome.to_prune = pruned.iter().copied().collect();
    outcome.to_prune.sort();

    outcome.to_submit.retain(|id| !pruned.contains(id));
    let to_submit_set: HashSet<Id<Transaction>> = outcome.to_submit.iter().copied().collect();
    outcome.to_submit = topological_order(
        &pending
            .iter()
            .filter(|tx| to_submit_set.contains(&tx.id))
            .cloned()
            .collect::<Vec<_>>(),
    );

    // Pruned transactions are deliberately NOT dropped from the tracker here:
    // the wallet-side prune can still fail, and dropping the evidence eagerly
    // would force the whole PRUNE_ABSENCE_THRESHOLD chain to be rebuilt before
    // another prune is attempted. The imperative shell forgets a pruned
    // transaction only after its wallet state was successfully removed; if
    // that fails, the streak (already at the threshold) simply causes a prune
    // retry on the next pass.

    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::primitives::H256;

    fn test_id(n: u64) -> Id<Transaction> {
        H256::from_low_u64_be(n).into()
    }

    fn pt(id: u64, parents: Vec<u64>) -> PendingTx {
        PendingTx {
            id: test_id(id),
            pending_parents: parents.into_iter().map(test_id).collect(),
            nonce: None,
        }
    }

    fn now() -> Time {
        Time::from_secs_since_epoch(1_000_000)
    }

    /// A pass time at which a transaction rejected at `now()` is due again
    /// (its backoff has elapsed).
    fn due_time() -> Time {
        now().saturating_duration_add(INITIAL_BACKOFF)
    }

    #[test]
    fn topological_order_parents_first() {
        // 1 -> 2 -> 4; 1 -> 3 -> 4
        let pending = vec![pt(4, vec![2, 3]), pt(2, vec![1]), pt(3, vec![1]), pt(1, vec![])];
        let ordered = topological_order(&pending);
        assert_eq!(
            ordered,
            vec![test_id(1), test_id(2), test_id(3), test_id(4)]
        );
    }

    #[test]
    fn topological_order_terminates_on_cycle() {
        // 1 -> 2 -> 1: a cycle; the function must terminate and return everything
        let pending = vec![pt(1, vec![2]), pt(2, vec![1]), pt(3, vec![])];
        let ordered = topological_order(&pending);
        assert_eq!(ordered.len(), 3);
        assert!(ordered.contains(&test_id(3)));
    }

    #[test]
    fn changing_nodes_drops_evidence_but_not_the_retry_schedule() {
        let mut tracker = RepushTracker::new();
        let id = test_id(1);
        tracker.on_rejected(&id, now());
        tracker.bump_absence(&id);
        assert!(tracker.has_recent_rejection(&id, now()));
        let due = tracker.next_wake().unwrap();
        tracker.forget_node_observations();
        assert_eq!(tracker.absence_streak(&id), 0);
        assert!(!tracker.has_recent_rejection(&id, now()));
        assert_eq!(tracker.next_wake(), Some(due));
        assert!(!tracker.is_due(&id, now()));
    }

    #[test]
    fn tracker_backoff_and_stuck() {
        let mut tracker = RepushTracker::new();
        let id = test_id(1);
        let t = now();

        assert!(tracker.is_due(&id, t));

        match tracker.on_rejected(&id, t) {
            FailureVerdict::Retry(next) => {
                assert_eq!(next.saturating_sub(t), INITIAL_BACKOFF);
                assert!(!tracker.is_due(&id, t));
                assert!(tracker.is_due(&id, t.saturating_duration_add(INITIAL_BACKOFF)));
            }
            FailureVerdict::Stuck => panic!("must not be stuck on first failure"),
        }

        // Exhaust the budget
        let mut t = t;
        for _ in 1..MAX_ATTEMPTS {
            t = t.saturating_duration_add(MAX_BACKOFF);
            tracker.on_rejected(&id, t);
        }
        assert_eq!(tracker.on_rejected(&id, t), FailureVerdict::Stuck);
        assert!(tracker.is_stuck(&id));
        assert!(!tracker.is_due(&id, t));
    }

    #[test]
    fn tracker_success_resets() {
        let mut tracker = RepushTracker::new();
        let id = test_id(1);
        let t = now();

        tracker.on_rejected(&id, t);
        tracker.on_success(&id, t);
        assert!(tracker.is_due(&id, t));
        assert!(!tracker.is_stuck(&id));
        // A successful submission invalidates earlier rejection evidence.
        assert!(!tracker.has_recent_rejection(&id, t));

        // After a success the budget is fresh again
        for i in 0..(MAX_ATTEMPTS - 1) {
            let t = t.saturating_duration_add(Duration::from_secs(i as u64 + 1));
            tracker.on_rejected(&id, t);
        }
        assert!(!tracker.is_stuck(&id));
    }

    #[test]
    fn on_success_keeps_first_seen() {
        let mut tracker = RepushTracker::new();
        let id = test_id(1);
        let t0 = now();

        tracker.on_rejected(&id, t0);
        // Acceptance halfway to the pending-age limit must not restart the
        // age clock: the transaction is already this old.
        let t1 = t0.saturating_duration_add(MAX_PENDING_AGE / 2);
        tracker.on_success(&id, t1);

        // A rejection once the original first-seen age reaches the limit
        // turns the transaction stuck, instead of resubmitting forever.
        let t2 = t0.saturating_duration_add(MAX_PENDING_AGE);
        assert_eq!(tracker.on_rejected(&id, t2), FailureVerdict::Stuck);

        // A transaction first seen now is not stuck: the limit is on pending
        // age, not on wall-clock time.
        let other = test_id(2);
        assert!(matches!(
            tracker.on_rejected(&other, t2),
            FailureVerdict::Retry(_)
        ));
    }

    #[test]
    fn reconcile_submits_all_missing_without_present_parents() {
        let pending = vec![pt(1, vec![]), pt(2, vec![1]), pt(3, vec![])];
        let presence: BTreeMap<_, _> = (1..=3).map(|i| (test_id(i), false)).collect();
        let mut tracker = RepushTracker::new();

        let outcome = reconcile(&pending, &presence, &mut tracker, due_time());
        assert_eq!(outcome.to_prune, Vec::<Id<Transaction>>::new());
        // 1 and 3 are ready immediately; 2 becomes ready after 1
        assert_eq!(outcome.to_submit, vec![test_id(1), test_id(3), test_id(2)]);
    }

    #[test]
    fn reconcile_prunes_deterministically_rejected_subtree() {
        // 1 present; 2 missing (deterministically rejected: its parent is present and the
        // node has observed a submission attempt of 2); 3 (child of 2) missing -> pruned
        // together with 2; 4 unrelated missing -> submit.
        let pending = vec![pt(1, vec![]), pt(2, vec![1]), pt(3, vec![2]), pt(4, vec![])];
        let presence: BTreeMap<_, _> = (1..=4).map(|i| (test_id(i), i == 1)).collect();

        let mut tracker = RepushTracker::new();
        tracker.on_rejected(&test_id(2), now()); // the node rejected one submission of 2

        // The signature must hold for PRUNE_ABSENCE_THRESHOLD consecutive
        // passes before pruning; build up the streak first.
        for _ in 0..(PRUNE_ABSENCE_THRESHOLD - 1) {
            let outcome = reconcile(&pending, &presence, &mut tracker, due_time());
            assert!(outcome.to_prune.is_empty(), "premature prune");
        }

        let outcome = reconcile(&pending, &presence, &mut tracker, due_time());
        assert_eq!(outcome.to_prune, vec![test_id(2), test_id(3)]);
        assert_eq!(outcome.to_submit, vec![test_id(4)]);

        // The tracker state of the pruned transactions is kept until the
        // wallet-side prune is confirmed: the evidence must survive so that a
        // failed prune can be retried on the next pass.
        assert!(tracker.has_recent_rejection(&test_id(2), due_time()));
        assert!(tracker.absence_streak(&test_id(2)) >= PRUNE_ABSENCE_THRESHOLD);
    }

    #[test]
    fn reconcile_does_not_prune_never_attempted_transactions() {
        // 1 present; 2 missing with parent present, but the node has never seen a
        // submission of 2 (e.g. its first broadcast failed with a transport error):
        // it must be (re)submitted, not pruned.
        let pending = vec![pt(1, vec![]), pt(2, vec![1]), pt(3, vec![2])];
        let presence: BTreeMap<_, _> = (1..=3).map(|i| (test_id(i), i == 1)).collect();
        let mut tracker = RepushTracker::new();

        let outcome = reconcile(&pending, &presence, &mut tracker, due_time());
        assert_eq!(outcome.to_submit, vec![test_id(2), test_id(3)]);
        assert!(outcome.to_prune.is_empty());
    }

    #[test]
    fn reconcile_resubmits_previously_successful_dropped_transaction() {
        // 1 present; 2 missing, attempted before but its last submission SUCCEEDED
        // (on_success resets the attempted flag): it was dropped by churn and must
        // be resubmitted, not pruned.
        let pending = vec![pt(1, vec![]), pt(2, vec![1])];
        let presence: BTreeMap<_, _> = (1..=2).map(|i| (test_id(i), i == 1)).collect();

        let mut tracker = RepushTracker::new();
        tracker.on_rejected(&test_id(2), now());
        tracker.on_success(&test_id(2), now());

        let outcome = reconcile(&pending, &presence, &mut tracker, due_time());
        assert_eq!(outcome.to_submit, vec![test_id(2)]);
        assert!(outcome.to_prune.is_empty());
    }

    #[test]
    fn delivery_failures_do_not_burn_rejection_budget() {
        let mut tracker = RepushTracker::new();
        let id = test_id(1);
        let mut t = now();

        for _ in 0..MAX_ATTEMPTS {
            t = t.saturating_duration_add(INITIAL_BACKOFF);
            assert_eq!(
                tracker.on_delivery_failure(&id, t),
                FailureVerdict::Retry(t.saturating_duration_add(INITIAL_BACKOFF))
            );
        }

        // None of the delivery failures counted against the budget, so the first
        // rejection still has retries left instead of being stuck.
        assert!(!tracker.is_stuck(&id));
        assert!(!tracker.has_recent_rejection(&id, t));
        assert!(matches!(
            tracker.on_rejected(&id, t),
            FailureVerdict::Retry(_)
        ));
    }

    #[test]
    fn reconcile_does_not_prune_delivery_failed_transactions() {
        // 1 present; 2 missing with parent present, and 2 has failed submission
        // attempts, but every failure was a delivery failure (the node never saw
        // it): it must be (re)submitted, not pruned.
        let pending = vec![pt(1, vec![]), pt(2, vec![1])];
        let presence: BTreeMap<_, _> = (1..=2).map(|i| (test_id(i), i == 1)).collect();

        let mut tracker = RepushTracker::new();
        tracker.on_delivery_failure(&test_id(2), now());

        let outcome = reconcile(&pending, &presence, &mut tracker, due_time());
        assert_eq!(outcome.to_submit, vec![test_id(2)]);
        assert!(outcome.to_prune.is_empty());
    }

    #[test]
    fn reconcile_requires_consecutive_absences_before_pruning() {
        // A transient overload reply sets node_observed; a single pass with
        // "parent present, child missing" must NOT prune the live transaction.
        let pending = vec![pt(1, vec![]), pt(2, vec![1])];
        let presence: BTreeMap<_, _> = (1..=2).map(|i| (test_id(i), i == 1)).collect();

        let mut tracker = RepushTracker::new();
        tracker.on_rejected(&test_id(2), now()); // e.g. a server-busy rejection

        for pass in 1..=PRUNE_ABSENCE_THRESHOLD {
            let outcome = reconcile(&pending, &presence, &mut tracker, due_time());
            if pass < PRUNE_ABSENCE_THRESHOLD {
                assert_eq!(outcome.to_submit, vec![test_id(2)], "pass {pass}");
                assert!(outcome.to_prune.is_empty(), "pass {pass}");
            } else {
                assert_eq!(outcome.to_prune, vec![test_id(2)], "pass {pass}");
            }
        }
    }

    #[test]
    fn reconcile_does_not_prune_on_streak_built_without_node_observation() {
        // The signature (parent present, transaction missing) holds from the
        // start, but the wallet never reached the node (delivery failures
        // only), so node_observed stays false: the streak must not
        // accumulate, and a single later rejection must not combine with the
        // pre-built signature into an instant prune.
        let pending = vec![pt(1, vec![]), pt(2, vec![1])];
        let presence: BTreeMap<_, _> = (1..=2).map(|i| (test_id(i), i == 1)).collect();
        let mut tracker = RepushTracker::new();
        tracker.on_delivery_failure(&test_id(2), now());

        for pass in 1..=PRUNE_ABSENCE_THRESHOLD {
            let outcome = reconcile(&pending, &presence, &mut tracker, due_time());
            assert_eq!(outcome.to_submit, vec![test_id(2)], "pass {pass}");
            assert!(outcome.to_prune.is_empty(), "pass {pass}");
        }
        assert_eq!(tracker.absence_streak(&test_id(2)), 0);

        // One rejection starts the evidence chain from zero.
        tracker.on_rejected(&test_id(2), now());
        for pass in 1..PRUNE_ABSENCE_THRESHOLD {
            let outcome = reconcile(&pending, &presence, &mut tracker, due_time());
            assert_eq!(
                outcome.to_submit,
                vec![test_id(2)],
                "pass {pass} after rejection"
            );
            assert!(outcome.to_prune.is_empty(), "pass {pass} after rejection");
        }

        // Only the pass that completes the streak *after* observation prunes.
        let outcome = reconcile(&pending, &presence, &mut tracker, due_time());
        assert_eq!(outcome.to_prune, vec![test_id(2)]);
        assert!(outcome.to_submit.is_empty());
    }

    #[test]
    fn reconcile_ignores_stale_rejection_evidence() {
        // A single rejection recorded long ago must not support a prune: the
        // transaction is resubmitted for a fresh verdict instead, which
        // either refreshes the evidence or clears it.
        let pending = vec![pt(1, vec![]), pt(2, vec![1])];
        let presence: BTreeMap<_, _> = (1..=2).map(|i| (test_id(i), i == 1)).collect();
        let mut tracker = RepushTracker::new();
        let long_ago = Time::from_secs_since_epoch(1_000_000 - 2 * 60 * 60);
        tracker.on_rejected(&test_id(2), long_ago);

        // Due passes with only stale evidence: no streak, no prune.
        for pass in 1..=PRUNE_ABSENCE_THRESHOLD {
            let outcome = reconcile(&pending, &presence, &mut tracker, now());
            assert_eq!(outcome.to_submit, vec![test_id(2)], "pass {pass}");
            assert!(outcome.to_prune.is_empty(), "pass {pass}");
        }
        assert_eq!(tracker.absence_streak(&test_id(2)), 0);

        // A fresh rejection restarts the evidence chain from zero. (Its
        // backoff is doubled by the second rejection, so the due passes here
        // wait past it; they are still well within the evidence-recency
        // window.)
        tracker.on_rejected(&test_id(2), now());
        let fresh_due = now().saturating_duration_add(Duration::from_secs(120));
        for pass in 1..PRUNE_ABSENCE_THRESHOLD {
            let outcome = reconcile(&pending, &presence, &mut tracker, fresh_due);
            assert_eq!(
                outcome.to_submit,
                vec![test_id(2)],
                "pass {pass} after fresh rejection"
            );
            assert!(
                outcome.to_prune.is_empty(),
                "pass {pass} after fresh rejection"
            );
        }
        let outcome = reconcile(&pending, &presence, &mut tracker, fresh_due);
        assert_eq!(outcome.to_prune, vec![test_id(2)]);
    }

    #[test]
    fn reconcile_does_not_advance_streak_while_in_backoff() {
        // A rejection starts a backoff; passes that happen before the backoff
        // expires (the transaction is not being retried) must not advance the
        // evidence streak, so the prune cannot happen before the remaining
        // retry attempts were actually made.
        let pending = vec![pt(1, vec![]), pt(2, vec![1])];
        let presence: BTreeMap<_, _> = (1..=2).map(|i| (test_id(i), i == 1)).collect();
        let mut tracker = RepushTracker::new();
        tracker.on_rejected(&test_id(2), now()); // backoff until now() + INITIAL_BACKOFF

        // Passes while the transaction is in backoff: the signature holds,
        // but the streak must stay at zero.
        for pass in 1..=PRUNE_ABSENCE_THRESHOLD {
            let before_due = now().saturating_duration_add(Duration::from_secs(pass as u64));
            let outcome = reconcile(&pending, &presence, &mut tracker, before_due);
            assert_eq!(outcome.to_submit, vec![test_id(2)], "pass {pass}");
            assert!(outcome.to_prune.is_empty(), "pass {pass}");
        }
        assert_eq!(tracker.absence_streak(&test_id(2)), 0);

        // From the first due pass on, the streak builds normally.
        for pass in 1..PRUNE_ABSENCE_THRESHOLD {
            let outcome = reconcile(&pending, &presence, &mut tracker, due_time());
            assert_eq!(outcome.to_submit, vec![test_id(2)], "due pass {pass}");
            assert!(outcome.to_prune.is_empty(), "due pass {pass}");
        }
        let outcome = reconcile(&pending, &presence, &mut tracker, due_time());
        assert_eq!(outcome.to_prune, vec![test_id(2)]);
    }

    #[test]
    fn reconcile_resets_absence_streak_when_transaction_reappears() {
        // Presence S: the signature holds (parent present, child missing).
        // Presence R: the child reappeared in the mempool (streak resets).
        // Presence G: both gone (parent missing too; signature broken).
        let pending = vec![pt(1, vec![]), pt(2, vec![1])];
        let presence_signature = |child_present: bool| -> BTreeMap<Id<Transaction>, bool> {
            [(1, true), (2, child_present)]
                .into_iter()
                .map(|(i, present)| (test_id(i), present))
                .collect()
        };
        let presence_gone: BTreeMap<Id<Transaction>, bool> =
            (1..=2).map(|i| (test_id(i), false)).collect();

        let mut tracker = RepushTracker::new();
        tracker.on_rejected(&test_id(2), now()); // e.g. a server-busy rejection

        // Build the streak up to threshold - 1...
        for pass in 1..PRUNE_ABSENCE_THRESHOLD {
            let outcome = reconcile(
                &pending,
                &presence_signature(false),
                &mut tracker,
                due_time(),
            );
            assert_eq!(outcome.to_submit, vec![test_id(2)], "pass {pass}");
            assert!(outcome.to_prune.is_empty(), "pass {pass}");
        }

        // ...the transaction reappears in the mempool: the evidence chain
        // resets, so it is not pruned even though it goes missing again.
        let outcome = reconcile(
            &pending,
            &presence_signature(true),
            &mut tracker,
            due_time(),
        );
        assert!(outcome.to_submit.is_empty());
        assert!(outcome.to_prune.is_empty());
        assert_eq!(tracker.absence_streak(&test_id(2)), 0);

        // Both the parent and the child vanish: the signature is broken, the
        // streak resets, and both are simply resubmitted.
        let outcome = reconcile(&pending, &presence_gone, &mut tracker, due_time());
        assert_eq!(outcome.to_submit, vec![test_id(1), test_id(2)]);
        assert_eq!(tracker.absence_streak(&test_id(2)), 0);

        // The streak restarts from zero: threshold - 1 further signature
        // passes still do not prune.
        for pass in 1..PRUNE_ABSENCE_THRESHOLD {
            let outcome = reconcile(
                &pending,
                &presence_signature(false),
                &mut tracker,
                due_time(),
            );
            assert_eq!(outcome.to_submit, vec![test_id(2)], "pass {pass}");
            assert!(outcome.to_prune.is_empty(), "pass {pass}");
        }

        // Only the pass that completes the streak prunes.
        let outcome = reconcile(
            &pending,
            &presence_signature(false),
            &mut tracker,
            due_time(),
        );
        assert_eq!(outcome.to_prune, vec![test_id(2)]);
    }

    #[test]
    fn reconcile_skips_stuck() {
        let pending = vec![pt(1, vec![])];
        let presence: BTreeMap<_, _> = (1..=1).map(|i| (test_id(i), false)).collect();

        let mut tracker = RepushTracker::new();
        let id = test_id(1);
        let t = now();
        for _ in 0..MAX_ATTEMPTS {
            tracker.on_rejected(&id, t);
        }

        let outcome = reconcile(&pending, &presence, &mut tracker, due_time());
        assert!(outcome.to_submit.is_empty());
        assert!(outcome.to_prune.is_empty());
    }

    #[test]
    fn reconcile_present_transactions_left_alone() {
        let pending = vec![pt(1, vec![]), pt(2, vec![1])];
        let presence: BTreeMap<_, _> = (1..=2).map(|i| (test_id(i), true)).collect();
        let mut tracker = RepushTracker::new();

        let outcome = reconcile(&pending, &presence, &mut tracker, due_time());
        assert!(outcome.to_submit.is_empty());
        assert!(outcome.to_prune.is_empty());
    }
}
