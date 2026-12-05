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

use crate::{
    error::{BlockConstructionError, TxCollectionError, TxValidationError},
    pool::tx_pool::{TxMempoolEntry, TxPool, tx_verifier},
    tx_accumulator::{PackingStrategy, TransactionAccumulator},
};

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, BinaryHeap, binary_heap, btree_map},
    ops::Deref,
};

use chainstate::tx_verifier::transaction_verifier::TransactionSourceForConnect;
use common::{
    chain::transaction::Transaction,
    primitives::{Id, Idable},
};
use logging::log;
use utils::{ensure, graph_traversals, shallow_clone::ShallowClone};

/// Transaction entry together with priority
#[derive(Clone, Debug, Eq, PartialEq)]
struct EntryByScore<'a> {
    entry: &'a TxMempoolEntry,
}

impl PartialOrd for EntryByScore<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl std::ops::Deref for EntryByScore<'_> {
    type Target = TxMempoolEntry;
    fn deref(&self) -> &Self::Target {
        self.entry
    }
}

impl Ord for EntryByScore<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.ancestor_score()
            .cmp(&other.ancestor_score())
            .then_with(|| self.tx_id().cmp(other.tx_id()))
    }
}

impl<'a> From<&'a TxMempoolEntry> for EntryByScore<'a> {
    fn from(entry: &'a TxMempoolEntry) -> Self {
        Self { entry }
    }
}

/// Fill the TransactionAccumulator with transactions from the mempool
/// Returns the updated TransactionAccumulator. Ok(None) means that a
/// recoverable error happened (such as that the mempool tip moved).
pub fn collect_txs<M>(
    mempool: &TxPool<M>,
    mut tx_accumulator: Box<dyn TransactionAccumulator>,
    transaction_ids: Vec<Id<Transaction>>,
    packing_strategy: PackingStrategy,
) -> Result<Option<Box<dyn TransactionAccumulator>>, BlockConstructionError> {
    let mempool_tip = mempool.best_block_id();
    let unlock_timestamp = tx_accumulator.unlock_timestamp();

    if tx_accumulator.expected_tip() != mempool_tip {
        return Ok(None);
    }

    let chainstate = tx_verifier::ChainstateHandle::new(mempool.chainstate_handle.shallow_clone());
    let chain_config = mempool.chain_config.deref();
    let utxo_view = tx_verifier::MempoolUtxoView::new(mempool, chainstate.shallow_clone());

    // Transaction verifier to detect cases where mempool is not fully up-to-date with
    // transaction dependencies.
    let mut tx_verifier = tx_verifier::create(
        mempool.chain_config.shallow_clone(),
        mempool.chainstate_handle.shallow_clone(),
    )
    .map_err(TxValidationError::from)
    .map_err(BlockConstructionError::from)?;

    let best_index = mempool
        .blocking_chainstate_handle()
        .call(|c| c.get_best_block_index())?
        .map_err(TxValidationError::from)?;
    // The template is anchored to the mempool tip (checked above and re-checked at the end of
    // this function). The chainstate tip can still race a fork switch mid-collection, and the
    // height-dependent checks below (timelocks, reward maturity) run at `best_index`'s height;
    // a chainstate tip different from the mempool tip means those checks would run at the wrong
    // height, so bail with a recoverable error and let the caller retry once the tip settles.
    let best_index_block_id = best_index.block_id();
    if best_index_block_id != mempool_tip {
        return Ok(None);
    }
    let tx_source = TransactionSourceForConnect::for_mempool(&best_index);

    // Use transactions already in the Accumulator to check for uniqueness and to update the
    // verifier state to update UTXOs they consume / provide.
    let accum_ids = tx_accumulator
        .transactions()
        .iter()
        .map(|transaction| {
            let _fee =
                tx_verifier.connect_transaction(&tx_source, transaction, &unlock_timestamp)?;
            Ok(transaction.transaction().get_id())
        })
        .collect::<Result<Vec<_>, TxValidationError>>()?;

    // Set of transactions already placed into the accumulator
    let mut emitted: BTreeSet<_> = accum_ids.iter().collect();
    // Set of already processed transactions, for de-duplication
    let mut processed = emitted.clone();

    // Transaction IDs specified by the user
    let given_txids = {
        for tx_id in &transaction_ids {
            ensure!(
                mempool.store.get_entry(tx_id).is_some(),
                BlockConstructionError::TxNotFound(*tx_id),
            );
        }
        // Pull in the parents before the user-specified transactions so we get a valid sequence
        graph_traversals::dag_depth_postorder_multiroot(&transaction_ids, |tx_id| {
            mempool.store.get_entry(tx_id).expect("already checked").parents()
        })
    };

    // Transaction IDs taken from mempool to fill in the rest of the block
    let mempool_txids = {
        // Get transactions from mempool by score
        let txids = mempool.store.txs_by_ancestor_score().iter().map(|x| &x.1).rev();
        // Take the appropriate amount of them as determined by the packing strategy
        txids.take(match packing_strategy {
            PackingStrategy::FillSpaceFromMempool => usize::MAX,
            PackingStrategy::LeaveEmptySpace => 0,
        })
    };

    // Put all the transaction IDs together
    let mut tx_iter = given_txids
        .chain(mempool_txids)
        .filter_map(|tx_id| {
            // If the transaction with this ID has already been processed, skip it
            ensure!(processed.insert(tx_id));
            let tx = mempool.store.get_entry(tx_id).expect("already checked");

            tx_verifier::input_check::verify_timelocks(
                tx.transaction(),
                chain_config,
                &utxo_view,
                &chainstate,
                mempool_tip,
                best_index.block_height().next_height(),
                unlock_timestamp,
            )
            .ok()?;
            Some(tx)
        })
        .fuse()
        .peekable();

    // Set of transaction waiting for one or more parents to be emitted
    let mut pending = BTreeMap::new();
    // A queue of transactions that can be emitted
    let mut ready = BinaryHeap::<EntryByScore>::new();

    while !tx_accumulator.done() {
        // Take out the transactions from tx_iter until there is one ready
        while let Some(tx) = tx_iter.peek() {
            let missing_parents: usize = tx.parents().filter(|p| !emitted.contains(p)).count();
            if missing_parents == 0 {
                break;
            } else {
                pending.insert(tx.tx_id(), missing_parents);
                let _ = tx_iter.next();
            }
        }

        let next_tx = match (tx_iter.peek(), ready.peek_mut()) {
            (Some(store_tx), Some(ready_tx)) => {
                if store_tx.ancestor_score() > ready_tx.ancestor_score() {
                    tx_iter.next().expect("just checked")
                } else {
                    binary_heap::PeekMut::pop(ready_tx).entry
                }
            }
            (Some(_store_tx), None) => tx_iter.next().expect("just checked"),
            (None, Some(ready_tx)) => binary_heap::PeekMut::pop(ready_tx).entry,
            (None, None) => break,
        };

        let verification_result =
            tx_verifier.connect_transaction(&tx_source, next_tx.transaction(), &unlock_timestamp);

        if let Err(err) = verification_result {
            // Note: it's still possible to get here because:
            // 1) Order V1 commands are not ordered with respect to each other, so it's possible
            //    that e.g. a freeze will be selected before a fill, after which the fill will no
            //    longer be valid.
            // 2) Delegations are not ordered with respect to delegation withdrawals, so it's possible
            //    that a withdrawal is selected first and fails because the delegation has insufficient
            //    balance.
            // TODO: the latter is a pathological case and probably isn't worth bothering about,
            // but the former one should probably be fixed eventually, because otherwise blockprod
            // may miss some lucrative transactions. One way to fix this is to introduce temporary
            // pseudo-dependencies between transactions (e.g. where an order freeze depends on all its
            // fills and a delegation withdrawal depends on all delegations); then, when a tx is selected
            // but fails to be added to the tx verifier, this function may check if already selected txs
            // have pseudo-dependencies on this tx and reorder the txs accordingly.
            log::debug!("Selected tx {:x} failed validation: {err}", next_tx.tx_id());
            continue;
        }

        if let Err(err) = tx_accumulator.add_tx(next_tx.transaction().clone(), next_tx.fee()) {
            log::error!(
                "CRITICAL: Failed to add transaction {} from mempool. Error: {err}",
                next_tx.tx_id(),
            );
            break;
        }

        emitted.insert(next_tx.tx_id());

        // Release newly ready transactions
        for child in next_tx.children() {
            match pending.entry(child) {
                btree_map::Entry::Vacant(_) => (),
                btree_map::Entry::Occupied(mut c) => match c.get_mut() {
                    0 => panic!("pending with 0 missing parents"),
                    1 => {
                        // This was the last missing parent, put the tx into the ready queue
                        let entry =
                            mempool.store.get_entry(c.key()).expect("child must be present");
                        ready.push(entry.into());
                        c.remove();
                    }
                    n => *n -= 1,
                },
            }
        }
    }

    let final_chainstate_tip =
        utxo::UtxosView::best_block_hash(&chainstate).map_err(TxValidationError::from)?;

    if mempool_tip == final_chainstate_tip {
        Ok(Some(tx_accumulator))
    } else {
        // The tip has moved, so return "Ok(None)" to signal a recoverable error.
        // TODO: perhaps the chainstate tip check is redundant here, because the tip change can't
        // have affected the mempool at this point, so all collected txs are valid for inclusion
        // in a block that has `tx_accumulator.expected_tip()` as its parent.
        Ok(None)
    }
}

/// Return at most `tx_count` tx ids from `selected_tx_ids`, ordering them by score and ancestry
/// (txs with better score will come first, ancestors will come before their descendants).
///
/// All txs in `selected_tx_ids` must be present in the mempool.
///
/// Note: the ancestry is determined using TxMempoolEntry's `parents` and `children` collections,
/// which at the moment only reflect utxo-based relationships, see the TODO inside `collect_txs`.
pub fn get_best_tx_ids_by_score_and_ancestry<M>(
    mempool: &TxPool<M>,
    selected_tx_ids: &BTreeSet<Id<Transaction>>,
    tx_count: usize,
) -> Result<Vec<Id<Transaction>>, TxCollectionError> {
    use get_best_tx_ids_by_score_and_ancestry_impl::*;

    if tx_count == 0 {
        return Ok(Vec::new());
    }

    // Map from a selected tx id to all its nearest selected ancestors (tx being "selected" means
    // it's present in `selected_tx_ids`). E.g. if there is a chain TX <- A1 <- A2 and all of TX/A1/A2
    // are selected, then selected_ancestors_map[TX] will contain A1, but not A2, selected_ancestors_map[A1]
    // will contain A2 and selected_ancestors_map[A2] will be empty.
    // (Technically, the map will also contain some keys that are not selected tx ids, due to how it's
    // constructed, but they will be ignored).
    let mut selected_ancestors_map = BTreeMap::<Id<Transaction>, BTreeSet<Id<Transaction>>>::new();
    // Map from a selected tx id to txs for which it is one of the nearest selected ancestors.
    // In the example above, selected_descendants_map[A2] will contain A1, selected_descendants_map[A1]
    // will contain TX and selected_descendants_map[TX] will be empty.
    let mut selected_descendants_map =
        BTreeMap::<Id<Transaction>, BTreeSet<Id<Transaction>>>::new();
    // Map from a tx id to the number of its nearest selected ancestors that haven't been emitted so far.
    let mut missing_selected_ancestors_count_map = BTreeMap::<Id<Transaction>, usize>::new();
    // Heap of tx entries all of whose selected ancestors have already been emitted.
    let mut ready_txs = BinaryHeap::<EntryByScore>::with_capacity(selected_tx_ids.len());

    for tx_id in selected_tx_ids {
        let entry = mempool.store.get_specified_entry(tx_id)?;

        collect_nearest_selected_ancestors(
            mempool,
            entry,
            selected_tx_ids,
            &mut selected_ancestors_map,
        )?;
        let selected_ancestors = selected_ancestors_map.get(tx_id).expect("must be present");

        if selected_ancestors.is_empty() {
            ready_txs.push(entry.into());
        } else {
            missing_selected_ancestors_count_map.insert(*tx_id, selected_ancestors.len());
            for ancestor_id in selected_ancestors {
                selected_descendants_map.entry(*ancestor_id).or_default().insert(*tx_id);
            }
        }
    }

    let selected_descendants_map = selected_descendants_map;
    drop(selected_ancestors_map);

    let mut result = Vec::with_capacity(std::cmp::min(tx_count, selected_tx_ids.len()));

    while result.len() < tx_count {
        let Some(tx_entry) = ready_txs.pop() else {
            break;
        };
        let tx_id = tx_entry.entry.tx_id();
        result.push(*tx_id);

        if let Some(child_ids) = selected_descendants_map.get(tx_id) {
            for child_id in child_ids {
                match missing_selected_ancestors_count_map.entry(*child_id) {
                    btree_map::Entry::Vacant(_) => {}
                    btree_map::Entry::Occupied(mut missing_selected_ancestors_count) => {
                        match missing_selected_ancestors_count.get_mut() {
                            0 => {
                                // Should not be possible by construction.
                                panic!("Pending child with 0 selected ancestors");
                            }
                            1 => {
                                missing_selected_ancestors_count.remove();
                                let child = mempool.store.get_existing_entry(child_id)?;
                                ready_txs.push(child.into());
                            }
                            missing_count => *missing_count -= 1,
                        }
                    }
                }
            }
        }
    }

    Ok(result)
}

mod get_best_tx_ids_by_score_and_ancestry_impl {
    use super::*;

    // Stack item for collect_nearest_selected_ancestors.
    struct StackItem<'a, I: Iterator<Item = &'a Id<Transaction>>> {
        tx_entry: &'a TxMempoolEntry,
        tx_ancestors: BTreeSet<Id<Transaction>>,
        parents_iter: I,
    }

    fn new_stack_item<'a>(
        tx_entry: &'a TxMempoolEntry,
    ) -> StackItem<'a, impl Iterator<Item = &'a Id<Transaction>>> {
        StackItem {
            tx_entry,
            tx_ancestors: BTreeSet::new(),
            parents_iter: tx_entry.parents(),
        }
    }

    // For each ancestor path starting from the specified tx, take the nearest ancestor that is in `selected_tx_ids`
    // and put it into a set. E.g. in
    //  /--S1--**--S2
    // T---**--S3--S4
    //          \--**--S5
    // where "S" means a tx in `selected_tx_ids` and "**" some other tx, S1 and S3 will be put into the set,
    // while S2, S4 and S5 will not.
    // After the call, `ancestors_map` is guaranteed to contain the id of the tx as a key, and the value
    // will be the above-mentioned set.
    //
    // Note: it'd be better if the function returned a reference to the collected ancestors set instead
    // of forcing the caller to do an additional lookup with `expect`, but the borrow checker throws
    // a tantrum in this case and there doesn't seem to be a way to pacify it without doing extra lookups
    // or cloning.
    pub fn collect_nearest_selected_ancestors<M>(
        mempool: &TxPool<M>,
        tx_entry: &TxMempoolEntry,
        selected_tx_ids: &BTreeSet<Id<Transaction>>,
        ancestors_map: &mut BTreeMap<Id<Transaction>, BTreeSet<Id<Transaction>>>,
    ) -> Result<(), TxCollectionError> {
        if ancestors_map.contains_key(tx_entry.tx_id()) {
            return Ok(());
        }

        let mut stack = vec![new_stack_item(tx_entry)];

        'outer: loop {
            // We start with a non-empty stack and then check if it's empty at the end of the outer loop.
            let item = stack.last_mut().expect("known to be present");

            for parent_id in item.parents_iter.by_ref() {
                if selected_tx_ids.contains(parent_id) {
                    // The nearest selected ancestor has been found, no need to go deeper.
                    item.tx_ancestors.insert(*parent_id);
                } else if let Some(existing_ancestors) = ancestors_map.get(parent_id) {
                    item.tx_ancestors.extend(existing_ancestors);
                } else {
                    let parent_tx_entry = mempool.store.get_existing_entry(parent_id)?;
                    stack.push(new_stack_item(parent_tx_entry));
                    continue 'outer;
                }
            }

            // We've completely processed the current item, so put the collected `tx_ancestors`
            // into `ancestors_map`. If there is another item on top of the stack, it's this item's
            // child, whose `tx_ancestors` must be extended with this item's `tx_ancestors`.
            // Otherwise we're done.
            let item = stack.pop().expect("known to be present");
            let entry = ancestors_map.entry(*item.tx_entry.tx_id()).insert_entry(item.tx_ancestors);

            if let Some(child_item) = stack.last_mut() {
                child_item.tx_ancestors.extend(entry.get());
            } else {
                break;
            }
        }

        Ok(())
    }
}
