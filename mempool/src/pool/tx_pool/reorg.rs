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

//! Support for updating the mempool upon a reorg

use std::collections::BTreeSet;

use chainstate::chainstate_interface::ChainstateInterface;
use common::{
    chain::{Block, GenBlock, SignedTransaction},
    primitives::{Id, Idable, time::Time},
};
use logging::log;
use utils::ensure;
use utxo::UtxosStorageRead;

use super::{MemoryUsageEstimator, TxAdditionOutcome, TxEntry, TxPool};
use crate::error::ReorgError;

/// Outcome of processing a transaction as part of a mempool reorg
#[derive(Clone, Debug)]
pub enum ReorgTxOutcome<'a> {
    /// Outcome of (re-)adding a transaction to the mempool
    Addition(TxAdditionOutcome<'a>),

    /// A transaction that got connected (mined) to the new tip. It is not re-added to the
    /// mempool, but it is fed through the same orphan promotion path as mempool additions
    /// so that its orphan children get re-checked for promotion right away instead of
    /// lingering in the orphan pool until they expire.
    ConnectedTransaction(TxEntry),
}

/// Collect blocks between the given two points
fn collect_blocks<C: ChainstateInterface + ?Sized>(
    chainstate: &C,
    mut curr_id: Id<GenBlock>,
    stop_id: Id<GenBlock>,
) -> Result<Vec<Block>, ReorgError> {
    let chain_config = chainstate.get_chain_config();
    let mut result = Vec::new();
    while curr_id != stop_id {
        let curr_block_id = curr_id
            .classify(chain_config)
            .chain_block_id()
            .expect("Reached genesis before the stopping block");
        let block = chainstate
            .get_block(&curr_block_id)?
            .ok_or(ReorgError::BlockNotFound(curr_block_id))?;
        curr_id = block.prev_block_id();
        result.push(block);
    }
    Ok(result)
}

/// Blocks affected by a reorg
struct ReorgData {
    // List of connected / disconnected blocks, both in reverse chronological order
    disconnected: Vec<Block>,
    connected: Vec<Block>,
}

impl ReorgData {
    /// Extract blocks that have been disconnected and connected from the chainstate.
    fn from_chainstate<C: ChainstateInterface + ?Sized>(
        chainstate: &C,
        old_tip_id: Id<GenBlock>,
        new_tip_id: Id<GenBlock>,
    ) -> Result<Self, ReorgError> {
        let common_id = {
            let old_index = chainstate
                .get_gen_block_index_for_persisted_block(&old_tip_id)?
                .ok_or(ReorgError::OldTipIndex)?;
            let new_index = chainstate
                .get_gen_block_index_for_persisted_block(&new_tip_id)?
                .ok_or(ReorgError::NewTipIndex)?;
            let common_index = chainstate.last_common_ancestor(&old_index, &new_index)?;
            common_index.block_id()
        };

        Ok(Self {
            disconnected: collect_blocks(chainstate, old_tip_id, common_id)?,
            connected: collect_blocks(chainstate, new_tip_id, common_id)?,
        })
    }

    /// Make a mempool entry for a transaction that was part of a block affected by the reorg
    fn make_past_block_tx_entry(tx: SignedTransaction, now: Time) -> TxEntry {
        let origin = crate::tx_origin::LocalTxOrigin::PastBlock.into();
        let options = crate::tx_options::TxOptions::default_for(origin);
        TxEntry::new(tx, now, origin, options)
    }

    /// Split into transactions to re-add to the mempool and transactions connected to the
    /// new tip.
    ///
    /// Transactions connected (mined) to the new tip are not re-added to the mempool, but
    /// they are reported to the finalizer (see [`ReorgTxOutcome::ConnectedTransaction`]) so
    /// that their orphan children are re-checked for promotion immediately instead of
    /// lingering in the orphan pool until they expire.
    fn into_reorg_transactions(
        self,
        now: Time,
    ) -> (impl Iterator<Item = TxEntry>, impl Iterator<Item = TxEntry>) {
        let connected_entries: Vec<_> = self
            .connected
            .into_iter()
            .flat_map(|block| block.into_transactions())
            .map(|tx| Self::make_past_block_tx_entry(tx, now))
            .collect();
        let connected_txs: BTreeSet<_> =
            connected_entries.iter().map(|entry| *entry.tx_id()).collect();

        // The blocks are returned in the order of them being disconnected which is the
        // opposite of what we want for connecting, so we need to reverse the iterator here.
        let to_insert = self
            .disconnected
            .into_iter()
            .rev()
            .flat_map(|block| block.into_transactions())
            .filter_map(move |tx| {
                ensure!(!connected_txs.contains(&tx.transaction().get_id()));
                Some(Self::make_past_block_tx_entry(tx, now))
            });

        (to_insert, connected_entries.into_iter())
    }
}

fn fetch_disconnected_txs<M>(
    tx_pool: &TxPool<M>,
    new_tip: Id<GenBlock>,
) -> Result<
    (
        impl Iterator<Item = TxEntry> + use<M>,
        impl Iterator<Item = TxEntry> + use<M>,
    ),
    ReorgError,
> {
    let old_tip = tx_pool
        .tx_verifier
        .get_best_block_for_utxos()
        .map_err(|_| ReorgError::BestBlockForUtxos)?;

    log::debug!("Fetching disconnected txs, old_tip = {old_tip:x}");

    let now = tx_pool.clock.get_time();

    tx_pool
        .blocking_chainstate_handle()
        .call(move |c| ReorgData::from_chainstate(c, old_tip, new_tip))?
        .map(|data| data.into_reorg_transactions(now))
}

pub fn handle_new_tip<M: MemoryUsageEstimator>(
    tx_pool: &mut TxPool<M>,
    new_tip: Id<GenBlock>,
    finalizer: impl for<'b> FnMut(ReorgTxOutcome<'b>, &'b TxPool<M>),
) -> Result<(), ReorgError> {
    tx_pool.rolling_fee_rate.get_mut().set_block_since_last_rolling_fee_bump(true);

    // Note: when chainstate receives multiple blocks in rapid succession, mempool may start lagging
    // behind it noticeably. If we allowed mempool to handle new tip events normally while it's
    // lagging, it would lead to issues. E.g. in the past it was possible for mempool to try
    // connecting transactions of a past block to some of that block's descendants because of this.
    //
    // So we bail out if new_tip isn't equal to the chainstate's current tip.
    // (Note that this check doesn't fully prevent mempool from falling out of sync with chainstate.
    // E.g a new chainstate tip may appear while mempool is in the process of reorging transactions,
    // which still may cause issues).

    let actual_tip = tx_pool.blocking_chainstate_handle().call(|cs| cs.get_best_block_id())??;

    if new_tip != actual_tip {
        log::debug!(
            "Not updating mempool because actual tip differs: new_tip = {new_tip:x}, actual_tip = {actual_tip:x}"
        );

        return Ok(());
    }

    match fetch_disconnected_txs(tx_pool, new_tip) {
        Ok((to_insert, connected_txs)) => {
            reorg_mempool_transactions(tx_pool, to_insert, connected_txs, finalizer)
        }
        Err(err) => {
            log::error!("Error fetching disconnected transactions after reorg: {err}");
            refresh_mempool(tx_pool, finalizer)
        }
    }
}

fn reorg_mempool_transactions<M: MemoryUsageEstimator>(
    tx_pool: &mut TxPool<M>,
    txs_to_insert: impl Iterator<Item = TxEntry>,
    connected_txs: impl Iterator<Item = TxEntry>,
    mut finalizer: impl for<'b> FnMut(ReorgTxOutcome<'b>, &'b TxPool<M>),
) -> Result<(), ReorgError> {
    let old_transactions = tx_pool.reset();

    log::debug!(
        "Reorging mempool txs, tx_verifier's best block for utxos after mempool reset: {:x}",
        tx_pool
            .tx_verifier
            .get_best_block_for_utxos()
            .map_err(|_| ReorgError::BestBlockForUtxos)?
    );

    for tx in txs_to_insert {
        let tx_id = *tx.tx_id();
        log::trace!("Adding {tx_id:x} after reorg");
        if let Err(e) = tx_pool.add_transaction(tx, |outcome, tx_pool| {
            finalizer(ReorgTxOutcome::Addition(outcome), tx_pool)
        }) {
            log::debug!("Disconnected transaction {tx_id:x} no longer validates: {e:?}")
        }
    }

    // Re-populate the verifier with transactions from mempool
    for tx in old_transactions {
        let tx_id = *tx.tx_id();
        log::trace!("Adding {tx_id:x} after reorg");
        if let Err(e) = tx_pool.add_transaction(tx, |outcome, tx_pool| {
            finalizer(ReorgTxOutcome::Addition(outcome), tx_pool)
        }) {
            log::debug!("Evicting {tx_id:x} from mempool: {e:?}")
        }
    }

    // Transactions connected to the new tip are not re-added to the mempool, but their
    // orphan children may now have all their parents available. Feed them into the same
    // orphan promotion path as mempool additions so those orphans are re-checked along
    // with the orphans of the (re-)added transactions.
    for tx in connected_txs {
        finalizer(ReorgTxOutcome::ConnectedTransaction(tx), tx_pool);
    }

    Ok(())
}

pub fn refresh_mempool<M: MemoryUsageEstimator>(
    tx_pool: &mut TxPool<M>,
    finalizer: impl for<'b> FnMut(ReorgTxOutcome<'b>, &'b TxPool<M>),
) -> Result<(), ReorgError> {
    reorg_mempool_transactions(tx_pool, std::iter::empty(), std::iter::empty(), finalizer)
}
