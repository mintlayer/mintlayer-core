// Copyright (c) 2021-2024 RBB S.r.l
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

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};

use rayon::prelude::*;

use chainstate::{
    BlockIndex, ChainstateHandle, NonZeroPoolBalances, chainstate_interface::ChainstateInterface,
};
use chainstate_types::pos_randomness::PoSRandomness;
use common::{
    Uint256,
    chain::{PoSConsensusVersion, PoolId, block::timestamp::BlockTimestamp, config::EpochIndex},
    primitives::{Amount, BlockHeight, Compact},
};
use consensus::{
    ConsensusCreationError, ConsensusPoSError, PoSTimestampSearchInputData,
    calc_pos_hash_from_prv_key, calculate_target_required_from_block_index, check_pos_hash,
    compact_target_to_target,
};
use crypto::vrf::{VRFPrivateKey, VRFPublicKey};
use logging::log;
use randomness::CryptoRng;
use serialization::{Decode, Encode};
use utils::{ensure, once_destructor::OnceDestructor, tokio_spawn_blocking};

use crate::{
    BlockProductionError,
    detail::utils::{
        get_best_block_index, get_block_id_from_height, get_existing_block_index,
        get_existing_gen_block_index, get_pool_balances_at_heights, get_sealed_epoch_randomness,
        make_ancestor_getter, pos_data_from_header, pos_status_from_height, timestamp_add_secs,
    },
};

/// The maximum number of block heights that a single timestamp search request may cover.
/// Collecting the search data rewinds the chain to the oldest requested height under the
/// chainstate read lock, so an unbounded range would allow a single request to stall block
/// and transaction processing.
const MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE: u64 = 20_000;

/// The maximum number of seconds to check for staking at a single height. Every checked
/// timestamp requires a proof-of-stake hash calculation, so an unbounded value would allow
/// a single request to consume an arbitrary amount of CPU time.
///
/// The value is kept at an hour, which honest requests stay well below (the in-tree
/// callers use windows of at most 1000 seconds): tightening it further would not reduce
/// the worst-case cost, which MAX_TOTAL_TIMESTAMP_SEARCH_SECONDS already bounds
/// regardless of how the seconds are distributed across the heights.
const MAX_SECONDS_TO_CHECK_FOR_HEIGHT: u64 = 60 * 60;

/// The maximum total number of seconds that the timestamp ranges of a single search may
/// cover, across all heights.
///
/// The search cost is proportional to the total width of the ranges: every checked
/// timestamp requires one proof-of-stake hash calculation, so a full-cap search costs at
/// most MAX_TOTAL_TIMESTAMP_SEARCH_SECONDS + MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE =
/// 2,020,000 proof-of-stake hash evaluations (a schnorrkel VRF evaluation takes tens of
/// microseconds and the work is parallelized over CPU cores), and, when the ranges may
/// overlap, a precomputed-hash map with the same number of entries, i.e. a few hundred
/// megabytes of memory. The ranges are described by two 64-bit endpoints per height, so a
/// decoded message of a couple of megabytes is enough to specify them, and the search
/// data crosses the node->wallet RPC boundary; without a tight total cap the wallet side
/// could be made to spend hours of CPU and multiple gigabytes of memory per request.
///
/// This cap is enforced on the find path, which cannot assume anything about decoded
/// data that crossed a process boundary, and on the collect path, so that the find path
/// never rejects data that the collect path itself produced for capped request
/// parameters. It is deliberately below the 20,000 heights x 3,600 seconds product that
/// the per-request collect-side caps allow, which is why a request at both of those caps
/// fails on the collect path instead of producing data that cannot be searched through.
/// Legitimate searches where the range between two consecutive block timestamps exceeds
/// MAX_SECONDS_TO_CHECK_FOR_HEIGHT (possible with `check_all_timestamps_between_blocks`
/// after a long gap between blocks) remain possible up to the same total; requests
/// beyond it are rejected rather than searched through.
const MAX_TOTAL_TIMESTAMP_SEARCH_SECONDS: u64 = 2_000_000;

/// The number of seconds to check between the timestamps of two consecutive blocks,
/// exclusive on both ends. Valid blocks must have strictly increasing timestamps, so a
/// violation indicates corrupted chainstate data; it must be reported as an error rather
/// than assumed away, and certainly not turned into a panic under the chainstate lock.
fn seconds_between_blocks(
    block_height: BlockHeight,
    prev_block_timestamp: BlockTimestamp,
    block_timestamp: BlockTimestamp,
) -> Result<u64, BlockProductionError> {
    ensure!(
        block_timestamp > prev_block_timestamp,
        BlockProductionError::BlockTimestampNotAfterPrevious(
            block_height,
            prev_block_timestamp,
            block_timestamp
        )
    );

    Ok(block_timestamp.as_int_seconds() - prev_block_timestamp.as_int_seconds() - 1)
}

#[derive(Debug, Clone, Encode, Decode, PartialEq, Eq)]
struct SearchDataForHeight {
    block_height: BlockHeight,
    sealed_epoch_randomness: PoSRandomness,
    epoch_index: u64,
    target_required: Compact,
    min_timestamp: BlockTimestamp,
    max_timestamp: BlockTimestamp,
    pool_balances: NonZeroPoolBalances,
    consensus_version: PoSConsensusVersion,
}

/// Search data for a possibly non-contiguous set of block heights; every entry carries the
/// height it belongs to.
#[derive(Debug, Clone, Encode, Decode, PartialEq, Eq)]
pub struct TimestampSearchData {
    data: Vec<SearchDataForHeight>,
    final_supply: Amount,
    /// If this is true, timestamp ranges for different heights are not supposed to overlap.
    /// This is used as a hint to enable/disable caching of hashes; it should not affect the
    /// search result.
    assume_distinct_timestamps: bool,
}

impl TimestampSearchData {
    #[allow(dead_code)]
    fn new(
        data: Vec<SearchDataForHeight>,
        final_supply: Amount,
        assume_distinct_timestamps: bool,
    ) -> Self {
        Self {
            data,
            final_supply,
            assume_distinct_timestamps,
        }
    }

    fn obtain(
        chainstate: &dyn ChainstateInterface,
        pool_id: &PoolId,
        min_height: BlockHeight,
        max_height: Option<BlockHeight>,
        seconds_to_check_for_height: u64,
        check_all_timestamps_between_blocks: bool,
    ) -> Result<Self, BlockProductionError> {
        let chain_config = chainstate.get_chain_config();

        let assume_distinct_timestamps = check_all_timestamps_between_blocks;
        let final_supply = chain_config
            .final_supply()
            .ok_or(ConsensusCreationError::StakingError(
                ConsensusPoSError::FiniteTotalSupplyIsRequired,
            ))?
            .to_amount_atoms();

        ensure!(
            seconds_to_check_for_height <= MAX_SECONDS_TO_CHECK_FOR_HEIGHT,
            BlockProductionError::SecondsToCheckTooLarge(seconds_to_check_for_height)
        );

        // Note: the passed min_height/max_height specify heights at which a new block could
        // be produced. On the other hand, heights that are passed to and returned from
        // `get_pool_balances_at_heights` are the heights that the best block had when those
        // balances were calculated. In order to convert from the former to the latter,
        // we must subtract one, which is done below.

        let best_block_index = get_best_block_index(chainstate)?;
        let best_height_plus_one = best_block_index.block_height().next_height();

        let max_height =
            validate_and_clamp_search_height_range(min_height, max_height, best_height_plus_one)?;

        let pool_balances = {
            let _on_scope_exit = log_scope_exec_time("Obtaining pool balances");

            get_pool_balances_at_heights(
                chainstate,
                min_height
                    .prev_height()
                    .ok_or(BlockProductionError::UnexpectedHeight(min_height))?,
                max_height
                    .prev_height()
                    .ok_or(BlockProductionError::UnexpectedHeight(max_height))?,
                pool_id,
            )?
            .collect::<BTreeMap<_, _>>()
        };

        let mut block_index_from_last_iter: Option<(BlockHeight, BlockIndex)> = None;
        let mut search_data = Vec::with_capacity(pool_balances.len());

        // The balances map is sparse: a height has no entry if the pool had no (non-zero)
        // staker balance at that height, e.g. before the pool was created or after it was
        // decommissioned. Such heights are skipped rather than assumed to be contiguous with
        // the rest of the range, as staking with a zero balance is impossible.
        for (balances_height, cur_pool_balances) in pool_balances {
            let cur_height = balances_height.next_height();
            let sealed_epoch_randomness =
                get_sealed_epoch_randomness(chain_config, chainstate, cur_height)?;
            let epoch_index = chain_config.epoch_index_from_height(&cur_height);
            let pos_status = pos_status_from_height(chain_config, cur_height)?;

            let (target_required, prev_block_timestamp, seconds_to_check) =
                if cur_height == best_height_plus_one {
                    let target_required = calculate_target_required_from_block_index(
                        chain_config,
                        &pos_status,
                        &best_block_index,
                        make_ancestor_getter(chainstate),
                    )
                    .map_err(ConsensusCreationError::StakingError)?;

                    (
                        target_required,
                        best_block_index.block_timestamp(),
                        seconds_to_check_for_height,
                    )
                } else {
                    let block_id = get_block_id_from_height(chainstate, cur_height)?
                        .classify(chain_config)
                        .chain_block_id()
                        .ok_or(BlockProductionError::UnexpectedHeight(cur_height))?;

                    let block_index = get_existing_block_index(chainstate, &block_id)?;

                    let target_required =
                        pos_data_from_header(block_index.block_header().header())?.compact_target();

                    let prev_block_timestamp = if let Some((prev_iter_height, prev_block_index)) =
                        block_index_from_last_iter.as_ref()
                        && prev_iter_height.next_height() == cur_height
                    {
                        prev_block_index.block_timestamp()
                    } else {
                        let prev_block_index =
                            get_existing_gen_block_index(chainstate, block_index.prev_block_id())?;

                        prev_block_index.block_timestamp()
                    };

                    let seconds_to_check =
                        if cur_height == max_height || !check_all_timestamps_between_blocks {
                            seconds_to_check_for_height
                        } else {
                            seconds_between_blocks(
                                cur_height,
                                prev_block_timestamp,
                                block_index.block_timestamp(),
                            )?
                        };

                    block_index_from_last_iter = Some((cur_height, block_index));

                    (target_required, prev_block_timestamp, seconds_to_check)
                };

            let min_timestamp = timestamp_add_secs(prev_block_timestamp, 1)?;
            let max_timestamp = timestamp_add_secs(min_timestamp, seconds_to_check)?;
            let consensus_version = pos_status.get_chain_config().consensus_version();

            let data_for_height = SearchDataForHeight {
                block_height: cur_height,
                sealed_epoch_randomness,
                epoch_index,
                target_required,
                min_timestamp,
                max_timestamp,
                pool_balances: cur_pool_balances,
                consensus_version,
            };

            search_data.push(data_for_height);
        }

        let search_data = Self {
            data: search_data,
            final_supply,
            assume_distinct_timestamps,
        };

        // The search data may cross a process boundary after being collected, so it must
        // obey the same cost caps everywhere; enforcing them here turns an over-cap
        // request, e.g. the full height range with `seconds_to_check_for_height` at the
        // per-height cap, into a collect-side error instead of producing data that the
        // find path would reject.
        validate_timestamp_search_data(&search_data)?;

        Ok(search_data)
    }
}

/// Validate the requested height range against the chain tip and return the effective
/// max_height to use.
///
/// Both the requested range length and the distance from the chain tip to the range are
/// capped by MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE: collecting the search data rewinds the
/// chain in memory from the tip down to the oldest requested height while holding the
/// chainstate lock, so even a tiny range far below the tip would otherwise make a single
/// request stall block processing for as long as an unbounded rewind takes.
fn validate_and_clamp_search_height_range(
    min_height: BlockHeight,
    max_height: Option<BlockHeight>,
    best_height_plus_one: BlockHeight,
) -> Result<BlockHeight, BlockProductionError> {
    // Reject an oversized requested range before clamping, so that a caller passing a
    // max_height far beyond the chain tip gets a validation error rather than a request
    // that is silently truncated to the tip.
    if let Some(max_height) = max_height {
        ensure!(
            max_height.into_int().saturating_sub(min_height.into_int())
                < MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE,
            BlockProductionError::HeightRangeTooLarge(min_height, max_height)
        );
    }

    let clamped_max_height = max_height.unwrap_or(best_height_plus_one);
    let clamped_max_height = std::cmp::min(clamped_max_height, best_height_plus_one);

    ensure!(
        min_height.into_int() > 0 && min_height <= clamped_max_height,
        // Echo the caller-supplied max_height, if any, rather than the clamped one, so
        // that the error reflects what was actually sent.
        BlockProductionError::WrongHeightRange(
            min_height,
            max_height.unwrap_or(clamped_max_height)
        )
    );

    // The distance from the tip to the range must be capped even when the requested range
    // itself is small; this bounds the rewind depth of the balance collection below.
    // Together with the requested-range check above, this also caps the effective range
    // length, because the clamped max_height never exceeds the requested one. The range of
    // a single height is allowed, i.e. the distance (the difference) must be strictly
    // below the cap.
    ensure!(
        best_height_plus_one.into_int().saturating_sub(min_height.into_int())
            < MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE,
        BlockProductionError::HeightRangeTooLarge(min_height, best_height_plus_one)
    );

    Ok(clamped_max_height)
}

/// Collect search data that can be subsequently passed into find_timestamps_for_staking
/// to perform timestamps search.
///
/// For each block height in the specified range, the search will find timestamps where staking
/// is/was possible. Heights where the pool has no (non-zero) balance, e.g. heights before the
/// pool was created or after it was decommissioned, are skipped.
///
/// `min_height` must not be zero; `max_height` must not exceed the best block height plus one
/// (this value is assumed if `None` is passed). The length of the range must not exceed
/// MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE heights, the distance from the best block height plus one
/// to `min_height` must not exceed MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE either, and
/// `seconds_to_check_for_height` must not exceed MAX_SECONDS_TO_CHECK_FOR_HEIGHT seconds,
/// otherwise an error is returned. The distance from the tip must be capped as well because
/// collecting the data rewinds the chain in memory down to `min_height` while holding the
/// chainstate lock, so even a small range far below the tip would stall block processing.
///
/// In addition, the total number of seconds covered by the timestamp ranges of the produced
/// data must not exceed MAX_TOTAL_TIMESTAMP_SEARCH_SECONDS; a request that would exceed it,
/// e.g. the full height range with `seconds_to_check_for_height` at the per-height cap,
/// fails with an error even though both per-request caps are respected.
///
/// If `check_all_timestamps_between_blocks` is false, `seconds_to_check_for_height + 1` is
/// the number of seconds that will be checked at each height in the range.
/// If `check_all_timestamps_between_blocks` is true, `seconds_to_check_for_height` only applies
/// to the last height in the range; for all other heights the maximum timestamp is the timestamp
/// of the next block.
pub async fn collect_timestamp_search_data(
    chainstate_handle: &ChainstateHandle,
    pool_id: &PoolId,
    min_height: BlockHeight,
    max_height: Option<BlockHeight>,
    seconds_to_check_for_height: u64,
    check_all_timestamps_between_blocks: bool,
) -> Result<TimestampSearchData, BlockProductionError> {
    let pool_id = *pool_id;
    let search_data = chainstate_handle
        .call({
            move |chainstate| -> Result<_, BlockProductionError> {
                let _on_scope_exit = log_scope_exec_time("Creating search data");

                TimestampSearchData::obtain(
                    chainstate,
                    &pool_id,
                    min_height,
                    max_height,
                    seconds_to_check_for_height,
                    check_all_timestamps_between_blocks,
                )
            }
        })
        .await??;

    Ok(search_data)
}

/// Complete the timestamp search.
///
/// Note: though the search is performed in parallel using `rayon`'s parallel iterators,
/// it may still require multiple seconds (or even minutes) to complete, depending on the
/// height range and the number of timestamps that must be checked. So it's not a good idea
/// to perform this call across an RPC boundary, because it will time out.
pub async fn find_timestamps_for_staking(
    secret_input_data: PoSTimestampSearchInputData,
    search_data: TimestampSearchData,
) -> Result<BTreeMap<BlockHeight, Vec<BlockTimestamp>>, BlockProductionError> {
    // The search data may have crossed a process boundary, so the collect-side caps cannot
    // be assumed to hold; re-check them before spending time on the search.
    validate_timestamp_search_data(&search_data)?;

    let task_join_result = tokio_spawn_blocking(
        move || find_timestamps_for_staking_impl(&search_data, &secret_input_data),
        "find_timestamps_for_staking",
    )
    .await;

    match task_join_result {
        Ok(result) => {
            let timestamps_map = result?;
            Ok(timestamps_map)
        }
        Err(join_err) => {
            if join_err.is_panic() {
                std::panic::resume_unwind(join_err.into_panic());
            }
            Err(BlockProductionError::Cancelled)
        }
    }
}

fn find_timestamps_for_staking_impl(
    search_data: &TimestampSearchData,
    secret_input_data: &PoSTimestampSearchInputData,
) -> Result<BTreeMap<BlockHeight, Vec<BlockTimestamp>>, BlockProductionError> {
    let _on_scope_exit = log_scope_exec_time("Total timestamps searching");

    let timestamps_map = Mutex::new(BTreeMap::new());

    let vrf_pub_key = VRFPublicKey::from_private_key(secret_input_data.vrf_private_key());

    let precomputed_hashes = if search_data.assume_distinct_timestamps {
        // In this case, timestamps will never overlap, so precomputing the hashes
        // will just add an overhead of extra allocations.
        None
    } else {
        // In this case, timestamps may overlap; if the overlap is significant,
        // the overhead of calculating the same hashes multiple times will outweigh
        // the one produced by allocations.

        let hash_inputs = {
            let _on_scope_exit = log_scope_exec_time("Collecting hash inputs");
            collect_distinct_hash_inputs(search_data)
        };

        let hashes_vec_list = {
            let _on_scope_exit = log_scope_exec_time("Calculating hashes");

            hash_inputs
                .par_iter()
                .map_init(
                    randomness::make_true_rng,
                    |rng, (timestamp, epoch_index, sealed_epoch_randomness)| {
                        calc_pos_hash_from_prv_key(
                            *epoch_index,
                            sealed_epoch_randomness,
                            *timestamp,
                            &vrf_pub_key,
                            secret_input_data.vrf_private_key(),
                            rng,
                        )
                        .map(|hash| ((*timestamp, *epoch_index, *sealed_epoch_randomness), hash))
                    },
                )
                .collect_vec_list()
        };

        let hashes = {
            let _on_scope_exit = log_scope_exec_time("Putting hashes in a map");

            itertools::process_results(
                hashes_vec_list.into_iter().flat_map(|vec| vec.into_iter()),
                |iter| iter.collect::<BTreeMap<_, _>>(),
            )
            .map_err(ConsensusCreationError::StakingError)?
        };

        Some(hashes)
    };

    {
        let _on_scope_exit = log_scope_exec_time("Actual timestamps searching");

        search_data
            .data
            .par_iter()
            .map_init(randomness::make_true_rng, |rng, item| {
                let timestamps = find_timestamps(
                    item,
                    search_data.final_supply,
                    &vrf_pub_key,
                    secret_input_data.vrf_private_key(),
                    rng,
                    precomputed_hashes.as_ref(),
                )
                .map_err(ConsensusCreationError::StakingError)?;

                if !timestamps.is_empty() {
                    let mut timestamps_map = timestamps_map.lock().expect("poisoned mutex");
                    timestamps_map.insert(item.block_height, timestamps);
                }

                Ok::<_, BlockProductionError>(())
            })
            .reduce(
                || Ok::<_, BlockProductionError>(()),
                |res1, res2| {
                    if res1.is_err() { res1 } else { res2 }
                },
            )?
    };

    Ok(timestamps_map.into_inner().expect("poisoned mutex"))
}

type PrecomputedHashes = BTreeMap<
    (
        BlockTimestamp,
        EpochIndex,
        /*sealed_epoch_randomness:*/ PoSRandomness,
    ),
    Uint256,
>;

/// Check the cost caps on the search data before searching through it.
///
/// The number of heights is bounded by the collect-side height range cap and the total
/// number of seconds covered by the timestamp ranges of all heights is bounded by
/// MAX_TOTAL_TIMESTAMP_SEARCH_SECONDS.
///
/// The search data may cross a process boundary (it is serialized for the wallet RPC),
/// so the find path cannot assume that the data it receives obeys the caps that the
/// collect path enforces on its request parameters: the collect path applies this check
/// to the data it produces, the wallet controller re-checks the data received from the
/// node RPC before handing it over, and the find path re-checks it again as the final
/// defense, so that no path starts an over-cap search.
pub fn validate_timestamp_search_data(
    search_data: &TimestampSearchData,
) -> Result<(), BlockProductionError> {
    ensure!(
        search_data.data.len() as u64 <= MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE,
        BlockProductionError::TimestampSearchDataTooManyHeights(search_data.data.len())
    );

    let total_seconds = search_data.data.iter().fold(0u64, |acc, item| {
        acc.saturating_add(
            item.max_timestamp
                .as_int_seconds()
                .saturating_sub(item.min_timestamp.as_int_seconds()),
        )
    });

    ensure!(
        total_seconds <= MAX_TOTAL_TIMESTAMP_SEARCH_SECONDS,
        BlockProductionError::TimestampSearchDataTooManySeconds(total_seconds)
    );

    Ok(())
}

fn find_timestamps(
    search_data: &SearchDataForHeight,
    final_supply: Amount,
    vrf_pub_key: &VRFPublicKey,
    vrf_prv_key: &VRFPrivateKey,
    rng: &mut impl CryptoRng,
    precomputed_hashes: Option<&PrecomputedHashes>,
) -> Result<Vec<BlockTimestamp>, ConsensusPoSError> {
    let target = compact_target_to_target(search_data.target_required)?;

    ensure!(
        search_data.min_timestamp <= search_data.max_timestamp,
        ConsensusPoSError::FutureTimestampInThePast
    );

    let mut timestamps = Vec::new();

    for cur_timestamp in search_data.min_timestamp.iter_up_to_including(search_data.max_timestamp) {
        let hash = if let Some(precomputed_hashes) = precomputed_hashes {
            *precomputed_hashes
                .get(&(
                    cur_timestamp,
                    search_data.epoch_index,
                    search_data.sealed_epoch_randomness,
                ))
                .expect("all hashes are pre-computed")
        } else {
            calc_pos_hash_from_prv_key(
                search_data.epoch_index,
                &search_data.sealed_epoch_randomness,
                cur_timestamp,
                vrf_pub_key,
                vrf_prv_key,
                rng,
            )?
        };

        if check_pos_hash(
            search_data.consensus_version,
            &hash,
            &target,
            search_data.pool_balances.staker_balance(),
            search_data.pool_balances.total_balance(),
            final_supply,
        )
        .is_ok()
        {
            timestamps.push(cur_timestamp);
        }
    }

    Ok(timestamps)
}

fn collect_distinct_hash_inputs(
    search_data: &TimestampSearchData,
) -> BTreeSet<(BlockTimestamp, EpochIndex, PoSRandomness)> {
    let mut result = BTreeSet::new();

    for item in search_data.data.iter() {
        for timestamp in item.min_timestamp.iter_up_to_including(item.max_timestamp) {
            result.insert((timestamp, item.epoch_index, item.sealed_epoch_randomness));
        }
    }

    result
}

fn log_scope_exec_time(scope_name: &'_ str) -> OnceDestructor<impl FnOnce() + '_> {
    let start_time = std::time::Instant::now();

    OnceDestructor::new(move || {
        log::debug!("{scope_name} took {:?}", start_time.elapsed());
    })
}

#[cfg(test)]
mod tests;
