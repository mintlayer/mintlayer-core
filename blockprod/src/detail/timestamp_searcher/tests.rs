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

use rstest::rstest;

use test_utils::random::{Seed, make_seedable_rng};

use logging::log;
use randomness::{CryptoRng, RngExt as _};

use crate::{
    BlockProductionError, TimestampSearchData,
    detail::timestamp_searcher::{
        MAX_SECONDS_TO_CHECK_FOR_HEIGHT, MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE,
        MAX_TOTAL_TIMESTAMP_SEARCH_SECONDS, SearchDataForHeight,
    },
};

mod collect_search_data {
    use std::num::NonZeroU64;

    use chainstate::{ChainstateConfig, NonZeroPoolBalances};
    use chainstate_test_framework::{
        PoSBlockBuilder, TestFramework, TransactionBuilder, UtxoForSpending,
        create_custom_genesis_with_stake_pool, create_stake_pool_data_with_all_reward_to_staker,
        empty_witness,
    };
    use chainstate_types::pos_randomness::PoSRandomness;
    use common::{
        chain::{
            self, CoinUnit, ConsensusUpgrade, Destination, NetUpgrades, OutPointSourceId,
            PoSChainConfigBuilder, PoSConsensusVersion, PoolId, TxOutput, UtxoOutPoint,
            config::ChainType, make_delegation_id, output_value::OutputValue,
            timelock::OutputTimeLock,
        },
        primitives::{Amount, BlockCount, BlockHeight, H256, Idable},
    };
    use consensus::{PoSTimestampSearchInputData, calculate_target_required_from_block_index};
    use crypto::{
        key::{KeyKind, PrivateKey},
        vrf::{VRFKeyKind, VRFPrivateKey},
    };

    use crate::detail::utils::make_ancestor_getter;

    use crate::find_timestamps_for_staking;

    use super::*;

    #[rstest]
    #[trace]
    #[case(Seed::from_entropy())]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test(#[case] seed: Seed) {
        let mut rng = make_seedable_rng(seed);

        let consensus_version = if rng.random_bool(0.5) {
            PoSConsensusVersion::V0
        } else {
            PoSConsensusVersion::V1
        };
        let mut tf = make_test_framework(consensus_version, &mut rng);

        let mut utxo_for_spending = UtxoForSpending::new(
            UtxoOutPoint::new(
                OutPointSourceId::BlockReward(tf.genesis().get_id().into()),
                0,
            ),
            INITIAL_MINT_AMOUNT,
        );

        for _ in 0..3 {
            make_block_builder(&mut tf).build_and_process(&mut rng).unwrap();
        }

        let (pool_id, pool_pledge, _pool_stake_outpoint, _vrf_sk) =
            create_pool(&mut tf, &mut rng, &mut utxo_for_spending);
        let pool_creation_height = tf.best_block_index().block_height();

        for _ in 0..3 {
            make_block_builder(&mut tf).build_and_process(&mut rng).unwrap();
        }

        let delegated_amount = delegate(&mut tf, &mut rng, &pool_id, &mut utxo_for_spending);
        let delegation_height = tf.best_block_index().block_height();

        for _ in 0..3 {
            make_block_builder(&mut tf).build_and_process(&mut rng).unwrap();
        }

        log::debug!(
            "pool_creation_height = {pool_creation_height}, delegation_height = {delegation_height}"
        );

        let seconds_to_check = 1000;

        // Obtain the data for heights where the pool hasn't existed yet.
        {
            // check_all_timestamps_between_blocks = true
            let search_data = TimestampSearchData::obtain(
                &tf.chainstate,
                &pool_id,
                BlockHeight::one(),
                Some(pool_creation_height),
                seconds_to_check,
                true,
            )
            .unwrap();
            let expected_data = TimestampSearchData::new(
                vec![],
                tf.chain_config().final_supply().unwrap().to_amount_atoms(),
                true,
            );
            assert_eq!(search_data, expected_data);

            // check_all_timestamps_between_blocks = false
            let search_data = TimestampSearchData::obtain(
                &tf.chainstate,
                &pool_id,
                BlockHeight::one(),
                Some(pool_creation_height),
                seconds_to_check,
                false,
            )
            .unwrap();
            let expected_data = TimestampSearchData::new(
                vec![],
                tf.chain_config().final_supply().unwrap().to_amount_atoms(),
                false,
            );
            assert_eq!(search_data, expected_data);
        }

        // Obtain the data for heights where the delegation hasn't been created yet.
        {
            let make_expected_data =
                |tf: &TestFramework,
                 min_height: BlockHeight,
                 max_height: BlockHeight,
                 non_last_block_block_timestamp_diff: Option<u64>,
                 check_all_timestamps: bool| {
                    let mut data = Vec::new();
                    for height in min_height.iter_up_to_including(max_height) {
                        data.push(make_expected_data_for_height(
                            tf,
                            height,
                            NonZeroPoolBalances::new(pool_pledge, pool_pledge).unwrap(),
                            if height == max_height {
                                Some(seconds_to_check)
                            } else {
                                non_last_block_block_timestamp_diff
                            },
                            consensus_version,
                        ));
                    }
                    TimestampSearchData::new(
                        data,
                        tf.chain_config().final_supply().unwrap().to_amount_atoms(),
                        check_all_timestamps,
                    )
                };

            // check_all_timestamps_between_blocks = true
            let search_data = TimestampSearchData::obtain(
                &tf.chainstate,
                &pool_id,
                BlockHeight::one(),
                Some(delegation_height),
                seconds_to_check,
                true,
            )
            .unwrap();
            let expected_data = make_expected_data(
                &tf,
                pool_creation_height.next_height(),
                delegation_height,
                None,
                true,
            );
            assert_eq!(search_data, expected_data);

            // check_all_timestamps_between_blocks = false
            let search_data = TimestampSearchData::obtain(
                &tf.chainstate,
                &pool_id,
                BlockHeight::one(),
                Some(delegation_height),
                seconds_to_check,
                false,
            )
            .unwrap();
            let expected_data = make_expected_data(
                &tf,
                pool_creation_height.next_height(),
                delegation_height,
                Some(seconds_to_check),
                false,
            );
            assert_eq!(search_data, expected_data);
        }

        // Obtain the data for all heights.
        {
            let make_expected_data =
                |tf: &TestFramework,
                 min_height: BlockHeight,
                 max_height: BlockHeight,
                 non_last_block_block_timestamp_diff: Option<u64>,
                 check_all_timestamps: bool| {
                    let mut data = Vec::new();
                    for height in min_height.iter_up_to_including(max_height) {
                        let balances = if height > delegation_height {
                            NonZeroPoolBalances::new(
                                (pool_pledge + delegated_amount).unwrap(),
                                pool_pledge,
                            )
                            .unwrap()
                        } else {
                            NonZeroPoolBalances::new(pool_pledge, pool_pledge).unwrap()
                        };

                        data.push(make_expected_data_for_height(
                            tf,
                            height,
                            balances,
                            if height == max_height {
                                Some(seconds_to_check)
                            } else {
                                non_last_block_block_timestamp_diff
                            },
                            consensus_version,
                        ));
                    }
                    TimestampSearchData::new(
                        data,
                        tf.chain_config().final_supply().unwrap().to_amount_atoms(),
                        check_all_timestamps,
                    )
                };

            let max_height = tf.best_block_index().block_height().next_height();

            // check_all_timestamps_between_blocks = true
            let search_data = TimestampSearchData::obtain(
                &tf.chainstate,
                &pool_id,
                BlockHeight::one(),
                Some(max_height),
                seconds_to_check,
                true,
            )
            .unwrap();
            let expected_data = make_expected_data(
                &tf,
                pool_creation_height.next_height(),
                max_height,
                None,
                true,
            );
            assert_eq!(search_data, expected_data);

            // Do the same with None as max_height.
            let search_data = TimestampSearchData::obtain(
                &tf.chainstate,
                &pool_id,
                BlockHeight::one(),
                None,
                seconds_to_check,
                true,
            )
            .unwrap();
            assert_eq!(search_data, expected_data);

            // check_all_timestamps_between_blocks = false
            let search_data = TimestampSearchData::obtain(
                &tf.chainstate,
                &pool_id,
                BlockHeight::one(),
                Some(max_height),
                seconds_to_check,
                false,
            )
            .unwrap();
            let expected_data = make_expected_data(
                &tf,
                pool_creation_height.next_height(),
                max_height,
                Some(seconds_to_check),
                false,
            );
            assert_eq!(search_data, expected_data);

            // Do the same with None as max_height.
            let search_data = TimestampSearchData::obtain(
                &tf.chainstate,
                &pool_id,
                BlockHeight::one(),
                None,
                seconds_to_check,
                false,
            )
            .unwrap();
            assert_eq!(search_data, expected_data);
        }
    }

    // Ensure that the search over a pool that was decommissioned in the middle of the requested
    // range succeeds, skipping the heights where the pool has no balance.
    #[rstest]
    #[trace]
    #[case(Seed::from_entropy())]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_decommissioned_pool(#[case] seed: Seed) {
        let mut rng = make_seedable_rng(seed);

        let consensus_version = if rng.random_bool(0.5) {
            PoSConsensusVersion::V0
        } else {
            PoSConsensusVersion::V1
        };
        let mut tf = make_test_framework(consensus_version, &mut rng);

        let mut utxo_for_spending = UtxoForSpending::new(
            UtxoOutPoint::new(
                OutPointSourceId::BlockReward(tf.genesis().get_id().into()),
                0,
            ),
            INITIAL_MINT_AMOUNT,
        );

        for _ in 0..3 {
            make_block_builder(&mut tf).build_and_process(&mut rng).unwrap();
        }

        let (pool_id, pool_pledge, stake_outpoint, vrf_sk) =
            create_pool(&mut tf, &mut rng, &mut utxo_for_spending);
        let pool_creation_height = tf.best_block_index().block_height();

        for _ in 0..2 {
            make_block_builder(&mut tf).build_and_process(&mut rng).unwrap();
        }

        // The pool had no delegations nor rewards, so its staker balance is the pledge.
        decommission_pool(&mut tf, &mut rng, &stake_outpoint, pool_pledge);
        let decommission_height = tf.best_block_index().block_height();

        for _ in 0..2 {
            make_block_builder(&mut tf).build_and_process(&mut rng).unwrap();
        }

        let seconds_to_check = 1000;
        let max_height = tf.best_block_index().block_height().next_height();

        let make_expected_data =
            |tf: &TestFramework,
             min_height: BlockHeight,
             max_height: BlockHeight,
             check_all_timestamps: bool,
             // The height that must use seconds_to_check_for_height as the timestamp window;
             // with check_all_timestamps it's only the last requested height.
             seconds_to_check_height: Option<BlockHeight>| {
                let mut data = Vec::new();
                for height in min_height.iter_up_to_including(max_height) {
                    let timestamp_diff = if check_all_timestamps {
                        if Some(height) == seconds_to_check_height {
                            Some(seconds_to_check)
                        } else {
                            None
                        }
                    } else {
                        Some(seconds_to_check)
                    };
                    data.push(make_expected_data_for_height(
                        tf,
                        height,
                        NonZeroPoolBalances::new(pool_pledge, pool_pledge).unwrap(),
                        timestamp_diff,
                        consensus_version,
                    ));
                }
                TimestampSearchData::new(
                    data,
                    tf.chain_config().final_supply().unwrap().to_amount_atoms(),
                    check_all_timestamps,
                )
            };

        // The search data must cover exactly the heights from the one after the pool creation
        // up to and including the decommission height; the heights above the decommission
        // height must be skipped.
        // check_all_timestamps_between_blocks = true
        let search_data = TimestampSearchData::obtain(
            &tf.chainstate,
            &pool_id,
            BlockHeight::one(),
            Some(max_height),
            seconds_to_check,
            true,
        )
        .unwrap();
        let expected_data = make_expected_data(
            &tf,
            pool_creation_height.next_height(),
            decommission_height,
            true,
            Some(max_height),
        );
        assert_eq!(search_data, expected_data);

        // Do the same with None as max_height.
        let search_data = TimestampSearchData::obtain(
            &tf.chainstate,
            &pool_id,
            BlockHeight::one(),
            None,
            seconds_to_check,
            true,
        )
        .unwrap();
        assert_eq!(search_data, expected_data);

        // check_all_timestamps_between_blocks = false
        let search_data = TimestampSearchData::obtain(
            &tf.chainstate,
            &pool_id,
            BlockHeight::one(),
            Some(max_height),
            seconds_to_check,
            false,
        )
        .unwrap();
        let expected_data = make_expected_data(
            &tf,
            pool_creation_height.next_height(),
            decommission_height,
            false,
            None,
        );
        assert_eq!(search_data, expected_data);

        // The search results must be keyed by the block heights carried by the search data,
        // i.e. only by the heights where the pool had a balance; a regression to an
        // index-based keying over the requested (mostly skipped) range would produce keys
        // outside of pool_creation_height + 1..=decommission_height.
        let secret_input_data = PoSTimestampSearchInputData::new(pool_id, vrf_sk);
        let timestamps = find_timestamps_for_staking(secret_input_data, search_data).await.unwrap();
        assert!(
            timestamps
                .keys()
                .all(|height| *height > pool_creation_height && *height <= decommission_height),
            "Timestamps must be keyed by the heights where the pool had a balance: {timestamps:?}"
        );
    }

    #[rstest]
    #[trace]
    #[case(Seed::from_entropy())]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_oversized_requests_rejected(#[case] seed: Seed) {
        let mut rng = make_seedable_rng(seed);

        let tf = make_test_framework(PoSConsensusVersion::V1, &mut rng);

        // An arbitrary pool id; the validation must happen before any pool data is read.
        let pool_id = PoolId::from_utxo(&UtxoOutPoint::new(
            OutPointSourceId::BlockReward(tf.genesis().get_id().into()),
            0,
        ));

        // The length of the height range is capped.
        let max_height = BlockHeight::new(MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE + 1);
        let err = TimestampSearchData::obtain(
            &tf.chainstate,
            &pool_id,
            BlockHeight::one(),
            Some(max_height),
            1000,
            true,
        )
        .unwrap_err();
        assert_eq!(
            err,
            BlockProductionError::HeightRangeTooLarge(BlockHeight::one(), max_height)
        );

        // seconds_to_check_for_height is capped.
        let seconds_to_check = MAX_SECONDS_TO_CHECK_FOR_HEIGHT + 1;
        let err = TimestampSearchData::obtain(
            &tf.chainstate,
            &pool_id,
            BlockHeight::one(),
            Some(BlockHeight::new(10)),
            seconds_to_check,
            true,
        )
        .unwrap_err();
        assert_eq!(
            err,
            BlockProductionError::SecondsToCheckTooLarge(seconds_to_check)
        );
    }

    // The total number of seconds covered by the produced data is capped on the collect
    // path as well: a request that respects both per-request caps but whose produced
    // data would cover more than MAX_TOTAL_TIMESTAMP_SEARCH_SECONDS seconds in total
    // must fail here instead of producing data that the find path would reject.
    #[rstest]
    #[trace]
    #[case(Seed::from_entropy())]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn over_cap_total_seconds_data_is_rejected(#[case] seed: Seed) {
        let mut rng = make_seedable_rng(seed);

        let mut tf = make_test_framework(PoSConsensusVersion::V1, &mut rng);

        let mut utxo_for_spending = UtxoForSpending::new(
            UtxoOutPoint::new(
                OutPointSourceId::BlockReward(tf.genesis().get_id().into()),
                0,
            ),
            INITIAL_MINT_AMOUNT,
        );

        for _ in 0..3 {
            make_block_builder(&mut tf).build_and_process(&mut rng).unwrap();
        }

        let (pool_id, _pool_pledge, _pool_stake_outpoint, _vrf_sk) =
            create_pool(&mut tf, &mut rng, &mut utxo_for_spending);
        let pool_creation_height = tf.best_block_index().block_height();

        // With check_all_timestamps_between_blocks being false, every height with a pool
        // balance contributes exactly MAX_SECONDS_TO_CHECK_FOR_HEIGHT seconds to the
        // total, so empty blocks bring the total above the cap while every height stays
        // within both per-request caps.
        while (tf.best_block_index().block_height().into_int() - pool_creation_height.into_int())
            * MAX_SECONDS_TO_CHECK_FOR_HEIGHT
            <= MAX_TOTAL_TIMESTAMP_SEARCH_SECONDS
        {
            make_block_builder(&mut tf).build_and_process(&mut rng).unwrap();
        }

        // The balances of the pool exist at every height from the pool creation height up
        // to and including the best block height, and every such height adds a timestamp
        // range of MAX_SECONDS_TO_CHECK_FOR_HEIGHT seconds.
        let entries =
            tf.best_block_index().block_height().into_int() - pool_creation_height.into_int() + 1;

        let err = TimestampSearchData::obtain(
            &tf.chainstate,
            &pool_id,
            pool_creation_height.next_height(),
            None,
            MAX_SECONDS_TO_CHECK_FOR_HEIGHT,
            false,
        )
        .unwrap_err();
        assert_eq!(
            err,
            BlockProductionError::TimestampSearchDataTooManySeconds(
                entries * MAX_SECONDS_TO_CHECK_FOR_HEIGHT
            )
        );

        // A range that fits into the total cap must keep working: all its heights are
        // within the per-request caps and its total is just below the aggregate one.
        let range_len = MAX_TOTAL_TIMESTAMP_SEARCH_SECONDS / MAX_SECONDS_TO_CHECK_FOR_HEIGHT;
        let search_data = TimestampSearchData::obtain(
            &tf.chainstate,
            &pool_id,
            pool_creation_height.next_height(),
            Some(pool_creation_height.checked_add(range_len).unwrap()),
            MAX_SECONDS_TO_CHECK_FOR_HEIGHT,
            false,
        )
        .unwrap();
        assert_eq!(search_data.data.len() as u64, range_len);
        for item in &search_data.data {
            assert_eq!(
                item.max_timestamp.as_int_seconds() - item.min_timestamp.as_int_seconds(),
                MAX_SECONDS_TO_CHECK_FOR_HEIGHT
            );
        }
    }

    const INITIAL_MINT_AMOUNT: Amount = Amount::from_atoms(100_000_000 * CoinUnit::ATOMS_PER_COIN);
    const MATURITY_BLOCK_COUNT: BlockCount = BlockCount::new(100);

    fn make_expected_data_for_height(
        tf: &TestFramework,
        block_height: BlockHeight,
        pool_balances: NonZeroPoolBalances,
        // The expected difference between the min and max timestamp;
        // if none, the max timestamp is the timestamp of the next block.
        timestamp_diff: Option<u64>,
        consensus_version: PoSConsensusVersion,
    ) -> SearchDataForHeight {
        let prev_block_index = tf.gen_block_index(&tf.block_id(block_height.into_int() - 1));

        let epoch_index = tf.chain_config().epoch_index_from_height(&block_height);
        let sealed_epoch_index = tf.chain_config().sealed_epoch_index(&block_height);

        let sealed_epoch_randomness = sealed_epoch_index
            .and_then(|epoch_index| tf.chainstate.get_epoch_data(epoch_index).unwrap())
            .map_or(PoSRandomness::at_genesis(tf.chain_config()), |epoch_data| {
                *epoch_data.randomness()
            });

        let pos_status = match tf.chain_config().consensus_upgrades().consensus_status(block_height)
        {
            chain::RequiredConsensus::PoS(pos_status) => pos_status,
            chain::RequiredConsensus::PoW(_) | chain::RequiredConsensus::IgnoreConsensus => {
                panic!("Consensus type is not PoS")
            }
        };

        let min_timestamp = prev_block_index.block_timestamp().add_int_seconds(1).unwrap();
        let max_timestamp = if let Some(min_max_height_diff) = timestamp_diff {
            min_timestamp.add_int_seconds(min_max_height_diff).unwrap()
        } else {
            let cur_block_index = tf.gen_block_index(&tf.block_id(block_height.into_int()));

            cur_block_index.block_timestamp()
        };

        let target_required = calculate_target_required_from_block_index(
            tf.chain_config(),
            &pos_status,
            &prev_block_index,
            make_ancestor_getter(&tf.chainstate),
        )
        .unwrap();

        SearchDataForHeight {
            block_height,
            sealed_epoch_randomness,
            epoch_index,
            target_required,
            min_timestamp,
            max_timestamp,
            pool_balances,
            consensus_version,
        }
    }

    fn make_test_framework(
        consensus_version: PoSConsensusVersion,
        rng: &mut impl CryptoRng,
    ) -> TestFramework {
        let (staking_sk, staking_pk) = PrivateKey::new_from_rng(rng, KeyKind::Secp256k1Schnorr);
        let (vrf_sk, vrf_pk) = VRFPrivateKey::new_from_rng(rng, VRFKeyKind::Schnorrkel);

        let upgrades = vec![
            (BlockHeight::new(0), ConsensusUpgrade::IgnoreConsensus),
            (
                BlockHeight::new(1),
                ConsensusUpgrade::PoS {
                    initial_difficulty: None,
                    config: PoSChainConfigBuilder::new_for_unit_test()
                        .staking_pool_spend_maturity_block_count(MATURITY_BLOCK_COUNT)
                        .consensus_version(consensus_version)
                        .build(),
                },
            ),
        ];
        let net_upgrades = NetUpgrades::initialize(upgrades).unwrap();
        let genesis = create_custom_genesis_with_stake_pool(
            staking_pk,
            vrf_pk,
            INITIAL_MINT_AMOUNT,
            INITIAL_MINT_AMOUNT,
        );

        let chain_config = chain::config::Builder::new(ChainType::Regtest)
            .consensus_upgrades(net_upgrades)
            .genesis_custom(genesis)
            .epoch_length(NonZeroU64::new(2).unwrap())
            .sealed_epoch_distance_from_tip(1)
            .build();

        let target_block_time = chain_config.target_block_spacing();

        let mut tf = TestFramework::builder(rng)
            .with_chain_config(chain_config)
            .with_initial_time_since_genesis(target_block_time.as_secs())
            .with_chainstate_config(ChainstateConfig::new().with_heavy_checks_enabled(false))
            .build();

        tf.set_genesis_pool_keys(&H256::zero().into(), staking_sk, vrf_sk);

        tf
    }

    fn create_pool(
        tf: &mut TestFramework,
        rng: &mut impl CryptoRng,
        utxo_for_spending: &mut UtxoForSpending,
    ) -> (PoolId, Amount, UtxoOutPoint, VRFPrivateKey) {
        let (vrf_sk, vrf_pk) = VRFPrivateKey::new_from_rng(rng, VRFKeyKind::Schnorrkel);
        let min_stake_pool_pledge =
            tf.chainstate.get_chain_config().min_stake_pool_pledge().into_atoms();
        let pledge = Amount::from_atoms(
            rng.random_range(min_stake_pool_pledge..(min_stake_pool_pledge * 10)),
        );

        let (pool_data, _) = create_stake_pool_data_with_all_reward_to_staker(rng, pledge, vrf_pk);
        let pool_id = PoolId::from_utxo(utxo_for_spending.outpoint());

        let tx_builder = TransactionBuilder::new()
            .add_output(TxOutput::CreateStakePool(pool_id, Box::new(pool_data)));

        let tx = utxo_for_spending.add_input_and_build_tx(tx_builder, pledge, Amount::ZERO, rng);
        let stake_outpoint =
            UtxoOutPoint::new(OutPointSourceId::Transaction(tx.transaction().get_id()), 0);
        make_block_builder(tf).add_transaction(tx).build_and_process(rng).unwrap();

        (pool_id, pledge, stake_outpoint, vrf_sk)
    }

    fn decommission_pool(
        tf: &mut TestFramework,
        rng: &mut impl CryptoRng,
        stake_outpoint: &UtxoOutPoint,
        staker_balance: Amount,
    ) {
        let tx = TransactionBuilder::new()
            .add_input(stake_outpoint.clone().into(), empty_witness(rng))
            .add_output(TxOutput::LockThenTransfer(
                OutputValue::Coin(staker_balance),
                Destination::AnyoneCanSpend,
                OutputTimeLock::ForBlockCount(MATURITY_BLOCK_COUNT.to_int()),
            ))
            .build();

        make_block_builder(tf).add_transaction(tx).build_and_process(rng).unwrap();
    }

    fn delegate(
        tf: &mut TestFramework,
        rng: &mut impl CryptoRng,
        pool_id: &PoolId,
        utxo_for_spending: &mut UtxoForSpending,
    ) -> Amount {
        let min_stake_pool_pledge =
            tf.chainstate.get_chain_config().min_stake_pool_pledge().into_atoms();
        let amount_to_delegate = Amount::from_atoms(
            rng.random_range(min_stake_pool_pledge / 2..min_stake_pool_pledge * 2),
        );

        let tx1_builder = TransactionBuilder::new()
            .add_output(TxOutput::CreateDelegationId(
                Destination::AnyoneCanSpend,
                *pool_id,
            ))
            .add_output(TxOutput::Transfer(
                OutputValue::Coin(amount_to_delegate),
                Destination::AnyoneCanSpend,
            ));
        let tx1 = utxo_for_spending.add_input_and_build_tx(
            tx1_builder,
            amount_to_delegate,
            Amount::ZERO,
            rng,
        );
        let delegation_id = make_delegation_id(tx1.inputs()).unwrap();
        let transfer_outpoint =
            UtxoOutPoint::new(OutPointSourceId::Transaction(tx1.transaction().get_id()), 1);

        let tx2 = TransactionBuilder::new()
            .add_input(transfer_outpoint.into(), empty_witness(rng))
            .add_output(TxOutput::DelegateStaking(amount_to_delegate, delegation_id))
            .build();

        make_block_builder(tf)
            .add_transaction(tx1)
            .add_transaction(tx2)
            .build_and_process(rng)
            .unwrap();

        amount_to_delegate
    }

    fn make_block_builder(tf: &mut TestFramework) -> PoSBlockBuilder<'_> {
        tf.make_pos_block_builder().with_specific_staking_pool(&H256::zero().into())
    }
}

mod search {
    use common::{chain::block::timestamp::BlockTimestamp, primitives::BlockHeight};

    use super::*;

    // Ensure that the value of TimestampSearchData::assume_distinct_timestamps doesn't affect
    // the result of timestamp searching.
    #[rstest]
    #[trace]
    #[case(Seed::from_entropy())]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_assume_distinct_timestamps_has_no_visible_effect(#[case] seed: Seed) {
        use chainstate::NonZeroPoolBalances;
        use chainstate_types::pos_randomness::PoSRandomness;
        use common::{
            Uint256,
            chain::PoSConsensusVersion,
            primitives::{Amount, H256},
        };
        use consensus::PoSTimestampSearchInputData;
        use crypto::vrf::{VRFKeyKind, VRFPrivateKey};

        use crate::find_timestamps_for_staking;

        let mut rng = make_seedable_rng(seed);

        let start_height = BlockHeight::new(rng.random_range(0..10));
        let items_count = rng.random_range(10..20);

        let mut data = Vec::with_capacity(items_count);
        for i in 0..items_count {
            let min_timestamp = rng.random::<u32>() as u64;
            let max_timestamp = min_timestamp + rng.random_range(1..10);
            let staker_balance = rng.random_range(1..u32::MAX) as u128;
            let total_balance = staker_balance + rng.random::<u32>() as u128;

            data.push(SearchDataForHeight {
                block_height: start_height
                    .checked_add(i as u64)
                    .expect("No overflow is possible with such small values"),
                sealed_epoch_randomness: PoSRandomness::new(H256::random_using(&mut rng)),
                epoch_index: i as u64,
                target_required: Uint256::from_u64(rng.random()).into(),
                min_timestamp: BlockTimestamp::from_int_seconds(min_timestamp),
                max_timestamp: BlockTimestamp::from_int_seconds(max_timestamp),
                pool_balances: NonZeroPoolBalances::new(
                    Amount::from_atoms(total_balance),
                    Amount::from_atoms(staker_balance),
                )
                .unwrap(),
                consensus_version: if rng.random_bool(0.5) {
                    PoSConsensusVersion::V0
                } else {
                    PoSConsensusVersion::V1
                },
            });
        }

        let final_supply = Amount::from_atoms(rng.random_range(u32::MAX as u64..u64::MAX) as u128);

        let search_data1 = TimestampSearchData {
            data: data.clone(),
            final_supply,
            assume_distinct_timestamps: true,
        };

        let search_data2 = TimestampSearchData {
            data,
            final_supply,
            assume_distinct_timestamps: false,
        };

        let (vrf_sk, _) = VRFPrivateKey::new_from_rng(&mut rng, VRFKeyKind::Schnorrkel);

        let secret_input_data =
            PoSTimestampSearchInputData::new(H256::random_using(&mut rng).into(), vrf_sk);

        let result1 = find_timestamps_for_staking(secret_input_data.clone(), search_data1)
            .await
            .unwrap();
        let result2 = find_timestamps_for_staking(secret_input_data, search_data2).await.unwrap();

        assert_eq!(result1, result2);
    }
}

mod search_height_range {
    use common::primitives::BlockHeight;

    use crate::{
        BlockProductionError,
        detail::timestamp_searcher::{
            MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE, validate_and_clamp_search_height_range,
        },
    };

    // A range far below the tip must be rejected even though its own length is small:
    // collecting the search data rewinds the chain in memory from the tip down to the
    // range start, so the rewind depth must be bounded as well.
    #[test]
    fn rewind_depth_too_large_is_rejected() {
        let min_height = BlockHeight::one();
        let best_height_plus_one = BlockHeight::new(MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE + 2);

        let err = validate_and_clamp_search_height_range(
            min_height,
            Some(BlockHeight::new(2)),
            best_height_plus_one,
        )
        .unwrap_err();
        assert_eq!(
            err,
            BlockProductionError::HeightRangeTooLarge(min_height, best_height_plus_one)
        );

        // The same must hold for the default, tip-derived max_height.
        let err = validate_and_clamp_search_height_range(min_height, None, best_height_plus_one)
            .unwrap_err();
        assert_eq!(
            err,
            BlockProductionError::HeightRangeTooLarge(min_height, best_height_plus_one)
        );
    }

    // The caps are exclusive: a range spanning exactly MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE
    // heights down from the tip is rejected, while the largest allowed distance from the
    // tip is accepted, with the default max_height returned unmodified.
    #[test]
    fn rewind_depth_cap_boundaries() {
        let best_height_plus_one = BlockHeight::new(1_000_000);
        let min_height_too_far =
            BlockHeight::new(best_height_plus_one.into_int() - MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE);

        let err =
            validate_and_clamp_search_height_range(min_height_too_far, None, best_height_plus_one)
                .unwrap_err();
        assert_eq!(
            err,
            BlockProductionError::HeightRangeTooLarge(min_height_too_far, best_height_plus_one)
        );

        let min_height_closest_allowed = BlockHeight::new(
            best_height_plus_one.into_int() - (MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE - 1),
        );
        let clamped_max_height = validate_and_clamp_search_height_range(
            min_height_closest_allowed,
            None,
            best_height_plus_one,
        )
        .unwrap();
        assert_eq!(clamped_max_height, best_height_plus_one);
    }

    // An oversized requested range is rejected before clamping, with the caller-supplied
    // max_height echoed in the error.
    #[test]
    fn requested_range_too_large_is_rejected_before_clamping() {
        let min_height = BlockHeight::one();
        let requested_max_height = BlockHeight::new(MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE + 2);

        let err = validate_and_clamp_search_height_range(
            min_height,
            Some(requested_max_height),
            BlockHeight::one(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            BlockProductionError::HeightRangeTooLarge(min_height, requested_max_height)
        );
    }

    // WrongHeightRange must echo the caller-supplied max_height rather than the clamped
    // one, so that the error reflects what was actually sent.
    #[test]
    fn wrong_height_range_reports_requested_max_height() {
        let requested_max_height = BlockHeight::new(105);

        let err = validate_and_clamp_search_height_range(
            BlockHeight::new(100),
            Some(requested_max_height),
            BlockHeight::new(50),
        )
        .unwrap_err();
        assert_eq!(
            err,
            BlockProductionError::WrongHeightRange(BlockHeight::new(100), requested_max_height)
        );

        // A zero min_height is rejected the same way.
        let err = validate_and_clamp_search_height_range(
            BlockHeight::zero(),
            Some(requested_max_height),
            BlockHeight::new(50),
        )
        .unwrap_err();
        assert_eq!(
            err,
            BlockProductionError::WrongHeightRange(BlockHeight::zero(), requested_max_height)
        );
    }
}

mod seconds_between_blocks {
    use common::{chain::block::timestamp::BlockTimestamp, primitives::BlockHeight};

    use crate::detail::timestamp_searcher::seconds_between_blocks;

    use super::*;

    // A valid chain has strictly increasing block timestamps, so the collect path can rely
    // on this: a violation indicates corrupted chainstate data and must be reported as an
    // error, rather than assumed away with an assert that would abort the node.
    #[test]
    fn increasing_timestamps_are_accepted() {
        let prev = BlockTimestamp::from_int_seconds(1000);
        let cur = BlockTimestamp::from_int_seconds(1003);

        assert_eq!(
            seconds_between_blocks(BlockHeight::new(10), prev, cur).unwrap(),
            2
        );
    }

    #[test]
    fn non_increasing_timestamps_are_rejected() {
        let prev = BlockTimestamp::from_int_seconds(1000);
        let height = BlockHeight::new(10);

        // Equal timestamps.
        assert_eq!(
            seconds_between_blocks(height, prev, prev).unwrap_err(),
            BlockProductionError::BlockTimestampNotAfterPrevious(height, prev, prev)
        );

        // Decreasing timestamps.
        let cur = BlockTimestamp::from_int_seconds(999);
        assert_eq!(
            seconds_between_blocks(height, prev, cur).unwrap_err(),
            BlockProductionError::BlockTimestampNotAfterPrevious(height, prev, cur)
        );
    }
}

mod find_path_bounds {
    use chainstate::NonZeroPoolBalances;
    use chainstate_types::pos_randomness::PoSRandomness;
    use common::{
        Uint256,
        chain::{PoSConsensusVersion, PoolId, block::timestamp::BlockTimestamp},
        primitives::{Amount, BlockHeight, H256},
    };
    use consensus::PoSTimestampSearchInputData;
    use crypto::vrf::{VRFKeyKind, VRFPrivateKey};

    use crate::{
        detail::timestamp_searcher::{
            MAX_TOTAL_TIMESTAMP_SEARCH_SECONDS, validate_timestamp_search_data,
        },
        find_timestamps_for_staking,
    };

    use super::*;

    fn make_search_data_item(min_timestamp: u64, max_timestamp: u64) -> SearchDataForHeight {
        SearchDataForHeight {
            block_height: BlockHeight::new(1),
            sealed_epoch_randomness: PoSRandomness::new(H256::zero()),
            epoch_index: 0,
            target_required: Uint256::from_u64(1).into(),
            min_timestamp: BlockTimestamp::from_int_seconds(min_timestamp),
            max_timestamp: BlockTimestamp::from_int_seconds(max_timestamp),
            pool_balances: NonZeroPoolBalances::new(
                Amount::from_atoms(1000),
                Amount::from_atoms(1000),
            )
            .unwrap(),
            consensus_version: PoSConsensusVersion::V1,
        }
    }

    fn make_search_data(data: Vec<SearchDataForHeight>) -> TimestampSearchData {
        TimestampSearchData {
            data,
            final_supply: Amount::from_atoms(1_000_000),
            assume_distinct_timestamps: false,
        }
    }

    fn make_secret_input_data(rng: &mut impl CryptoRng) -> PoSTimestampSearchInputData {
        let (vrf_sk, _) = VRFPrivateKey::new_from_rng(rng, VRFKeyKind::Schnorrkel);
        PoSTimestampSearchInputData::new(PoolId::new(H256::zero()), vrf_sk)
    }

    // The find path must re-check the collect-side caps, since the search data may cross a
    // process boundary: decoded data with more heights than the collect-side height range
    // cap allows must be rejected instead of searched through.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn too_many_heights_are_rejected() {
        let mut rng = make_seedable_rng(Seed::from_entropy());

        let search_data = make_search_data(
            (0..=MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE)
                .map(|i| make_search_data_item(1000 + i, 1001 + i))
                .collect(),
        );

        let err = find_timestamps_for_staking(make_secret_input_data(&mut rng), search_data)
            .await
            .unwrap_err();
        assert_eq!(
            err,
            BlockProductionError::TimestampSearchDataTooManyHeights(
                (MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE + 1) as usize
            )
        );
    }

    // Decoded data with timestamp ranges far beyond anything the collect path can produce
    // must be rejected, otherwise the search would iterate an arbitrary number of seconds.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oversized_total_seconds_are_rejected() {
        let mut rng = make_seedable_rng(Seed::from_entropy());

        let search_data = make_search_data(vec![make_search_data_item(0, u64::MAX)]);

        let err = find_timestamps_for_staking(make_secret_input_data(&mut rng), search_data)
            .await
            .unwrap_err();
        assert_eq!(
            err,
            BlockProductionError::TimestampSearchDataTooManySeconds(u64::MAX)
        );
    }

    // Ranges that are individually well within every other cap can still sum to an
    // over-cap amount of search work across many heights, which is exactly what a crafted
    // message of a couple of megabytes can describe; the aggregate cap must reject such
    // data before any proof-of-stake hash is calculated.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn aggregate_seconds_over_cap_are_rejected() {
        let mut rng = make_seedable_rng(Seed::from_entropy());

        // One more height than fits into the total cap at the maximal per-height width,
        // with every width within MAX_SECONDS_TO_CHECK_FOR_HEIGHT and the height count
        // within MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE, so that only the aggregate cap fires.
        let heights =
            (MAX_TOTAL_TIMESTAMP_SEARCH_SECONDS / MAX_SECONDS_TO_CHECK_FOR_HEIGHT) as usize + 1;
        assert!(heights <= MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE as usize);

        let search_data = make_search_data(
            (0..heights)
                .map(|i| {
                    make_search_data_item(
                        1000 + i as u64 * MAX_SECONDS_TO_CHECK_FOR_HEIGHT,
                        1000 + (i as u64 + 1) * MAX_SECONDS_TO_CHECK_FOR_HEIGHT,
                    )
                })
                .collect(),
        );

        let err = find_timestamps_for_staking(make_secret_input_data(&mut rng), search_data)
            .await
            .unwrap_err();
        assert_eq!(
            err,
            BlockProductionError::TimestampSearchDataTooManySeconds(
                heights as u64 * MAX_SECONDS_TO_CHECK_FOR_HEIGHT
            )
        );
    }

    // Data within the caps must pass the validation and be searched normally.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn data_within_the_caps_is_accepted() {
        let mut rng = make_seedable_rng(Seed::from_entropy());

        let search_data = make_search_data(vec![
            make_search_data_item(1000, 1001),
            make_search_data_item(2000, 2001),
        ]);

        let timestamps = find_timestamps_for_staking(make_secret_input_data(&mut rng), search_data)
            .await
            .unwrap();
        assert!(timestamps.is_empty());
    }

    // The height count cap is inclusive, matching the collect-side height range cap: the
    // collect path can produce at most MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE heights.
    #[test]
    fn height_count_cap_boundary() {
        let data_at_cap = (0..MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE)
            .map(|i| make_search_data_item(1000 + i, 1001 + i))
            .collect();
        assert!(validate_timestamp_search_data(&make_search_data(data_at_cap)).is_ok());

        let data_over_cap = (0..=MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE)
            .map(|i| make_search_data_item(1000 + i, 1001 + i))
            .collect();
        assert_eq!(
            validate_timestamp_search_data(&make_search_data(data_over_cap)).unwrap_err(),
            BlockProductionError::TimestampSearchDataTooManyHeights(
                (MAX_TIMESTAMP_SEARCH_HEIGHT_RANGE + 1) as usize
            )
        );
    }

    // The total seconds cap is inclusive; the collect path enforces the same cap on the
    // data it produces (see the collect_search_data module), so data at the cap is
    // accepted while any larger total is rejected on both paths.
    #[test]
    fn total_seconds_cap_boundary() {
        let data_at_cap = vec![make_search_data_item(0, MAX_TOTAL_TIMESTAMP_SEARCH_SECONDS)];
        assert!(validate_timestamp_search_data(&make_search_data(data_at_cap)).is_ok());

        let data_over_cap = vec![make_search_data_item(0, MAX_TOTAL_TIMESTAMP_SEARCH_SECONDS + 1)];
        assert_eq!(
            validate_timestamp_search_data(&make_search_data(data_over_cap)).unwrap_err(),
            BlockProductionError::TimestampSearchDataTooManySeconds(
                MAX_TOTAL_TIMESTAMP_SEARCH_SECONDS + 1
            )
        );
    }
}
