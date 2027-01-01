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

use serialization::extras::non_empty_vec::DataOrNoVec;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use crate::helpers::make_trial;
use crate::make_test;
use pos_accounting::PoolData;

use api_server_common::storage::{
    impls::CURRENT_STORAGE_VERSION,
    storage_api::{
        ApiServerStorage, ApiServerStorageError, ApiServerStorageRead, ApiServerStorageWrite,
        ApiServerTransactionRw, BlockInfo, CoinOrTokenStatistic, Delegation, FungibleTokenData,
        LockedUtxo, Order, PoolDataWithExtraInfo, TokenTransaction, TransactionInfo, Transactional,
        TxAdditionalInfo, Utxo, UtxoLock, UtxoWithExtraInfo,
        block_aux_data::{BlockAuxData, BlockWithExtraData},
    },
};
use crypto::{
    key::{KeyKind, PrivateKey},
    vrf::{VRFKeyKind, VRFPrivateKey},
};
use randomness::{CryptoRng, RngExt as _};

use chainstate_test_framework::{TestFramework, TransactionBuilder, empty_witness};
use common::{
    address::{Address, pubkeyhash::PublicKeyHash},
    chain::{
        AccountNonce, Block, DelegationId, Destination, OrderId, OutPointSourceId, PoolId,
        SignedTransaction, Transaction, TxInput, TxOutput, UtxoOutPoint,
        block::timestamp::BlockTimestamp,
        config::create_unit_test_config,
        output_value::OutputValue,
        tokens::{
            IsTokenFreezable, IsTokenFrozen, NftIssuance, NftIssuanceV0, TokenId, TokenTotalSupply,
        },
    },
    primitives::{Amount, BlockHeight, CoinOrTokenId, H256, Id, Idable, per_thousand::PerThousand},
};
use futures::Future;
use libtest_mimic::Failed;
use test_utils::{
    assert_matches,
    random::{Seed, make_seedable_rng},
};

pub async fn initialization<S, Fut, F: Fn() -> Fut>(
    storage_maker: Arc<F>,
    _seed_maker: Box<dyn Fn() -> Seed + Send>,
) -> Result<(), Failed>
where
    S: ApiServerStorage,
    Fut: Future<Output = S> + Send + 'static,
{
    let mut storage = storage_maker().await;
    let mut tx = storage.transaction_rw().await.unwrap();
    let chain_config = create_unit_test_config();
    tx.reinitialize_storage(&chain_config).await.unwrap();
    tx.commit().await.unwrap();
    let tx = storage.transaction_ro().await.unwrap();
    assert!(tx.is_initialized().await.unwrap());
    Ok(())
}

pub async fn set_get<S, Fut, F>(
    storage_maker: Arc<F>,
    seed_maker: Box<dyn Fn() -> Seed + Send>,
) -> Result<(), Failed>
where
    S: ApiServerStorage,
    Fut: Future<Output = S> + Send + 'static,
    F: Fn() -> Fut,
{
    let seed = seed_maker();

    let mut rng = make_seedable_rng(seed);

    let mut storage = storage_maker().await;
    let mut tx = storage.transaction_rw().await.unwrap();
    let chain_config = create_unit_test_config();
    tx.reinitialize_storage(&chain_config).await.unwrap();
    tx.commit().await.unwrap();

    let db_tx = storage.transaction_ro().await.unwrap();

    let is_initialized = db_tx.is_initialized().await.unwrap();
    assert!(is_initialized);

    let version_option = db_tx.get_storage_version().await.unwrap();
    assert_eq!(version_option.unwrap(), CURRENT_STORAGE_VERSION);

    drop(db_tx);

    // TODO: add more tests with different variations of rw/ro transactions, where things are done in different orders

    // Test setting/getting blocks
    let block_id = {
        let mut test_framework = TestFramework::builder(&mut rng).build();
        let chain_config = test_framework.chain_config().clone();
        let genesis_timestamp = chain_config.genesis_block().timestamp();
        let genesis_id = chain_config.genesis_block_id();

        let mut db_tx = storage.transaction_rw().await.unwrap();

        // should return genesis block data
        let best_block_data = db_tx.get_best_block().await.unwrap();
        let expected_best_block_data =
            BlockAuxData::new(genesis_id, BlockHeight::new(0), genesis_timestamp);
        assert_eq!(best_block_data, expected_best_block_data);

        let timestamps = db_tx.get_latest_blocktimestamps().await.unwrap();
        assert_eq!(timestamps, &[genesis_timestamp]);

        {
            let random_block_id = Id::<Block>::random_using(&mut rng);
            let block = db_tx.get_block(random_block_id).await.unwrap();
            assert!(block.is_none());
        }
        // Create a test framework and blocks

        let genesis_id = chain_config.genesis_block_id();
        let num_blocks = rng.random_range(10..20);
        test_framework
            .create_chain_advancing_time_return_ids(&genesis_id, num_blocks, &mut rng)
            .unwrap();

        let block1_height = BlockHeight::new(1);
        let block1_id = test_framework
            .block_id(block1_height.into_int())
            .classify(&chain_config)
            .chain_block_id()
            .unwrap();
        let block1 = test_framework.block(block1_id);

        {
            let block1_timestamp = block1.timestamp();

            let block2_height = BlockHeight::new(2);
            let block2_id = test_framework
                .block_id(block2_height.into_int())
                .classify(&chain_config)
                .chain_block_id()
                .unwrap();
            let block2 = test_framework.block(block2_id);

            let block2_timestamp = block2.timestamp();

            // Sanity checks
            {
                assert!(block1_timestamp < block2_timestamp);

                let block_info = db_tx.get_block(block1_id).await.unwrap();
                assert!(block_info.is_none());
                let block_info = db_tx.get_block(block2_id).await.unwrap();
                assert!(block_info.is_none());

                let block_id = db_tx.get_main_chain_block_id(block1_height).await.unwrap();
                assert!(block_id.is_none());
                let block_id = db_tx.get_main_chain_block_id(block2_height).await.unwrap();
                assert!(block_id.is_none());

                // The returned (0, 0) means that there are no blocks on the mainchain.
                let heights_for_ts_range = db_tx
                    .get_block_range_from_time_range((
                        BlockTimestamp::from_int_seconds(0),
                        BlockTimestamp::from_int_seconds(u32::MAX.into()),
                    ))
                    .await
                    .unwrap();
                assert_eq!(
                    heights_for_ts_range,
                    (BlockHeight::zero(), BlockHeight::zero())
                );
            }

            // Set block1 as mainchain block
            db_tx
                .set_mainchain_block(
                    block1_id,
                    block1_height,
                    &BlockWithExtraData {
                        block: block1.clone(),
                        tx_additional_infos: vec![],
                    },
                )
                .await
                .unwrap();

            // Do the checks
            {
                let block_info = db_tx.get_block(block1_id).await.unwrap();
                let expected_block_info = BlockInfo {
                    block: BlockWithExtraData {
                        block: block1.clone(),
                        tx_additional_infos: vec![],
                    },
                    height: Some(block1_height),
                };
                assert_eq!(block_info.unwrap(), expected_block_info);

                let block_id = db_tx.get_main_chain_block_id(block1_height).await.unwrap();
                assert_eq!(block_id.unwrap(), block1_id);

                let best_block_data = db_tx.get_best_block().await.unwrap();
                let expected_best_block_data =
                    BlockAuxData::new(block1_id.into(), block1_height, block1_timestamp);
                assert_eq!(best_block_data, expected_best_block_data);

                let latest_timestamps = db_tx.get_latest_blocktimestamps().await.unwrap();
                assert_eq!(latest_timestamps, &[block1_timestamp, genesis_timestamp]);

                let heights_for_ts_range = db_tx
                    .get_block_range_from_time_range((genesis_timestamp, block1_timestamp))
                    .await
                    .unwrap();
                assert_eq!(heights_for_ts_range, (block1_height, block1_height));
            }

            // Call set_mainchain_block again using the same block id, but different data.
            // The call should not try being smart and instead update the data as requested.
            db_tx
                .set_mainchain_block(
                    block1_id,
                    block2_height,
                    &BlockWithExtraData {
                        block: block2.clone(),
                        tx_additional_infos: vec![],
                    },
                )
                .await
                .unwrap();

            // Do the checks
            {
                let block_info = db_tx.get_block(block1_id).await.unwrap();
                let expected_block_info = BlockInfo {
                    block: BlockWithExtraData {
                        block: block2.clone(),
                        tx_additional_infos: vec![],
                    },
                    height: Some(block2_height),
                };
                assert_eq!(block_info.unwrap(), expected_block_info);

                // No main chain block on block1_height
                let block_id = db_tx.get_main_chain_block_id(block1_height).await.unwrap();
                assert!(block_id.is_none());

                // But there is one at block2_height, referring to block1_id.
                let block_id = db_tx.get_main_chain_block_id(block2_height).await.unwrap();
                assert_eq!(block_id.unwrap(), block1_id);

                let best_block_data = db_tx.get_best_block().await.unwrap();
                let expected_best_block_data =
                    BlockAuxData::new(block1_id.into(), block2_height, block2_timestamp);
                assert_eq!(best_block_data, expected_best_block_data);

                let latest_timestamps = db_tx.get_latest_blocktimestamps().await.unwrap();
                assert_eq!(latest_timestamps, &[block2_timestamp, genesis_timestamp]);

                // When block1_timestamp is passed, (0, 0) is returned, meaning that no blocks
                // were found in that range.
                let heights_for_ts_range = db_tx
                    .get_block_range_from_time_range((genesis_timestamp, block1_timestamp))
                    .await
                    .unwrap();
                assert_eq!(
                    heights_for_ts_range,
                    (BlockHeight::zero(), BlockHeight::zero())
                );

                // When block2_timestamp is passed, this returns the non-genesis block height,
                // which we've set to block2_height.
                let heights_for_ts_range = db_tx
                    .get_block_range_from_time_range((genesis_timestamp, block2_timestamp))
                    .await
                    .unwrap();
                assert_eq!(heights_for_ts_range, (block2_height, block2_height));
            }

            // Delete the main chain block
            db_tx
                .del_main_chain_blocks_above_height(block1_height.prev_height().unwrap())
                .await
                .unwrap();

            // Do the checks
            {
                // No main chain block on those heights
                let block_id = db_tx.get_main_chain_block_id(block1_height).await.unwrap();
                assert!(block_id.is_none());
                let block_id = db_tx.get_main_chain_block_id(block2_height).await.unwrap();
                assert!(block_id.is_none());

                // But the block is still there just not on main chain
                let block_info = db_tx.get_block(block1_id).await.unwrap();
                let expected_block_info = BlockInfo {
                    block: BlockWithExtraData {
                        block: block2.clone(),
                        tx_additional_infos: vec![],
                    },
                    height: None,
                };
                assert_eq!(block_info.unwrap(), expected_block_info);

                // Genesis is now the best block
                let best_block_data = db_tx.get_best_block().await.unwrap();
                let expected_best_block_data =
                    BlockAuxData::new(genesis_id, BlockHeight::new(0), genesis_timestamp);
                assert_eq!(best_block_data, expected_best_block_data);

                // Latest block timestamps only contain the genesis
                let latest_timestamps = db_tx.get_latest_blocktimestamps().await.unwrap();
                assert_eq!(latest_timestamps, &[genesis_timestamp]);

                // No mainchain blocks are found by get_block_range_from_time_range either.
                let heights_for_ts_range = db_tx
                    .get_block_range_from_time_range((
                        BlockTimestamp::from_int_seconds(0),
                        BlockTimestamp::from_int_seconds(u32::MAX.into()),
                    ))
                    .await
                    .unwrap();
                assert_eq!(
                    heights_for_ts_range,
                    (BlockHeight::zero(), BlockHeight::zero())
                );
            }

            // Now set block1 and block2 as mainchain blocks using the correct info, but in the
            // reverse order - first block2, then block1. Check that block2 is the best block.
            db_tx
                .set_mainchain_block(
                    block2_id,
                    block2_height,
                    &BlockWithExtraData {
                        block: block2.clone(),
                        tx_additional_infos: vec![],
                    },
                )
                .await
                .unwrap();

            let expected_best_block_data =
                BlockAuxData::new(block2_id.into(), block2_height, block2_timestamp);

            let best_block_data = db_tx.get_best_block().await.unwrap();
            assert_eq!(best_block_data, expected_best_block_data);

            db_tx
                .set_mainchain_block(
                    block1_id,
                    block1_height,
                    &BlockWithExtraData {
                        block: block1.clone(),
                        tx_additional_infos: vec![],
                    },
                )
                .await
                .unwrap();
            let best_block_aux_data = db_tx.get_best_block().await.unwrap();
            assert_eq!(best_block_aux_data, expected_best_block_data);

            // Delete the mainchain blocks again.
            db_tx
                .del_main_chain_blocks_above_height(block1_height.prev_height().unwrap())
                .await
                .unwrap();
        }

        {
            for block_height in 1..num_blocks {
                let block_height = block_height as u64;
                let block_id = test_framework
                    .block_id(block_height)
                    .classify(&chain_config)
                    .chain_block_id()
                    .unwrap();
                let block = test_framework.block(block_id);
                let block_with_extras = BlockWithExtraData {
                    block: block.clone(),
                    tx_additional_infos: vec![],
                };
                db_tx
                    .set_mainchain_block(
                        block_id,
                        BlockHeight::new(block_height),
                        &block_with_extras,
                    )
                    .await
                    .unwrap();
                db_tx
                    .set_block_aux_data(
                        block_id,
                        &BlockAuxData::new(
                            block_id.into(),
                            BlockHeight::new(block_height),
                            block.timestamp(),
                        ),
                    )
                    .await
                    .unwrap();
            }

            let random_height = rng.random_range(1..3);
            let block_id = test_framework
                .block_id(random_height)
                .classify(&chain_config)
                .chain_block_id()
                .unwrap();
            let block1 = test_framework.block(block_id);
            let random_height2 = rng.random_range(3..10);
            let block_id2 = test_framework
                .block_id(random_height2)
                .classify(&chain_config)
                .chain_block_id()
                .unwrap();
            let block2 = test_framework.block(block_id2);

            let block1_timestamp = block1.timestamp();
            let block2_timestamp = block2.timestamp();

            let (h1, h2) = db_tx
                .get_block_range_from_time_range((block1_timestamp, block2_timestamp))
                .await
                .unwrap();

            assert_eq!(h1, BlockHeight::new(random_height));
            assert_eq!(h2, BlockHeight::new(random_height2));

            // delete the main chain block
            db_tx
                .del_main_chain_blocks_above_height(block1_height.prev_height().unwrap())
                .await
                .unwrap();
        }

        db_tx.commit().await.unwrap();

        {
            // with read only tx reconfirm everything is the same after the commit
            let db_tx = storage.transaction_ro().await.unwrap();
            let block_id = db_tx.get_main_chain_block_id(block1_height).await.unwrap();
            assert!(block_id.is_none());

            let block_info1 = BlockInfo {
                block: BlockWithExtraData {
                    block: block1.clone(),
                    tx_additional_infos: vec![],
                },
                height: None,
            };
            let block = db_tx.get_block(block1_id).await.unwrap();
            assert_eq!(block.unwrap(), block_info1);
        }

        block1_id
    };

    // Test setting/getting transactions
    {
        let db_tx = storage.transaction_ro().await.unwrap();

        let random_tx_id = Id::<Transaction>::random_using(&mut rng);
        let tx = db_tx.get_transaction(random_tx_id).await.unwrap();
        assert!(tx.is_none());

        let owning_block1 = block_id;
        let tx1: SignedTransaction = TransactionBuilder::new()
            .add_input(
                TxInput::Utxo(UtxoOutPoint::new(
                    OutPointSourceId::Transaction(Id::<Transaction>::random_using(&mut rng)),
                    0,
                )),
                empty_witness(&mut rng),
            )
            .build();
        let tx1_input_utxos = vec![Some(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random_range(1..100))),
            Destination::AnyoneCanSpend,
        ))];

        // before storage
        let tx_and_block_id = db_tx.get_transaction(tx1.transaction().get_id()).await.unwrap();
        assert!(tx_and_block_id.is_none());

        let last_num = db_tx.get_last_transaction_global_index().await.unwrap();
        assert_eq!(last_num, None);

        drop(db_tx);

        // Set with not existing owning block
        {
            let mut db_tx = storage.transaction_rw().await.unwrap();

            let tx_info = TransactionInfo {
                tx: tx1.clone(),
                additional_info: TxAdditionalInfo {
                    fee: Amount::from_atoms(rng.random_range(0..100)),
                    input_utxos: tx1_input_utxos.clone(),
                    token_decimals: BTreeMap::new(),
                },
            };
            let random_owning_block = Id::<Block>::random_using(&mut rng);
            let result = db_tx
                .set_transaction(tx1.transaction().get_id(), 1, random_owning_block, &tx_info)
                .await
                .unwrap_err();

            assert_matches!(result, ApiServerStorageError::LowLevelStorageError(..));
        }

        let mut db_tx = storage.transaction_rw().await.unwrap();

        // Set with owning block
        {
            // The transaction reads only serve the transactions owned by a
            // main-chain block, so the owning block must be connected first.
            let owning_block_info = db_tx.get_block(owning_block1).await.unwrap().unwrap();
            db_tx
                .set_mainchain_block(owning_block1, BlockHeight::new(1), &owning_block_info.block)
                .await
                .unwrap();

            let tx_info = TransactionInfo {
                tx: tx1.clone(),
                additional_info: TxAdditionalInfo {
                    fee: Amount::from_atoms(rng.random_range(0..100)),
                    input_utxos: tx1_input_utxos.clone(),
                    token_decimals: BTreeMap::new(),
                },
            };
            db_tx
                .set_transaction(tx1.transaction().get_id(), 2, owning_block1, &tx_info)
                .await
                .unwrap();

            let tx_and_block_id = db_tx.get_transaction(tx1.transaction().get_id()).await.unwrap();
            assert!(tx_and_block_id.is_some());

            let (owning_block, tx_retrieved) = tx_and_block_id.unwrap();
            assert_eq!(owning_block, owning_block1);
            assert_eq!(tx_retrieved, tx_info);
        }

        db_tx.commit().await.unwrap();

        let mut db_tx = storage.transaction_rw().await.unwrap();
        {
            let height1_u64 = rng.random_range::<u64, _>(1..i64::MAX as u64);
            let height1 = height1_u64.into();
            let random_block_timestamp = BlockTimestamp::from_int_seconds(rng.random::<u64>());
            let aux_data1 =
                BlockAuxData::new(owning_block1.into(), height1, random_block_timestamp);
            db_tx.set_block_aux_data(owning_block1, &aux_data1).await.unwrap();

            let tx_info = TransactionInfo {
                tx: tx1.clone(),
                additional_info: TxAdditionalInfo {
                    fee: Amount::from_atoms(rng.random_range(0..100)),
                    input_utxos: tx1_input_utxos.clone(),
                    token_decimals: BTreeMap::new(),
                },
            };

            let expected_last_tx_global_index = 20;
            let start_tx_global_index = 10;
            for i in start_tx_global_index..=expected_last_tx_global_index {
                let tx_id = H256::random_using(&mut rng);
                db_tx.set_transaction(tx_id.into(), i, owning_block1, &tx_info).await.unwrap();
            }

            let last_num = db_tx.get_last_transaction_global_index().await.unwrap();
            assert_eq!(last_num, Some(expected_last_tx_global_index));

            let take_txs =
                rng.random_range(1..expected_last_tx_global_index - start_tx_global_index);
            let txs = db_tx
                .get_transactions_with_block_info_before_tx_global_index(
                    take_txs as u32,
                    last_num.unwrap() + 1,
                )
                .await
                .unwrap();
            assert_eq!(txs.len() as u64, take_txs);
            for (i, tx) in txs.iter().enumerate() {
                assert_eq!(tx.tx_global_index, expected_last_tx_global_index - i as u64);
            }
        }

        db_tx.rollback().await.unwrap();
    }

    // Test setting/getting block aux data
    {
        let mut db_tx = storage.transaction_rw().await.unwrap();

        let random_block_id = Id::<Block>::random_using(&mut rng);
        let random_block_timestamp = BlockTimestamp::from_int_seconds(rng.random::<u64>());
        let block = db_tx.get_block_aux_data(random_block_id).await.unwrap();
        assert!(block.is_none());

        let existing_block_id: Id<Block> = block_id;
        let height1_u64 = rng.random_range::<u64, _>(1..i64::MAX as u64);
        let height1 = height1_u64.into();
        let aux_data1 =
            BlockAuxData::new(existing_block_id.into(), height1, random_block_timestamp);
        db_tx.set_block_aux_data(existing_block_id, &aux_data1).await.unwrap();

        let retrieved_aux_data = db_tx.get_block_aux_data(existing_block_id).await.unwrap();
        assert_eq!(retrieved_aux_data, Some(aux_data1));

        // Test overwrite
        let height2_u64 = rng.random_range::<u64, _>(1..i64::MAX as u64);
        let height2 = height2_u64.into();
        let random_block_timestamp = BlockTimestamp::from_int_seconds(rng.random::<u64>());
        let aux_data2 =
            BlockAuxData::new(existing_block_id.into(), height2, random_block_timestamp);
        db_tx.set_block_aux_data(existing_block_id, &aux_data2).await.unwrap();

        let retrieved_aux_data = db_tx.get_block_aux_data(existing_block_id).await.unwrap();
        assert_eq!(retrieved_aux_data, Some(aux_data2));

        db_tx.commit().await.unwrap();
    }

    // Test setting/getting address spendable utxos
    {
        let db_tx = storage.transaction_ro().await.unwrap();
        let test_framework = TestFramework::builder(&mut rng).build();
        let chain_config = test_framework.chain_config().clone();

        let (_bob_sk, bob_pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);

        let bob_destination = Destination::PublicKeyHash(PublicKeyHash::from(&bob_pk));
        let bob_address =
            Address::<Destination>::new(&chain_config, bob_destination.clone()).unwrap();

        let tx = db_tx.get_address_available_utxos(bob_address.as_str(), u32::MAX).await.unwrap();
        assert!(tx.is_empty());

        drop(db_tx);

        let mut db_tx = storage.transaction_rw().await.unwrap();

        let random_tx_id = Id::<Transaction>::random_using(&mut rng);
        let outpoint = UtxoOutPoint::new(
            OutPointSourceId::Transaction(random_tx_id),
            rng.random::<u32>(),
        );
        let output = TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random_range(1..1000))),
            bob_destination.clone(),
        );

        let utxo = Utxo::new(output.clone(), None, None);
        let block_height = BlockHeight::new(rng.random_range(1..100));

        // set one and get it
        {
            let locked_utxo = LockedUtxo::new(
                output.clone(),
                None,
                UtxoLock::UntilHeight(block_height.next_height()),
            );
            db_tx
                .set_locked_utxo_at_height(
                    outpoint.clone(),
                    locked_utxo,
                    &[bob_address.as_str()],
                    block_height,
                )
                .await
                .unwrap();

            let block_timestamp = BlockTimestamp::from_int_seconds(0);
            let bob_utxos = db_tx
                .get_locked_utxos_until_now(block_height, (block_timestamp, block_timestamp))
                .await
                .unwrap();
            assert!(bob_utxos.is_empty());

            let bob_utxos = db_tx
                .get_locked_utxos_until_now(
                    block_height.next_height(),
                    (block_timestamp, block_timestamp),
                )
                .await
                .unwrap();
            assert_eq!(
                bob_utxos,
                vec![(
                    outpoint.clone(),
                    UtxoWithExtraInfo::new(output.clone(), None),
                )]
            );

            db_tx
                .del_locked_utxo_above_height(block_height.prev_height().unwrap())
                .await
                .unwrap();

            let next_block_timestamp = block_timestamp.add_int_seconds(10).unwrap();
            let locked_utxo = LockedUtxo::new(
                output.clone(),
                None,
                UtxoLock::UntilTime(next_block_timestamp),
            );
            db_tx
                .set_locked_utxo_at_height(
                    outpoint.clone(),
                    locked_utxo,
                    &[bob_address.as_str()],
                    block_height,
                )
                .await
                .unwrap();

            let bob_utxos = db_tx
                .get_locked_utxos_until_now(block_height, (block_timestamp, block_timestamp))
                .await
                .unwrap();
            assert!(bob_utxos.is_empty());

            let bob_utxos = db_tx
                .get_locked_utxos_until_now(
                    block_height.next_height(),
                    (block_timestamp, next_block_timestamp),
                )
                .await
                .unwrap();
            assert_eq!(
                bob_utxos,
                vec![(
                    outpoint.clone(),
                    UtxoWithExtraInfo::new(output.clone(), None),
                )]
            );

            let bob_utxos = db_tx
                .get_locked_utxos_until_now(
                    block_height.next_height(),
                    (
                        next_block_timestamp,
                        next_block_timestamp.add_int_seconds(10).unwrap(),
                    ),
                )
                .await
                .unwrap();
            assert_eq!(bob_utxos, vec![]);
        }

        // get all utxos
        {
            // some new address
            let (_bob_sk, bob_pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);

            let bob_destination = Destination::PublicKeyHash(PublicKeyHash::from(&bob_pk));
            let bob_address =
                Address::<Destination>::new(&chain_config, bob_destination.clone()).unwrap();

            let random_tx_id = Id::<Transaction>::random_using(&mut rng);
            let outpoint = UtxoOutPoint::new(
                OutPointSourceId::Transaction(random_tx_id),
                rng.random::<u32>(),
            );
            let output = TxOutput::Transfer(
                OutputValue::Coin(Amount::from_atoms(rng.random_range(1..1000))),
                bob_destination.clone(),
            );

            // setup a locked utxo
            let locked_utxo = LockedUtxo::new(
                output.clone(),
                None,
                UtxoLock::UntilHeight(block_height.next_height()),
            );
            db_tx
                .set_locked_utxo_at_height(
                    outpoint.clone(),
                    locked_utxo,
                    &[bob_address.as_str()],
                    block_height,
                )
                .await
                .unwrap();

            // set it as unlocked at next block height
            let utxo = Utxo::new(output.clone(), None, None);
            db_tx
                .set_utxo_at_height(
                    outpoint.clone(),
                    utxo,
                    &[bob_address.as_str()],
                    block_height.next_height(),
                )
                .await
                .unwrap();

            // and set it as spent on the next block height
            let next_block_height = block_height.next_height().next_height();
            let spent_utxo = Utxo::new(output.clone(), None, Some(next_block_height));
            db_tx
                .set_utxo_at_height(
                    outpoint.clone(),
                    spent_utxo,
                    &[bob_address.as_str()],
                    next_block_height,
                )
                .await
                .unwrap();

            // set another locked utxo
            let random_tx_id = Id::<Transaction>::random_using(&mut rng);
            let locked_outpoint = UtxoOutPoint::new(
                OutPointSourceId::Transaction(random_tx_id),
                rng.random::<u32>(),
            );
            let locked_output = TxOutput::Transfer(
                OutputValue::Coin(Amount::from_atoms(rng.random_range(1..1000))),
                bob_destination.clone(),
            );

            let locked_utxo = LockedUtxo::new(
                locked_output.clone(),
                None,
                UtxoLock::UntilHeight(BlockHeight::new(rng.random_range(10000..100000))),
            );
            db_tx
                .set_locked_utxo_at_height(
                    locked_outpoint.clone(),
                    locked_utxo,
                    &[bob_address.as_str()],
                    block_height,
                )
                .await
                .unwrap();

            // should return only the locked utxo as the other one is spent
            let utxos = db_tx.get_address_all_utxos(bob_address.as_str(), u32::MAX).await.unwrap();
            assert_eq!(utxos.len(), 1);
            assert_eq!(utxos.iter().find(|utxo| utxo.0 == outpoint), None,);
            assert_eq!(
                utxos.iter().find(|utxo| utxo.0 == locked_outpoint),
                Some(&(locked_outpoint, UtxoWithExtraInfo::new(locked_output, None)))
            );
        }

        // set one and get it
        {
            db_tx
                .set_utxo_at_height(
                    outpoint.clone(),
                    utxo,
                    &[bob_address.as_str()],
                    block_height,
                )
                .await
                .unwrap();

            let bob_utxos =
                db_tx.get_address_available_utxos(bob_address.as_str(), u32::MAX).await.unwrap();
            assert_eq!(
                bob_utxos,
                vec![(
                    outpoint.clone(),
                    UtxoWithExtraInfo::new(output.clone(), None)
                )]
            );
        }

        // set another one and retrieve both
        {
            let random_tx_id = Id::<Transaction>::random_using(&mut rng);
            let outpoint2 = UtxoOutPoint::new(
                OutPointSourceId::Transaction(random_tx_id),
                rng.random::<u32>(),
            );
            let output2 = TxOutput::Transfer(
                OutputValue::Coin(Amount::from_atoms(rng.random_range(1..1000))),
                bob_destination,
            );

            let utxo = Utxo::new(output2.clone(), None, None);
            let block_height = BlockHeight::new(rng.random_range(1..100));
            db_tx
                .set_utxo_at_height(
                    outpoint2.clone(),
                    utxo.clone(),
                    &[bob_address.as_str()],
                    block_height,
                )
                .await
                .unwrap();

            let bob_utxos =
                db_tx.get_address_available_utxos(bob_address.as_str(), u32::MAX).await.unwrap();
            let mut expected_utxos = BTreeMap::from_iter([
                (outpoint, UtxoWithExtraInfo::new(output, None)),
                (
                    outpoint2.clone(),
                    UtxoWithExtraInfo::new(output2.clone(), None),
                ),
            ]);
            assert_eq!(bob_utxos.len(), 2);

            for (outpoint, output) in bob_utxos {
                let expected = expected_utxos.get(&outpoint).unwrap();
                assert_eq!(&output, expected);
            }

            // set the new one to spent in the same block
            let utxo = Utxo::new(output2.clone(), None, Some(block_height));
            expected_utxos.remove(&outpoint2);
            db_tx
                .set_utxo_at_height(outpoint2, utxo, &[bob_address.as_str()], block_height)
                .await
                .unwrap();

            let bob_utxos =
                db_tx.get_address_available_utxos(bob_address.as_str(), u32::MAX).await.unwrap();
            assert_eq!(bob_utxos.len(), 1);

            for (outpoint, output) in bob_utxos {
                let expected = expected_utxos.get(&outpoint).unwrap();
                assert_eq!(&output, expected);
            }
        }

        db_tx.commit().await.unwrap();
    }

    // Test token transactions
    {
        // Check geting token_transactions from same block height are sorted by tx_global_index
        let mut db_tx = storage.transaction_rw().await.unwrap();
        let random_token_id = TokenId::random_using(&mut rng);
        let block_height = BlockHeight::new(100);

        let token_transactions: Vec<_> = (0..10)
            .map(|idx| {
                let random_tx_id = Id::<Transaction>::random_using(&mut rng);
                TokenTransaction {
                    tx_global_index: idx,
                    tx_id: random_tx_id,
                }
            })
            .collect();

        for tx in &token_transactions {
            db_tx
                .set_token_transaction_at_height(
                    random_token_id,
                    tx.tx_id,
                    block_height,
                    tx.tx_global_index,
                )
                .await
                .unwrap();
        }

        // make sure we can have two tokens in the same transaction
        {
            let random_token_id2 = TokenId::random_using(&mut rng);
            let tx = token_transactions.first().unwrap();
            db_tx
                .set_token_transaction_at_height(
                    random_token_id2,
                    tx.tx_id,
                    block_height,
                    tx.tx_global_index,
                )
                .await
                .unwrap();
        }

        let len = 5;
        let offset = 0;
        let token_txs = db_tx.get_token_transactions(random_token_id, len, offset).await.unwrap();

        let expected_txs: Vec<_> = token_transactions
            .iter()
            .rev()
            .skip(offset as usize)
            .take(len as usize)
            .cloned()
            .collect();
        assert_eq!(token_txs, expected_txs);

        let len = 5;
        let offset = 5;
        let token_txs = db_tx.get_token_transactions(random_token_id, len, offset).await.unwrap();

        let expected_txs: Vec<_> = token_transactions
            .iter()
            .rev()
            .skip(offset as usize)
            .take(len as usize)
            .cloned()
            .collect();
        assert_eq!(token_txs, expected_txs);

        // Set again the same txs, the tx_global_index should be updated
        let updated_token_transactions: Vec<_> = token_transactions
            .iter()
            .map(|tx| {
                let random_tx_id = tx.tx_id;
                TokenTransaction {
                    tx_global_index: tx.tx_global_index + 100, // shift indexes so they are clearly different
                    tx_id: random_tx_id,
                }
            })
            .collect();

        for tx in &updated_token_transactions {
            db_tx
                .set_token_transaction_at_height(
                    random_token_id,
                    tx.tx_id,
                    block_height,
                    tx.tx_global_index,
                )
                .await
                .unwrap();
        }

        let len = 5;
        let offset = 0;
        let token_txs = db_tx.get_token_transactions(random_token_id, len, offset).await.unwrap();

        let expected_txs: Vec<_> = updated_token_transactions
            .iter()
            .rev()
            .skip(offset as usize)
            .take(len as usize)
            .cloned()
            .collect();

        assert_eq!(token_txs, expected_txs);

        let len = 5;
        let offset = 5;
        let token_txs = db_tx.get_token_transactions(random_token_id, len, offset).await.unwrap();

        let expected_txs: Vec<_> = updated_token_transactions
            .iter()
            .rev()
            .skip(offset as usize)
            .take(len as usize)
            .cloned()
            .collect();

        assert_eq!(token_txs, expected_txs);

        drop(db_tx);

        let mut db_tx = storage.transaction_rw().await.unwrap();
        let random_token_id = TokenId::random_using(&mut rng);
        let token_transactions: Vec<_> = (0..10)
            .map(|idx| {
                let random_tx_id = Id::<Transaction>::random_using(&mut rng);
                let block_height = BlockHeight::new(idx);
                (idx, random_tx_id, block_height)
            })
            .collect();

        for (idx, tx_id, block_height) in &token_transactions {
            db_tx
                .set_token_transaction_at_height(random_token_id, *tx_id, *block_height, *idx)
                .await
                .unwrap();
        }

        let len = rng.random_range(0..5);
        let offset = rng.random_range(0..=5);
        let token_txs = db_tx.get_token_transactions(random_token_id, len, offset).await.unwrap();
        eprintln!("getting len: {len}, offset {offset}");
        let expected_token_txs: Vec<_> = token_transactions
            .iter()
            .rev()
            .map(|(idx, tx_id, _)| {
                let idx = *idx;
                TokenTransaction {
                    tx_global_index: idx,
                    tx_id: *tx_id,
                }
            })
            .skip(offset as usize)
            .take(len as usize)
            .collect();

        assert_eq!(token_txs, expected_token_txs);
    }

    // Test setting/getting pool data
    {
        let mut db_tx = storage.transaction_rw().await.unwrap();

        // test missing random pool data
        {
            let random_pool_id = PoolId::random_using(&mut rng);
            let pool_data = db_tx.get_pool_data(random_pool_id).await.unwrap();
            assert!(pool_data.is_none());

            let pools = db_tx.get_latest_pool_data(1, 0).await.unwrap();
            assert!(pools.is_empty());

            let pools = db_tx.get_pool_data_with_largest_staker_balance(1, 0).await.unwrap();
            assert!(pools.is_empty());
        }

        {
            let random_pool_id = PoolId::random_using(&mut rng);
            let random_block_height = BlockHeight::new(rng.random::<u32>() as u64);
            let (_, vrf_pk) = VRFPrivateKey::new_from_rng(&mut rng, VRFKeyKind::Schnorrkel);
            let amount_to_stake = Amount::from_atoms(rng.random::<u128>());
            let cost_per_block = Amount::from_atoms(rng.random::<u128>());

            let (_, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);

            let margin_ratio_per_thousand = rng.random_range(1..=1000);
            let random_pool_data = PoolData::new(
                Destination::PublicKey(pk),
                amount_to_stake,
                Amount::ZERO,
                vrf_pk,
                PerThousand::new(margin_ratio_per_thousand).unwrap(),
                cost_per_block,
            );
            let random_pool_data = PoolDataWithExtraInfo {
                pool_data: random_pool_data,
                delegations_balance: Amount::from_atoms(rng.random_range(0..=1000)),
            };

            db_tx
                .set_pool_data_at_height(random_pool_id, &random_pool_data, random_block_height)
                .await
                .unwrap();

            let pool_data = db_tx.get_pool_data(random_pool_id).await.unwrap().unwrap();
            assert_eq!(pool_data, random_pool_data);

            // insert a second pool data
            let random_pool_id2 = PoolId::random_using(&mut rng);
            let (_, vrf_pk) = VRFPrivateKey::new_from_rng(&mut rng, VRFKeyKind::Schnorrkel);
            let (_, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
            let amount_to_stake = {
                let mut amount_to_stake = Amount::from_atoms(rng.random::<u128>());
                while amount_to_stake == random_pool_data.staker_balance().unwrap() {
                    amount_to_stake = Amount::from_atoms(rng.random::<u128>());
                }
                amount_to_stake
            };
            let cost_per_block = Amount::from_atoms(rng.random::<u128>());
            let margin_ratio_per_thousand = rng.random_range(1..=1000);
            let random_pool_data2 = PoolData::new(
                Destination::PublicKey(pk),
                amount_to_stake,
                Amount::ZERO,
                vrf_pk,
                PerThousand::new(margin_ratio_per_thousand).unwrap(),
                cost_per_block,
            );
            let random_block_height2 = {
                let mut height = BlockHeight::new(rng.random::<u32>() as u64);
                while height == random_block_height {
                    height = BlockHeight::new(rng.random::<u32>() as u64)
                }
                height
            };
            let random_pool_data2 = PoolDataWithExtraInfo {
                pool_data: random_pool_data2,
                delegations_balance: Amount::from_atoms(rng.random_range(0..=1000)),
            };

            db_tx
                .set_pool_data_at_height(random_pool_id2, &random_pool_data2, random_block_height2)
                .await
                .unwrap();

            let pool_data = db_tx.get_pool_data(random_pool_id2).await.unwrap().unwrap();
            assert_eq!(pool_data, random_pool_data2);

            // check getting by latest pool
            let expected_latest_pool_data = if random_block_height > random_block_height2 {
                (random_pool_id, &random_pool_data)
            } else {
                (random_pool_id2, &random_pool_data2)
            };

            let latest_pool_data = db_tx.get_latest_pool_data(1, 0).await.unwrap();
            assert_eq!(latest_pool_data.len(), 1);
            let (latest_pool_id, latest_pool_data) = latest_pool_data.last().unwrap();
            assert_eq!(*latest_pool_id, expected_latest_pool_data.0);
            assert_eq!(latest_pool_data, expected_latest_pool_data.1);

            // check getting by pledge amount
            let expected_pool_data_largest_pledge = if random_pool_data.staker_balance().unwrap()
                > random_pool_data2.staker_balance().unwrap()
            {
                (random_pool_id, &random_pool_data)
            } else {
                (random_pool_id2, &random_pool_data2)
            };

            let latest_pool_data =
                db_tx.get_pool_data_with_largest_staker_balance(1, 0).await.unwrap();
            assert_eq!(latest_pool_data.len(), 1);
            let (latest_pool_id, latest_pool_data) = latest_pool_data.last().unwrap();
            assert_eq!(*latest_pool_id, expected_pool_data_largest_pledge.0);
            assert_eq!(latest_pool_data, expected_pool_data_largest_pledge.1);

            // update the first one
            let (_, vrf_pk) = VRFPrivateKey::new_from_rng(&mut rng, VRFKeyKind::Schnorrkel);
            let (_, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
            let amount_to_stake = Amount::from_atoms(rng.random::<u128>());
            let cost_per_block = Amount::from_atoms(rng.random::<u128>());
            let margin_ratio_per_thousand = rng.random_range(1..=1000);
            let random_pool_data_new = PoolData::new(
                Destination::PublicKey(pk.clone()),
                amount_to_stake,
                Amount::ZERO,
                vrf_pk.clone(),
                PerThousand::new(margin_ratio_per_thousand).unwrap(),
                cost_per_block,
            );
            let random_pool_data_new = PoolDataWithExtraInfo {
                pool_data: random_pool_data_new,
                delegations_balance: Amount::from_atoms(rng.random_range(0..=1000)),
            };

            // update pool data in next block height
            db_tx
                .set_pool_data_at_height(
                    random_pool_id,
                    &random_pool_data_new,
                    random_block_height.next_height(),
                )
                .await
                .unwrap();

            let pool_data = db_tx.get_pool_data(random_pool_id).await.unwrap().unwrap();
            assert_eq!(pool_data, random_pool_data_new);

            let block_count = db_tx
                .get_pool_block_stats(
                    random_pool_id,
                    (
                        random_block_height,
                        random_block_height.next_height().next_height(),
                    ),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(block_count.block_count, 1);

            // delete the new data
            db_tx.del_pools_above_height(random_block_height).await.unwrap();

            // the old data should still be there
            let pool_data = db_tx.get_pool_data(random_pool_id).await.unwrap().unwrap();
            assert_eq!(pool_data, random_pool_data);

            // decommission one of the pools
            let decommissioned_random_pool_data = PoolData::new(
                Destination::PublicKey(pk),
                Amount::ZERO,
                Amount::ZERO,
                vrf_pk,
                PerThousand::new(margin_ratio_per_thousand).unwrap(),
                cost_per_block,
            );
            let decommissioned_random_pool_data = PoolDataWithExtraInfo {
                pool_data: decommissioned_random_pool_data,
                delegations_balance: Amount::from_atoms(rng.random_range(0..=1000)),
            };
            eprintln!("setting pledge to 0 for pool {random_pool_id:?}");
            db_tx
                .set_pool_data_at_height(
                    random_pool_id,
                    &decommissioned_random_pool_data,
                    random_block_height.next_height().next_height(),
                )
                .await
                .unwrap();

            if random_block_height2 < random_block_height {
                let latest_pool_data = db_tx.get_latest_pool_data(2, 0).await.unwrap();
                assert_eq!(latest_pool_data.len(), 1);
                let (latest_pool_id, latest_pool_data) = latest_pool_data.last().unwrap();
                assert_eq!(*latest_pool_id, random_pool_id2);
                assert_eq!(latest_pool_data, &random_pool_data2);

                let latest_pool_data =
                    db_tx.get_pool_data_with_largest_staker_balance(2, 0).await.unwrap();
                assert_eq!(latest_pool_data.len(), 1);
                let (latest_pool_id, latest_pool_data) = latest_pool_data.last().unwrap();
                assert_eq!(*latest_pool_id, random_pool_id2);
                assert_eq!(latest_pool_data, &random_pool_data2);
            } else {
                let latest_pool_data = db_tx.get_latest_pool_data(2, 0).await.unwrap();
                assert_eq!(latest_pool_data.len(), 0);
                let latest_pool_data =
                    db_tx.get_pool_data_with_largest_staker_balance(2, 0).await.unwrap();
                assert_eq!(latest_pool_data.len(), 0);
            }
        }

        db_tx.commit().await.unwrap();
    }

    // Test setting/getting delegation data
    {
        let mut db_tx = storage.transaction_rw().await.unwrap();

        // test missing random pool data
        {
            let random_delegation_id = DelegationId::random_using(&mut rng);
            let delegation_data = db_tx.get_delegation(random_delegation_id).await.unwrap();
            assert!(delegation_data.is_none());
        }

        {
            let (random_delegation_id, random_delegation_id2) = {
                let id1 = DelegationId::random_using(&mut rng);
                let id2 = DelegationId::random_using(&mut rng);

                if id1 < id2 { (id1, id2) } else { (id2, id1) }
            };

            let random_block_height = BlockHeight::new(rng.random_range(500..1000) as u64);
            let random_block_height2 = BlockHeight::new(rng.random_range(1..500) as u64);

            let (_, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
            let random_pool_id = PoolId::random_using(&mut rng);
            let random_pool_id2 = PoolId::random_using(&mut rng);
            let random_balance = Amount::from_atoms(rng.random::<u128>());
            let random_balance2 = Amount::from_atoms(rng.random::<u128>());
            let random_nonce = AccountNonce::new(rng.random::<u64>());
            let random_nonce2 = AccountNonce::new(rng.random::<u64>());

            let random_delegation = Delegation::new(
                random_block_height,
                Destination::PublicKey(pk.clone()),
                random_pool_id,
                random_balance,
                random_nonce,
            );

            let random_delegation2 = Delegation::new(
                random_block_height2,
                Destination::PublicKey(pk.clone()),
                random_pool_id2,
                random_balance2,
                random_nonce2,
            );

            db_tx
                .set_delegation_at_height(
                    random_delegation_id,
                    &random_delegation,
                    random_block_height,
                )
                .await
                .unwrap();
            db_tx
                .set_delegation_at_height(
                    random_delegation_id2,
                    &random_delegation2,
                    random_block_height2,
                )
                .await
                .unwrap();

            let delegation = db_tx.get_delegation(random_delegation_id).await.unwrap().unwrap();
            assert_eq!(delegation, random_delegation);

            let delegations = db_tx.get_pool_delegations(random_pool_id, u32::MAX).await.unwrap();
            assert_eq!(delegations.len(), 1);
            assert_eq!(delegations.values().last().unwrap(), &random_delegation);

            let mut delegations = db_tx
                .get_delegations_from_address(random_delegation.spend_destination(), u32::MAX)
                .await
                .unwrap();
            delegations.sort_by_key(|(id, _)| *id);
            assert_eq!(delegations.len(), 2);

            let (delegation_id, delegation) = delegations.first().unwrap();
            assert_eq!(delegation_id, &random_delegation_id);
            assert_eq!(delegation, &random_delegation);
            let (delegation_id, delegation) = delegations.last().unwrap();
            assert_eq!(delegation_id, &random_delegation_id2);
            assert_eq!(delegation, &random_delegation2);

            // update delegation on new height
            let random_balance = Amount::from_atoms(rng.random::<u128>());
            let random_nonce = AccountNonce::new(rng.random::<u64>());

            let random_delegation_new = Delegation::new(
                random_block_height,
                Destination::PublicKey(pk),
                random_pool_id,
                random_balance,
                random_nonce,
            );

            db_tx
                .set_delegation_at_height(
                    random_delegation_id,
                    &random_delegation_new,
                    random_block_height.next_height(),
                )
                .await
                .unwrap();

            let delegation = db_tx.get_delegation(random_delegation_id).await.unwrap().unwrap();
            assert_eq!(delegation, random_delegation_new);

            let delegations = db_tx.get_pool_delegations(random_pool_id, u32::MAX).await.unwrap();
            assert_eq!(delegations.len(), 1);
            assert_eq!(delegations.values().last().unwrap(), &random_delegation_new);

            let mut delegations = db_tx
                .get_delegations_from_address(random_delegation.spend_destination(), u32::MAX)
                .await
                .unwrap();
            delegations.sort_by_key(|(id, _)| *id);
            assert_eq!(delegations.len(), 2);

            let (delegation_id, delegation) = delegations.first().unwrap();
            assert_eq!(delegation_id, &random_delegation_id);
            assert_eq!(delegation, &random_delegation_new);
            let (delegation_id, delegation) = delegations.last().unwrap();
            assert_eq!(delegation_id, &random_delegation_id2);
            assert_eq!(delegation, &random_delegation2);

            // delete the new one and we should be back to the old one
            db_tx.del_delegations_above_height(random_block_height).await.unwrap();
            let delegation = db_tx.get_delegation(random_delegation_id).await.unwrap().unwrap();
            assert_eq!(delegation, random_delegation);

            let delegations = db_tx.get_pool_delegations(random_pool_id, u32::MAX).await.unwrap();
            assert_eq!(delegations.len(), 1);
            assert_eq!(delegations.values().last().unwrap(), &random_delegation);

            let mut delegations = db_tx
                .get_delegations_from_address(random_delegation.spend_destination(), u32::MAX)
                .await
                .unwrap();
            delegations.sort_by_key(|(id, _)| *id);
            assert_eq!(delegations.len(), 2);

            let (delegation_id, delegation) = delegations.first().unwrap();
            assert_eq!(delegation_id, &random_delegation_id);
            assert_eq!(delegation, &random_delegation);
            let (delegation_id, delegation) = delegations.last().unwrap();
            assert_eq!(delegation_id, &random_delegation_id2);
            assert_eq!(delegation, &random_delegation2);

            db_tx
                .del_delegations_above_height(random_block_height.prev_height().unwrap())
                .await
                .unwrap();
            let delegation = db_tx.get_delegation(random_delegation_id).await.unwrap();
            assert!(delegation.is_none());
        }

        db_tx.commit().await.unwrap();
    }

    // test nfts
    {
        let db_tx = storage.transaction_ro().await.unwrap();

        let random_token_id = TokenId::random_using(&mut rng);
        let nft = db_tx.get_nft_token_issuance(random_token_id).await.unwrap();
        assert!(nft.is_none());

        drop(db_tx);

        let (_, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
        let random_owner = Destination::PublicKeyHash(PublicKeyHash::from(&pk));
        let nft = NftIssuance::V0(NftIssuanceV0 {
            metadata: common::chain::tokens::Metadata {
                creator: None,
                name: "Name".as_bytes().to_vec(),
                description: "SomeNFT".as_bytes().to_vec(),
                ticker: "XXXX".as_bytes().to_vec(),
                icon_uri: DataOrNoVec::from(None),
                additional_metadata_uri: DataOrNoVec::from(None),
                media_uri: DataOrNoVec::from(None),
                media_hash: "123456".as_bytes().to_vec(),
            },
        });

        let mut db_tx = storage.transaction_rw().await.unwrap();

        let block_height = BlockHeight::new(rng.random_range(1..100));
        db_tx
            .set_nft_token_issuance(random_token_id, block_height, nft.clone(), &random_owner)
            .await
            .unwrap();

        let returned_nft = db_tx.get_nft_token_issuance(random_token_id).await.unwrap().unwrap();

        assert_eq!(returned_nft.nft, nft);
        assert_eq!(returned_nft.owner.unwrap(), random_owner);

        // Balance writes must not derive the owner: the scan tracks it only
        // through set_nft_token_owner (the aggregated balance flush has no
        // per-transaction order, so deriving the owner from it served the
        // wrong address on same-block transfers).
        let address = Address::new(&chain_config, random_owner.clone()).unwrap();
        db_tx
            .set_address_balance_at_height(
                &address,
                Amount::ZERO,
                CoinOrTokenId::TokenId(random_token_id),
                block_height.next_height(),
            )
            .await
            .unwrap();

        let returned_nft = db_tx.get_nft_token_issuance(random_token_id).await.unwrap().unwrap();

        assert_eq!(returned_nft.nft, nft);
        assert_eq!(&returned_nft.owner.unwrap(), address.as_object());

        // The same for the locked-balance writer.
        db_tx
            .set_address_locked_balance_at_height(
                &address,
                Amount::from_atoms(1),
                CoinOrTokenId::TokenId(random_token_id),
                block_height.next_height(),
            )
            .await
            .unwrap();
        let returned_nft = db_tx.get_nft_token_issuance(random_token_id).await.unwrap().unwrap();
        assert_eq!(&returned_nft.owner.unwrap(), address.as_object());

        // Send the nft to a new owner
        let (_, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
        let random_owner2 = Destination::PublicKeyHash(PublicKeyHash::from(&pk));
        let address2 = Address::new(&chain_config, random_owner2.clone()).unwrap();
        db_tx
            .set_address_balance_at_height(
                &address2,
                Amount::from_atoms(1),
                CoinOrTokenId::TokenId(random_token_id),
                block_height.next_height(),
            )
            .await
            .unwrap();

        let balances = db_tx.get_address_balances(address2.as_str()).await.unwrap();
        assert_eq!(balances.len(), 1);
        let balance = balances.into_iter().next().unwrap();
        assert_eq!(balance.0, CoinOrTokenId::TokenId(random_token_id));
        assert_eq!(balance.1.amount, Amount::from_atoms(1));
        assert_eq!(balance.1.decimals, 0);

        // The owner still changes only through set_nft_token_owner.
        let returned_nft = db_tx.get_nft_token_issuance(random_token_id).await.unwrap().unwrap();
        assert_eq!(&returned_nft.owner.unwrap(), address.as_object());

        // A spent NFT (no owner) is recorded with None, keeping the issuance
        // payload.
        db_tx
            .set_nft_token_owner(random_token_id, block_height.next_height(), None)
            .await
            .unwrap();
        let returned_nft = db_tx.get_nft_token_issuance(random_token_id).await.unwrap().unwrap();
        assert_eq!(returned_nft.nft, nft);
        assert_eq!(returned_nft.owner, None);

        // A same-height rewrite overwrites the owner (the scan processes
        // transaction outputs in order within a block).
        db_tx
            .set_nft_token_owner(
                random_token_id,
                block_height.next_height(),
                Some(&random_owner2),
            )
            .await
            .unwrap();
        let returned_nft = db_tx.get_nft_token_issuance(random_token_id).await.unwrap().unwrap();
        assert_eq!(&returned_nft.owner.unwrap(), address2.as_object());

        // An owner write for an unknown token id is ignored.
        let unknown_token_id = TokenId::random_using(&mut rng);
        db_tx
            .set_nft_token_owner(
                unknown_token_id,
                block_height.next_height(),
                Some(&random_owner2),
            )
            .await
            .unwrap();
        assert!(db_tx.get_nft_token_issuance(unknown_token_id).await.unwrap().is_none());

        // delete the latest block height
        db_tx.del_nft_issuance_above_height(block_height).await.unwrap();

        let returned_nft = db_tx.get_nft_token_issuance(random_token_id).await.unwrap().unwrap();
        assert_eq!(returned_nft.nft, nft);
        // now owner is the old owner again
        assert_eq!(&returned_nft.owner.unwrap(), address.as_object());

        db_tx
            .del_nft_issuance_above_height(block_height.prev_height().unwrap())
            .await
            .unwrap();

        let nft = db_tx.get_nft_token_issuance(random_token_id).await.unwrap();
        assert!(nft.is_none());

        db_tx.commit().await.unwrap();
    }

    // test tokens
    {
        let db_tx = storage.transaction_ro().await.unwrap();

        let random_token_id = TokenId::random_using(&mut rng);
        let token = db_tx.get_fungible_token_issuance(random_token_id).await.unwrap();
        assert!(token.is_none());

        drop(db_tx);

        let (_, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);

        let random_destination = Destination::PublicKeyHash(PublicKeyHash::from(&pk));
        let random_num_decimals = rng.random_range(1..18);

        let token_data = FungibleTokenData {
            token_ticker: "XXXX".as_bytes().to_vec(),
            number_of_decimals: random_num_decimals,
            metadata_uri: "http://uri".as_bytes().to_vec(),
            circulating_supply: Amount::ZERO,
            total_supply: TokenTotalSupply::Unlimited,
            is_locked: false,
            frozen: IsTokenFrozen::No(IsTokenFreezable::Yes),
            authority: random_destination.clone(),
            next_nonce: AccountNonce::new(0),
        };

        let mut db_tx = storage.transaction_rw().await.unwrap();

        let block_height = BlockHeight::new(rng.random_range(1..100));
        db_tx
            .set_fungible_token_issuance(random_token_id, block_height, token_data.clone())
            .await
            .unwrap();

        let returned_token =
            db_tx.get_fungible_token_issuance(random_token_id).await.unwrap().unwrap();

        assert_eq!(returned_token, token_data);

        let tokens = db_tx
            .get_fungible_tokens_by_authority(random_destination.clone())
            .await
            .unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0], random_token_id);

        let (_, pk2) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
        let random_destination2 = Destination::PublicKeyHash(PublicKeyHash::from(&pk2));

        // A same-height token state rewrite (two token commands for the same
        // token in one block, e.g. a state write followed by an authority
        // change) hits the (token_id, block_height) upsert conflict path; the
        // denormalized authority column must follow the rewritten payload,
        // otherwise the by-authority listing keeps serving the old authority.
        let same_height_authority_change = token_data
            .clone()
            .change_authority(random_destination2.clone(), token_data.next_nonce)
            .unwrap();
        db_tx
            .set_fungible_token_data(
                random_token_id,
                block_height,
                same_height_authority_change.clone(),
            )
            .await
            .unwrap();

        let returned_token =
            db_tx.get_fungible_token_issuance(random_token_id).await.unwrap().unwrap();
        assert_eq!(returned_token, same_height_authority_change);

        let tokens = db_tx
            .get_fungible_tokens_by_authority(random_destination.clone())
            .await
            .unwrap();
        assert!(tokens.is_empty());
        let tokens = db_tx
            .get_fungible_tokens_by_authority(random_destination2.clone())
            .await
            .unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0], random_token_id);

        // restore the original authority at the same height for the rest of
        // the section
        db_tx
            .set_fungible_token_data(random_token_id, block_height, token_data.clone())
            .await
            .unwrap();

        let locked_token_data = token_data
            .clone()
            .mint_tokens(
                Amount::from_atoms(rng.random_range(1..1000)),
                token_data.next_nonce,
            )
            .unwrap()
            .lock(token_data.next_nonce.increment().unwrap())
            .unwrap();

        db_tx
            .set_fungible_token_data(
                random_token_id,
                block_height.next_height(),
                locked_token_data.clone(),
            )
            .await
            .unwrap();

        let returned_token =
            db_tx.get_fungible_token_issuance(random_token_id).await.unwrap().unwrap();

        assert_eq!(returned_token, locked_token_data);

        let address = Address::new(&chain_config, random_destination.clone()).unwrap();
        let random_amount = Amount::from_atoms(rng.random_range(0..100_000));
        db_tx
            .set_address_balance_at_height(
                &address,
                random_amount,
                CoinOrTokenId::TokenId(random_token_id),
                block_height.next_height(),
            )
            .await
            .unwrap();

        let balances = db_tx.get_address_balances(address.as_str()).await.unwrap();
        assert_eq!(balances.len(), 1);
        let balance = balances.into_iter().next().unwrap();
        assert_eq!(balance.0, CoinOrTokenId::TokenId(random_token_id));
        assert_eq!(balance.1.amount, random_amount);
        assert_eq!(balance.1.decimals, random_num_decimals);

        let (_, pk2) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
        let random_destination2 = Destination::PublicKeyHash(PublicKeyHash::from(&pk2));
        let token_change_authority = locked_token_data
            .clone()
            .change_authority(random_destination2.clone(), locked_token_data.next_nonce)
            .unwrap();

        db_tx
            .set_fungible_token_data(
                random_token_id,
                block_height.next_height().next_height(),
                token_change_authority.clone(),
            )
            .await
            .unwrap();
        let returned_token =
            db_tx.get_fungible_token_issuance(random_token_id).await.unwrap().unwrap();

        assert_eq!(returned_token, token_change_authority);

        let tokens = db_tx
            .get_fungible_tokens_by_authority(random_destination.clone())
            .await
            .unwrap();
        assert!(tokens.is_empty());

        let tokens = db_tx
            .get_fungible_tokens_by_authority(random_destination2.clone())
            .await
            .unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0], random_token_id);

        // after reorg go back to the previous token data
        db_tx.del_token_issuance_above_height(block_height).await.unwrap();
        let returned_token =
            db_tx.get_fungible_token_issuance(random_token_id).await.unwrap().unwrap();

        assert_eq!(returned_token, token_data);

        let tokens = db_tx.get_fungible_tokens_by_authority(random_destination).await.unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0], random_token_id);

        db_tx
            .del_token_issuance_above_height(block_height.prev_height().unwrap())
            .await
            .unwrap();

        let token = db_tx.get_fungible_token_issuance(random_token_id).await.unwrap();
        assert!(token.is_none());

        db_tx.commit().await.unwrap();
    }

    {
        let mut db_tx = storage.transaction_rw().await.unwrap();

        let (_, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
        let random_destination = Destination::PublicKeyHash(PublicKeyHash::from(&pk));

        let token_ticker = String::from("AB\\CD");
        let token_data = FungibleTokenData {
            token_ticker: token_ticker.as_bytes().to_vec().clone(),
            number_of_decimals: rng.random_range(1..18),
            metadata_uri: "http://uri".as_bytes().to_vec(),
            circulating_supply: Amount::ZERO,
            total_supply: TokenTotalSupply::Unlimited,
            is_locked: false,
            frozen: IsTokenFrozen::No(IsTokenFreezable::Yes),
            authority: random_destination,
            next_nonce: AccountNonce::new(0),
        };

        let block_height = BlockHeight::new(rng.random_range(1..100));
        let random_token_id1 = TokenId::random_using(&mut rng);
        db_tx
            .set_fungible_token_issuance(random_token_id1, block_height, token_data.clone())
            .await
            .unwrap();

        let random_token_id2 = TokenId::random_using(&mut rng);
        db_tx
            .set_fungible_token_issuance(random_token_id2, block_height, token_data.clone())
            .await
            .unwrap();

        let random_token_id3 = TokenId::random_using(&mut rng);
        db_tx
            .set_fungible_token_issuance(random_token_id3, block_height, token_data.clone())
            .await
            .unwrap();

        let nft = NftIssuance::V0(NftIssuanceV0 {
            metadata: common::chain::tokens::Metadata {
                creator: None,
                name: "Name".as_bytes().to_vec(),
                description: "SomeNFT".as_bytes().to_vec(),
                ticker: token_ticker.as_bytes().to_vec().clone(),
                icon_uri: DataOrNoVec::from(None),
                additional_metadata_uri: DataOrNoVec::from(None),
                media_uri: DataOrNoVec::from(None),
                media_hash: "123456".as_bytes().to_vec(),
            },
        });

        let (_, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
        let random_owner = Destination::PublicKeyHash(PublicKeyHash::from(&pk));
        let random_token_id4 = TokenId::random_using(&mut rng);
        db_tx
            .set_nft_token_issuance(random_token_id4, block_height, nft.clone(), &random_owner)
            .await
            .unwrap();
        let random_token_id5 = TokenId::random_using(&mut rng);
        db_tx
            .set_nft_token_issuance(random_token_id5, block_height, nft.clone(), &random_owner)
            .await
            .unwrap();
        let random_token_id6 = TokenId::random_using(&mut rng);
        db_tx
            .set_nft_token_issuance(random_token_id6, block_height, nft.clone(), &random_owner)
            .await
            .unwrap();

        // will return all token and nft ids
        let all_ids = db_tx.get_token_ids(6, 0).await.unwrap();
        assert!(all_ids.contains(&random_token_id1));
        assert!(all_ids.contains(&random_token_id2));
        assert!(all_ids.contains(&random_token_id3));

        assert!(all_ids.contains(&random_token_id4));
        assert!(all_ids.contains(&random_token_id5));
        assert!(all_ids.contains(&random_token_id6));

        // will return all token and nft ids
        let ids = db_tx.get_token_ids_by_ticker(6, 0, &token_ticker).await.unwrap();
        for id in &all_ids {
            assert!(ids.contains(id));
        }

        // will return the tokens first
        let ids = db_tx.get_token_ids(3, 0).await.unwrap();
        assert!(ids.contains(&random_token_id1));
        assert!(ids.contains(&random_token_id2));
        assert!(ids.contains(&random_token_id3));

        // will return the tokens first
        let ids = db_tx.get_token_ids_by_ticker(3, 0, &token_ticker).await.unwrap();
        assert!(ids.contains(&random_token_id1));
        assert!(ids.contains(&random_token_id2));
        assert!(ids.contains(&random_token_id3));

        // will return the nft second
        let ids = db_tx.get_token_ids(3, 3).await.unwrap();
        assert!(ids.contains(&random_token_id4));
        assert!(ids.contains(&random_token_id5));
        assert!(ids.contains(&random_token_id6));

        // will return the nft second
        let ids = db_tx.get_token_ids_by_ticker(3, 3, &token_ticker).await.unwrap();
        assert!(ids.contains(&random_token_id4));
        assert!(ids.contains(&random_token_id5));
        assert!(ids.contains(&random_token_id6));

        let ids = db_tx.get_token_ids_by_ticker(0, 6, "NOT_FOUND").await.unwrap();
        assert!(ids.is_empty());

        // will return all token and nft ids for partial match
        for partial_ticker in get_all_substrings(&token_ticker) {
            let ids = db_tx.get_token_ids_by_ticker(6, 0, partial_ticker).await.unwrap();
            for id in &all_ids {
                assert!(ids.contains(id));
            }

            // check lowercase as well
            let lowercase_partial_ticker = partial_ticker.to_ascii_lowercase();
            let ids2 =
                db_tx.get_token_ids_by_ticker(6, 0, &lowercase_partial_ticker).await.unwrap();
            assert_eq!(ids, ids2);
        }

        // Try out patterns inside the ticker string, they should be escaped and not work
        let ids = db_tx.get_token_ids_by_ticker(6, 0, "A%D").await.unwrap();
        assert!(ids.is_empty());

        let ids = db_tx.get_token_ids_by_ticker(6, 0, "A_").await.unwrap();
        assert!(ids.is_empty());

        for c in ['*', '+', '?'] {
            let ids = db_tx.get_token_ids_by_ticker(6, 0, &format!("A{c}")).await.unwrap();
            assert!(ids.is_empty());
        }

        // Both tables keep a row per block height, so updating a token or changing an nft
        // owner adds another row for an id that is already there. Neither must show up twice
        // in the listings.
        db_tx
            .set_fungible_token_data(
                random_token_id1,
                block_height.next_height(),
                token_data.clone(),
            )
            .await
            .unwrap();

        let (_, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
        let new_nft_owner = Address::new(
            &chain_config,
            Destination::PublicKeyHash(PublicKeyHash::from(&pk)),
        )
        .unwrap();
        db_tx
            .set_address_balance_at_height(
                &new_nft_owner,
                Amount::from_atoms(1),
                CoinOrTokenId::TokenId(random_token_id4),
                block_height.next_height(),
            )
            .await
            .unwrap();

        let expected_ids: BTreeSet<_> = all_ids.iter().copied().collect();

        let ids = db_tx.get_token_ids(6, 0).await.unwrap();
        assert_eq!(ids.iter().copied().collect::<BTreeSet<_>>(), expected_ids);

        let ids = db_tx.get_token_ids_by_ticker(6, 0, &token_ticker).await.unwrap();
        assert_eq!(ids.iter().copied().collect::<BTreeSet<_>>(), expected_ids);

        // A page that crosses the boundary between the tokens and the nfts must not repeat
        // or drop ids either.
        let first_page = db_tx.get_token_ids(3, 0).await.unwrap();
        let second_page = db_tx.get_token_ids(3, 3).await.unwrap();
        assert_eq!(first_page.len(), 3);
        assert_eq!(second_page.len(), 3);
        assert_eq!(
            first_page.iter().chain(second_page.iter()).copied().collect::<BTreeSet<_>>(),
            expected_ids
        );
    }

    // test coin and token statistics
    {
        let db_tx = storage.transaction_ro().await.unwrap();

        let random_token_id = TokenId::random_using(&mut rng);
        let random_coin_or_token_id = CoinOrTokenId::TokenId(random_token_id);
        let random_statistic = CoinOrTokenStatistic::VARIANTS
            [rng.random_range(0..CoinOrTokenStatistic::VARIANTS.len())];

        let amount = db_tx.get_statistic(random_statistic, random_coin_or_token_id).await.unwrap();
        assert!(amount.is_none());

        drop(db_tx);

        let mut db_tx = storage.transaction_rw().await.unwrap();

        let random_block_height = BlockHeight::new(rng.random_range(1..100));
        let random_amount = Amount::from_atoms(rng.random_range(0..100_000));
        db_tx
            .set_statistic(
                random_statistic,
                random_coin_or_token_id,
                random_block_height,
                random_amount,
            )
            .await
            .unwrap();

        let returned_amount =
            db_tx.get_statistic(random_statistic, random_coin_or_token_id).await.unwrap();

        assert_eq!(returned_amount, Some(random_amount));

        let random_amount2 = Amount::from_atoms(rng.random_range(0..100_000));

        db_tx
            .set_statistic(
                random_statistic,
                random_coin_or_token_id,
                random_block_height.next_height(),
                random_amount2,
            )
            .await
            .unwrap();

        let returned_amount =
            db_tx.get_statistic(random_statistic, random_coin_or_token_id).await.unwrap();

        assert_eq!(returned_amount, Some(random_amount2));

        // after reorg go back to the previous token data
        db_tx.del_statistics_above_height(random_block_height).await.unwrap();
        let returned_amount =
            db_tx.get_statistic(random_statistic, random_coin_or_token_id).await.unwrap();

        assert_eq!(returned_amount, Some(random_amount));

        db_tx
            .del_statistics_above_height(random_block_height.prev_height().unwrap())
            .await
            .unwrap();

        let returned_amount =
            db_tx.get_statistic(random_statistic, random_coin_or_token_id).await.unwrap();
        assert!(returned_amount.is_none());

        db_tx.commit().await.unwrap();
    }

    // test orders
    orders(&mut rng, &mut storage).await;

    Ok(())
}

async fn orders<'a, S: for<'b> Transactional<'b>>(rng: &mut impl CryptoRng, storage: &'a mut S) {
    let chain_config = common::chain::config::create_regtest();
    {
        let db_tx = storage.transaction_ro().await.unwrap();
        let random_order_id = OrderId::random_using(rng);
        let order = db_tx.get_order(random_order_id).await.unwrap();
        assert!(order.is_none());

        let orders = db_tx.get_all_orders(10, 0).await.unwrap();
        assert!(orders.is_empty());
    }

    let token1 = TokenId::random_using(rng);
    let token2 = TokenId::random_using(rng);

    let (order1_id, order1) = random_order(
        rng,
        BlockHeight::new(1),
        CoinOrTokenId::Coin,
        CoinOrTokenId::TokenId(token1),
    );
    let (order2_id, order2) = random_order(
        rng,
        BlockHeight::new(2),
        CoinOrTokenId::TokenId(token1),
        CoinOrTokenId::TokenId(token2),
    );
    let (order3_id, order3) = random_order(
        rng,
        BlockHeight::new(3),
        CoinOrTokenId::Coin,
        CoinOrTokenId::TokenId(token2),
    );
    let (order4_id, order4) = random_order(
        rng,
        BlockHeight::new(4),
        CoinOrTokenId::TokenId(token2),
        CoinOrTokenId::TokenId(token1),
    );
    let (order5_id, order5) = random_order(
        rng,
        BlockHeight::new(5),
        CoinOrTokenId::TokenId(token1),
        CoinOrTokenId::Coin,
    );
    let (order6_id, order6) = random_order(
        rng,
        BlockHeight::new(6),
        CoinOrTokenId::TokenId(token1),
        CoinOrTokenId::TokenId(token2),
    );

    let mut db_tx = storage.transaction_rw().await.unwrap();

    let block_height = BlockHeight::new(rng.random_range(100..1000));

    db_tx
        .set_order_at_height(order1_id, &order1, BlockHeight::new(1))
        .await
        .unwrap();
    let returned_order = db_tx.get_order(order1_id).await.unwrap().unwrap();
    assert_eq!(returned_order, order1);

    db_tx
        .set_order_at_height(order2_id, &order2, BlockHeight::new(2))
        .await
        .unwrap();
    let returned_order = db_tx.get_order(order2_id).await.unwrap().unwrap();
    assert_eq!(returned_order, order2);

    db_tx
        .set_order_at_height(order3_id, &order3, BlockHeight::new(3))
        .await
        .unwrap();
    let returned_order = db_tx.get_order(order3_id).await.unwrap().unwrap();
    assert_eq!(returned_order, order3);

    db_tx
        .set_order_at_height(order4_id, &order4, BlockHeight::new(4))
        .await
        .unwrap();
    let returned_order = db_tx.get_order(order4_id).await.unwrap().unwrap();
    assert_eq!(returned_order, order4);

    db_tx
        .set_order_at_height(order5_id, &order5, BlockHeight::new(5))
        .await
        .unwrap();
    let returned_order = db_tx.get_order(order5_id).await.unwrap().unwrap();
    assert_eq!(returned_order, order5);

    db_tx
        .set_order_at_height(order6_id, &order6, BlockHeight::new(6))
        .await
        .unwrap();
    let returned_order = db_tx.get_order(order6_id).await.unwrap().unwrap();
    assert_eq!(returned_order, order6);

    // Get all
    let all_orders = db_tx.get_all_orders(10, 0).await.unwrap();
    assert_eq!(all_orders.len(), 6);
    assert_eq!(
        all_orders,
        vec![
            (order6_id, order6.clone()),
            (order5_id, order5.clone()),
            (order4_id, order4.clone()),
            (order3_id, order3.clone()),
            (order2_id, order2.clone()),
            (order1_id, order1.clone()),
        ]
    );

    // Fill one order
    let order2_filled =
        order2.clone().fill(&chain_config, block_height, Amount::from_atoms(1)).unwrap();
    db_tx
        .set_order_at_height(order2_id, &order2_filled, block_height.next_height())
        .await
        .unwrap();

    // Get per page
    let all_orders_page_1 = db_tx.get_all_orders(3, 0).await.unwrap();
    assert_eq!(
        all_orders_page_1,
        vec![
            (order6_id, order6.clone()),
            (order5_id, order5.clone()),
            (order4_id, order4.clone())
        ]
    );

    let all_orders_page_2 = db_tx.get_all_orders(3, 3).await.unwrap();
    assert_eq!(
        all_orders_page_2,
        vec![
            (order3_id, order3.clone()),
            (order2_id, order2_filled.clone()),
            (order1_id, order1.clone())
        ]
    );

    // Check trading pairs
    let ml_tkn1 = db_tx
        .get_orders_for_trading_pair((CoinOrTokenId::Coin, CoinOrTokenId::TokenId(token1)), 10, 0)
        .await
        .unwrap();
    assert_eq!(
        ml_tkn1,
        vec![(order5_id, order5.clone()), (order1_id, order1.clone())]
    );

    let tkn2_tkn1 = db_tx
        .get_orders_for_trading_pair(
            (
                CoinOrTokenId::TokenId(token2),
                CoinOrTokenId::TokenId(token1),
            ),
            10,
            0,
        )
        .await
        .unwrap();
    assert_eq!(
        tkn2_tkn1,
        vec![
            (order6_id, order6.clone()),
            (order4_id, order4.clone()),
            (order2_id, order2_filled)
        ]
    );

    // Delete filled order
    db_tx.del_orders_above_height(block_height).await.unwrap();
    let all_orders = db_tx.get_all_orders(10, 0).await.unwrap();
    assert_eq!(all_orders.len(), 6);
    assert_eq!(
        all_orders,
        vec![
            (order6_id, order6.clone()),
            (order5_id, order5.clone()),
            (order4_id, order4.clone()),
            (order3_id, order3.clone()),
            (order2_id, order2.clone()),
            (order1_id, order1.clone()),
        ]
    );

    // Freeze an order
    let order1_frozen = order1.clone().freeze().unwrap();
    db_tx
        .set_order_at_height(order1_id, &order1_frozen, block_height.next_height())
        .await
        .unwrap();

    let all_orders = db_tx.get_all_orders(10, 0).await.unwrap();
    assert_eq!(all_orders.len(), 6);
    assert_eq!(
        all_orders,
        vec![
            (order6_id, order6),
            (order5_id, order5),
            (order4_id, order4),
            (order3_id, order3),
            (order2_id, order2),
            (order1_id, order1_frozen),
        ]
    );
}

/// Keyset (cursor) pagination of the pool listing over the latest pool data.
async fn pool_data_keyset<S, Fut, F>(
    storage_maker: Arc<F>,
    seed_maker: Box<dyn Fn() -> Seed + Send>,
) -> Result<(), Failed>
where
    S: ApiServerStorage,
    Fut: Future<Output = S> + Send + 'static,
    F: Fn() -> Fut,
{
    let mut rng = make_seedable_rng(seed_maker());

    let mut storage = storage_maker().await;
    let mut db_tx = storage.transaction_rw().await.unwrap();
    let chain_config = create_unit_test_config();
    db_tx.reinitialize_storage(&chain_config).await.unwrap();

    // three pools created at heights 10, 20, 30
    let (pool1_id, pool2_id, pool3_id) = (
        PoolId::random_using(&mut rng),
        PoolId::random_using(&mut rng),
        PoolId::random_using(&mut rng),
    );
    let (pool1_data, pool2_data, pool3_data) = (
        make_pool_data(&mut rng, Amount::from_atoms(100)),
        make_pool_data(&mut rng, Amount::from_atoms(200)),
        make_pool_data(&mut rng, Amount::from_atoms(300)),
    );
    let (h10, h20, h30) = (
        BlockHeight::new(10),
        BlockHeight::new(20),
        BlockHeight::new(30),
    );
    db_tx.set_pool_data_at_height(pool1_id, &pool1_data, h10).await.unwrap();
    db_tx.set_pool_data_at_height(pool2_id, &pool2_data, h20).await.unwrap();
    db_tx.set_pool_data_at_height(pool3_id, &pool3_data, h30).await.unwrap();

    // the creation height is the height of the first insert
    let expect = |expected: &[(BlockHeight, PoolId, &PoolDataWithExtraInfo)]| {
        expected
            .iter()
            .map(|(height, pool_id, data)| (*height, *pool_id, (*data).clone()))
            .collect::<Vec<_>>()
    };

    // ordered by the creation height (descending)
    let all = db_tx.get_latest_pool_data_before(10, None).await.unwrap();
    assert_eq!(
        all,
        expect(&[
            (h30, pool3_id, &pool3_data),
            (h20, pool2_id, &pool2_data),
            (h10, pool1_id, &pool1_data)
        ])
    );

    // a later update does not change the creation height
    let pool1_updated = make_pool_data(&mut rng, Amount::from_atoms(111));
    db_tx
        .set_pool_data_at_height(pool1_id, &pool1_updated, h30.next_height())
        .await
        .unwrap();
    let all = db_tx.get_latest_pool_data_before(10, None).await.unwrap();
    assert_eq!(
        all,
        expect(&[
            (h30, pool3_id, &pool3_data),
            (h20, pool2_id, &pool2_data),
            (h10, pool1_id, &pool1_updated),
        ])
    );

    // a late lower-height write corrects the creation height to the true minimum: the
    // backends agree on min-height semantics (matching the `MIN(block_height)`
    // re-derivation of the rollback path), which keeps a mid-history re-seed from
    // silently mis-ordering the listing. The latest data is still the highest height's.
    let pool2_early = make_pool_data(&mut rng, Amount::from_atoms(222));
    let h5 = BlockHeight::new(5);
    db_tx.set_pool_data_at_height(pool2_id, &pool2_early, h5).await.unwrap();
    let all = db_tx.get_latest_pool_data_before(10, None).await.unwrap();
    assert_eq!(
        all,
        expect(&[
            (h30, pool3_id, &pool3_data),
            (h10, pool1_id, &pool1_updated),
            (h5, pool2_id, &pool2_data),
        ])
    );

    // cursor pagination
    let page1 = db_tx.get_latest_pool_data_before(2, None).await.unwrap();
    assert_eq!(
        page1,
        expect(&[(h30, pool3_id, &pool3_data), (h10, pool1_id, &pool1_updated)])
    );

    let page2 = db_tx.get_latest_pool_data_before(2, Some((h10, pool1_id))).await.unwrap();
    assert_eq!(page2, expect(&[(h5, pool2_id, &pool2_data)]));

    let end = db_tx.get_latest_pool_data_before(2, Some((h5, pool2_id))).await.unwrap();
    assert!(end.is_empty());

    // pools with a zero staker balance (decommissioned) are not listed
    let pool3_decommissioned = make_pool_data(&mut rng, Amount::ZERO);
    db_tx
        .set_pool_data_at_height(pool3_id, &pool3_decommissioned, h30.next_height())
        .await
        .unwrap();
    let all = db_tx.get_latest_pool_data_before(10, None).await.unwrap();
    assert_eq!(
        all,
        expect(&[(h10, pool1_id, &pool1_updated), (h5, pool2_id, &pool2_data)])
    );

    // the rollback restores the latest data below the deleted height, keeping the
    // original (minimum) creation height; the late h5 write of pool2 survives
    db_tx.del_pools_above_height(h30).await.unwrap();
    let all = db_tx.get_latest_pool_data_before(10, None).await.unwrap();
    assert_eq!(
        all,
        expect(&[
            (h30, pool3_id, &pool3_data),
            (h10, pool1_id, &pool1_data),
            (h5, pool2_id, &pool2_data),
        ])
    );

    db_tx.commit().await.unwrap();
    Ok(())
}

/// Point-in-time reads: connecting a block at height h must observe pool and
/// delegation state as of h, never rows written by higher blocks.
async fn point_in_time_pool_and_delegation_reads<S, Fut, F>(
    storage_maker: Arc<F>,
    seed_maker: Box<dyn Fn() -> Seed + Send>,
) -> Result<(), Failed>
where
    S: ApiServerStorage,
    Fut: Future<Output = S> + Send + 'static,
    F: Fn() -> Fut,
{
    let mut rng = make_seedable_rng(seed_maker());

    let mut storage = storage_maker().await;
    let mut db_tx = storage.transaction_rw().await.unwrap();
    let chain_config = create_unit_test_config();
    db_tx.reinitialize_storage(&chain_config).await.unwrap();

    let pool_id = PoolId::random_using(&mut rng);
    let (h5, h10, h15, h20, h25, h30) = (
        BlockHeight::new(5),
        BlockHeight::new(10),
        BlockHeight::new(15),
        BlockHeight::new(20),
        BlockHeight::new(25),
        BlockHeight::new(30),
    );
    let pool_at_h10 = make_pool_data(&mut rng, Amount::from_atoms(100));
    let pool_at_h30 = make_pool_data(&mut rng, Amount::from_atoms(300));
    db_tx.set_pool_data_at_height(pool_id, &pool_at_h10, h10).await.unwrap();
    db_tx.set_pool_data_at_height(pool_id, &pool_at_h30, h30).await.unwrap();

    // pool state is read as of the requested height
    assert_eq!(
        db_tx.get_pool_data_at_or_below_height(pool_id, h5).await.unwrap(),
        None
    );
    assert_eq!(
        db_tx.get_pool_data_at_or_below_height(pool_id, h15).await.unwrap(),
        Some(pool_at_h10.clone())
    );
    assert_eq!(
        db_tx.get_pool_data_at_or_below_height(pool_id, h30).await.unwrap(),
        Some(pool_at_h30.clone())
    );

    // delegation rows across heights: d1 accrues 100 -> 150, d2 and d3 appear later
    let (_, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let destination = Destination::PublicKey(pk);
    let (d1_id, d2_id, d3_id) = (
        DelegationId::random_using(&mut rng),
        DelegationId::random_using(&mut rng),
        DelegationId::random_using(&mut rng),
    );
    let d1_h10 = Delegation::new(
        h10,
        destination.clone(),
        pool_id,
        Amount::from_atoms(100),
        AccountNonce::new(0),
    );
    let d1_h20 = Delegation::new(
        h20,
        destination.clone(),
        pool_id,
        Amount::from_atoms(150),
        AccountNonce::new(1),
    );
    let d2_h20 = Delegation::new(
        h20,
        destination.clone(),
        pool_id,
        Amount::from_atoms(50),
        AccountNonce::new(0),
    );
    let d3_h30 = Delegation::new(
        h30,
        destination.clone(),
        pool_id,
        Amount::from_atoms(70),
        AccountNonce::new(0),
    );
    db_tx.set_delegation_at_height(d1_id, &d1_h10, h10).await.unwrap();
    db_tx.set_delegation_at_height(d1_id, &d1_h20, h20).await.unwrap();
    db_tx.set_delegation_at_height(d2_id, &d2_h20, h20).await.unwrap();
    db_tx.set_delegation_at_height(d3_id, &d3_h30, h30).await.unwrap();

    // single delegation read as of a height
    assert_eq!(
        db_tx.get_delegation_at_or_below_height(d1_id, h5).await.unwrap(),
        None
    );
    assert_eq!(
        db_tx.get_delegation_at_or_below_height(d1_id, h15).await.unwrap(),
        Some(d1_h10.clone())
    );
    assert_eq!(
        db_tx.get_delegation_at_or_below_height(d1_id, h30).await.unwrap(),
        Some(d1_h20.clone())
    );

    // pool delegation shares as of a height; rows above the bound are ignored
    assert_eq!(
        db_tx.get_pool_delegations_at_or_below_height(pool_id, h5).await.unwrap(),
        BTreeMap::new()
    );
    assert_eq!(
        db_tx.get_pool_delegations_at_or_below_height(pool_id, h15).await.unwrap(),
        BTreeMap::from([(d1_id, d1_h10.clone())])
    );
    assert_eq!(
        db_tx.get_pool_delegations_at_or_below_height(pool_id, h25).await.unwrap(),
        BTreeMap::from([(d1_id, d1_h20.clone()), (d2_id, d2_h20.clone())])
    );
    assert_eq!(
        db_tx.get_pool_delegations_at_or_below_height(pool_id, h30).await.unwrap(),
        BTreeMap::from([(d1_id, d1_h20.clone()), (d2_id, d2_h20.clone()), (d3_id, d3_h30.clone())])
    );

    // the rollback of rows above h20 is observed by the bounded reads
    db_tx.del_delegations_above_height(h20).await.unwrap();
    db_tx.del_pools_above_height(h20).await.unwrap();
    assert_eq!(
        db_tx.get_pool_data_at_or_below_height(pool_id, h30).await.unwrap(),
        Some(pool_at_h10)
    );
    assert_eq!(
        db_tx.get_pool_delegations_at_or_below_height(pool_id, h30).await.unwrap(),
        BTreeMap::from([(d1_id, d1_h20), (d2_id, d2_h20)])
    );

    db_tx.commit().await.unwrap();
    Ok(())
}

/// Point-in-time reads: connecting a block at height h must observe order and
/// fungible token issuance state as of h, never rows written by higher blocks.
async fn point_in_time_order_and_token_reads<S, Fut, F>(
    storage_maker: Arc<F>,
    seed_maker: Box<dyn Fn() -> Seed + Send>,
) -> Result<(), Failed>
where
    S: ApiServerStorage,
    Fut: Future<Output = S> + Send + 'static,
    F: Fn() -> Fut,
{
    let mut rng = make_seedable_rng(seed_maker());

    let mut storage = storage_maker().await;
    let mut db_tx = storage.transaction_rw().await.unwrap();
    let chain_config = create_unit_test_config();
    db_tx.reinitialize_storage(&chain_config).await.unwrap();

    let (h5, h10, h15, h20, h30) = (
        BlockHeight::new(5),
        BlockHeight::new(10),
        BlockHeight::new(15),
        BlockHeight::new(20),
        BlockHeight::new(30),
    );

    // token issuance rows across heights: the supply is minted at h30
    let token_id = TokenId::random_using(&mut rng);
    let (_, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let token_at_h10 = FungibleTokenData {
        token_ticker: "XXXX".as_bytes().to_vec(),
        number_of_decimals: 18,
        metadata_uri: "http://uri".as_bytes().to_vec(),
        circulating_supply: Amount::ZERO,
        total_supply: TokenTotalSupply::Unlimited,
        is_locked: false,
        frozen: IsTokenFrozen::No(IsTokenFreezable::Yes),
        authority: Destination::PublicKeyHash(PublicKeyHash::from(&pk)),
        next_nonce: AccountNonce::new(0),
    };
    let token_at_h30 = token_at_h10
        .clone()
        .mint_tokens(Amount::from_atoms(500), token_at_h10.next_nonce)
        .unwrap();
    db_tx
        .set_fungible_token_issuance(token_id, h10, token_at_h10.clone())
        .await
        .unwrap();
    db_tx
        .set_fungible_token_data(token_id, h30, token_at_h30.clone())
        .await
        .unwrap();

    // token issuance is read as of the requested height
    assert_eq!(
        db_tx
            .get_fungible_token_issuance_at_or_below_height(token_id, h5)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        db_tx
            .get_fungible_token_issuance_at_or_below_height(token_id, h15)
            .await
            .unwrap(),
        Some(token_at_h10.clone())
    );
    assert_eq!(
        db_tx
            .get_fungible_token_issuance_at_or_below_height(token_id, h30)
            .await
            .unwrap(),
        Some(token_at_h30.clone())
    );

    // order rows across heights: the order is partially filled at h30
    let (order_id, order_at_h10) = random_order(
        &mut rng,
        h10,
        CoinOrTokenId::Coin,
        CoinOrTokenId::TokenId(token_id),
    );
    let order_at_h30 =
        order_at_h10.clone().fill(&chain_config, h30, Amount::from_atoms(1)).unwrap();
    db_tx.set_order_at_height(order_id, &order_at_h10, h10).await.unwrap();
    db_tx.set_order_at_height(order_id, &order_at_h30, h30).await.unwrap();

    // order state is read as of the requested height
    assert_eq!(
        db_tx.get_order_at_or_below_height(order_id, h5).await.unwrap(),
        None
    );
    assert_eq!(
        db_tx.get_order_at_or_below_height(order_id, h15).await.unwrap(),
        Some(order_at_h10.clone())
    );
    assert_eq!(
        db_tx.get_order_at_or_below_height(order_id, h30).await.unwrap(),
        Some(order_at_h30.clone())
    );

    // the rollback of rows above h20 is observed by the bounded reads
    db_tx.del_orders_above_height(h20).await.unwrap();
    db_tx.del_token_issuance_above_height(h20).await.unwrap();
    assert_eq!(
        db_tx.get_order_at_or_below_height(order_id, h30).await.unwrap(),
        Some(order_at_h10.clone())
    );
    assert_eq!(
        db_tx
            .get_fungible_token_issuance_at_or_below_height(token_id, h30)
            .await
            .unwrap(),
        Some(token_at_h10)
    );

    db_tx.commit().await.unwrap();
    Ok(())
}

/// Holders of an asset: the top address amounts with keyset (cursor) pagination.
/// The stored rows must keep the reconciliation identity: the open-order
/// bucket must attribute exactly the stored order's locked value (the
/// remaining give balance plus the accumulated ask payments of the fills,
/// `accumulated_ask`). Returns the stored order for the caller's follow-up
/// assertions.
async fn assert_open_order_identity<T: ApiServerStorageRead>(
    db_tx: &T,
    order_id: OrderId,
    accumulated_ask: Amount,
) -> Order {
    let order = db_tx.get_order(order_id).await.unwrap().expect("order row missing");
    assert_eq!(
        db_tx
            .get_statistic(CoinOrTokenStatistic::OpenOrder, order.give_currency)
            .await
            .unwrap()
            .unwrap_or(Amount::ZERO),
        order.give_balance
    );
    assert_eq!(
        db_tx
            .get_statistic(CoinOrTokenStatistic::OpenOrder, order.ask_currency)
            .await
            .unwrap()
            .unwrap_or(Amount::ZERO),
        accumulated_ask
    );
    order
}

/// The order rows and the open-order statistic rows must mirror each other
/// through the order lifecycle (creation, fill, conclusion) and roll back
/// together above the reorg cut, so the storage keeps the reconciliation
/// identity (the open-order bucket holds exactly the locked value of the
/// stored orders) exact in both directions.
async fn open_order_statistic_reconciles_and_rolls_back<S, Fut, F>(
    storage_maker: Arc<F>,
    seed_maker: Box<dyn Fn() -> Seed + Send>,
) -> Result<(), Failed>
where
    S: ApiServerStorage,
    Fut: Future<Output = S> + Send + 'static,
    F: Fn() -> Fut,
{
    let mut rng = make_seedable_rng(seed_maker());

    let mut storage = storage_maker().await;
    let mut db_tx = storage.transaction_rw().await.unwrap();
    let chain_config = create_unit_test_config();
    db_tx.reinitialize_storage(&chain_config).await.unwrap();

    let (h10, h20, h30) = (
        BlockHeight::new(10),
        BlockHeight::new(20),
        BlockHeight::new(30),
    );
    let token_id = TokenId::random_using(&mut rng);

    // the order gives tokens for coins, so both statistic dimensions move
    let (order_id, order_created) = random_order(
        &mut rng,
        h10,
        CoinOrTokenId::Coin,
        CoinOrTokenId::TokenId(token_id),
    );
    let fill_amount = (order_created.initially_asked / 2).unwrap();
    let order_filled = order_created.clone().fill(&chain_config, h20, fill_amount).unwrap();
    let order_concluded = order_filled.clone().conclude().unwrap();

    // creation: the give amount is credited to the open-order bucket
    db_tx.set_order_at_height(order_id, &order_created, h10).await.unwrap();
    db_tx
        .set_statistic(
            CoinOrTokenStatistic::OpenOrder,
            order_created.give_currency,
            h10,
            order_created.give_balance,
        )
        .await
        .unwrap();
    db_tx
        .set_statistic(
            CoinOrTokenStatistic::OpenOrder,
            order_created.ask_currency,
            h10,
            Amount::ZERO,
        )
        .await
        .unwrap();
    assert_open_order_identity(&db_tx, order_id, Amount::ZERO).await;

    // fill: the give payout leaves the bucket and the taker's ask payment is
    // locked in it until the conclusion
    db_tx.set_order_at_height(order_id, &order_filled, h20).await.unwrap();
    db_tx
        .set_statistic(
            CoinOrTokenStatistic::OpenOrder,
            order_filled.give_currency,
            h20,
            order_filled.give_balance,
        )
        .await
        .unwrap();
    db_tx
        .set_statistic(
            CoinOrTokenStatistic::OpenOrder,
            order_filled.ask_currency,
            h20,
            fill_amount,
        )
        .await
        .unwrap();
    assert_open_order_identity(&db_tx, order_id, fill_amount).await;

    // conclusion: both balances are released
    db_tx.set_order_at_height(order_id, &order_concluded, h30).await.unwrap();
    db_tx
        .set_statistic(
            CoinOrTokenStatistic::OpenOrder,
            order_concluded.give_currency,
            h30,
            Amount::ZERO,
        )
        .await
        .unwrap();
    db_tx
        .set_statistic(
            CoinOrTokenStatistic::OpenOrder,
            order_concluded.ask_currency,
            h30,
            Amount::ZERO,
        )
        .await
        .unwrap();
    let concluded = assert_open_order_identity(&db_tx, order_id, Amount::ZERO).await;
    assert_eq!(concluded, order_concluded);

    // the reorg cuts: the order rows and the statistic rows roll back above
    // the same height, restoring the previous lifecycle states exactly
    db_tx.del_orders_above_height(h20).await.unwrap();
    db_tx.del_statistics_above_height(h20).await.unwrap();
    let filled = assert_open_order_identity(&db_tx, order_id, fill_amount).await;
    assert_eq!(filled, order_filled);

    db_tx.del_orders_above_height(h10).await.unwrap();
    db_tx.del_statistics_above_height(h10).await.unwrap();
    let created = assert_open_order_identity(&db_tx, order_id, Amount::ZERO).await;
    assert_eq!(created, order_created);

    db_tx.commit().await.unwrap();
    Ok(())
}

async fn top_address_amounts<S, Fut, F>(
    storage_maker: Arc<F>,
    seed_maker: Box<dyn Fn() -> Seed + Send>,
) -> Result<(), Failed>
where
    S: ApiServerStorage,
    Fut: Future<Output = S> + Send + 'static,
    F: Fn() -> Fut,
{
    let mut rng = make_seedable_rng(seed_maker());

    let mut storage = storage_maker().await;
    let mut db_tx = storage.transaction_rw().await.unwrap();
    let chain_config = create_unit_test_config();
    db_tx.reinitialize_storage(&chain_config).await.unwrap();

    let (addr1, addr2, addr3, addr4) = (
        make_address(&chain_config, &mut rng),
        make_address(&chain_config, &mut rng),
        make_address(&chain_config, &mut rng),
        make_address(&chain_config, &mut rng),
    );

    let token_id = TokenId::random_using(&mut rng);
    let h1 = BlockHeight::new(1);

    // register the token (the scanner stores the issuance, including the decimals, before
    // any balances)
    let token_data = FungibleTokenData {
        token_ticker: "XXXX".as_bytes().to_vec(),
        number_of_decimals: 18,
        metadata_uri: "http://uri".as_bytes().to_vec(),
        circulating_supply: Amount::ZERO,
        total_supply: TokenTotalSupply::Unlimited,
        is_locked: false,
        frozen: IsTokenFrozen::No(IsTokenFreezable::Yes),
        authority: Destination::PublicKeyHash(PublicKeyHash::from(
            &PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr).1,
        )),
        next_nonce: AccountNonce::new(0),
    };
    db_tx.set_fungible_token_issuance(token_id, h1, token_data).await.unwrap();

    // coin holders: addr2 (300), addr3 and addr4 (200 each, so the encoded-address
    // tie-break is exercised), addr1 (100)
    let coin_holders: Vec<(Address<Destination>, Amount)> = vec![
        (addr1.clone(), Amount::from_atoms(100)),
        (addr2.clone(), Amount::from_atoms(300)),
        (addr3.clone(), Amount::from_atoms(200)),
        (addr4.clone(), Amount::from_atoms(200)),
    ];
    for (address, amount) in &coin_holders {
        db_tx
            .set_address_balance_at_height(address, *amount, CoinOrTokenId::Coin, h1)
            .await
            .unwrap();
    }
    // a token holder
    db_tx
        .set_address_balance_at_height(
            &addr1,
            Amount::from_atoms(50),
            CoinOrTokenId::TokenId(token_id),
            h1,
        )
        .await
        .unwrap();

    // NOTE: no re-sorting before the asserts — the ordering (balance descending, the
    // encoded address descending as tie-break) is exactly what the contract requires
    let expect = |expected: &[(&Address<Destination>, Amount)]| {
        expected
            .iter()
            .map(|(address, amount)| (address.as_str().to_owned(), *amount))
            .collect::<Vec<_>>()
    };

    // equal balances tie-break by the encoded address, descending byte order
    let mut tie = [addr3.as_str(), addr4.as_str()];
    tie.sort_unstable();
    let (tie_low, tie_high) = (tie[0], tie[1]);
    let all = db_tx.get_top_address_amounts(CoinOrTokenId::Coin, 10, None).await.unwrap();
    assert_eq!(
        all,
        vec![
            (addr2.as_str().to_owned(), Amount::from_atoms(300)),
            (tie_high.to_owned(), Amount::from_atoms(200)),
            (tie_low.to_owned(), Amount::from_atoms(200)),
            (addr1.as_str().to_owned(), Amount::from_atoms(100)),
        ]
    );

    // the token holders are independent of the coin ones
    let token_holders = db_tx
        .get_top_address_amounts(CoinOrTokenId::TokenId(token_id), 10, None)
        .await
        .unwrap();
    assert_eq!(token_holders, expect(&[(&addr1, Amount::from_atoms(50))]));

    // cursor pagination over the coin holders
    let page = db_tx.get_top_address_amounts(CoinOrTokenId::Coin, 2, None).await.unwrap();
    assert_eq!(
        page,
        vec![
            (addr2.as_str().to_owned(), Amount::from_atoms(300)),
            (tie_high.to_owned(), Amount::from_atoms(200)),
        ]
    );
    let (last_address, last_amount) = page[1].clone();

    let next_page = db_tx
        .get_top_address_amounts(
            CoinOrTokenId::Coin,
            2,
            Some((last_address.clone(), last_amount)),
        )
        .await
        .unwrap();
    assert_eq!(
        next_page,
        vec![
            (tie_low.to_owned(), Amount::from_atoms(200)),
            (addr1.as_str().to_owned(), Amount::from_atoms(100)),
        ]
    );
    let (last_address2, last_amount2) = next_page[1].clone();

    let end = db_tx
        .get_top_address_amounts(CoinOrTokenId::Coin, 2, Some((last_address2, last_amount2)))
        .await
        .unwrap();
    assert!(end.is_empty());

    // a balance update changes the ranking
    db_tx
        .set_address_balance_at_height(
            &addr1,
            Amount::from_atoms(400),
            CoinOrTokenId::Coin,
            h1.next_height(),
        )
        .await
        .unwrap();
    let all = db_tx.get_top_address_amounts(CoinOrTokenId::Coin, 10, None).await.unwrap();
    assert_eq!(
        all,
        vec![
            (addr1.as_str().to_owned(), Amount::from_atoms(400)),
            (addr2.as_str().to_owned(), Amount::from_atoms(300)),
            (tie_high.to_owned(), Amount::from_atoms(200)),
            (tie_low.to_owned(), Amount::from_atoms(200)),
        ]
    );

    // the rollback restores the previous balances; this also guards the ordering
    // coupling in `del_address_balance_above_height`: the holders cache
    // re-derivation is only correct because the versioned balances above the height
    // are deleted first, within the same call
    db_tx.del_address_balance_above_height(h1).await.unwrap();
    let all = db_tx.get_top_address_amounts(CoinOrTokenId::Coin, 10, None).await.unwrap();
    assert_eq!(
        all,
        vec![
            (addr2.as_str().to_owned(), Amount::from_atoms(300)),
            (tie_high.to_owned(), Amount::from_atoms(200)),
            (tie_low.to_owned(), Amount::from_atoms(200)),
            (addr1.as_str().to_owned(), Amount::from_atoms(100)),
        ]
    );

    // REGRESSION GUARD (mixed magnitudes): amounts whose TEXT representation
    // orders differently from their numeric value. Postgres resolves a bare
    // name in ORDER BY to the OUTPUT column first, so an unaliased
    // `amount::text` select makes `ORDER BY amount DESC` sort by the text of
    // the atoms ('9000000' > '10000000'), returning a lexicographic listing
    // instead of the balance order both storage backends must honor.
    // 10_000_000 must rank above 9_000_000 on every backend.
    let (addr5, addr6) = (
        make_address(&chain_config, &mut rng),
        make_address(&chain_config, &mut rng),
    );
    db_tx
        .set_address_balance_at_height(
            &addr5,
            Amount::from_atoms(9_000_000),
            CoinOrTokenId::Coin,
            h1,
        )
        .await
        .unwrap();
    db_tx
        .set_address_balance_at_height(
            &addr6,
            Amount::from_atoms(10_000_000),
            CoinOrTokenId::Coin,
            h1,
        )
        .await
        .unwrap();
    let mixed = db_tx.get_top_address_amounts(CoinOrTokenId::Coin, 2, None).await.unwrap();
    assert_eq!(
        mixed,
        vec![
            (addr6.as_str().to_owned(), Amount::from_atoms(10_000_000)),
            (addr5.as_str().to_owned(), Amount::from_atoms(9_000_000)),
        ]
    );
    // the keyset cursor crosses the 10_000_000 -> 9_000_000 boundary numerically
    let next = db_tx
        .get_top_address_amounts(
            CoinOrTokenId::Coin,
            2,
            Some((addr6.as_str().to_owned(), Amount::from_atoms(10_000_000))),
        )
        .await
        .unwrap();
    assert_eq!(
        next.first(),
        Some(&(addr5.as_str().to_owned(), Amount::from_atoms(9_000_000)))
    );

    db_tx.commit().await.unwrap();
    Ok(())
}

/// The order book entries of a trading pair: only the live (not concluded, not frozen)
/// orders with non-zero remaining balances are returned.
async fn order_book_entries<S, Fut, F>(
    storage_maker: Arc<F>,
    seed_maker: Box<dyn Fn() -> Seed + Send>,
) -> Result<(), Failed>
where
    S: ApiServerStorage,
    Fut: Future<Output = S> + Send + 'static,
    F: Fn() -> Fut,
{
    let mut rng = make_seedable_rng(seed_maker());

    let mut storage = storage_maker().await;
    let mut db_tx = storage.transaction_rw().await.unwrap();
    let chain_config = common::chain::config::create_regtest();
    db_tx.reinitialize_storage(&chain_config).await.unwrap();

    let token1 = TokenId::random_using(&mut rng);
    let token2 = TokenId::random_using(&mut rng);

    // three live orders of the (Coin, token1) pair and one of another pair
    let (order1_id, order1) = random_order(
        &mut rng,
        BlockHeight::new(1),
        CoinOrTokenId::Coin,
        CoinOrTokenId::TokenId(token1),
    );
    let (order2_id, order2) = random_order(
        &mut rng,
        BlockHeight::new(2),
        CoinOrTokenId::Coin,
        CoinOrTokenId::TokenId(token1),
    );
    let (order3_id, order3) = random_order(
        &mut rng,
        BlockHeight::new(3),
        CoinOrTokenId::Coin,
        CoinOrTokenId::TokenId(token1),
    );
    let (order4_id, order4) = random_order(
        &mut rng,
        BlockHeight::new(4),
        CoinOrTokenId::TokenId(token1),
        CoinOrTokenId::TokenId(token2),
    );
    for (order_id, order) in [
        (&order1_id, &order1),
        (&order2_id, &order2),
        (&order3_id, &order3),
        (&order4_id, &order4),
    ] {
        db_tx
            .set_order_at_height(*order_id, order, order.creation_block_height)
            .await
            .unwrap();
    }

    let sort_entries = |mut entries: Vec<(Amount, Amount)>| {
        entries.sort_by_key(|(ask_balance, give_balance)| (*ask_balance, *give_balance));
        entries
    };
    let expected_pair = sort_entries(vec![
        (order1.ask_balance, order1.give_balance),
        (order2.ask_balance, order2.give_balance),
        (order3.ask_balance, order3.give_balance),
    ]);

    let (entries, has_more) = db_tx
        .get_order_book_entries(CoinOrTokenId::Coin, CoinOrTokenId::TokenId(token1))
        .await
        .unwrap();
    // the entries come back with the deepest orders first (the ordering contract)
    assert!(entries.windows(2).all(|pair| pair[0].0 >= pair[1].0));
    assert!(!has_more);
    // TODO: cover has_more == true (ORDER_BOOK_MAX_ORDERS truncation) once the cap is
    // injectable (test-only constructor parameter or a configurable limit), e.g. via
    // a small cap and a handful of seeded orders
    assert_eq!(sort_entries(entries.clone()), expected_pair);

    // the reverse pair is empty
    let (entries, has_more) = db_tx
        .get_order_book_entries(CoinOrTokenId::TokenId(token1), CoinOrTokenId::Coin)
        .await
        .unwrap();
    assert!(entries.is_empty());
    assert!(!has_more);

    // An exact fill remains discoverable until the conclusion, even with zero balances.
    let exact = order1
        .clone()
        .fill(&chain_config, BlockHeight::new(99), order1.ask_balance)
        .unwrap();
    db_tx
        .set_order_at_height(order1_id, &exact, BlockHeight::new(99))
        .await
        .unwrap();
    assert_eq!(
        db_tx
            .get_orders_by_destination(&order1.conclude_destination, None, 10)
            .await
            .unwrap(),
        vec![(order1_id, exact)]
    );
    db_tx.del_orders_above_height(BlockHeight::new(4)).await.unwrap();

    // a concluded order is no longer part of the book
    let block_height = BlockHeight::new(100);
    let order1_concluded = order1
        .clone()
        .fill(&chain_config, block_height, order1.ask_balance)
        .unwrap()
        .conclude()
        .unwrap();
    db_tx
        .set_order_at_height(order1_id, &order1_concluded, block_height.next_height())
        .await
        .unwrap();
    let (entries, has_more) = db_tx
        .get_order_book_entries(CoinOrTokenId::Coin, CoinOrTokenId::TokenId(token1))
        .await
        .unwrap();
    assert_eq!(
        sort_entries(entries),
        sort_entries(vec![
            (order2.ask_balance, order2.give_balance),
            (order3.ask_balance, order3.give_balance),
        ])
    );
    assert!(!has_more);

    // a frozen order is not part of the book either
    let order2_frozen = order2.clone().freeze().unwrap();
    db_tx
        .set_order_at_height(order2_id, &order2_frozen, block_height.next_height())
        .await
        .unwrap();
    let (entries, has_more) = db_tx
        .get_order_book_entries(CoinOrTokenId::Coin, CoinOrTokenId::TokenId(token1))
        .await
        .unwrap();
    assert_eq!(
        sort_entries(entries),
        vec![(order3.ask_balance, order3.give_balance)]
    );
    assert!(!has_more);

    assert!(
        db_tx
            .get_orders_by_destination(&order1.conclude_destination, None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        db_tx
            .get_orders_by_destination(&order2.conclude_destination, None, 10)
            .await
            .unwrap(),
        vec![(order2_id, order2_frozen)]
    );
    // the rollback restores the original book and both destination entries
    db_tx.del_orders_above_height(block_height).await.unwrap();
    for (id, order) in [(order1_id, &order1), (order2_id, &order2)] {
        assert_eq!(
            db_tx
                .get_orders_by_destination(&order.conclude_destination, None, 10)
                .await
                .unwrap(),
            vec![(id, order.clone())]
        );
    }
    let (entries, has_more) = db_tx
        .get_order_book_entries(CoinOrTokenId::Coin, CoinOrTokenId::TokenId(token1))
        .await
        .unwrap();
    assert_eq!(sort_entries(entries.clone()), expected_pair);
    assert!(entries.windows(2).all(|pair| pair[0].0 >= pair[1].0));
    assert!(!has_more);

    // REGRESSION GUARD (mixed magnitudes): balances whose TEXT representation
    // orders differently from their numeric value. The Postgres select casts
    // the balances to text; a bare name in ORDER BY resolves to the OUTPUT
    // column first, so an unaliased `ask_balance::text` makes
    // `ORDER BY ask_balance DESC` sort by the text of the atoms ('99' above
    // '100' and above '1000000000000000000'), returning a lexicographic book
    // instead of the numeric balance order both backends must honor — and,
    // once the cap truncates the book, deciding which live orders are
    // omitted. 10^18 must rank above 100, which must rank above 99.
    let mixed_give = Amount::from_atoms(1000);
    let mixed_orders = [
        (BlockHeight::new(201), Amount::from_atoms(99)),
        (BlockHeight::new(202), Amount::from_atoms(100)),
        (
            BlockHeight::new(203),
            Amount::from_atoms(10_000_000_000_000_000_000),
        ),
    ];
    for (creation_height, ask_amount) in mixed_orders {
        let (order_id, order) = order_with_balances(
            &mut rng,
            creation_height,
            CoinOrTokenId::Coin,
            CoinOrTokenId::TokenId(token2),
            ask_amount,
            mixed_give,
        );
        db_tx.set_order_at_height(order_id, &order, creation_height).await.unwrap();
    }
    let (mixed_entries, has_more) = db_tx
        .get_order_book_entries(CoinOrTokenId::Coin, CoinOrTokenId::TokenId(token2))
        .await
        .unwrap();
    assert_eq!(
        mixed_entries,
        vec![
            (Amount::from_atoms(10_000_000_000_000_000_000), mixed_give),
            (Amount::from_atoms(100), mixed_give),
            (Amount::from_atoms(99), mixed_give),
        ]
    );
    assert!(!has_more);

    db_tx.commit().await.unwrap();
    Ok(())
}

/// The unpaginated listing reads honor `max_rows`: the storage layer itself caps
/// the result, so one read cannot make the backend materialize and transfer the
/// complete history of an address or pool (the cost the unpaginated HTTP
/// listings would otherwise pay per request), while a read whose budget is above
/// the stored row count is returned whole.
pub async fn unpaginated_listing_reads_are_row_capped<S, Fut, F>(
    storage_maker: Arc<F>,
    seed_maker: Box<dyn Fn() -> Seed + Send>,
) -> Result<(), Failed>
where
    S: ApiServerStorage,
    Fut: Future<Output = S> + Send + 'static,
    F: Fn() -> Fut,
{
    const MAX_ROWS: u32 = 5;
    const ROWS: u32 = 7;

    let mut rng = make_seedable_rng(seed_maker());

    let mut storage = storage_maker().await;
    let mut db_tx = storage.transaction_rw().await.unwrap();
    let chain_config = create_unit_test_config();
    db_tx.reinitialize_storage(&chain_config).await.unwrap();

    let (_, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let destination = Destination::PublicKey(pk);
    let address = Address::<Destination>::new(&chain_config, destination.clone()).unwrap();

    // ROWS transactions of one address, one per height; the per-height ids are
    // kept so the capped history read below can be pinned to the newest heights
    let mut transaction_id_by_height = BTreeMap::new();
    for height in 1..=ROWS {
        let transaction_id = Id::<Transaction>::random_using(&mut rng);
        let mut transaction_ids = BTreeSet::new();
        transaction_ids.insert(transaction_id);
        db_tx
            .set_address_transactions_at_height(
                address.as_str(),
                transaction_ids,
                BlockHeight::new(height as u64),
            )
            .await
            .unwrap();
        transaction_id_by_height.insert(BlockHeight::new(height as u64), transaction_id);
    }

    // ROWS spendable UTXOs of the address
    for index in 0..ROWS {
        let outpoint = UtxoOutPoint::new(
            OutPointSourceId::Transaction(Id::<Transaction>::random_using(&mut rng)),
            index,
        );
        let output = TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(1000)),
            destination.clone(),
        );
        db_tx
            .set_utxo_at_height(
                outpoint,
                Utxo::new(output, None, None),
                &[address.as_str()],
                BlockHeight::new(1),
            )
            .await
            .unwrap();
    }

    // ROWS delegations with the address as the spend destination, all in one pool
    let pool_id = PoolId::random_using(&mut rng);
    let mut delegation_ids = BTreeSet::new();
    while delegation_ids.len() < ROWS as usize {
        delegation_ids.insert(DelegationId::random_using(&mut rng));
    }
    for delegation_id in &delegation_ids {
        let delegation = Delegation::new(
            BlockHeight::new(1),
            destination.clone(),
            pool_id,
            Amount::from_atoms(1000),
            AccountNonce::new(1),
        );
        db_tx
            .set_delegation_at_height(*delegation_id, &delegation, BlockHeight::new(1))
            .await
            .unwrap();
    }

    // each capped read returns at most `max_rows` rows
    let history = db_tx.get_address_transactions(address.as_str(), MAX_ROWS).await.unwrap();
    assert_eq!(history.len() as u32, MAX_ROWS);
    // the retained history rows are the newest ones, newest blocks first, on
    // both backends (here heights 3..=7)
    let expected_heights: Vec<BlockHeight> = ((ROWS - MAX_ROWS + 1)..=ROWS)
        .rev()
        .map(|height| BlockHeight::new(height as u64))
        .collect();
    let history_heights: Vec<BlockHeight> = history
        .iter()
        .map(|transaction_id| {
            transaction_id_by_height
                .iter()
                .find(|(_, id)| *id == transaction_id)
                .map(|(height, _)| *height)
                .unwrap()
        })
        .collect();
    assert_eq!(history_heights, expected_heights);
    let utxos = db_tx.get_address_available_utxos(address.as_str(), MAX_ROWS).await.unwrap();
    assert_eq!(utxos.len() as u32, MAX_ROWS);
    let all_utxos = db_tx.get_address_all_utxos(address.as_str(), MAX_ROWS).await.unwrap();
    assert_eq!(all_utxos.len() as u32, MAX_ROWS);
    let delegations = db_tx.get_delegations_from_address(&destination, MAX_ROWS).await.unwrap();
    assert_eq!(delegations.len() as u32, MAX_ROWS);
    let pool_delegations = db_tx.get_pool_delegations(pool_id, MAX_ROWS).await.unwrap();
    assert_eq!(pool_delegations.len() as u32, MAX_ROWS);

    // a read whose budget covers the whole listing is not truncated
    let history = db_tx.get_address_transactions(address.as_str(), ROWS).await.unwrap();
    assert_eq!(history.len() as u32, ROWS);
    let pool_delegations = db_tx.get_pool_delegations(pool_id, ROWS).await.unwrap();
    assert_eq!(pool_delegations.len() as u32, ROWS);

    Ok(())
}

/// The live and backfill flush paths write one (address, height) row set per
/// transaction, so several transactions of one block touching the same address
/// must merge into the stored rows on both backends instead of replacing them,
/// with the newest-first read order preserved inside the height.
pub async fn address_transaction_rows_merge_across_calls<S, Fut, F>(
    storage_maker: Arc<F>,
    seed_maker: Box<dyn Fn() -> Seed + Send>,
) -> Result<(), Failed>
where
    S: ApiServerStorage,
    Fut: Future<Output = S> + Send + 'static,
    F: Fn() -> Fut,
{
    let mut rng = make_seedable_rng(seed_maker());

    let mut storage = storage_maker().await;
    let mut db_tx = storage.transaction_rw().await.unwrap();
    let chain_config = create_unit_test_config();
    db_tx.reinitialize_storage(&chain_config).await.unwrap();

    let address = make_address(&chain_config, &mut rng);
    let other_address = make_address(&chain_config, &mut rng);
    let height = BlockHeight::new(7);

    let tx_id1 = Id::<Transaction>::random_using(&mut rng);
    let tx_id2 = Id::<Transaction>::random_using(&mut rng);

    // Two transactions of one block touching the same address: the flush path
    // writes one row set per transaction.
    for transaction_id in [tx_id1, tx_id2] {
        let mut transaction_ids = BTreeSet::new();
        transaction_ids.insert(transaction_id);
        db_tx
            .set_address_transactions_at_height(address.as_str(), transaction_ids, height)
            .await
            .unwrap();
    }

    // Re-setting an already stored id must not duplicate its row either.
    let mut repeated = BTreeSet::new();
    repeated.insert(tx_id1);
    db_tx
        .set_address_transactions_at_height(address.as_str(), repeated, height)
        .await
        .unwrap();

    // Both transactions are served for the address, newest id first, and the
    // other address stays untouched.
    let history = db_tx.get_address_transactions(address.as_str(), u32::MAX).await.unwrap();
    assert_eq!(history, vec![tx_id1.max(tx_id2), tx_id1.min(tx_id2)]);
    assert!(
        db_tx
            .get_address_transactions(other_address.as_str(), u32::MAX)
            .await
            .unwrap()
            .is_empty()
    );

    db_tx.commit().await.unwrap();
    Ok(())
}

/// A read-write transaction dropped without `commit` or `rollback` must leave no
/// writes behind on either backend: the in-memory backend restores the
/// pre-transaction state on drop, matching the atomicity of the postgres backend.
pub async fn dropped_rw_transaction_leaves_no_writes<S, Fut, F>(
    storage_maker: Arc<F>,
    seed_maker: Box<dyn Fn() -> Seed + Send>,
) -> Result<(), Failed>
where
    S: ApiServerStorage,
    Fut: Future<Output = S> + Send + 'static,
    F: Fn() -> Fut,
{
    let mut rng = make_seedable_rng(seed_maker());

    let mut storage = storage_maker().await;
    let mut db_tx = storage.transaction_rw().await.unwrap();
    let chain_config = create_unit_test_config();
    db_tx.reinitialize_storage(&chain_config).await.unwrap();
    db_tx.commit().await.unwrap();

    let address = make_address(&chain_config, &mut rng);
    let statistic = CoinOrTokenStatistic::CirculatingSupply;
    let amount = Amount::from_atoms(42);

    let transaction_id = Id::<Transaction>::random_using(&mut rng);
    let mut transaction_ids = BTreeSet::new();
    transaction_ids.insert(transaction_id);

    // A transaction with several partial writes, dropped without commit or rollback.
    {
        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx
            .set_address_transactions_at_height(
                address.as_str(),
                transaction_ids.clone(),
                BlockHeight::new(1),
            )
            .await
            .unwrap();
        db_tx
            .set_statistic(statistic, CoinOrTokenId::Coin, BlockHeight::new(1), amount)
            .await
            .unwrap();
    }

    // Reads see the pre-transaction state.
    {
        let db_tx = storage.transaction_ro().await.unwrap();
        assert!(
            db_tx
                .get_address_transactions(address.as_str(), u32::MAX)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            db_tx.get_statistic(statistic, CoinOrTokenId::Coin).await.unwrap(),
            None
        );
    }

    // The same writes become visible once the transaction that holds them is
    // committed, proving the rollback is not over-eager.
    {
        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx
            .set_address_transactions_at_height(
                address.as_str(),
                transaction_ids.clone(),
                BlockHeight::new(1),
            )
            .await
            .unwrap();
        db_tx
            .set_statistic(statistic, CoinOrTokenId::Coin, BlockHeight::new(1), amount)
            .await
            .unwrap();
        db_tx.commit().await.unwrap();
    }
    {
        let db_tx = storage.transaction_ro().await.unwrap();
        assert_eq!(
            db_tx.get_address_transactions(address.as_str(), u32::MAX).await.unwrap(),
            vec![transaction_id]
        );
        assert_eq!(
            db_tx.get_statistic(statistic, CoinOrTokenId::Coin).await.unwrap(),
            Some(amount)
        );
    }

    Ok(())
}

fn make_pool_data(rng: &mut impl CryptoRng, staker_balance: Amount) -> PoolDataWithExtraInfo {
    let (_, vrf_pk) = VRFPrivateKey::new_from_rng(rng, VRFKeyKind::Schnorrkel);
    let (_, pk) = PrivateKey::new_from_rng(rng, KeyKind::Secp256k1Schnorr);
    let pool_data = PoolData::new(
        Destination::PublicKey(pk),
        staker_balance,
        Amount::ZERO,
        vrf_pk,
        PerThousand::new(500).unwrap(),
        Amount::from_atoms(100),
    );
    PoolDataWithExtraInfo {
        pool_data,
        delegations_balance: Amount::ZERO,
    }
}

fn make_address(
    chain_config: &common::chain::ChainConfig,
    rng: &mut impl CryptoRng,
) -> Address<Destination> {
    let (_, pk) = PrivateKey::new_from_rng(rng, KeyKind::Secp256k1Schnorr);
    Address::new(
        chain_config,
        Destination::PublicKeyHash(PublicKeyHash::from(&pk)),
    )
    .unwrap()
}

fn random_order(
    rng: &mut impl CryptoRng,
    creation_height: BlockHeight,
    ask_currency: CoinOrTokenId,
    give_currency: CoinOrTokenId,
) -> (OrderId, Order) {
    let order_id = OrderId::random_using(rng);
    let (_, pk) = PrivateKey::new_from_rng(rng, KeyKind::Secp256k1Schnorr);
    let conclude_destination = Destination::PublicKeyHash(PublicKeyHash::from(&pk));
    let give_amount = Amount::from_atoms(rng.random_range(1000..10000));
    let ask_amount = Amount::from_atoms(rng.random_range(1000..10000));
    let order = Order {
        creation_block_height: creation_height,
        conclude_destination,
        give_currency,
        initially_given: give_amount,
        give_balance: give_amount,
        ask_currency,
        initially_asked: ask_amount,
        ask_balance: ask_amount,
        is_frozen: false,
        is_concluded: false,
        next_nonce: AccountNonce::new(rng.random::<u64>()),
    };
    (order_id, order)
}

/// `random_order` with pinned balances: the mixed-magnitude order-book
/// regression below needs ask balances whose text order disagrees with their
/// numeric order, which random four-digit balances cannot produce.
fn order_with_balances(
    rng: &mut impl CryptoRng,
    creation_height: BlockHeight,
    ask_currency: CoinOrTokenId,
    give_currency: CoinOrTokenId,
    ask_amount: Amount,
    give_amount: Amount,
) -> (OrderId, Order) {
    let order_id = OrderId::random_using(rng);
    let (_, pk) = PrivateKey::new_from_rng(rng, KeyKind::Secp256k1Schnorr);
    let conclude_destination = Destination::PublicKeyHash(PublicKeyHash::from(&pk));
    let order = Order {
        creation_block_height: creation_height,
        conclude_destination,
        give_currency,
        initially_given: give_amount,
        give_balance: give_amount,
        ask_currency,
        initially_asked: ask_amount,
        ask_balance: ask_amount,
        is_frozen: false,
        is_concluded: false,
        next_nonce: AccountNonce::new(rng.random::<u64>()),
    };
    (order_id, order)
}

/// The offset passed to `get_token_transactions` skips over the newest entries of the token's
/// transaction list, matching the skip-N semantics of the offset parameter the HTTP API passes:
/// offset 0 starts at the newest transaction, and an offset at or past the end of the list
/// yields an empty page.
pub async fn token_transactions_offset_paging<S, Fut, F>(
    storage_maker: Arc<F>,
    seed_maker: Box<dyn Fn() -> Seed + Send>,
) -> Result<(), Failed>
where
    S: ApiServerStorage,
    Fut: Future<Output = S> + Send + 'static,
    F: Fn() -> Fut,
{
    let mut rng = make_seedable_rng(seed_maker());
    let token_id = TokenId::random_using(&mut rng);
    let mut storage = storage_maker().await;
    {
        let mut tx = storage.transaction_rw().await.unwrap();
        let chain_config = create_unit_test_config();
        tx.reinitialize_storage(&chain_config).await.unwrap();
        tx.commit().await.unwrap();
    }

    // 10 transactions for the token, with continuous tx_global_index values 0..10.
    let token_transactions: Vec<_> = (0..10)
        .map(|idx| {
            let random_tx_id = Id::<Transaction>::random_using(&mut rng);
            TokenTransaction {
                tx_global_index: idx,
                tx_id: random_tx_id,
            }
        })
        .collect();

    let mut tx = storage.transaction_rw().await.unwrap();
    for txn in &token_transactions {
        tx.set_token_transaction_at_height(
            token_id,
            txn.tx_id,
            BlockHeight::new(txn.tx_global_index),
            txn.tx_global_index,
        )
        .await
        .unwrap();
    }

    let newest_first: Vec<_> = token_transactions.iter().rev().cloned().collect();

    // Default paging (offset 0) returns the newest transactions first.
    assert_eq!(
        tx.get_token_transactions(token_id, 10, 0).await.unwrap(),
        newest_first
    );

    // The page length is respected.
    assert_eq!(
        tx.get_token_transactions(token_id, 2, 0).await.unwrap(),
        newest_first[..2]
    );

    // The offset skips over the newest entries.
    assert_eq!(
        tx.get_token_transactions(token_id, 4, 3).await.unwrap(),
        &newest_first[3..7]
    );

    // An offset at or past the end of the list yields an empty page, however large.
    assert!(tx.get_token_transactions(token_id, 10, 10).await.unwrap().is_empty());
    assert!(tx.get_token_transactions(token_id, 10, 12345).await.unwrap().is_empty());
    assert!(tx.get_token_transactions(token_id, 10, u64::MAX).await.unwrap().is_empty());
    // An offset that fits a 64-bit usize but not a 32-bit one must not wrap to a small value
    // (which would return the first page) on narrow-pointer targets.
    assert!(tx.get_token_transactions(token_id, 10, 1 << 35).await.unwrap().is_empty());

    tx.commit().await.unwrap();

    Ok(())
}

/// The expiry lookup must return exactly the locked UTXOs whose latest lock
/// matches, across re-creations and rollbacks: fresh rows of both lock kinds,
/// a re-creation with a different lock kind (the reorg path deletes the row
/// above a height and re-inserts it), and the deletion of that re-created
/// row. Both backends resolve this lookup through their expiry indexes, so
/// any index drift shows up as a missing or stale row here.
pub async fn locked_utxo_expiry_lookups_track_relocks<S, Fut, F>(
    storage_maker: Arc<F>,
    _seed_maker: Box<dyn Fn() -> Seed + Send>,
) -> Result<(), Failed>
where
    S: ApiServerStorage,
    Fut: Future<Output = S> + Send + 'static,
    F: Fn() -> Fut,
{
    async fn set_locked<T: ApiServerTransactionRw>(
        db_tx: &mut T,
        destination: &Destination,
        address: &Address<Destination>,
        amount: u128,
        outpoint: &UtxoOutPoint,
        lock: UtxoLock,
        height: BlockHeight,
    ) {
        let locked_utxo = LockedUtxo::new(
            TxOutput::Transfer(
                OutputValue::Coin(Amount::from_atoms(amount)),
                destination.clone(),
            ),
            None,
            lock,
        );
        db_tx
            .set_locked_utxo_at_height(outpoint.clone(), locked_utxo, &[address.as_str()], height)
            .await
            .unwrap();
    }

    let mut rng = make_seedable_rng(Seed::from_entropy_and_print("locked_utxo_expiry_lookups"));
    let chain_config = create_unit_test_config();
    let (_, alice_pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let alice_destination = Destination::PublicKeyHash(PublicKeyHash::from(&alice_pk));
    let alice_address = Address::<Destination>::new(&chain_config, alice_destination.clone())
        .expect("Unable to encode destination");

    let mut storage = storage_maker().await;

    {
        let mut tx = storage.transaction_rw().await.unwrap();
        tx.reinitialize_storage(&chain_config).await.unwrap();
        tx.commit().await.unwrap();
    }

    let creation_height = BlockHeight::new(100);
    let base_time = BlockTimestamp::from_int_seconds(1_000_000);

    let random_outpoint = |rng: &mut _| {
        UtxoOutPoint::new(
            OutPointSourceId::Transaction(Id::<Transaction>::random_using(rng)),
            0,
        )
    };

    // The outpoints are stable across the rollbacks below, like the scanner's
    // reorg path, which re-creates the same row after deleting it.
    let height_one = random_outpoint(&mut rng);
    let height_two_a = random_outpoint(&mut rng);
    let height_two_b = random_outpoint(&mut rng);
    let time_one = random_outpoint(&mut rng);
    let time_two = random_outpoint(&mut rng);

    {
        let mut db_tx = storage.transaction_rw().await.unwrap();

        macro_rules! lookup {
            ($height:expr, $from:expr, $to:expr) => {{
                db_tx
                    .get_locked_utxos_until_now($height, ($from, $to))
                    .await
                    .unwrap()
                    .into_iter()
                    .map(|(outpoint, _)| outpoint)
                    .collect::<BTreeSet<UtxoOutPoint>>()
            }};
        }

        let time_at = |seconds| base_time.add_int_seconds(seconds).unwrap();

        set_locked(
            &mut db_tx,
            &alice_destination,
            &alice_address,
            1001,
            &height_one,
            UtxoLock::UntilHeight(BlockHeight::new(101)),
            creation_height,
        )
        .await;
        set_locked(
            &mut db_tx,
            &alice_destination,
            &alice_address,
            1002,
            &height_two_a,
            UtxoLock::UntilHeight(BlockHeight::new(102)),
            creation_height,
        )
        .await;
        set_locked(
            &mut db_tx,
            &alice_destination,
            &alice_address,
            1003,
            &height_two_b,
            UtxoLock::UntilHeight(BlockHeight::new(102)),
            creation_height,
        )
        .await;
        set_locked(
            &mut db_tx,
            &alice_destination,
            &alice_address,
            1004,
            &time_one,
            UtxoLock::UntilTime(time_at(100)),
            creation_height,
        )
        .await;
        set_locked(
            &mut db_tx,
            &alice_destination,
            &alice_address,
            1005,
            &time_two,
            UtxoLock::UntilTime(time_at(200)),
            creation_height,
        )
        .await;

        // Fresh rows: each expiry position returns exactly its own rows, at
        // and around both lock kinds' boundaries.
        let no_rows = BTreeSet::new();
        assert_eq!(
            lookup!(creation_height, base_time, base_time),
            no_rows,
            "nothing expires at the creation height/time"
        );
        assert_eq!(
            lookup!(BlockHeight::new(101), base_time, base_time),
            BTreeSet::from_iter([height_one.clone()]),
        );
        assert_eq!(
            lookup!(BlockHeight::new(102), base_time, base_time),
            BTreeSet::from_iter([height_two_a.clone(), height_two_b.clone()]),
        );
        assert_eq!(
            lookup!(BlockHeight::new(103), base_time, base_time),
            no_rows,
            "the height lookup must not match past its exact expiry height"
        );
        assert_eq!(lookup!(creation_height, base_time, time_at(99)), no_rows,);
        assert_eq!(
            lookup!(creation_height, base_time, time_at(100)),
            BTreeSet::from_iter([time_one.clone()]),
            "the lower time boundary is exclusive"
        );
        assert_eq!(
            lookup!(creation_height, time_at(100), time_at(200)),
            BTreeSet::from_iter([time_two.clone()]),
            "the upper time boundary is inclusive"
        );
        assert_eq!(
            lookup!(creation_height, time_at(200), time_at(300)),
            no_rows,
            "the time lookup must not match past its exact expiry time"
        );
        assert_eq!(
            lookup!(creation_height, time_at(300), time_at(0)),
            no_rows,
            "an inverted time window (the median time past can move backwards) must be empty"
        );

        // Re-create `height_one` under a time lock after rolling everything
        // back above the creation height minus one (the reorg path): the
        // height expiry must stop matching that outpoint and the time expiry
        // must pick the row up.
        db_tx
            .del_locked_utxo_above_height(creation_height.prev_height().unwrap())
            .await
            .unwrap();
        assert_eq!(
            lookup!(BlockHeight::new(101), base_time, base_time),
            no_rows,
            "the rolled-back rows must be gone"
        );

        set_locked(
            &mut db_tx,
            &alice_destination,
            &alice_address,
            1006,
            &height_two_a,
            UtxoLock::UntilHeight(BlockHeight::new(102)),
            creation_height,
        )
        .await;
        set_locked(
            &mut db_tx,
            &alice_destination,
            &alice_address,
            1007,
            &height_two_b,
            UtxoLock::UntilHeight(BlockHeight::new(102)),
            creation_height,
        )
        .await;
        set_locked(
            &mut db_tx,
            &alice_destination,
            &alice_address,
            1008,
            &time_one,
            UtxoLock::UntilTime(time_at(100)),
            creation_height,
        )
        .await;
        set_locked(
            &mut db_tx,
            &alice_destination,
            &alice_address,
            1009,
            &time_two,
            UtxoLock::UntilTime(time_at(200)),
            creation_height,
        )
        .await;
        set_locked(
            &mut db_tx,
            &alice_destination,
            &alice_address,
            1010,
            &height_one,
            UtxoLock::UntilTime(time_at(50)),
            creation_height.next_height(),
        )
        .await;

        assert_eq!(
            lookup!(BlockHeight::new(101), base_time, base_time),
            no_rows,
            "the re-created row must no longer expire by height"
        );
        assert_eq!(
            lookup!(creation_height, time_at(50), time_at(100)),
            BTreeSet::from_iter([time_one.clone()]),
            "a lock expiring exactly at the lower bound is not yet expired"
        );
        assert_eq!(
            lookup!(creation_height, time_at(49), time_at(100)),
            BTreeSet::from_iter([height_one.clone(), time_one.clone()]),
        );
        assert_eq!(
            lookup!(BlockHeight::new(102), base_time, base_time),
            BTreeSet::from_iter([height_two_a.clone(), height_two_b.clone()]),
        );

        // Deleting the re-created row (a rollback above its creation height)
        // must remove it from the time expiry again.
        db_tx.del_locked_utxo_above_height(creation_height).await.unwrap();
        assert_eq!(
            lookup!(creation_height, time_at(49), time_at(100)),
            BTreeSet::from_iter([time_one.clone()]),
            "the deleted re-creation must stop matching its time expiry"
        );
        assert_eq!(
            lookup!(BlockHeight::new(102), base_time, base_time),
            BTreeSet::from_iter([height_two_a.clone(), height_two_b.clone()]),
            "untouched rows must keep matching"
        );

        db_tx.rollback().await.unwrap();
    }

    Ok(())
}

pub fn build_tests<S, Fut, F: Fn() -> Fut + Send + Sync + 'static>(
    storage_maker: Arc<F>,
) -> impl Iterator<Item = libtest_mimic::Trial>
where
    Fut: Future<Output = S> + Send + 'static,
    S: ApiServerStorage + Send + 'static,
{
    vec![
        make_test!(initialization, storage_maker.clone()),
        make_test!(set_get, storage_maker.clone()),
        make_test!(
            locked_utxo_expiry_lookups_track_relocks,
            storage_maker.clone()
        ),
        make_test!(token_transactions_offset_paging, storage_maker.clone()),
        make_test!(pool_data_keyset, storage_maker.clone()),
        make_test!(
            point_in_time_pool_and_delegation_reads,
            storage_maker.clone()
        ),
        make_test!(point_in_time_order_and_token_reads, storage_maker.clone()),
        make_test!(
            open_order_statistic_reconciles_and_rolls_back,
            storage_maker.clone()
        ),
        make_test!(top_address_amounts, storage_maker.clone()),
        make_test!(order_book_entries, storage_maker.clone()),
        make_test!(get_utxos_batch_semantics, storage_maker.clone()),
        make_test!(
            unpaginated_listing_reads_are_row_capped,
            storage_maker.clone()
        ),
        make_test!(
            address_transaction_rows_merge_across_calls,
            storage_maker.clone()
        ),
        make_test!(
            dropped_rw_transaction_leaves_no_writes,
            storage_maker.clone()
        ),
        make_test!(
            disconnected_transactions_are_not_served,
            storage_maker.clone()
        ),
        make_test!(stream_events_append_and_read, storage_maker),
    ]
    .into_iter()
}

/// Streaming events are only visible to readers after the writing transaction has been committed,
/// and are returned in ascending id order.
///
/// Note: the backends that don't support stream events simply drop the appended events and return
/// an empty list on reads.
pub async fn stream_events_append_and_read<S, Fut, F>(
    storage_maker: Arc<F>,
    _seed_maker: Box<dyn Fn() -> Seed + Send>,
) -> Result<(), Failed>
where
    S: ApiServerStorage,
    Fut: Future<Output = S> + Send + 'static,
    F: Fn() -> Fut,
{
    use api_server_common::streaming::{StreamEvent, TxOrigin};
    use common::primitives::H256;

    let tx_id = Id::<Transaction>::new(H256::from_low_u64_be(1));
    let events = vec![
        StreamEvent::TxSeen {
            tx_id,
            origin: TxOrigin::Local,
        },
        StreamEvent::TxSeen {
            tx_id,
            origin: TxOrigin::Remote,
        },
    ];

    let mut storage = storage_maker().await;
    {
        let mut tx = storage.transaction_rw().await.unwrap();
        let chain_config = create_unit_test_config();
        tx.reinitialize_storage(&chain_config).await.unwrap();
        tx.commit().await.unwrap();
    }

    // Phase 1: events appended in a rolled back transaction are never visible.
    {
        let mut tx = storage.transaction_rw().await.unwrap();
        for event in &events {
            tx.append_stream_event(event).await.unwrap();
        }
        tx.rollback().await.unwrap();

        let db_tx = storage.transaction_ro().await.unwrap();
        assert!(db_tx.read_stream_events_after(0).await.unwrap().is_empty());
    }

    // Phase 2: the committed events are visible, in ascending id order.
    let mut tx = storage.transaction_rw().await.unwrap();

    let mut appended_ids = Vec::with_capacity(events.len());
    for event in &events {
        appended_ids.push(tx.append_stream_event(event).await.unwrap());
    }

    tx.commit().await.unwrap();

    let db_tx = storage.transaction_ro().await.unwrap();
    let read_events = db_tx.read_stream_events_after(0).await.unwrap();

    // Note: the backends that don't support stream events (detected by the dummy ids returned
    // from the appends) must return an empty list; the ones that do support them must return
    // exactly the appended events, in the appended order. This way, a backend that silently
    // drops the appended events fails the test instead of passing it vacuously.
    let supports_stream_events = appended_ids.iter().any(|id| *id > 0);

    if supports_stream_events {
        assert_eq!(
            read_events.len(),
            events.len(),
            "unexpected number of stream events: {}",
            read_events.len()
        );
    } else {
        assert!(
            read_events.is_empty(),
            "a backend without stream event support must not return any events, got {}",
            read_events.len()
        );
    }

    if supports_stream_events {
        // Note: the events are returned in ascending id order and the ids are strictly monotonic.
        let ids = read_events.iter().map(|(id, _)| *id).collect::<Vec<_>>();
        assert!(
            ids.windows(2).all(|ids| ids[0] < ids[1]),
            "ids not monotonic: {ids:?}"
        );

        for ((_, read_event), expected_event) in read_events.iter().zip(events.iter()) {
            assert_eq!(read_event, expected_event);
        }

        // Note: reading after the last seen id returns nothing new.
        assert!(db_tx.read_stream_events_after(ids[1]).await.unwrap().is_empty());
        assert_eq!(
            db_tx.read_stream_events_after(ids[0]).await.unwrap().len(),
            1
        );
    }

    Ok(())
}

/// Batched UTXO fetch must agree with the single fetch:
/// - multiple versioned rows per outpoint resolve to the newest row,
/// - duplicate outpoints in the request return the same value per position,
/// - missing outpoints return None,
///   and the result order matches the request order.
pub async fn get_utxos_batch_semantics<S, Fut, F: Fn() -> Fut>(
    storage_maker: Arc<F>,
    _seed_maker: Box<dyn Fn() -> Seed + Send>,
) -> Result<(), Failed>
where
    S: ApiServerStorage,
    Fut: Future<Output = S> + Send + 'static,
{
    let mut rng = make_seedable_rng(Seed::from_entropy_and_print("get_utxos_batch_semantics"));
    let chain_config = create_unit_test_config();
    let (_, alice_pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let alice_destination = Destination::PublicKeyHash(PublicKeyHash::from(&alice_pk));
    let alice_address = Address::<Destination>::new(&chain_config, alice_destination.clone())
        .expect("Unable to encode destination");

    let mut storage = storage_maker().await;

    {
        let mut tx = storage.transaction_rw().await.unwrap();
        tx.reinitialize_storage(&chain_config).await.unwrap();
        tx.commit().await.unwrap();
    }

    {
        let mut db_tx = storage.transaction_rw().await.unwrap();

        let tx_id = Id::<Transaction>::random_using(&mut rng);
        let outpoint = UtxoOutPoint::new(OutPointSourceId::Transaction(tx_id), rng.random::<u32>());

        // Two versioned rows for the same outpoint: an unspent row at the
        // lower height and a spent row at the higher height. The newest row
        // must win, exactly like the single get_utxo (ORDER BY ... DESC
        // LIMIT 1) does.
        let old_unspent = Utxo::new(
            TxOutput::Transfer(
                OutputValue::Coin(Amount::from_atoms(rng.random_range(1..1000))),
                alice_destination.clone(),
            ),
            None,
            None,
        );
        let newer_spent = Utxo::new(
            TxOutput::Transfer(
                OutputValue::Coin(Amount::from_atoms(rng.random_range(1..1000))),
                alice_destination.clone(),
            ),
            None,
            Some(BlockHeight::new(rng.random_range(100..200))),
        );

        db_tx
            .set_utxo_at_height(
                outpoint.clone(),
                old_unspent,
                &[alice_address.as_str()],
                BlockHeight::new(1),
            )
            .await
            .unwrap();
        db_tx
            .set_utxo_at_height(
                outpoint.clone(),
                newer_spent.clone(),
                &[alice_address.as_str()],
                BlockHeight::new(2),
            )
            .await
            .unwrap();

        // An outpoint that was never written.
        let missing_outpoint = UtxoOutPoint::new(
            OutPointSourceId::Transaction(Id::<Transaction>::random_using(&mut rng)),
            rng.random::<u32>(),
        );

        let requested = &[missing_outpoint.clone(), outpoint.clone(), outpoint.clone()];

        let batched = db_tx.get_utxos(requested).await.unwrap();
        let single_0 = db_tx.get_utxo(missing_outpoint.clone()).await.unwrap();
        let single_1 = db_tx.get_utxo(outpoint.clone()).await.unwrap();
        let single_2 = db_tx.get_utxo(outpoint.clone()).await.unwrap();

        assert_eq!(batched[0], single_0);
        assert!(batched[0].is_none());
        assert_eq!(batched[1].as_ref(), single_1.as_ref());
        assert_eq!(batched[1], batched[2]);
        assert_eq!(single_1, single_2);
        // The newest (spent) row wins over the older unspent one: the utxo
        // payload is the one stored with the newest row. (The reported
        // spent height comes from the row height, mirroring get_utxo.)
        assert_eq!(
            batched[1].as_ref().unwrap().utxo_with_extra_info(),
            newer_spent.utxo_with_extra_info()
        );

        // Empty request is not an error.
        assert!(db_tx.get_utxos(&[]).await.unwrap().is_empty());
    }

    Ok(())
}

/// The disconnect cleanup must remove the transactions and the aux data of the
/// reorged-out blocks, and the transaction reads and listings must serve only
/// the main-chain rows; proven identically for both backends.
pub async fn disconnected_transactions_are_not_served<S, Fut, F>(
    storage_maker: Arc<F>,
    seed_maker: Box<dyn Fn() -> Seed + Send>,
) -> Result<(), Failed>
where
    S: ApiServerStorage,
    Fut: Future<Output = S> + Send + 'static,
    F: Fn() -> Fut,
{
    let mut rng = make_seedable_rng(seed_maker());
    let chain_config = create_unit_test_config();
    let mut storage = storage_maker().await;
    {
        let mut tx = storage.transaction_rw().await.unwrap();
        tx.reinitialize_storage(&chain_config).await.unwrap();
        tx.commit().await.unwrap();
    }

    // Two connected blocks, each carrying one user transaction: block1 spends
    // the genesis premine, block2 spends block1's output.
    let mut tf = TestFramework::builder(&mut rng).build();
    let genesis_id = chain_config.genesis_block_id();

    let tx1: SignedTransaction = TransactionBuilder::new()
        .add_input(
            TxInput::Utxo(UtxoOutPoint::new(
                OutPointSourceId::BlockReward(genesis_id),
                0,
            )),
            empty_witness(&mut rng),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(1_000)),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx1_id = tx1.transaction().get_id();
    let tx1_info = TransactionInfo {
        tx: tx1.clone(),
        additional_info: TxAdditionalInfo {
            fee: Amount::from_atoms(rng.random_range(0..100)),
            input_utxos: vec![Some(TxOutput::Transfer(
                OutputValue::Coin(Amount::from_atoms(10_000)),
                Destination::AnyoneCanSpend,
            ))],
            token_decimals: BTreeMap::new(),
        },
    };

    let block1 = tf
        .make_block_builder()
        .with_parent(genesis_id)
        .with_transactions(vec![tx1.clone()])
        .build(&mut rng);
    let block1_id = block1.get_id();
    let block1_height = BlockHeight::new(1);
    let block1_aux = BlockAuxData::new(block1_id.into(), block1_height, block1.timestamp());

    let tx2: SignedTransaction = TransactionBuilder::new()
        .add_input(
            TxInput::Utxo(UtxoOutPoint::new(OutPointSourceId::Transaction(tx1_id), 0)),
            empty_witness(&mut rng),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(900)),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx2_id = tx2.transaction().get_id();
    let tx2_info = TransactionInfo {
        tx: tx2.clone(),
        additional_info: TxAdditionalInfo {
            fee: Amount::from_atoms(rng.random_range(0..100)),
            input_utxos: vec![Some(TxOutput::Transfer(
                OutputValue::Coin(Amount::from_atoms(1_000)),
                Destination::AnyoneCanSpend,
            ))],
            token_decimals: BTreeMap::new(),
        },
    };

    let block2 = tf
        .make_block_builder()
        .with_parent(block1_id.into())
        .with_transactions(vec![tx2.clone()])
        .build(&mut rng);
    let block2_id = block2.get_id();
    let block2_height = BlockHeight::new(2);
    let block2_aux = BlockAuxData::new(block2_id.into(), block2_height, block2.timestamp());

    // Connect both blocks with their transactions and aux data.
    {
        let mut db_tx = storage.transaction_rw().await.unwrap();
        for (block, block_id, height, aux, tx_info) in [
            (&block1, block1_id, block1_height, block1_aux, &tx1_info),
            (&block2, block2_id, block2_height, block2_aux, &tx2_info),
        ] {
            db_tx
                .set_mainchain_block(
                    block_id,
                    height,
                    &BlockWithExtraData {
                        block: block.clone(),
                        tx_additional_infos: vec![tx_info.additional_info.clone()],
                    },
                )
                .await
                .unwrap();
            db_tx.set_block_aux_data(block_id, &aux).await.unwrap();
            db_tx
                .set_transaction(
                    tx_info.tx.transaction().get_id(),
                    height.into_int() - 1,
                    block_id,
                    tx_info,
                )
                .await
                .unwrap();
        }
        db_tx.commit().await.unwrap();
    }

    // While the blocks are connected, the reads serve both transactions: the
    // listings list them newest-first, each with its exact aux data and global
    // index.
    {
        let db_tx = storage.transaction_ro().await.unwrap();

        assert_eq!(
            db_tx.get_transaction(tx1_id).await.unwrap(),
            Some((block1_id, tx1_info.clone()))
        );
        assert_eq!(
            db_tx.get_transaction(tx2_id).await.unwrap(),
            Some((block2_id, tx2_info.clone()))
        );
        assert_eq!(
            db_tx.get_transaction_with_block(tx1_id).await.unwrap(),
            Some((Some(block1_aux), tx1_info.clone()))
        );
        assert_eq!(
            db_tx.get_transaction_with_block(tx2_id).await.unwrap(),
            Some((Some(block2_aux), tx2_info.clone()))
        );

        let listing = db_tx.get_transactions_with_block_info(10, 0).await.unwrap();
        assert_eq!(listing.len(), 2);
        assert_eq!(listing[0].tx_info.tx.transaction().get_id(), tx2_id);
        assert_eq!(listing[0].tx_global_index, 1);
        assert_eq!(listing[0].block_aux, block2_aux);
        assert_eq!(listing[1].tx_info.tx.transaction().get_id(), tx1_id);
        assert_eq!(listing[1].tx_global_index, 0);
        assert_eq!(listing[1].block_aux, block1_aux);

        let listing_before_index = db_tx
            .get_transactions_with_block_info_before_tx_global_index(10, 2)
            .await
            .unwrap();
        assert_eq!(listing_before_index.len(), 2);
        assert_eq!(
            listing_before_index[0].tx_info.tx.transaction().get_id(),
            tx2_id
        );
        assert_eq!(
            listing_before_index[1].tx_info.tx.transaction().get_id(),
            tx1_id
        );

        assert_eq!(
            db_tx.get_last_transaction_global_index().await.unwrap(),
            Some(1)
        );
    }

    // Disconnect everything above block1, as if block2 was reorged out.
    {
        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx.del_transactions_above_height(block1_height).await.unwrap();
        db_tx.del_block_aux_data_above_height(block1_height).await.unwrap();
        db_tx.del_main_chain_blocks_above_height(block1_height).await.unwrap();
        db_tx.commit().await.unwrap();
    }

    {
        let db_tx = storage.transaction_ro().await.unwrap();

        // The reorged-out transaction is not served anymore.
        assert_eq!(db_tx.get_transaction(tx2_id).await.unwrap(), None);
        assert_eq!(
            db_tx.get_transaction_with_block(tx2_id).await.unwrap(),
            None
        );

        // The transaction below the fork height is served as before.
        assert_eq!(
            db_tx.get_transaction(tx1_id).await.unwrap(),
            Some((block1_id, tx1_info.clone()))
        );
        assert_eq!(
            db_tx.get_transaction_with_block(tx1_id).await.unwrap(),
            Some((Some(block1_aux), tx1_info.clone()))
        );

        // The listings keep only the transaction below the fork height.
        let listing = db_tx.get_transactions_with_block_info(10, 0).await.unwrap();
        assert_eq!(listing.len(), 1);
        assert_eq!(listing[0].tx_info.tx.transaction().get_id(), tx1_id);
        assert_eq!(listing[0].tx_global_index, 0);
        assert_eq!(listing[0].block_aux, block1_aux);

        let listing_before_index = db_tx
            .get_transactions_with_block_info_before_tx_global_index(10, 2)
            .await
            .unwrap();
        assert_eq!(listing_before_index.len(), 1);
        assert_eq!(
            listing_before_index[0].tx_info.tx.transaction().get_id(),
            tx1_id
        );

        // The global index counter rolled back together with the transaction.
        assert_eq!(
            db_tx.get_last_transaction_global_index().await.unwrap(),
            Some(0)
        );

        // The aux data of the reorged-out block is gone, the connected one is not.
        assert_eq!(db_tx.get_block_aux_data(block2_id).await.unwrap(), None);
        assert_eq!(
            db_tx.get_block_aux_data(block1_id).await.unwrap(),
            Some(block1_aux)
        );
    }

    // Disconnect block1 too, as if the chain reorged back to the genesis.
    {
        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx.del_transactions_above_height(BlockHeight::zero()).await.unwrap();
        db_tx.del_block_aux_data_above_height(BlockHeight::zero()).await.unwrap();
        db_tx.del_main_chain_blocks_above_height(BlockHeight::zero()).await.unwrap();
        db_tx.commit().await.unwrap();
    }

    {
        let db_tx = storage.transaction_ro().await.unwrap();

        // Neither transaction is served anymore and the listings are empty.
        assert_eq!(db_tx.get_transaction(tx1_id).await.unwrap(), None);
        assert_eq!(db_tx.get_transaction(tx2_id).await.unwrap(), None);
        assert_eq!(
            db_tx.get_transaction_with_block(tx1_id).await.unwrap(),
            None
        );
        assert_eq!(
            db_tx.get_transaction_with_block(tx2_id).await.unwrap(),
            None
        );
        assert!(db_tx.get_transactions_with_block_info(10, 0).await.unwrap().is_empty());
        assert!(
            db_tx
                .get_transactions_with_block_info_before_tx_global_index(10, 2)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            db_tx.get_last_transaction_global_index().await.unwrap(),
            None
        );
        assert_eq!(db_tx.get_block_aux_data(block1_id).await.unwrap(), None);
    }

    // The read guard: a transaction whose owning block exists but is not on
    // the main chain is not served by any of the reads, even though the
    // disconnect cleanup of such leftovers is best-effort only.
    {
        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx.set_transaction(tx2_id, 0, block2_id, &tx2_info).await.unwrap();
        db_tx.commit().await.unwrap();

        let db_tx = storage.transaction_ro().await.unwrap();
        assert_eq!(db_tx.get_transaction(tx2_id).await.unwrap(), None);
        assert_eq!(
            db_tx.get_transaction_with_block(tx2_id).await.unwrap(),
            None
        );
        assert!(db_tx.get_transactions_with_block_info(10, 0).await.unwrap().is_empty());
        assert!(
            db_tx
                .get_transactions_with_block_info_before_tx_global_index(10, 2)
                .await
                .unwrap()
                .is_empty()
        );
    }

    Ok(())
}

fn get_all_substrings(s: &str) -> Vec<&str> {
    let mut substrings = Vec::new();
    for i in 0..s.len() {
        for j in i..s.len() {
            substrings.push(s.get(i..=j).unwrap());
        }
    }
    substrings
}
