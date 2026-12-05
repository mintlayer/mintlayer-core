// Copyright (c) 2024 RBB S.r.l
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

use std::time::Duration;

use tokio::sync::mpsc;

use chainstate::BlockSource;
use chainstate_test_framework::helpers::split_utxo;
use common::chain::{
    self, AccountNonce, AccountOutPoint, AccountSpending, Genesis, UtxoOutPoint,
    block::timestamp::BlockTimestamp,
};
use test_utils::BasicTestTimeGetter;

use crate::event::NewTipEvent;
use crate::rpc::MempoolRpcError;
use crate::tx_options::TxOptionsOverrides;
use crate::tx_origin::LocalTxOrigin;

use super::*;

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_ancestor_replaceability_signal_is_enough(#[case] seed: Seed) -> anyhow::Result<()> {
    let mut rng = make_seedable_rng(seed);
    let tf = TestFramework::builder(&mut rng).build();
    let genesis = tf.genesis();
    let mut tx_builder = TransactionBuilder::new().add_input(
        TxInput::from_utxo(OutPointSourceId::BlockReward(genesis.get_id().into()), 0),
        empty_witness(&mut rng),
    );
    let num_outputs = 2;

    for _ in 0..num_outputs {
        tx_builder = tx_builder.add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(2_000)),
            anyonecanspend_address(),
        ));
    }
    let tx = tx_builder.build();

    let mut mempool = setup_with_chainstate(tf.chainstate());
    mempool.add_transaction_test(tx.clone())?.assert_in_mempool();

    let flags_replaceable = 1;
    let flags_irreplaceable = 0;

    let outpoint_source_id = OutPointSourceId::Transaction(tx.transaction().get_id());
    let ancestor_with_signal = tx_spend_input(
        mempool.tx_pool(),
        TxInput::from_utxo(outpoint_source_id.clone(), 0),
        InputWitness::NoSignature(Some(DUMMY_WITNESS_MSG.to_vec())),
        None,
        flags_replaceable,
    )
    .await?;

    let ancestor_without_signal = tx_spend_input(
        mempool.tx_pool(),
        TxInput::from_utxo(outpoint_source_id, 1),
        InputWitness::NoSignature(Some(DUMMY_WITNESS_MSG.to_vec())),
        None,
        flags_irreplaceable,
    )
    .await?;

    mempool.add_transaction_test(ancestor_with_signal.clone())?.assert_in_mempool();
    mempool
        .add_transaction_test(ancestor_without_signal.clone())?
        .assert_in_mempool();

    let input_with_replaceable_parent = TxInput::from_utxo(
        OutPointSourceId::Transaction(ancestor_with_signal.transaction().get_id()),
        0,
    );

    let input_with_irreplaceable_parent = TxInput::from_utxo(
        OutPointSourceId::Transaction(ancestor_without_signal.transaction().get_id()),
        0,
    );

    // TODO compute minimum necessary relay fee instead of just overestimating it
    let original_fee: Fee = Amount::from_atoms(200).into();
    let dummy_output = TxOutput::Transfer(
        OutputValue::Coin(*original_fee),
        Destination::AnyoneCanSpend,
    );
    let replaced_tx = tx_spend_several_inputs(
        mempool.tx_pool(),
        &[input_with_irreplaceable_parent.clone(), input_with_replaceable_parent],
        &[
            InputWitness::NoSignature(Some(DUMMY_WITNESS_MSG.to_vec())),
            InputWitness::NoSignature(Some(DUMMY_WITNESS_MSG.to_vec())),
        ],
        original_fee,
        flags_irreplaceable,
    )
    .await?;
    let replaced_tx_id = replaced_tx.transaction().get_id();

    mempool.add_transaction_test(replaced_tx)?.assert_in_mempool();

    let replacing_tx = SignedTransaction::new(
        Transaction::new(
            flags_irreplaceable,
            vec![input_with_irreplaceable_parent],
            vec![dummy_output],
        )?,
        vec![InputWitness::NoSignature(Some(DUMMY_WITNESS_MSG.to_vec()))],
    )
    .unwrap();

    let result = mempool.add_transaction_test(replacing_tx);
    if ENABLE_RBF {
        assert_eq!(result, Ok(TxStatus::InMempool));
        assert!(!mempool.contains_transaction(&replaced_tx_id));
    } else {
        assert_eq!(result, Err(Error::Orphan(OrphanPoolError::MempoolConflict)));
        assert!(mempool.contains_transaction(&replaced_tx_id));
    };

    mempool.tx_store().assert_valid();

    Ok(())
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spends_new_unconfirmed(#[case] seed: Seed) -> anyhow::Result<()> {
    let mut rng = make_seedable_rng(seed);
    let tf = TestFramework::builder(&mut rng).build();
    let genesis = tf.genesis();
    let mut tx_builder = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::BlockReward(genesis.get_id().into()), 0),
            empty_witness(&mut rng),
        )
        .with_flags(1);

    for _ in 0..2 {
        tx_builder = tx_builder.add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(999_999_999_000)),
            anyonecanspend_address(),
        ));
    }

    let tx = tx_builder.build();
    let outpoint_source_id = OutPointSourceId::Transaction(tx.transaction().get_id());
    let mut mempool = setup_with_chainstate(tf.chainstate());
    mempool.add_transaction_test(tx)?.assert_in_mempool();

    let input1 = TxInput::from_utxo(outpoint_source_id.clone(), 0);
    let input2 = TxInput::from_utxo(outpoint_source_id, 1);

    let flags = 0;
    let original_fee: Fee = Amount::from_atoms(100).into();
    let replaced_tx = tx_spend_input(
        mempool.tx_pool(),
        input1.clone(),
        InputWitness::NoSignature(Some(DUMMY_WITNESS_MSG.to_vec())),
        original_fee,
        flags,
    )
    .await?;
    mempool.add_transaction_test(replaced_tx)?.assert_in_mempool();
    let relay_fee = get_relay_fee_from_tx_size(TX_SPEND_INPUT_SIZE);
    let replacement_fee: Fee = (Amount::from_atoms(100) + relay_fee).unwrap().into();
    let incoming_tx = tx_spend_several_inputs(
        mempool.tx_pool(),
        &[input1, input2],
        &[
            InputWitness::NoSignature(Some(DUMMY_WITNESS_MSG.to_vec())),
            InputWitness::NoSignature(Some(DUMMY_WITNESS_MSG.to_vec())),
        ],
        replacement_fee,
        flags,
    )
    .await?;

    let res = mempool.add_transaction_test(incoming_tx);
    assert_eq!(res, Err(Error::Orphan(OrphanPoolError::MempoolConflict)));
    mempool.tx_store().assert_valid();
    Ok(())
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reject_txs_during_ibd(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    // Set up chainstate, mempool, and mock time
    let tf = TestFramework::builder(&mut rng)
        .with_max_tip_age(Duration::from_secs(10).into())
        .with_initial_time_since_genesis(200)
        .build();
    let genesis_id = tf.genesis().get_id();
    let mock_time = tf.time_value.as_ref().unwrap().shallow_clone();
    let mock_clock = tf.time_getter.clone();

    let mut mempool =
        setup_with_chainstate_generic(tf.chainstate(), create_mempool_config(), mock_clock);
    let chainstate = mempool.chainstate_handle().shallow_clone();

    assert!(mempool.is_initial_block_download());

    // A test transaction
    let tx1 = make_tx(&mut rng, &[(genesis_id.into(), 0)], &[1_000_000_000]);
    let tx1_id = tx1.transaction().get_id();

    // We should not be able to add the transaction yet
    let res = mempool.add_transaction_test(tx1.clone());
    assert_eq!(res, Err(TxValidationError::AddedDuringIBD.into()));
    assert!(!mempool.contains_transaction(&tx1_id));

    // Submit an "old" block
    let block1_time = BlockTimestamp::from_int_seconds(mock_time.fetch_add(15));
    let block1 = make_test_block(vec![], genesis_id, block1_time);
    let block1_id = block1.get_id();
    chainstate
        .call_mut(move |c| c.process_block(block1, BlockSource::Local))
        .await
        .unwrap()
        .unwrap();

    mempool
        .process_chainstate_event(ChainstateEvent::NewTip {
            id: block1_id.into(),
            height: BlockHeight::new(1),
            is_initial_block_download: true,
        })
        .unwrap();
    assert!(mempool.is_initial_block_download());

    // We should not be able to add the transaction yet
    let res = mempool.add_transaction_test(tx1.clone());
    assert_eq!(res, Err(TxValidationError::AddedDuringIBD.into()));
    assert!(!mempool.contains_transaction(&tx1_id));

    // Submit a "fresh" block, but pass is_initial_block_download=true in the event.
    // Mempool should trust the event.
    let block2_time = BlockTimestamp::from_int_seconds(mock_time.fetch_add(3));
    let block2 = make_test_block(vec![], block1_id, block2_time);
    let block2_id = block2.get_id();
    chainstate
        .call_mut(move |c| c.process_block(block2, BlockSource::Local))
        .await
        .unwrap()
        .unwrap();
    mempool
        .process_chainstate_event(ChainstateEvent::NewTip {
            id: block2_id.into(),
            height: BlockHeight::new(2),
            is_initial_block_download: true,
        })
        .unwrap();

    assert!(mempool.is_initial_block_download());

    // We should not be able to add the transaction yet
    let res = mempool.add_transaction_test(tx1.clone());
    assert_eq!(res, Err(TxValidationError::AddedDuringIBD.into()));
    assert!(!mempool.contains_transaction(&tx1_id));

    // Submit an "old" block, but pass is_initial_block_download=false in the event.
    // Mempool should trust the event.
    let block3_time = BlockTimestamp::from_int_seconds(mock_time.fetch_add(15));
    let block3 = make_test_block(vec![], block2_id, block3_time);
    let block3_id = block3.get_id();
    chainstate
        .call_mut(move |c| c.process_block(block3, BlockSource::Local))
        .await
        .unwrap()
        .unwrap();
    mempool
        .process_chainstate_event(ChainstateEvent::NewTip {
            id: block3_id.into(),
            height: BlockHeight::new(3),
            is_initial_block_download: false,
        })
        .unwrap();

    assert!(!mempool.is_initial_block_download());

    // We should be able to add the transaction now
    let res = mempool.add_transaction_test(tx1);
    assert_eq!(res, Ok(TxStatus::InMempool));
    assert!(mempool.contains_transaction(&tx1_id));
}

// Check that during transition from in-ibd to after-ibd state certain parts of the mempool's
// internal state are correctly propagated, namely:
// 1) the max size;
// 2) the event broadcaster;
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ibd_transition(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    // Set up chainstate, mempool, and mock time
    let tf = TestFramework::builder(&mut rng)
        .with_max_tip_age(Duration::from_secs(10).into())
        .with_initial_time_since_genesis(200)
        .build();
    let genesis_id = tf.genesis().get_id();
    let mock_time = tf.time_value.as_ref().unwrap().shallow_clone();
    let mock_clock = tf.time_getter.clone();

    let mut mempool =
        setup_with_chainstate_generic(tf.chainstate(), create_mempool_config(), mock_clock);
    let chainstate = mempool.chainstate_handle().shallow_clone();

    assert!(mempool.is_initial_block_download());
    assert_eq!(mempool.max_size().as_bytes(), MAX_MEMPOOL_SIZE_BYTES);

    // Modify max size.
    let new_max_size = MAX_MEMPOOL_SIZE_BYTES * 2;
    mempool.set_size_limit(MempoolMaxSize::from_bytes(new_max_size)).unwrap();
    assert_eq!(mempool.max_size().as_bytes(), new_max_size);

    // Subscribe to events both via subscribe_to_events and subscribe_to_event_broadcast.
    let (events_tx, mut events_rx) = mpsc::unbounded_channel();
    mempool.subscribe_to_events(Arc::new(move |event| events_tx.send(event).unwrap()));
    let mut events_broadcast_rx = mempool.subscribe_to_event_broadcast();

    // Submit and process a block, passing false for is_initial_block_download.
    // The mempool should switch to the after-ibd state.
    let block_time = BlockTimestamp::from_int_seconds(mock_time.fetch_add(3));
    let block = make_test_block(vec![], genesis_id, block_time);
    let block_id = block.get_id();
    let block_height = BlockHeight::new(1);
    chainstate
        .call_mut(move |c| c.process_block(block, BlockSource::Local))
        .await
        .unwrap()
        .unwrap();
    mempool
        .process_chainstate_event(ChainstateEvent::NewTip {
            id: block_id.into(),
            height: block_height,
            is_initial_block_download: false,
        })
        .unwrap();

    // The mempool is no longer in ibd.
    assert!(!mempool.is_initial_block_download());

    // Check that max_size is still correct
    assert_eq!(mempool.max_size().as_bytes(), new_max_size);

    // Make and add a transaction
    let tx = make_tx(&mut rng, &[(genesis_id.into(), 0)], &[1_000_000_000]);
    let tx_id = tx.transaction().get_id();
    let res = mempool.add_transaction_test(tx);
    assert_eq!(res, Ok(TxStatus::InMempool));
    assert!(mempool.contains_transaction(&tx_id));

    // Check that the new tip event was sent.
    let expected_event = MempoolEvent::NewTip(NewTipEvent::new(block_id.into(), block_height));

    let event = events_rx.recv().await;
    assert_eq!(event.as_ref(), Some(&expected_event));

    let event = events_broadcast_rx.recv().await;
    assert_eq!(event.as_ref(), Some(&expected_event));
}

// Regression test: `orphans::PoolEntry::is_ready` should not return false if a non-utxo parent
// is present in the orphans pool.
// * Set up a pool and a delegation.
// * Create 2 grandparent txs.
// * Create and add 3 orphan txs - 2 parent ones that use nonce 0 and a child one that uses nonce 1.
//   There are no utxo-based relationships between the child and each of its potential parents.
//   Each parent depends on the corresponding grandparent via a utxo relationship.
// * Add the first grandparent tx.
// Expected result: the second parent is still an orphan but the first parent and the child are
// no longer orphans.
#[rstest]
#[case(Seed::from_entropy())]
#[trace]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_utxo_orphan_dependency_can_be_resolved_by_mempool_parent(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let mut tf = TestFramework::builder(&mut rng).build();

    let genesis_outpoint = UtxoOutPoint::new(tf.genesis().get_id().into(), 0);
    let min_pledge = tf.chain_config().min_stake_pool_pledge().into_atoms();
    let pool_size = Amount::from_atoms(rng.random_range(min_pledge..min_pledge * 2));
    let delegation_size = Amount::from_atoms(rng.random_range(min_pledge / 2..min_pledge * 2));
    let (_, delegation_id, change_outpoint) = setup_pool_and_delegation(
        &mut rng,
        &mut tf,
        genesis_outpoint,
        pool_size,
        delegation_size,
    );

    let tx_with_coins_id = split_utxo(&mut rng, &mut tf, change_outpoint, 2);

    let parent_delegation_spend_amount = Amount::from_atoms(rng.random_range(1_000_000..2_000_000));
    let child_delegation_spend_amount = Amount::from_atoms(rng.random_range(1_000_000..2_000_000));

    let grandparents_with_amounts = (0..2)
        .map(|grandparent_idx| {
            let input_utxo = UtxoOutPoint::new(tx_with_coins_id.into(), grandparent_idx);
            let input_amount = tf.coin_amount_from_utxo(&input_utxo);

            let output_amount =
                (input_amount - get_relay_fee_from_tx_size(estimate_tx_size(1, 1))).unwrap();
            let tx = TransactionBuilder::new()
                .add_input(input_utxo.into(), InputWitness::NoSignature(None))
                .add_output(TxOutput::Transfer(
                    OutputValue::Coin(output_amount),
                    Destination::AnyoneCanSpend,
                ))
                .build();
            (tx, output_amount)
        })
        .collect::<Vec<_>>();

    let parents = (0..2)
        .map(|idx| {
            let (grandparent, grandparent_amount) = &grandparents_with_amounts[idx];
            TransactionBuilder::new()
                .add_input(
                    UtxoOutPoint::new(grandparent.transaction().get_id().into(), 0).into(),
                    InputWitness::NoSignature(None),
                )
                .add_input(
                    TxInput::Account(AccountOutPoint::new(
                        AccountNonce::new(0),
                        AccountSpending::DelegationBalance(
                            delegation_id,
                            parent_delegation_spend_amount,
                        ),
                    )),
                    InputWitness::NoSignature(None),
                )
                .add_output(TxOutput::Transfer(
                    OutputValue::Coin(
                        ((*grandparent_amount + parent_delegation_spend_amount).unwrap()
                            - get_relay_fee_from_tx_size(estimate_tx_size(2, 1)))
                        .unwrap(),
                    ),
                    Destination::AnyoneCanSpend,
                ))
                .build()
        })
        .collect::<Vec<_>>();

    let child = TransactionBuilder::new()
        .add_input(
            TxInput::Account(AccountOutPoint::new(
                AccountNonce::new(1),
                AccountSpending::DelegationBalance(delegation_id, child_delegation_spend_amount),
            )),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(
                (child_delegation_spend_amount
                    - get_relay_fee_from_tx_size(estimate_tx_size(1, 1)))
                .unwrap(),
            ),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let child_id = child.transaction().get_id();

    let parent1_id = parents[0].transaction().get_id();
    let parent2_id = parents[1].transaction().get_id();

    let mut mempool = setup_with_chainstate(tf.chainstate());

    mempool
        .add_transaction_test(parents[0].clone())
        .unwrap()
        .assert_in_orphan_pool();
    mempool
        .add_transaction_test(parents[1].clone())
        .unwrap()
        .assert_in_orphan_pool();
    mempool.add_transaction_test(child).unwrap().assert_in_orphan_pool();
    assert_eq!(mempool.work_queue_total_len(), 0);

    mempool
        .add_transaction_test(grandparents_with_amounts[0].0.clone())
        .unwrap()
        .assert_in_mempool();

    // parent2 is still an orphan
    assert!(mempool.contains_orphan_transaction(&parent2_id));
    assert!(!mempool.contains_transaction(&parent2_id));

    // parent1 is no longer an orphan
    assert!(!mempool.contains_orphan_transaction(&parent1_id));
    assert!(mempool.contains_transaction(&parent1_id));

    // The child is no longer an orphan
    assert!(!mempool.contains_orphan_transaction(&child_id));
    assert!(mempool.contains_transaction(&child_id));

    mempool.tx_store().assert_valid();
}

// Check that `get_all_in_insertion_order` actually returns all transactions in the insertion order.
#[rstest]
#[case(Seed::from_entropy())]
#[trace]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_all_txs_in_insertion_order(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let tx_count = rng.random_range(50..100);
    let genesis_txo_amount = Amount::from_atoms(1_000_000_000);

    let genesis_txos = (0..tx_count)
        .map(|_| {
            TxOutput::Transfer(
                OutputValue::Coin(genesis_txo_amount),
                Destination::AnyoneCanSpend,
            )
        })
        .collect();

    let time_getter =
        BasicTestTimeGetter::with_secs_since_epoch(rng.random_range(100_000_000..100_000_000_000))
            .get_time_getter();
    let genesis = Genesis::new(
        "test".into(),
        BlockTimestamp::from_time(time_getter.get_time()),
        genesis_txos,
    );

    let chain_config =
        chain::config::create_unit_test_config_builder().genesis_custom(genesis).build();
    let genesis_id = chain_config.genesis_block_id();

    let tf = TestFramework::builder(&mut rng)
        .with_chain_config(chain_config)
        .with_time_getter(time_getter.clone())
        .build();
    let mempool_config = MempoolConfig {
        min_tx_relay_fee_rate: FeeRate::from_amount_per_kb(Amount::ZERO).into(),
        ..Default::default()
    };
    let mut mempool = setup_with_chainstate_generic(tf.chainstate(), mempool_config, time_getter);

    let mut expected_txs = Vec::new();

    for i in 0..tx_count {
        let genesis_outpoint = UtxoOutPoint::new(genesis_id.into(), i);
        let fee = Amount::from_atoms(rng.random_range(10..10_000_000));
        let tx = TransactionBuilder::new()
            .add_input(genesis_outpoint.into(), empty_witness(&mut rng))
            .add_output(TxOutput::Transfer(
                OutputValue::Coin((genesis_txo_amount - fee).unwrap()),
                Destination::AnyoneCanSpend,
            ))
            .build();

        expected_txs.push(tx.clone());

        mempool.add_transaction_test(tx).unwrap().assert_in_mempool();
    }

    let actual_txs = mempool.get_all_in_insertion_order();
    assert_eq!(actual_txs, expected_txs);
}

// Check that `get_in_insertion_order` respects the page size and the cursor: pages
// concatenate to the full insertion order, a page size larger than the pool returns
// everything at once, and a cursor transaction that is no longer in the pool (e.g.
// confirmed, evicted or replaced) fails with a typed error instead of yielding an
// empty page, which would silently hide all the transactions inserted after the
// cursor left the pool.
#[rstest]
#[case(Seed::from_entropy())]
#[trace]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_txs_in_insertion_order_is_paged(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let tx_count = rng.random_range(50..100);
    let genesis_txo_amount = Amount::from_atoms(1_000_000_000);

    let genesis_txos = (0..tx_count)
        .map(|_| {
            TxOutput::Transfer(
                OutputValue::Coin(genesis_txo_amount),
                Destination::AnyoneCanSpend,
            )
        })
        .collect();

    let time_getter =
        BasicTestTimeGetter::with_secs_since_epoch(rng.random_range(100_000_000..100_000_000_000))
            .get_time_getter();
    let genesis = Genesis::new(
        "test".into(),
        BlockTimestamp::from_time(time_getter.get_time()),
        genesis_txos,
    );

    let chain_config =
        chain::config::create_unit_test_config_builder().genesis_custom(genesis).build();
    let genesis_id = chain_config.genesis_block_id();

    let tf = TestFramework::builder(&mut rng)
        .with_chain_config(chain_config)
        .with_time_getter(time_getter.clone())
        .build();
    let mempool_config = MempoolConfig {
        min_tx_relay_fee_rate: FeeRate::from_amount_per_kb(Amount::ZERO).into(),
        ..Default::default()
    };
    let mut mempool = setup_with_chainstate_generic(tf.chainstate(), mempool_config, time_getter);

    let mut expected_txs = Vec::new();

    for i in 0..tx_count {
        let genesis_outpoint = UtxoOutPoint::new(genesis_id.into(), i);
        let fee = Amount::from_atoms(rng.random_range(10..10_000_000));
        let tx = TransactionBuilder::new()
            .add_input(genesis_outpoint.into(), empty_witness(&mut rng))
            .add_output(TxOutput::Transfer(
                OutputValue::Coin((genesis_txo_amount - fee).unwrap()),
                Destination::AnyoneCanSpend,
            ))
            .build();

        expected_txs.push(tx.clone());

        mempool.add_transaction_test(tx).unwrap().assert_in_mempool();
    }

    let page_size = rng.random_range(10..30);

    let mut paged_txs = Vec::new();
    let mut after = None;
    loop {
        let page = mempool
            .get_in_insertion_order(after.as_ref(), page_size)
            .expect("pool paging must not fail for a present cursor");
        assert!(page.len() <= page_size);
        let end_reached = page.len() < page_size;
        let last_tx_id = page.last().map(|tx| tx.transaction().get_id());
        paged_txs.extend(page);
        if end_reached {
            break;
        }
        after = Some(last_tx_id.expect("a full page is never empty"));
    }
    assert_eq!(paged_txs, expected_txs);

    // A page size larger than the pool returns everything in one page.
    let all_txs = mempool
        .get_in_insertion_order(None, (tx_count * 2).try_into().unwrap())
        .expect("pool paging must not fail for a None cursor");
    assert_eq!(all_txs, expected_txs);

    // A cursor transaction that is no longer in the pool fails with a typed error, so
    // a paging client notices the gap (and can restart from the beginning) instead of
    // silently stopping on an empty page.
    let missing_tx_id = TransactionBuilder::new()
        .add_input(
            UtxoOutPoint::new(genesis_id.into(), tx_count).into(),
            empty_witness(&mut rng),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(genesis_txo_amount),
            Destination::AnyoneCanSpend,
        ))
        .build()
        .transaction()
        .get_id();
    assert_eq!(
        mempool.get_in_insertion_order(Some(&missing_tx_id), page_size),
        Err(MempoolRpcError::CursorExpired {
            tx_id: missing_tx_id
        })
    );
}

// The Trusted trust policy (documented as a mempool policy-check bypass) is not
// implemented; a transaction submitted with it must be rejected with a typed error at the
// mempool boundary instead of silently going through the standard checks.
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_trust_policy_is_rejected(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let tf = TestFramework::builder(&mut rng).build();
    let genesis_id = tf.genesis().get_id();

    let tx = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(genesis_id.into(), 0),
            empty_witness(&mut rng),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(90_000_000)),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_id = tx.transaction().get_id();

    let mut mempool = setup_with_chainstate(tf.chainstate());

    let origin = LocalTxOrigin::Mempool.into();
    let options = TxOptions::default_for(origin).with_overrides(
        TxOptionsOverrides::with_trust_policy(Some(TxTrustPolicy::Trusted)),
    );
    let entry = TxEntry::new(tx, mempool.clock().get_time(), origin, options);

    assert_eq!(
        mempool.add_transaction(entry),
        Err(Error::TrustPolicy(TrustedTrustPolicyUnsupported))
    );
    assert!(!mempool.contains_transaction(&tx_id));
    assert!(!mempool.contains_orphan_transaction(&tx_id));
}
