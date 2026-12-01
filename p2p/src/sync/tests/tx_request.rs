// Copyright (c) 2022-2023 RBB S.r.l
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

//! Tests of the transaction request serving policies, mirroring the block serving tests
//! in `block_list_request.rs`: the per-peer serving budget (see the `TxServing*` protocol
//! config values), the punishment for repeated requests and for requests of tx ids that
//! were never announced to the peer.

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use chainstate::ban_score::BanScore;
use chainstate_test_framework::{
    TestFramework, TransactionBuilder, empty_witness, helpers::make_simple_coin_tx,
};
use common::{
    chain::{
        OutPointSourceId, SignedTransaction, Transaction, TxInput, TxOutput,
        config::create_unit_test_config, output_value::OutputValue,
    },
    primitives::{Amount, H256, Id, Idable},
};
use mempool::{FeeRate, MempoolConfig};
use serialization::Encode;
use test_utils::{
    BasicTestTimeGetter,
    random::{Seed, make_seedable_rng},
};

use crate::{
    P2pError,
    error::ProtocolError,
    message::{TransactionResponse, TransactionSyncMessage},
    protocol::{ProtocolConfig, TxServingBucketSize, TxServingRefillRate},
    sync::tests::helpers::{PeerManagerEventDesc, TestNode, TestPeer},
    test_helpers::{for_each_protocol_version, test_p2p_config_with_protocol_config},
    types::peer_id::PeerId,
};

/// Announces `tx` to the node as `peer` and answers the node's resulting request, so that
/// the transaction ends up in the node's mempool and the peer may request it back.
async fn relay_tx_to_node(node: &mut TestNode, peer: &TestPeer, tx: SignedTransaction) {
    let tx_id = tx.transaction().get_id();

    peer.send_transaction_sync_message(TransactionSyncMessage::NewTransaction(tx_id))
        .await;

    let (sent_to, message) = node.get_sent_transaction_sync_message().await;
    assert_eq!(peer.get_id(), sent_to);
    assert_eq!(message, TransactionSyncMessage::TransactionRequest(tx_id));

    peer.send_transaction_sync_message(TransactionSyncMessage::TransactionResponse(
        TransactionResponse::Found(tx),
    ))
    .await;

    let processed_tx_event = node.receive_transaction_processed_event_from_mempool().await;
    assert!(processed_tx_event.new_tx_accepted());
}

fn tx_response_serving_weight(tx: &SignedTransaction) -> u32 {
    u32::try_from(TransactionResponse::Found(tx.clone()).encoded_size())
        .expect("The transaction response size fits u32")
}

/// Builds the chainstate with a block that funds two distinct outputs for the
/// transactions used by the tests below (and finishes the initial block download).
fn setup_with_funding_block(
    rng: &mut impl randomness::CryptoRng,
    chain_config: &Arc<common::chain::ChainConfig>,
) -> (TestFramework, SignedTransaction, SignedTransaction) {
    let mut tf = TestFramework::builder(rng)
        .with_chain_config(chain_config.as_ref().clone())
        .build();

    let funding_tx = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(
                OutPointSourceId::BlockReward(tf.genesis().get_id().into()),
                0,
            ),
            empty_witness(rng),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(1_000_000)),
            common::chain::Destination::AnyoneCanSpend,
        ))
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(1_000_000)),
            common::chain::Destination::AnyoneCanSpend,
        ))
        .build();
    let funding_tx_id = funding_tx.transaction().get_id();

    tf.make_block_builder()
        .add_transaction(funding_tx)
        .build_and_process(rng)
        .unwrap()
        .unwrap();

    // The transactions are structurally identical, so their responses have the same size.
    let tx1 = make_simple_coin_tx(rng, [(funding_tx_id.into(), 0)], [1]);
    let tx2 = make_simple_coin_tx(rng, [(funding_tx_id.into(), 1)], [1]);
    (tf, tx1, tx2)
}

// Check that the peer's transaction requests are metered: once the peer exhausts its tx
// serving budget, further requests are paced until the budget refills, instead of being
// refused with a ban score. See the `TxServing*` protocol config values.
#[tracing::instrument(skip(seed))]
#[rstest::rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tx_request_serving_rate_limit_paces_requests(#[case] seed: Seed) {
    for_each_protocol_version(|protocol_version| async move {
        let mut rng = make_seedable_rng(seed);

        let chain_config = Arc::new(create_unit_test_config());
        let (tf, tx1, tx2) = setup_with_funding_block(&mut rng, &chain_config);

        // A budget that a single served transaction exhausts entirely; refilling it takes
        // a second of (mocked) time, which is what paces the second request.
        let budget = tx_response_serving_weight(&tx1).max(tx_response_serving_weight(&tx2));
        let p2p_config = Arc::new(test_p2p_config_with_protocol_config(ProtocolConfig {
            tx_serving_bucket_size: TxServingBucketSize::new(budget),
            tx_serving_refill_rate: TxServingRefillRate::new(budget),
            ..Default::default()
        }));

        // The node's tx manager reads the (mocked) clock, so the test can advance it to
        // make the serving budget refill.
        let time_getter = BasicTestTimeGetter::new();

        let mut node = TestNode::builder(protocol_version)
            .with_chain_config(chain_config)
            .with_p2p_config(Arc::clone(&p2p_config))
            .with_mempool_config(MempoolConfig {
                min_tx_relay_fee_rate: FeeRate::from_amount_per_kb(Amount::ZERO).into(),
                ..Default::default()
            })
            .with_chainstate(tf.into_chainstate())
            .with_common_time_getter(&time_getter)
            .build()
            .await;

        let peer = node.connect_peer(PeerId::new(), protocol_version).await;
        relay_tx_to_node(&mut node, &peer, tx1.clone()).await;
        relay_tx_to_node(&mut node, &peer, tx2.clone()).await;

        // The first request fits the starting budget, so the transaction is served.
        peer.send_transaction_sync_message(TransactionSyncMessage::TransactionRequest(
            tx1.transaction().get_id(),
        ))
        .await;

        let (sent_to, message) = node.get_sent_transaction_sync_message().await;
        assert_eq!(peer.get_id(), sent_to);
        assert_eq!(
            message,
            TransactionSyncMessage::TransactionResponse(TransactionResponse::Found(tx1.clone()))
        );

        // The first request must not accrue any ban score.
        node.assert_no_peer_manager_event().await;

        // The second request exceeds the remaining budget, so the node waits for the
        // budget to refill instead of refusing the request.
        peer.send_transaction_sync_message(TransactionSyncMessage::TransactionRequest(
            tx2.transaction().get_id(),
        ))
        .await;

        // The transaction is not served until the budget refills.
        node.assert_no_sent_transaction_sync_message().await;

        // Give the budget enough time to refill and check that the transaction is served.
        time_getter.advance_time(Duration::from_secs(1));
        let (sent_to, message) = node.get_sent_transaction_sync_message().await;
        assert_eq!(peer.get_id(), sent_to);
        assert_eq!(
            message,
            TransactionSyncMessage::TransactionResponse(TransactionResponse::Found(tx2.clone()))
        );

        // Pacing must not accrue any ban score.
        node.assert_no_peer_manager_event().await;
        node.assert_no_sync_message().await;

        node.join_subsystem_manager().await;
    })
    .await;
}

// Check that the tx serving budget bucket of a fresh peer starts partially filled: with
// the sustained rate's worth of data at most, so that a freshly connected peer cannot
// draw the whole bucket of transactions into its egress queues instantly. See the
// `TxServing*` protocol config values.
#[tracing::instrument(skip(seed))]
#[rstest::rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tx_request_serving_budget_starts_partially_filled(#[case] seed: Seed) {
    for_each_protocol_version(|protocol_version| async move {
        let mut rng = make_seedable_rng(seed);

        let chain_config = Arc::new(create_unit_test_config());
        let (tf, tx1, tx2) = setup_with_funding_block(&mut rng, &chain_config);

        // A bucket of three transactions' worth of data, but a starting budget of only
        // one transaction's worth (the refill rate). If the bucket started full, the
        // second single-transaction request below would be served immediately; with the
        // partial start it has to wait for the budget to refill.
        let budget = tx_response_serving_weight(&tx1).max(tx_response_serving_weight(&tx2));
        let p2p_config = Arc::new(test_p2p_config_with_protocol_config(ProtocolConfig {
            tx_serving_bucket_size: TxServingBucketSize::new(budget * 3),
            tx_serving_refill_rate: TxServingRefillRate::new(budget),
            ..Default::default()
        }));

        let time_getter = BasicTestTimeGetter::new();

        let mut node = TestNode::builder(protocol_version)
            .with_chain_config(chain_config)
            .with_p2p_config(Arc::clone(&p2p_config))
            .with_mempool_config(MempoolConfig {
                min_tx_relay_fee_rate: FeeRate::from_amount_per_kb(Amount::ZERO).into(),
                ..Default::default()
            })
            .with_chainstate(tf.into_chainstate())
            .with_common_time_getter(&time_getter)
            .build()
            .await;

        let peer = node.connect_peer(PeerId::new(), protocol_version).await;
        relay_tx_to_node(&mut node, &peer, tx1.clone()).await;
        relay_tx_to_node(&mut node, &peer, tx2.clone()).await;

        // The first request fits the starting budget, so the transaction is served.
        peer.send_transaction_sync_message(TransactionSyncMessage::TransactionRequest(
            tx1.transaction().get_id(),
        ))
        .await;

        let (sent_to, message) = node.get_sent_transaction_sync_message().await;
        assert_eq!(peer.get_id(), sent_to);
        assert_eq!(
            message,
            TransactionSyncMessage::TransactionResponse(TransactionResponse::Found(tx1.clone()))
        );

        // The second request exceeds the remaining budget, so the node waits for the
        // budget to refill instead of serving the transaction out of the (already
        // exhausted) starting budget or refusing the request.
        peer.send_transaction_sync_message(TransactionSyncMessage::TransactionRequest(
            tx2.transaction().get_id(),
        ))
        .await;

        // The transaction is not served until the budget refills.
        node.assert_no_sent_transaction_sync_message().await;

        // Give the budget enough time to refill and check that the transaction is served.
        time_getter.advance_time(Duration::from_secs(1));
        let (sent_to, message) = node.get_sent_transaction_sync_message().await;
        assert_eq!(peer.get_id(), sent_to);
        assert_eq!(
            message,
            TransactionSyncMessage::TransactionResponse(TransactionResponse::Found(tx2.clone()))
        );

        // Pacing must not accrue any ban score.
        node.assert_no_peer_manager_event().await;

        node.join_subsystem_manager().await;
    })
    .await;
}

// Check that a transaction request whose serving weight exceeds the whole tx serving
// budget bucket can never be served; such a request is refused with a ban score. See the
// `TxServing*` protocol config values.
#[tracing::instrument(skip(seed))]
#[rstest::rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tx_request_exceeding_serving_bucket_is_refused(#[case] seed: Seed) {
    for_each_protocol_version(|protocol_version| async move {
        let mut rng = make_seedable_rng(seed);

        let chain_config = Arc::new(create_unit_test_config());
        let (tf, tx1, _tx2) = setup_with_funding_block(&mut rng, &chain_config);

        // A budget that a single served transaction exceeds entirely.
        let budget = tx_response_serving_weight(&tx1) - 1;
        let p2p_config = Arc::new(test_p2p_config_with_protocol_config(ProtocolConfig {
            tx_serving_bucket_size: TxServingBucketSize::new(budget),
            tx_serving_refill_rate: TxServingRefillRate::new(budget + 1),
            ..Default::default()
        }));

        let mut node = TestNode::builder(protocol_version)
            .with_chain_config(chain_config)
            .with_p2p_config(Arc::clone(&p2p_config))
            .with_mempool_config(MempoolConfig {
                min_tx_relay_fee_rate: FeeRate::from_amount_per_kb(Amount::ZERO).into(),
                ..Default::default()
            })
            .with_chainstate(tf.into_chainstate())
            .build()
            .await;

        let peer = node.connect_peer(PeerId::new(), protocol_version).await;
        relay_tx_to_node(&mut node, &peer, tx1.clone()).await;

        // Drain the relay's peer manager event, so that the score adjustment expected
        // below can be received (its receiver only skips block sync status updates).
        node.receive_peer_manager_events(BTreeSet::from([
            PeerManagerEventDesc::NewValidTransactionReceived {
                peer_id: peer.get_id(),
                txid: tx1.transaction().get_id(),
            },
        ]))
        .await;

        peer.send_transaction_sync_message(TransactionSyncMessage::TransactionRequest(
            tx1.transaction().get_id(),
        ))
        .await;

        let (adjusted_peer, score) = node.receive_adjust_peer_score_event().await;
        assert_eq!(peer.get_id(), adjusted_peer);
        assert_eq!(
            score,
            P2pError::ProtocolError(ProtocolError::SyncServingRateLimitExceeded(
                tx_response_serving_weight(&tx1)
            ))
            .ban_score()
        );

        node.assert_no_sent_transaction_sync_message().await;

        node.join_subsystem_manager().await;
    })
    .await;
}

// Check that a repeated request for the same, already served transaction accrues ban
// score, while the first request is served and unpunished.
#[tracing::instrument(skip(seed))]
#[rstest::rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplicate_tx_request_punished(#[case] seed: Seed) {
    for_each_protocol_version(|protocol_version| async move {
        let mut rng = make_seedable_rng(seed);

        let chain_config = Arc::new(create_unit_test_config());
        let (tf, tx1, _tx2) = setup_with_funding_block(&mut rng, &chain_config);

        let p2p_config = Arc::new(test_p2p_config_with_protocol_config(
            ProtocolConfig::default(),
        ));
        let mut node = TestNode::builder(protocol_version)
            .with_chain_config(chain_config)
            .with_p2p_config(Arc::clone(&p2p_config))
            .with_mempool_config(MempoolConfig {
                min_tx_relay_fee_rate: FeeRate::from_amount_per_kb(Amount::ZERO).into(),
                ..Default::default()
            })
            .with_chainstate(tf.into_chainstate())
            .build()
            .await;

        let peer = node.connect_peer(PeerId::new(), protocol_version).await;
        relay_tx_to_node(&mut node, &peer, tx1.clone()).await;

        let tx_id = tx1.transaction().get_id();

        // The first request is served and must not accrue any ban score.
        peer.send_transaction_sync_message(TransactionSyncMessage::TransactionRequest(tx_id))
            .await;

        let (sent_to, message) = node.get_sent_transaction_sync_message().await;
        assert_eq!(peer.get_id(), sent_to);
        assert_eq!(
            message,
            TransactionSyncMessage::TransactionResponse(TransactionResponse::Found(tx1.clone()))
        );
        node.assert_no_peer_manager_event().await;

        // The repeated request for the already served transaction is refused with a ban
        // score instead of being served again.
        peer.send_transaction_sync_message(TransactionSyncMessage::TransactionRequest(tx_id))
            .await;

        let (adjusted_peer, score) = node.receive_adjust_peer_score_event().await;
        assert_eq!(peer.get_id(), adjusted_peer);
        assert_eq!(
            score,
            P2pError::ProtocolError(ProtocolError::DuplicatedTransactionRequest(tx_id)).ban_score()
        );

        node.assert_no_sent_transaction_sync_message().await;

        node.join_subsystem_manager().await;
    })
    .await;
}

// Check that a request for a transaction id that was never announced to this peer is
// refused with a ban score instead of being answered, so that the mempool cannot be
// probed by requesting arbitrary tx ids.
#[tracing::instrument(skip(seed))]
#[rstest::rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_tx_request_punished(#[case] seed: Seed) {
    for_each_protocol_version(|protocol_version| async move {
        let mut rng = make_seedable_rng(seed);

        let chain_config = Arc::new(create_unit_test_config());
        let mut tf = TestFramework::builder(&mut rng)
            .with_chain_config(chain_config.as_ref().clone())
            .build();
        // Process a block to finish the initial block download.
        tf.make_block_builder().build_and_process(&mut rng).unwrap().unwrap();

        let p2p_config = Arc::new(test_p2p_config_with_protocol_config(
            ProtocolConfig::default(),
        ));
        let mut node = TestNode::builder(protocol_version)
            .with_chain_config(chain_config)
            .with_p2p_config(Arc::clone(&p2p_config))
            .with_chainstate(tf.into_chainstate())
            .build()
            .await;

        let peer = node.connect_peer(PeerId::new(), protocol_version).await;

        // An id of a transaction this node has never announced to the peer (and the peer
        // has never announced or sent to the node).
        let mut unknown_id_bytes = [0u8; 32];
        unknown_id_bytes[0] = 0xAB;
        let unknown_id: Id<Transaction> = H256(unknown_id_bytes).into();

        peer.send_transaction_sync_message(TransactionSyncMessage::TransactionRequest(unknown_id))
            .await;

        let (adjusted_peer, score) = node.receive_adjust_peer_score_event().await;
        assert_eq!(peer.get_id(), adjusted_peer);
        assert_eq!(
            score,
            P2pError::ProtocolError(ProtocolError::UnknownTransactionRequested(unknown_id))
                .ban_score()
        );

        node.assert_no_sent_transaction_sync_message().await;

        node.join_subsystem_manager().await;
    })
    .await;
}
