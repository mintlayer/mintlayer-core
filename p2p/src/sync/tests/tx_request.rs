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
use utils::exp_rand::EXPONENTIAL_RAND_UPPER_LIMIT;

use crate::{
    P2pError,
    error::ProtocolError,
    message::{TransactionResponse, TransactionSyncMessage},
    protocol::{ProtocolConfig, TxServingBucketSize, TxServingRefillRate},
    sync::{
        peer::transaction_manager::TX_RELAY_DELAY_INTERVAL_OUTBOUND,
        tests::helpers::{PeerManagerEventDesc, TestNode, TestPeer},
    },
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

// Check that a request for a transaction id the node knows of (it was announced by the
// peer) but doesn't have in its mempool is answered with a metered `NotFound` response
// without a ban score, and that such an id isn't tracked as served, so the peer may
// re-request it (e.g. because it lost the transaction) without being punished.
#[tracing::instrument(skip(seed))]
#[rstest::rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn not_found_tx_request_is_answered_without_punishment_or_tracking(#[case] seed: Seed) {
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

        // An id of a transaction the peer announces, but doesn't have (e.g. it was
        // evicted from the peer's mempool between the announcement and our request).
        let mut missing_id_bytes = [0u8; 32];
        missing_id_bytes[0] = 0xCD;
        let missing_tx_id: Id<Transaction> = H256(missing_id_bytes).into();

        peer.send_transaction_sync_message(TransactionSyncMessage::NewTransaction(missing_tx_id))
            .await;

        // The node requests the announced transaction.
        let (sent_to, message) = node.get_sent_transaction_sync_message().await;
        assert_eq!(peer.get_id(), sent_to);
        assert_eq!(
            message,
            TransactionSyncMessage::TransactionRequest(missing_tx_id)
        );

        // The peer doesn't have the transaction either, so it answers `NotFound` (a
        // solicited response, since the id was requested).
        peer.send_transaction_sync_message(TransactionSyncMessage::TransactionResponse(
            TransactionResponse::NotFound(missing_tx_id),
        ))
        .await;

        // The peer requests the transaction back: the id is known to the node (the peer
        // announced it), but the transaction is not in the node's mempool, so the node
        // answers `NotFound` without punishing the peer.
        peer.send_transaction_sync_message(TransactionSyncMessage::TransactionRequest(
            missing_tx_id,
        ))
        .await;

        let (sent_to, message) = node.get_sent_transaction_sync_message().await;
        assert_eq!(peer.get_id(), sent_to);
        assert_eq!(
            message,
            TransactionSyncMessage::TransactionResponse(TransactionResponse::NotFound(
                missing_tx_id
            ))
        );
        node.assert_no_peer_manager_event().await;

        // A `NotFound` response is not tracked as served (it doesn't amplify), so the
        // repeated request is answered again instead of being refused with a ban score.
        peer.send_transaction_sync_message(TransactionSyncMessage::TransactionRequest(
            missing_tx_id,
        ))
        .await;

        let (sent_to, message) = node.get_sent_transaction_sync_message().await;
        assert_eq!(peer.get_id(), sent_to);
        assert_eq!(
            message,
            TransactionSyncMessage::TransactionResponse(TransactionResponse::NotFound(
                missing_tx_id
            ))
        );
        node.assert_no_peer_manager_event().await;

        node.assert_no_sync_message().await;

        node.join_subsystem_manager().await;
    })
    .await;
}

// Check that the duplicate-request punishment is lifted once the transaction is
// re-announced to the peer: an announcement re-invites the peer to request the
// transaction, so a peer that lost the transaction (e.g. its mempool evicted it) must
// be able to request it again after a re-announcement without accruing ban score. The
// repeated serving is still metered by the tx serving budget.
//
// The tx-to-peer assignment below mirrors the scenario the punishment has to tolerate:
// the node announces a transaction to a peer that already received it before and, in
// the meantime, lost it (the announcement is only made if the node's per-peer
// `known_transactions` filter forgot the id, which is what re-announcements are for).
#[tracing::instrument(skip(seed))]
#[rstest::rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reannounced_tx_can_be_requested_again_without_punishment(#[case] seed: Seed) {
    for_each_protocol_version(|protocol_version| async move {
        let mut rng = make_seedable_rng(seed);

        let chain_config = Arc::new(create_unit_test_config());
        let (tf, tx1, _tx2) = setup_with_funding_block(&mut rng, &chain_config);

        let p2p_config = Arc::new(test_p2p_config_with_protocol_config(
            ProtocolConfig::default(),
        ));

        // The node's tx manager reads the (mocked) clock, so the test can advance it to
        // make the re-announcement happen.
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

        // The transaction is relayed to the node via the first peer, so that the node
        // has it in its mempool.
        let peer1 = node.connect_peer(PeerId::new(), protocol_version).await;
        // The (mocked) time is advanced below by more than the sync stalling timeout, so
        // the peers answer the node's header requests to not be disconnected for
        // ignoring them.
        peer1.send_headers(Vec::new()).await;
        relay_tx_to_node(&mut node, &peer1, tx1.clone()).await;
        let tx_id = tx1.transaction().get_id();

        // Drain the peer manager event about the processed transaction, so that the
        // score adjustments expected below can be received.
        node.receive_peer_manager_events(BTreeSet::from([
            PeerManagerEventDesc::NewValidTransactionReceived {
                peer_id: peer1.get_id(),
                txid: tx_id,
            },
        ]))
        .await;

        let peer2 = node.connect_peer(PeerId::new(), protocol_version).await;
        peer2.send_headers(Vec::new()).await;

        // A local duplicate add makes the sync manager relay the transaction again. The
        // second peer's `known_transactions` filter doesn't know the id yet (nothing has
        // been announced to it), so the tx sync manager queues the id for announcement.
        let duplicate_status = node.add_local_tx_to_mempool(tx1.clone()).await;
        assert_eq!(
            duplicate_status,
            mempool::TransactionDuplicateStatus::Duplicate
        );

        // The queued announcement is only sent when the (mocked) announcement delay
        // passes, so nothing is announced yet (this also gives the peer tasks time to
        // process the relay event above).
        node.assert_no_sent_transaction_sync_message().await;

        // The second peer announces the transaction, so that the node learns of it and
        // can serve it back on request. An announcement of a junk transaction first acts
        // as a barrier: the request it triggers proves that everything sent to the node
        // before it has been processed (messages are handled in order).
        let junk_announcement = |byte: u8| {
            let mut id_bytes = [0u8; 32];
            id_bytes[0] = byte;
            let junk_id: Id<Transaction> = H256(id_bytes).into();
            (junk_id, TransactionSyncMessage::NewTransaction(junk_id))
        };

        let (junk_id1, junk_message1) = junk_announcement(0xB0);
        peer2.send_transaction_sync_message(junk_message1).await;

        let (junk_id2, junk_message2) = junk_announcement(0xB1);
        peer2.send_transaction_sync_message(junk_message2).await;

        peer2
            .send_transaction_sync_message(TransactionSyncMessage::NewTransaction(tx_id))
            .await;

        let (junk_id3, junk_message3) = junk_announcement(0xB2);
        peer2.send_transaction_sync_message(junk_message3).await;

        // The junk transactions are not in the mempool, so the node requests each of
        // them; the requests also prove that the announcement of `tx_id` (sent between
        // the announcements of the junk transactions) has been processed.
        for junk_id in [junk_id1, junk_id2, junk_id3] {
            let (sent_to, message) = node.get_sent_transaction_sync_message().await;
            assert_eq!(peer2.get_id(), sent_to);
            assert_eq!(message, TransactionSyncMessage::TransactionRequest(junk_id));
        }

        // The first request is served and tracked as served.
        peer2
            .send_transaction_sync_message(TransactionSyncMessage::TransactionRequest(tx_id))
            .await;

        let (sent_to, message) = node.get_sent_transaction_sync_message().await;
        assert_eq!(peer2.get_id(), sent_to);
        assert_eq!(
            message,
            TransactionSyncMessage::TransactionResponse(TransactionResponse::Found(tx1.clone()))
        );
        node.assert_no_peer_manager_event().await;

        // The repeated request is punished, proving that the id is tracked.
        peer2
            .send_transaction_sync_message(TransactionSyncMessage::TransactionRequest(tx_id))
            .await;

        let (adjusted_peer, score) = node.receive_adjust_peer_score_event().await;
        assert_eq!(peer2.get_id(), adjusted_peer);
        assert_eq!(
            score,
            P2pError::ProtocolError(ProtocolError::DuplicatedTransactionRequest(tx_id)).ban_score()
        );

        node.assert_no_sent_transaction_sync_message().await;

        // Advance the time sufficiently, so that the queued announcement of `tx_id` is
        // made to the second peer (the announcement is re-inviting the peer to request
        // the transaction).
        time_getter.advance_time(TX_RELAY_DELAY_INTERVAL_OUTBOUND * EXPONENTIAL_RAND_UPPER_LIMIT);

        let (sent_to, message) = node.get_sent_transaction_sync_message().await;
        assert_eq!(peer2.get_id(), sent_to);
        assert_eq!(message, TransactionSyncMessage::NewTransaction(tx_id));

        // The re-announcement lifted the duplicate-request punishment: the repeated
        // request is served again without accruing any ban score.
        peer2
            .send_transaction_sync_message(TransactionSyncMessage::TransactionRequest(tx_id))
            .await;

        let (sent_to, message) = node.get_sent_transaction_sync_message().await;
        assert_eq!(peer2.get_id(), sent_to);
        assert_eq!(
            message,
            TransactionSyncMessage::TransactionResponse(TransactionResponse::Found(tx1.clone()))
        );
        node.assert_no_peer_manager_event().await;

        node.join_subsystem_manager().await;
    })
    .await;
}

// Check that pacing a transaction response behind the tx serving rate limiter does not
// stall inbound transaction sync message processing on the same peer task.
#[tracing::instrument(skip(seed))]
#[rstest::rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tx_serving_pacing_does_not_block_incoming_sync_messages(#[case] seed: Seed) {
    for_each_protocol_version(|protocol_version| async move {
        let mut rng = test_utils::random::make_seedable_rng(seed);

        let chain_config = Arc::new(create_unit_test_config());
        let (tf, tx1, tx2) = setup_with_funding_block(&mut rng, &chain_config);

        let budget = tx_response_serving_weight(&tx1).max(tx_response_serving_weight(&tx2));
        let p2p_config = Arc::new(test_p2p_config_with_protocol_config(ProtocolConfig {
            tx_serving_bucket_size: TxServingBucketSize::new(budget),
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
        node.receive_peer_manager_events(BTreeSet::from([
            PeerManagerEventDesc::NewValidTransactionReceived {
                peer_id: peer.get_id(),
                txid: tx1.transaction().get_id(),
            },
            PeerManagerEventDesc::NewValidTransactionReceived {
                peer_id: peer.get_id(),
                txid: tx2.transaction().get_id(),
            },
        ]))
        .await;

        // First request exhausts the initial serving budget and is sent immediately.
        peer.send_transaction_sync_message(TransactionSyncMessage::TransactionRequest(
            tx1.transaction().get_id(),
        ))
        .await;
        let (sent_to, message) = node.get_sent_transaction_sync_message().await;
        assert_eq!(peer.get_id(), sent_to);
        assert_eq!(
            message,
            TransactionSyncMessage::TransactionResponse(TransactionResponse::Found(tx1))
        );

        // Second request waits for budget refill.
        peer.send_transaction_sync_message(TransactionSyncMessage::TransactionRequest(
            tx2.transaction().get_id(),
        ))
        .await;
        node.assert_no_sent_transaction_sync_message().await;

        // While tx2 is paced waiting on the rate limiter, follow-up incoming sync messages
        // must still be processed immediately without blocking.
        let unknown_tx = Id::new(H256::random_using(&mut rng));
        peer.send_transaction_sync_message(TransactionSyncMessage::TransactionRequest(unknown_tx))
            .await;
        let (adjusted_peer, score) = node.receive_adjust_peer_score_event().await;
        assert_eq!(peer.get_id(), adjusted_peer);
        assert_eq!(
            score,
            P2pError::ProtocolError(ProtocolError::UnknownTransactionRequested(unknown_tx))
                .ban_score()
        );

        // Advancing time delivers the paced response cleanly.
        time_getter.advance_time(Duration::from_secs(1));
        let (sent_to, message) = node.get_sent_transaction_sync_message().await;
        assert_eq!(peer.get_id(), sent_to);
        assert_eq!(
            message,
            TransactionSyncMessage::TransactionResponse(TransactionResponse::Found(tx2))
        );

        node.assert_no_error().await;
        node.join_subsystem_manager().await;
    })
    .await;
}
