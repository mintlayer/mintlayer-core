// Copyright (c) 2022 RBB S.r.l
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

use std::{iter, sync::Arc};

use chainstate::{BlockSource, ban_score::BanScore};
use chainstate_test_framework::TestFramework;
use common::{
    chain::{Block, config::create_unit_test_config},
    primitives::{H256, Id, Idable},
};
use logging::log;
use p2p_test_utils::create_n_blocks;
use randomness::{Rng as _, RngExt};
use test_utils::{BasicTestTimeGetter, random::Seed};

use crate::{
    P2pError,
    error::ProtocolError,
    message::{BlockListRequest, BlockResponse, BlockSyncMessage},
    protocol::{
        ProtocolConfig, RequestedBlocksLimit, SyncServingBlockCost, SyncServingBucketSize,
        SyncServingRefillRate,
    },
    sync::tests::helpers::{TestNode, make_new_blocks},
    test_helpers::{
        for_each_protocol_version, test_p2p_config, test_p2p_config_with_protocol_config,
    },
    types::peer_id::PeerId,
};

#[tracing::instrument(skip(seed))]
#[rstest::rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_block_count_in_request_exceeded(#[case] seed: Seed) {
    for_each_protocol_version(|protocol_version| async move {
        let mut rng = test_utils::random::make_seedable_rng(seed);

        let chain_config = Arc::new(create_unit_test_config());
        let mut tf = TestFramework::builder(&mut rng)
            .with_chain_config(chain_config.as_ref().clone())
            .build();
        // Process a block to finish the initial block download.
        let block = tf.make_block_builder().build(&mut rng);
        tf.process_block(block.clone(), BlockSource::Local).unwrap().unwrap();

        let p2p_config = Arc::new(test_p2p_config());
        let mut node = TestNode::builder(protocol_version)
            .with_chain_config(chain_config)
            .with_p2p_config(Arc::clone(&p2p_config))
            .with_chainstate(tf.into_chainstate())
            .build()
            .await;

        let peer = node.connect_peer(PeerId::new(), protocol_version).await;

        let blocks = iter::repeat_n(
            block.get_id(),
            *p2p_config.protocol_config.max_request_blocks_count + 1,
        )
        .collect();
        peer.send_block_sync_message(BlockSyncMessage::BlockListRequest(BlockListRequest::new(
            blocks,
        )))
        .await;

        let (adjusted_peer, score) = node.receive_adjust_peer_score_event().await;
        assert_eq!(peer.get_id(), adjusted_peer);
        assert_eq!(
            score,
            P2pError::ProtocolError(ProtocolError::BlocksRequestLimitExceeded(0, 0)).ban_score()
        );
        node.assert_no_sync_message().await;

        node.join_subsystem_manager().await;
    })
    .await;
}

#[tracing::instrument(skip(seed))]
#[rstest::rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_blocks(#[case] seed: Seed) {
    for_each_protocol_version(|protocol_version| async move {
        let mut rng = test_utils::random::make_seedable_rng(seed);

        let chain_config = Arc::new(create_unit_test_config());
        let mut tf = TestFramework::builder(&mut rng)
            .with_chain_config(chain_config.as_ref().clone())
            .build();
        // Process a block to finish the initial block download.
        tf.make_block_builder().build_and_process(&mut rng).unwrap().unwrap();
        let unknown_blocks: Vec<Id<Block>> =
            create_n_blocks(&mut rng, &mut tf, 2).into_iter().map(|b| b.get_id()).collect();

        let mut node = TestNode::builder(protocol_version)
            .with_chain_config(chain_config)
            .with_chainstate(tf.into_chainstate())
            .build()
            .await;

        let peer = node.connect_peer(PeerId::new(), protocol_version).await;

        let expected_score =
            P2pError::ProtocolError(ProtocolError::UnknownBlockRequested(unknown_blocks[0]))
                .ban_score();
        peer.send_block_sync_message(BlockSyncMessage::BlockListRequest(BlockListRequest::new(
            unknown_blocks,
        )))
        .await;

        let (adjusted_peer, score) = node.receive_adjust_peer_score_event().await;
        assert_eq!(peer.get_id(), adjusted_peer);
        assert_eq!(score, expected_score);
        node.assert_no_sync_message().await;

        node.join_subsystem_manager().await;
    })
    .await;
}

#[tracing::instrument(skip(seed))]
#[rstest::rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn valid_request(#[case] seed: Seed) {
    for_each_protocol_version(|protocol_version| async move {
        let mut rng = test_utils::random::make_seedable_rng(seed);

        let chain_config = Arc::new(create_unit_test_config());
        let mut tf = TestFramework::builder(&mut rng)
            .with_chain_config(chain_config.as_ref().clone())
            .build();
        // Import several blocks.
        let num_blocks = rng.random_range(2..10);
        let blocks = create_n_blocks(&mut rng, &mut tf, num_blocks);
        for block in blocks.clone() {
            tf.process_block(block, BlockSource::Local).unwrap().unwrap();
        }

        let mut node = TestNode::builder(protocol_version)
            .with_chain_config(chain_config)
            .with_chainstate(tf.into_chainstate())
            .build()
            .await;

        let peer = node.connect_peer(PeerId::new(), protocol_version).await;

        let ids = blocks.iter().map(|b| b.get_id()).collect();
        peer.send_block_sync_message(BlockSyncMessage::BlockListRequest(BlockListRequest::new(
            ids,
        )))
        .await;

        for block in blocks {
            let (sent_to, message) = node.get_sent_block_sync_message().await;
            assert_eq!(peer.get_id(), sent_to);
            assert_eq!(
                message,
                BlockSyncMessage::BlockResponse(BlockResponse::new(block))
            );
        }

        node.assert_no_error().await;
        node.assert_no_peer_manager_event().await;

        node.join_subsystem_manager().await;
    })
    .await;
}

// 1) The peer requests a block.
// 2) The node sends the block.
// 3) The peer requests the same block again.
#[tracing::instrument(skip(seed))]
#[rstest::rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_same_block_after_downloading(#[case] seed: Seed) {
    for_each_protocol_version(|protocol_version| async move {
        let mut rng = test_utils::random::make_seedable_rng(seed);

        let chain_config = Arc::new(create_unit_test_config());
        let mut tf = TestFramework::builder(&mut rng)
            .with_chain_config(chain_config.as_ref().clone())
            .build();
        // Process a block to finish the initial block download.
        let block = tf.make_block_builder().build(&mut rng);
        tf.process_block(block.clone(), BlockSource::Local).unwrap().unwrap();

        let p2p_config = Arc::new(test_p2p_config());
        let mut node = TestNode::builder(protocol_version)
            .with_chain_config(chain_config)
            .with_p2p_config(Arc::clone(&p2p_config))
            .with_chainstate(tf.into_chainstate())
            .build()
            .await;

        let peer = node.connect_peer(PeerId::new(), protocol_version).await;

        peer.send_block_sync_message(BlockSyncMessage::BlockListRequest(BlockListRequest::new(
            vec![block.get_id()],
        )))
        .await;

        let (sent_to, message) = node.get_sent_block_sync_message().await;
        assert_eq!(peer.get_id(), sent_to);
        assert_eq!(
            message,
            BlockSyncMessage::BlockResponse(BlockResponse::new(block.clone()))
        );

        node.assert_no_error().await;
        node.assert_no_peer_manager_event().await;

        // Request the same block twice.
        peer.send_block_sync_message(BlockSyncMessage::BlockListRequest(BlockListRequest::new(
            vec![block.get_id()],
        )))
        .await;

        node.assert_peer_score_adjustment(
            peer.get_id(),
            P2pError::ProtocolError(ProtocolError::DuplicatedBlockRequest(block.get_id()))
                .ban_score(),
        )
        .await;

        node.join_subsystem_manager().await;
    })
    .await;
}

// 1) The peer requests a bunch of blocks.
// 2) The node starts sending the blocks.
// 3) The peer requests the last requested block again, while earlier blocks are still being sent.
#[tracing::instrument(skip(seed))]
#[rstest::rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_same_block_while_downloading(#[case] seed: Seed) {
    for_each_protocol_version(|protocol_version| async move {
        let mut rng = test_utils::random::make_seedable_rng(seed);

        let chain_config = Arc::new(create_unit_test_config());
        let time_getter = BasicTestTimeGetter::new();

        let initial_blocks = make_new_blocks(
            &chain_config,
            None,
            &time_getter.get_time_getter(),
            10,
            &mut rng,
        );
        let initial_block_headers: Vec<_> =
            initial_blocks.iter().map(|blk| blk.header().clone()).collect();

        let mut node = TestNode::builder(protocol_version)
            .with_chain_config(Arc::clone(&chain_config))
            .with_blocks(initial_blocks.clone())
            .build()
            .await;

        let peer = node.connect_peer(PeerId::new(), protocol_version).await;

        log::debug!("Sending block list request to the node");
        peer.send_block_sync_message(BlockSyncMessage::BlockListRequest(BlockListRequest::new(
            initial_block_headers.iter().map(|hdr| hdr.block_id()).collect(),
        )))
        .await;

        log::debug!("Expecting block response #0");
        let (sent_to, message) = node.get_sent_block_sync_message().await;
        assert_eq!(sent_to, peer.get_id());
        assert_eq!(
            message,
            BlockSyncMessage::BlockResponse(BlockResponse::new(initial_blocks[0].clone()))
        );

        let duplicate_block_id = initial_blocks.last().unwrap().get_id();

        log::debug!("Sending duplicate block request");
        peer.send_block_sync_message(BlockSyncMessage::BlockListRequest(BlockListRequest::new(
            vec![duplicate_block_id],
        )))
        .await;

        node.assert_peer_score_adjustment(
            peer.get_id(),
            P2pError::ProtocolError(ProtocolError::DuplicatedBlockRequest(duplicate_block_id))
                .ban_score(),
        )
        .await;

        node.join_subsystem_manager().await;
    })
    .await;
}

// Check that the peer's requests for blocks are metered: once the peer exhausts its
// serving budget, further requests are paced until the budget refills, instead of being
// refused with a ban score. See the `SyncServing*` protocol config values.
#[tracing::instrument(skip(seed))]
#[rstest::rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_request_serving_rate_limit_paces_requests(#[case] seed: Seed) {
    for_each_protocol_version(|protocol_version| async move {
        let mut rng = test_utils::random::make_seedable_rng(seed);

        let chain_config = Arc::new(create_unit_test_config());
        let mut tf = TestFramework::builder(&mut rng)
            .with_chain_config(chain_config.as_ref().clone())
            .build();
        // Process two blocks to finish the initial block download.
        let block1_index = tf.make_block_builder().build_and_process(&mut rng).unwrap().unwrap();
        let block2_index = tf.make_block_builder().build_and_process(&mut rng).unwrap().unwrap();
        let block1 = tf.block(*block1_index.block_id());
        let block2 = tf.block(*block2_index.block_id());

        // A budget that a single requested block exhausts entirely; refilling it takes
        // a second of (mocked) time, which is what paces the second request.
        let p2p_config = Arc::new(test_p2p_config_with_protocol_config(ProtocolConfig {
            sync_serving_bucket_size: SyncServingBucketSize::new(100),
            sync_serving_refill_rate: SyncServingRefillRate::new(100),
            sync_serving_block_cost: SyncServingBlockCost::new(100),
            ..Default::default()
        }));

        // The node's block manager reads the (mocked) clock, so the test can advance it
        // to make the serving budget refill.
        let time_getter = BasicTestTimeGetter::new();

        let mut node = TestNode::builder(protocol_version)
            .with_chain_config(chain_config)
            .with_p2p_config(Arc::clone(&p2p_config))
            .with_chainstate(tf.into_chainstate())
            .with_common_time_getter(&time_getter)
            .build()
            .await;

        let peer = node.connect_peer(PeerId::new(), protocol_version).await;

        // The first request fits the budget, so the block is served.
        peer.send_block_sync_message(BlockSyncMessage::BlockListRequest(BlockListRequest::new(
            vec![block1.get_id()],
        )))
        .await;

        let (sent_to, message) = node.get_sent_block_sync_message().await;
        assert_eq!(peer.get_id(), sent_to);
        assert_eq!(
            message,
            BlockSyncMessage::BlockResponse(BlockResponse::new(block1.clone()))
        );

        // The second request exceeds the remaining budget, so the node waits for the
        // budget to refill instead of refusing the request.
        peer.send_block_sync_message(BlockSyncMessage::BlockListRequest(BlockListRequest::new(
            vec![block2.get_id()],
        )))
        .await;

        // Give the budget enough time to refill and check that the block is served.
        time_getter.advance_time(std::time::Duration::from_secs(1));
        let (sent_to, message) = node.get_sent_block_sync_message().await;
        assert_eq!(peer.get_id(), sent_to);
        assert_eq!(
            message,
            BlockSyncMessage::BlockResponse(BlockResponse::new(block2.clone()))
        );

        // Pacing must not accrue any ban score.
        node.assert_no_peer_manager_event().await;
        node.assert_no_sync_message().await;

        node.join_subsystem_manager().await;
    })
    .await;
}

// Check that the serving budget bucket of a fresh peer starts partially filled: with one
// full request's worth of data at most, so that a freshly connected peer cannot draw the
// whole bucket of blocks into its egress queues instantly. See the `SyncServing*`
// protocol config values.
#[tracing::instrument(skip(seed))]
#[rstest::rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_request_serving_budget_starts_partially_filled(#[case] seed: Seed) {
    for_each_protocol_version(|protocol_version| async move {
        let mut rng = test_utils::random::make_seedable_rng(seed);

        let chain_config = Arc::new(create_unit_test_config());
        let mut tf = TestFramework::builder(&mut rng)
            .with_chain_config(chain_config.as_ref().clone())
            .build();
        // Process two blocks to finish the initial block download.
        let block1_index = tf.make_block_builder().build_and_process(&mut rng).unwrap().unwrap();
        let block2_index = tf.make_block_builder().build_and_process(&mut rng).unwrap().unwrap();
        let block1 = tf.block(*block1_index.block_id());
        let block2 = tf.block(*block2_index.block_id());

        // A bucket of three blocks' worth of data, but a starting budget of only one
        // request's worth, where a request is a single block. If the bucket started full,
        // the second single-block request below would be served immediately; with the
        // partial start it has to wait for the budget to refill.
        let p2p_config = Arc::new(test_p2p_config_with_protocol_config(ProtocolConfig {
            max_request_blocks_count: RequestedBlocksLimit::new(1),
            sync_serving_bucket_size: SyncServingBucketSize::new(300),
            sync_serving_refill_rate: SyncServingRefillRate::new(100),
            sync_serving_block_cost: SyncServingBlockCost::new(100),
            ..Default::default()
        }));

        // The node's block manager reads the (mocked) clock, so the test can advance it
        // to make the serving budget refill.
        let time_getter = BasicTestTimeGetter::new();

        let mut node = TestNode::builder(protocol_version)
            .with_chain_config(chain_config)
            .with_p2p_config(Arc::clone(&p2p_config))
            .with_chainstate(tf.into_chainstate())
            .with_common_time_getter(&time_getter)
            .build()
            .await;

        let peer = node.connect_peer(PeerId::new(), protocol_version).await;

        // The first request fits the starting budget, so the block is served.
        peer.send_block_sync_message(BlockSyncMessage::BlockListRequest(BlockListRequest::new(
            vec![block1.get_id()],
        )))
        .await;

        let (sent_to, message) = node.get_sent_block_sync_message().await;
        assert_eq!(peer.get_id(), sent_to);
        assert_eq!(
            message,
            BlockSyncMessage::BlockResponse(BlockResponse::new(block1.clone()))
        );

        // The second request exceeds the remaining budget, so the node waits for the
        // budget to refill instead of serving the block out of the (already exhausted)
        // starting budget or refusing the request.
        peer.send_block_sync_message(BlockSyncMessage::BlockListRequest(BlockListRequest::new(
            vec![block2.get_id()],
        )))
        .await;

        // The block is not served until the budget refills.
        node.assert_no_sync_message().await;

        // Give the budget enough time to refill and check that the block is served.
        time_getter.advance_time(std::time::Duration::from_secs(1));
        let (sent_to, message) = node.get_sent_block_sync_message().await;
        assert_eq!(peer.get_id(), sent_to);
        assert_eq!(
            message,
            BlockSyncMessage::BlockResponse(BlockResponse::new(block2.clone()))
        );

        // Pacing must not accrue any ban score.
        node.assert_no_peer_manager_event().await;

        node.join_subsystem_manager().await;
    })
    .await;
}

// Check that a block request whose serving weight exceeds the whole serving budget
// bucket can never be served; such a request is refused with a ban score. See the
// `SyncServing*` protocol config values.
#[tracing::instrument(skip(seed))]
#[rstest::rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_request_exceeding_serving_bucket_is_refused(#[case] seed: Seed) {
    for_each_protocol_version(|protocol_version| async move {
        let mut rng = test_utils::random::make_seedable_rng(seed);

        let chain_config = Arc::new(create_unit_test_config());
        let mut tf = TestFramework::builder(&mut rng)
            .with_chain_config(chain_config.as_ref().clone())
            .build();
        // Process a block to finish the initial block download.
        let block = tf.make_block_builder().build(&mut rng);
        tf.process_block(block.clone(), BlockSource::Local).unwrap().unwrap();

        // A budget that a single requested block exceeds entirely.
        let p2p_config = Arc::new(test_p2p_config_with_protocol_config(ProtocolConfig {
            sync_serving_bucket_size: SyncServingBucketSize::new(99),
            sync_serving_refill_rate: SyncServingRefillRate::new(100),
            sync_serving_block_cost: SyncServingBlockCost::new(100),
            ..Default::default()
        }));

        let mut node = TestNode::builder(protocol_version)
            .with_chain_config(chain_config)
            .with_p2p_config(Arc::clone(&p2p_config))
            .with_chainstate(tf.into_chainstate())
            .build()
            .await;

        let peer = node.connect_peer(PeerId::new(), protocol_version).await;

        peer.send_block_sync_message(BlockSyncMessage::BlockListRequest(BlockListRequest::new(
            vec![block.get_id()],
        )))
        .await;

        let (adjusted_peer, score) = node.receive_adjust_peer_score_event().await;
        assert_eq!(peer.get_id(), adjusted_peer);
        assert_eq!(
            score,
            P2pError::ProtocolError(ProtocolError::SyncServingRateLimitExceeded(100)).ban_score()
        );

        node.assert_no_sync_message().await;

        node.join_subsystem_manager().await;
    })
    .await;
}

// Check that a block request received while this node is in initial block download
// accrues ban score instead of just being ignored, so that a peer that keeps sending
// such requests gets discouraged.
#[tracing::instrument(skip(seed))]
#[rstest::rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_request_during_initial_block_download(#[case] seed: Seed) {
    for_each_protocol_version(|protocol_version| async move {
        let mut rng = test_utils::random::make_seedable_rng(seed);

        let chain_config = Arc::new(create_unit_test_config());
        // No blocks are processed, so the node is in initial block download.
        let mut node = TestNode::builder(protocol_version)
            .with_chain_config(Arc::clone(&chain_config))
            .build()
            .await;

        let peer = node.connect_peer(PeerId::new(), protocol_version).await;

        let mut block_id_bytes = [0u8; 32];
        rng.fill_bytes(&mut block_id_bytes);
        let block_id = Id::new(H256(block_id_bytes));

        peer.send_block_sync_message(BlockSyncMessage::BlockListRequest(BlockListRequest::new(
            vec![block_id],
        )))
        .await;

        let (adjusted_peer, score) = node.receive_adjust_peer_score_event().await;
        assert_eq!(peer.get_id(), adjusted_peer);
        assert_eq!(
            score,
            P2pError::ProtocolError(ProtocolError::BlockRequestDuringInitialBlockDownload)
                .ban_score()
        );

        node.assert_no_sync_message().await;
        node.assert_no_error().await;

        node.join_subsystem_manager().await;
    })
    .await;
}

// Check that pacing a block response behind the serving rate limiter does not stall
// inbound message processing on the same peer task.
#[tracing::instrument(skip(seed))]
#[rstest::rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_serving_pacing_does_not_block_incoming_sync_messages(#[case] seed: Seed) {
    for_each_protocol_version(|protocol_version| async move {
        let mut rng = test_utils::random::make_seedable_rng(seed);

        let chain_config = Arc::new(create_unit_test_config());
        let mut tf = TestFramework::builder(&mut rng)
            .with_chain_config(chain_config.as_ref().clone())
            .build();
        let block1_index = tf.make_block_builder().build_and_process(&mut rng).unwrap().unwrap();
        let block2_index = tf.make_block_builder().build_and_process(&mut rng).unwrap().unwrap();
        let block1 = tf.block(*block1_index.block_id());
        let block2 = tf.block(*block2_index.block_id());

        let p2p_config = Arc::new(test_p2p_config_with_protocol_config(ProtocolConfig {
            sync_serving_bucket_size: SyncServingBucketSize::new(100),
            sync_serving_refill_rate: SyncServingRefillRate::new(100),
            sync_serving_block_cost: SyncServingBlockCost::new(100),
            ..Default::default()
        }));

        let time_getter = BasicTestTimeGetter::new();

        let mut node = TestNode::builder(protocol_version)
            .with_chain_config(chain_config)
            .with_p2p_config(Arc::clone(&p2p_config))
            .with_chainstate(tf.into_chainstate())
            .with_common_time_getter(&time_getter)
            .build()
            .await;

        let peer = node.connect_peer(PeerId::new(), protocol_version).await;

        // First request exhausts the initial serving budget and is sent immediately.
        peer.send_block_sync_message(BlockSyncMessage::BlockListRequest(BlockListRequest::new(
            vec![block1.get_id()],
        )))
        .await;
        let (sent_to, message) = node.get_sent_block_sync_message().await;
        assert_eq!(peer.get_id(), sent_to);
        assert_eq!(
            message,
            BlockSyncMessage::BlockResponse(BlockResponse::new(block1.clone()))
        );

        // Second request is paced waiting for budget refill.
        peer.send_block_sync_message(BlockSyncMessage::BlockListRequest(BlockListRequest::new(
            vec![block2.get_id()],
        )))
        .await;
        node.assert_no_sync_message().await;

        // While block2 is still queued for pacing, another incoming sync message must still
        // be processed immediately instead of deadlocking behind a sleep.
        peer.send_block_sync_message(BlockSyncMessage::BlockListRequest(BlockListRequest::new(
            Vec::new(),
        )))
        .await;
        let (adjusted_peer, score) = node.receive_adjust_peer_score_event().await;
        assert_eq!(peer.get_id(), adjusted_peer);
        assert_eq!(
            score,
            P2pError::ProtocolError(ProtocolError::ZeroBlocksInRequest).ban_score()
        );

        // Advancing time allows the paced block response to be delivered cleanly.
        time_getter.advance_time(std::time::Duration::from_secs(1));
        let (sent_to, message) = node.get_sent_block_sync_message().await;
        assert_eq!(peer.get_id(), sent_to);
        assert_eq!(
            message,
            BlockSyncMessage::BlockResponse(BlockResponse::new(block2))
        );

        node.assert_no_error().await;
        node.join_subsystem_manager().await;
    })
    .await;
}
