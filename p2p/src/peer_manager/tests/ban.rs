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

use std::{sync::Arc, time::Duration};

use rstest::rstest;
use tokio::sync::mpsc::UnboundedSender;

use common::{chain::config, primitives::user_agent::mintlayer_core_user_agent};
use networking::test_helpers::{TestAddressMaker, TestTransportMaker, TestTransportTcp};
use p2p_test_utils::{expect_no_recv, expect_recv, wait_for_no_recv};
use p2p_types::PeerId;
use randomness::RngExt as _;
use test_utils::{
    BasicTestTimeGetter,
    random::{Seed, make_seedable_rng},
};
use utils::tokio_spawn_in_current_tracing_span;

use crate::{
    ban_config::BanConfig,
    config::P2pConfig,
    disconnection_reason::DisconnectionReason,
    message::{
        AddrListRequest, AddrListResponse, AnnounceAddrRequest, PeerManagerMessage,
        WillDisconnectMessage,
    },
    net::{
        default_backend::types::{Command, Message},
        types::ConnectivityEvent,
    },
    peer_manager::{
        MAX_ADDR_RATE_PER_SECOND, WILL_DISCONNECT_OVERSIZED_REASON_BAN_SCORE,
        config::PeerManagerConfig,
        peerdb::test_utils::make_non_colliding_addresses_for_peer_db_in_distinct_addr_groups,
        tests::{
            make_standalone_peer_manager,
            utils::{
                adjust_peer_score, ban_peer_manually, connection_closed, expect_cmd_connect_to,
                inbound_block_relay_peer_accepted_by_backend,
                inbound_full_relay_peer_accepted_by_backend,
                outbound_block_relay_peer_accepted_by_backend, query_peer_manager,
                wait_for_heartbeat,
            },
        },
    },
    test_helpers::{
        test_p2p_config, test_p2p_config_with_ban_config, test_p2p_config_with_peer_mgr_config,
        test_peer_mgr_config_with_no_auto_outbound_connections,
    },
};

// Check that a peer is not banned automatically.
#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test]
async fn dont_auto_ban_connected_peer(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let chain_config = Arc::new(config::create_unit_test_config());
    let test_score = 1000;
    let ban_config = BanConfig {
        // Make sure that discouragement mechanics doesn't kick in.
        discouragement_threshold: (test_score + 1).into(),

        discouragement_duration: Default::default(),
    };
    let p2p_config = Arc::new(test_p2p_config_with_ban_config(ban_config.clone()));

    let time_getter = BasicTestTimeGetter::new();
    let bind_addr = TestTransportTcp::make_address().into();

    let (
        peer_mgr,
        conn_event_sender,
        peer_mgr_event_sender,
        mut cmd_receiver,
        _peer_mgr_notification_receiver,
    ) = make_standalone_peer_manager(
        Arc::clone(&chain_config),
        Arc::clone(&p2p_config),
        vec![bind_addr],
        time_getter.get_time_getter(),
        make_seedable_rng(rng.random()),
    );

    let peer_mgr_join_handle = tokio_spawn_in_current_tracing_span(
        async move {
            let mut peer_mgr = peer_mgr;
            let _ = peer_mgr.run_internal(None).await;
            peer_mgr
        },
        "",
    );

    let peer_addr = TestAddressMaker::new_random_address(&mut rng).into();
    let peer_id = inbound_block_relay_peer_accepted_by_backend(
        &conn_event_sender,
        peer_addr,
        bind_addr,
        &chain_config,
    );

    let cmd = expect_recv!(cmd_receiver);
    assert_eq!(cmd, Command::Accept { peer_id });

    // Increase the score by a large amount, check that the peer is not banned.
    adjust_peer_score(&peer_mgr_event_sender, peer_id, test_score).await;

    let is_banned = query_peer_manager(&peer_mgr_event_sender, move |peer_mgr| {
        peer_mgr.peer_db().is_address_banned(&peer_addr.as_bannable())
    })
    .await;
    assert!(!is_banned);

    // No disconnection happens
    expect_no_recv!(cmd_receiver);

    drop(conn_event_sender);
    drop(peer_mgr_event_sender);

    let _peer_mgr = peer_mgr_join_handle.await.unwrap();
}

// Check that a peer is disconnected when it's banned manually.
// Also check that it's unbanned once the ban duration expires.
#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test]
async fn disconnect_manually_banned_peer(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let chain_config = Arc::new(config::create_unit_test_config());
    let p2p_config = Arc::new(test_p2p_config());

    let time_getter = BasicTestTimeGetter::new();
    let bind_addr = TestTransportTcp::make_address().into();
    let ban_duration = Duration::from_secs(60 * 60);

    let (
        peer_mgr,
        conn_event_sender,
        peer_mgr_event_sender,
        mut cmd_receiver,
        mut peer_mgr_notification_receiver,
    ) = make_standalone_peer_manager(
        Arc::clone(&chain_config),
        Arc::clone(&p2p_config),
        vec![bind_addr],
        time_getter.get_time_getter(),
        make_seedable_rng(rng.random()),
    );

    let peer_mgr_join_handle = tokio_spawn_in_current_tracing_span(
        async move {
            let mut peer_mgr = peer_mgr;
            let _ = peer_mgr.run_internal(None).await;
            peer_mgr
        },
        "",
    );

    let peer_addr = TestAddressMaker::new_random_address(&mut rng).into();
    let peer_id = inbound_block_relay_peer_accepted_by_backend(
        &conn_event_sender,
        peer_addr,
        bind_addr,
        &chain_config,
    );

    let cmd = expect_recv!(cmd_receiver);
    assert_eq!(cmd, Command::Accept { peer_id });

    let is_banned = query_peer_manager(&peer_mgr_event_sender, move |peer_mgr| {
        peer_mgr.peer_db().is_address_banned(&peer_addr.as_bannable())
    })
    .await;
    assert!(!is_banned);

    ban_peer_manually(
        &peer_mgr_event_sender,
        peer_addr.as_bannable(),
        ban_duration,
    )
    .await;

    let is_banned = query_peer_manager(&peer_mgr_event_sender, move |peer_mgr| {
        peer_mgr.peer_db().is_address_banned(&peer_addr.as_bannable())
    })
    .await;
    assert!(is_banned);

    let cmd = expect_recv!(cmd_receiver);
    assert_eq!(
        cmd,
        Command::Disconnect {
            peer_id,
            reason: Some(DisconnectionReason::AddressBanned)
        }
    );

    wait_for_no_recv(&mut peer_mgr_notification_receiver).await;

    time_getter.advance_time(ban_duration);

    wait_for_heartbeat(&mut peer_mgr_notification_receiver).await;

    let is_banned = query_peer_manager(&peer_mgr_event_sender, move |peer_mgr| {
        peer_mgr.peer_db().is_address_banned(&peer_addr.as_bannable())
    })
    .await;
    assert!(!is_banned);

    drop(conn_event_sender);
    drop(peer_mgr_event_sender);

    let _peer_mgr = peer_mgr_join_handle.await.unwrap();
}

// Check that an incoming connection from a banned peer is rejected.
#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test]
async fn reject_incoming_connection_from_banned_peer(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let chain_config = Arc::new(config::create_unit_test_config());
    let p2p_config = Arc::new(test_p2p_config());

    let time_getter = BasicTestTimeGetter::new();
    let bind_addr = TestTransportTcp::make_address().into();
    let ban_duration = Duration::from_secs(60 * 60);

    let (mut peer_mgr, conn_event_sender, peer_mgr_event_sender, mut cmd_receiver, _) =
        make_standalone_peer_manager(
            Arc::clone(&chain_config),
            Arc::clone(&p2p_config),
            vec![bind_addr],
            time_getter.get_time_getter(),
            make_seedable_rng(rng.random()),
        );

    let peer_addrs = make_non_colliding_addresses_for_peer_db_in_distinct_addr_groups(
        &peer_mgr.peerdb,
        2,
        &mut rng,
    );
    let [banned_addr, normal_addr]: [_; 2] = peer_addrs.try_into().unwrap();

    peer_mgr.ban(banned_addr.as_bannable(), ban_duration);

    let peer_mgr_join_handle = tokio_spawn_in_current_tracing_span(
        async move {
            let mut peer_mgr = peer_mgr;
            let _ = peer_mgr.run_internal(None).await;
            peer_mgr
        },
        "",
    );

    // Connection from the banned peer is rejected.
    let peer1_id = inbound_block_relay_peer_accepted_by_backend(
        &conn_event_sender,
        banned_addr,
        bind_addr,
        &chain_config,
    );
    let cmd = expect_recv!(cmd_receiver);
    assert_eq!(
        cmd,
        Command::Disconnect {
            peer_id: peer1_id,
            reason: Some(DisconnectionReason::AddressBanned)
        }
    );

    // Connection from the normal peer is accepted.
    let peer2_id = inbound_block_relay_peer_accepted_by_backend(
        &conn_event_sender,
        normal_addr,
        bind_addr,
        &chain_config,
    );
    let cmd = expect_recv!(cmd_receiver);
    assert_eq!(cmd, Command::Accept { peer_id: peer2_id });

    drop(conn_event_sender);
    drop(peer_mgr_event_sender);

    let _peer_mgr = peer_mgr_join_handle.await.unwrap();
}

// Check that outgoing connections to banned peers are not established.
#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test]
async fn no_outgoing_connection_to_banned_peer(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let chain_config = Arc::new(config::create_unit_test_config());
    let p2p_config = Arc::new(test_p2p_config_with_peer_mgr_config(PeerManagerConfig {
        outbound_block_relay_count: 2.into(),
        outbound_block_relay_extra_count: 0.into(),
        outbound_full_relay_count: 0.into(),
        outbound_full_relay_extra_count: 0.into(),

        max_inbound_connections: Default::default(),
        preserved_inbound_count_address_group: Default::default(),
        preserved_inbound_count_ping: Default::default(),
        preserved_inbound_count_new_blocks: Default::default(),
        preserved_inbound_count_new_transactions: Default::default(),
        outbound_block_relay_connection_min_age: Default::default(),
        outbound_full_relay_connection_min_age: Default::default(),
        stale_tip_time_diff: Default::default(),
        main_loop_tick_interval: Default::default(),
        enable_feeler_connections: Default::default(),
        feeler_connections_interval: Default::default(),
        force_dns_query_if_no_global_addresses_known: Default::default(),
        allow_same_ip_connections: Default::default(),
        peerdb_config: Default::default(),
        min_peer_software_version: Default::default(),
    }));

    let time_getter = BasicTestTimeGetter::new();
    let bind_addr = TestTransportTcp::make_address().into();
    let ban_duration = Duration::from_secs(60 * 60);

    let (mut peer_mgr, conn_event_sender, peer_mgr_event_sender, mut cmd_receiver, _) =
        make_standalone_peer_manager(
            Arc::clone(&chain_config),
            Arc::clone(&p2p_config),
            vec![bind_addr],
            time_getter.get_time_getter(),
            make_seedable_rng(rng.random()),
        );

    let peer_addrs = make_non_colliding_addresses_for_peer_db_in_distinct_addr_groups(
        &peer_mgr.peerdb,
        2,
        &mut rng,
    );
    let [banned_addr, normal_addr]: [_; 2] = peer_addrs.try_into().unwrap();

    peer_mgr.peerdb.peer_discovered(banned_addr);
    peer_mgr.peerdb.peer_discovered(normal_addr);

    peer_mgr.ban(banned_addr.as_bannable(), ban_duration);

    let peer_mgr_join_handle = tokio_spawn_in_current_tracing_span(
        async move {
            let mut peer_mgr = peer_mgr;
            let _ = peer_mgr.run_internal(None).await;
            peer_mgr
        },
        "",
    );

    // Connection to the normal peer is established.
    let cmd = expect_recv!(cmd_receiver);
    expect_cmd_connect_to(&cmd, &normal_addr);
    let peer_id = outbound_block_relay_peer_accepted_by_backend(
        &conn_event_sender,
        normal_addr,
        bind_addr,
        &chain_config,
    );
    let cmd = expect_recv!(cmd_receiver);
    assert_eq!(cmd, Command::Accept { peer_id });

    // No other connection attempts are made.
    expect_no_recv!(cmd_receiver);

    drop(conn_event_sender);
    drop(peer_mgr_event_sender);

    let _peer_mgr = peer_mgr_join_handle.await.unwrap();
}

// Check that address announcements don't include banned addresses.
#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test]
async fn banned_address_is_not_announced(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let chain_config = Arc::new(config::create_unit_test_config());
    let p2p_config = Arc::new(P2pConfig {
        allow_discover_private_ips: true.into(),

        bind_addresses: Default::default(),
        socks5_proxy: Default::default(),
        disable_noise: Default::default(),
        boot_nodes: Default::default(),
        reserved_nodes: Default::default(),
        whitelisted_addresses: Default::default(),
        ban_config: Default::default(),
        ping_check_period: Default::default(),
        ping_timeout: Default::default(),
        max_clock_diff: Default::default(),
        node_type: Default::default(),
        user_agent: mintlayer_core_user_agent(),
        sync_stalling_timeout: Default::default(),
        peer_manager_config: Default::default(),
        protocol_config: Default::default(),
        backend_config: Default::default(),
        custom_disconnection_reason_for_banning: Default::default(),
    });

    let time_getter = BasicTestTimeGetter::new();
    let bind_addr = TestTransportTcp::make_address().into();
    let ban_duration = Duration::from_secs(60 * 60);

    let (mut peer_mgr, conn_event_sender, peer_mgr_event_sender, mut cmd_receiver, _) =
        make_standalone_peer_manager(
            Arc::clone(&chain_config),
            Arc::clone(&p2p_config),
            vec![bind_addr],
            time_getter.get_time_getter(),
            make_seedable_rng(rng.random()),
        );

    let addrs = make_non_colliding_addresses_for_peer_db_in_distinct_addr_groups(
        &peer_mgr.peerdb,
        4,
        &mut rng,
    );
    let [banned_addr, normal_addr, peer1_addr, peer2_addr]: [_; 4] = addrs.try_into().unwrap();

    peer_mgr.ban(banned_addr.as_bannable(), ban_duration);

    let peer_mgr_join_handle = tokio_spawn_in_current_tracing_span(
        async move {
            let mut peer_mgr = peer_mgr;
            let _ = peer_mgr.run_internal(None).await;
            peer_mgr
        },
        "",
    );

    let peer1_id = inbound_full_relay_peer_accepted_by_backend(
        &conn_event_sender,
        peer1_addr,
        bind_addr,
        &chain_config,
    );
    let cmd = expect_recv!(cmd_receiver);
    assert_eq!(cmd, Command::Accept { peer_id: peer1_id });

    let peer2_id = inbound_full_relay_peer_accepted_by_backend(
        &conn_event_sender,
        peer2_addr,
        bind_addr,
        &chain_config,
    );
    let cmd = expect_recv!(cmd_receiver);
    assert_eq!(cmd, Command::Accept { peer_id: peer2_id });

    conn_event_sender
        .send(ConnectivityEvent::Message {
            peer_id: peer1_id,
            message: PeerManagerMessage::AnnounceAddrRequest(AnnounceAddrRequest {
                address: banned_addr.as_peer_address(),
            })
            .into(),
        })
        .unwrap();

    // Prevent the address limiter from kicking in.
    time_getter.advance_time(Duration::from_secs((1.0 / MAX_ADDR_RATE_PER_SECOND) as u64));

    conn_event_sender
        .send(ConnectivityEvent::Message {
            peer_id: peer1_id,
            message: PeerManagerMessage::AnnounceAddrRequest(AnnounceAddrRequest {
                address: normal_addr.as_peer_address(),
            })
            .into(),
        })
        .unwrap();

    let cmd = expect_recv!(cmd_receiver);
    assert_eq!(
        cmd,
        Command::SendMessage {
            peer_id: peer2_id,
            message: Message::AnnounceAddrRequest(AnnounceAddrRequest {
                address: normal_addr.as_peer_address(),
            })
        }
    );

    // No other announcements are made.
    expect_no_recv!(cmd_receiver);

    drop(conn_event_sender);
    drop(peer_mgr_event_sender);

    let _peer_mgr = peer_mgr_join_handle.await.unwrap();
}

// Check that address responses don't include banned addresses.
#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test]
async fn banned_address_not_in_addr_response(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let chain_config = Arc::new(config::create_unit_test_config());
    let p2p_config = Arc::new(P2pConfig {
        allow_discover_private_ips: true.into(),
        // The test will start with a good address in the peer db; prevent the peer manager
        // from trying to establish a connection to it automatically.
        peer_manager_config: test_peer_mgr_config_with_no_auto_outbound_connections(),

        bind_addresses: Default::default(),
        socks5_proxy: Default::default(),
        disable_noise: Default::default(),
        boot_nodes: Default::default(),
        reserved_nodes: Default::default(),
        whitelisted_addresses: Default::default(),
        ban_config: Default::default(),
        ping_check_period: Default::default(),
        ping_timeout: Default::default(),
        max_clock_diff: Default::default(),
        node_type: Default::default(),
        user_agent: mintlayer_core_user_agent(),
        sync_stalling_timeout: Default::default(),
        protocol_config: Default::default(),
        backend_config: Default::default(),
        custom_disconnection_reason_for_banning: Default::default(),
    });

    let time_getter = BasicTestTimeGetter::new();
    let bind_addr = TestTransportTcp::make_address().into();
    let ban_duration = Duration::from_secs(60 * 60);

    let (mut peer_mgr, conn_event_sender, peer_mgr_event_sender, mut cmd_receiver, _) =
        make_standalone_peer_manager(
            Arc::clone(&chain_config),
            Arc::clone(&p2p_config),
            vec![bind_addr],
            time_getter.get_time_getter(),
            make_seedable_rng(rng.random()),
        );

    let addrs = make_non_colliding_addresses_for_peer_db_in_distinct_addr_groups(
        &peer_mgr.peerdb,
        3,
        &mut rng,
    );
    let [banned_addr, normal_addr, peer_addr]: [_; 3] = addrs.try_into().unwrap();

    peer_mgr.peerdb.peer_discovered(banned_addr);
    peer_mgr.peerdb.peer_discovered(normal_addr);

    peer_mgr.ban(banned_addr.as_bannable(), ban_duration);

    let peer_mgr_join_handle = tokio_spawn_in_current_tracing_span(
        async move {
            let mut peer_mgr = peer_mgr;
            let _ = peer_mgr.run_internal(None).await;
            peer_mgr
        },
        "",
    );

    let peer_id = inbound_full_relay_peer_accepted_by_backend(
        &conn_event_sender,
        peer_addr,
        bind_addr,
        &chain_config,
    );
    let cmd = expect_recv!(cmd_receiver);
    assert_eq!(cmd, Command::Accept { peer_id });

    conn_event_sender
        .send(ConnectivityEvent::Message {
            peer_id,
            message: PeerManagerMessage::AddrListRequest(AddrListRequest {}).into(),
        })
        .unwrap();

    let cmd = expect_recv!(cmd_receiver);
    assert_eq!(
        cmd,
        Command::SendMessage {
            peer_id,
            message: Message::AddrListResponse(AddrListResponse {
                addresses: vec![normal_addr.as_peer_address()],
            })
        }
    );

    expect_no_recv!(cmd_receiver);

    drop(conn_event_sender);
    drop(peer_mgr_event_sender);

    let _peer_mgr = peer_mgr_join_handle.await.unwrap();
}

// Check that a WillDisconnect reason longer than the protocol bound (see
// `WillDisconnectMessage::REASON_MAX_CHARS`) is treated as a protocol abuse: each such
// message accrues a ban score that is remembered for the peer's address across
// reconnects and eventually leads to the peer's discouragement, while a reason within
// the bound is not scored at all.
#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test]
async fn oversized_will_disconnect_reason_discourages_peer(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let chain_config = Arc::new(config::create_unit_test_config());
    let ban_config = BanConfig {
        discouragement_threshold: 100.into(),
        discouragement_duration: Duration::from_secs(60 * 60).into(),
    };
    let p2p_config = Arc::new(test_p2p_config_with_ban_config(ban_config.clone()));

    let time_getter = BasicTestTimeGetter::new();
    let bind_addr = TestTransportTcp::make_address().into();

    let (
        peer_mgr,
        conn_event_sender,
        peer_mgr_event_sender,
        mut cmd_receiver,
        _peer_mgr_notification_receiver,
    ) = make_standalone_peer_manager(
        Arc::clone(&chain_config),
        Arc::clone(&p2p_config),
        vec![bind_addr],
        time_getter.get_time_getter(),
        make_seedable_rng(rng.random()),
    );

    let peer_mgr_join_handle = tokio_spawn_in_current_tracing_span(
        async move {
            let mut peer_mgr = peer_mgr;
            let _ = peer_mgr.run_internal(None).await;
            peer_mgr
        },
        "",
    );

    let peer_addr = TestAddressMaker::new_random_address(&mut rng).into();

    let send_will_disconnect = |conn_event_sender: &UnboundedSender<ConnectivityEvent>,
                                peer_id: PeerId,
                                reason: String| {
        conn_event_sender
            .send(ConnectivityEvent::Message {
                peer_id,
                message: PeerManagerMessage::WillDisconnect(WillDisconnectMessage { reason })
                    .into(),
            })
            .unwrap();
    };

    // A reason within the protocol bound is not scored: the peer is disconnected (every
    // WillDisconnect ends the connection), but the address gains no offense.
    {
        let peer_id = inbound_full_relay_peer_accepted_by_backend(
            &conn_event_sender,
            peer_addr,
            bind_addr,
            &chain_config,
        );
        let cmd = expect_recv!(cmd_receiver);
        assert_eq!(cmd, Command::Accept { peer_id });

        send_will_disconnect(
            &conn_event_sender,
            peer_id,
            "a".repeat(WillDisconnectMessage::REASON_MAX_CHARS),
        );
        let cmd = expect_recv!(cmd_receiver);
        assert_eq!(
            cmd,
            Command::Disconnect {
                peer_id,
                reason: None
            }
        );

        connection_closed(&conn_event_sender, peer_id);
    }

    // Each oversized reason accrues a ban score of
    // `WILL_DISCONNECT_OVERSIZED_REASON_BAN_SCORE`, which is remembered for the address
    // when the connection closes (see `PeerManager::connection_closed`) and inherited by
    // the next connection from the same address, so the last one reaches the
    // discouragement threshold and the peer gets discouraged instead of just
    // disconnected.
    let discouraged_attempts =
        *ban_config.discouragement_threshold / WILL_DISCONNECT_OVERSIZED_REASON_BAN_SCORE;
    for attempt in 0..discouraged_attempts {
        let peer_id = inbound_full_relay_peer_accepted_by_backend(
            &conn_event_sender,
            peer_addr,
            bind_addr,
            &chain_config,
        );
        let cmd = expect_recv!(cmd_receiver);
        assert_eq!(cmd, Command::Accept { peer_id });

        send_will_disconnect(
            &conn_event_sender,
            peer_id,
            "a".repeat(WillDisconnectMessage::REASON_MAX_CHARS + 1),
        );

        let is_last_attempt = attempt + 1 == discouraged_attempts;
        let cmd = expect_recv!(cmd_receiver);
        assert_eq!(
            cmd,
            Command::Disconnect {
                peer_id,
                reason: is_last_attempt.then_some(DisconnectionReason::AddressDiscouraged),
            }
        );

        connection_closed(&conn_event_sender, peer_id);
    }

    let is_discouraged = query_peer_manager(&peer_mgr_event_sender, move |peer_mgr| {
        peer_mgr.peer_db().is_address_discouraged(&peer_addr.as_bannable())
    })
    .await;
    assert!(is_discouraged);

    // The discouragement replaced the plain disconnection of the last attempt, so no
    // extra disconnection commands are expected.
    expect_no_recv!(cmd_receiver);

    drop(conn_event_sender);
    drop(peer_mgr_event_sender);

    let _peer_mgr = peer_mgr_join_handle.await.unwrap();
}
