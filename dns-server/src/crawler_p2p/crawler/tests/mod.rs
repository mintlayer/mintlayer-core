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

mod mock_crawler;

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    time::Duration,
};

use chainstate::ban_score::BanScore;
use common::{
    chain::{ChainConfig, config::MagicBytes},
    primitives::{time::Time, user_agent::mintlayer_core_user_agent},
};
use p2p::{
    config::NodeType,
    error::{DialError, P2pError, ProtocolError},
    net::types::PeerInfo,
    test_helpers::TEST_PROTOCOL_VERSION,
    types::{peer_id::PeerId, socket_address::SocketAddress},
};
use rstest::rstest;
use test_utils::random::{Seed, make_seedable_rng};

use randomness::{
    RngExt as _,
    seq::{IndexedRandom as _, IteratorRandom},
};

use mock_crawler::test_crawler;

use crate::crawler_p2p::{crawler::CrawlerEvent, crawler_manager::storage::AddressInfo};

use super::{CrawlerConfig, address_data::SoftwareInfo};

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn basic(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let node1: SocketAddress = "1.2.3.4:3031".parse().unwrap();
    let peer1 = PeerId::new();
    let chain_config = common::chain::config::create_mainnet();
    let mut crawler = test_crawler(
        make_config(),
        BTreeMap::new(),
        BTreeMap::new(),
        [node1].into_iter().collect(),
        Time::from_duration_since_epoch(Duration::ZERO),
    );

    crawler.timer(Duration::from_secs(100), &mut rng);
    assert_eq!(crawler.pending_connects.len(), 1);
    assert!(crawler.pending_connects.contains(&node1));

    crawler.step(
        CrawlerEvent::Connected {
            address: node1,
            peer_info: make_peer_info(peer1, &chain_config),
        },
        &mut rng,
    );

    assert!(crawler.persistent.contains(&node1));
    assert!(crawler.reachable.contains(&node1));

    let node2: SocketAddress = "4.3.2.1:12345".parse().unwrap();
    let peer2 = PeerId::new();

    crawler.step(
        CrawlerEvent::AddressAnnouncement {
            address: node2,
            sender: peer1,
        },
        &mut rng,
    );

    crawler.timer(Duration::from_secs(100), &mut rng);
    assert!(crawler.pending_connects.contains(&node2));

    crawler.step(
        CrawlerEvent::Connected {
            address: node2,
            peer_info: make_peer_info(peer2, &chain_config),
        },
        &mut rng,
    );
    assert!(crawler.persistent.contains(&node2));
    assert!(crawler.reachable.contains(&node2));
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn addr_list_requests(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let peer1_addr: SocketAddress = "1.1.1.1:3031".parse().unwrap();
    let peer2_addr: SocketAddress = "2.1.1.1:3031".parse().unwrap();
    let another_addr1: SocketAddress = "3.1.1.1:3031".parse().unwrap();
    let another_addr2: SocketAddress = "4.1.1.1:3031".parse().unwrap();

    let peer_id1 = PeerId::new();
    let peer_id2 = PeerId::new();

    let addr_list_request_interval = Duration::from_secs(1000);
    let chain_config = common::chain::config::create_mainnet();
    let config = CrawlerConfig {
        addr_list_request_interval: addr_list_request_interval.into(),

        ban_duration: Default::default(),
        ban_threshold: Default::default(),
    };

    // For peer1_addr, the addr list request interval has already passed.
    // For peer2_addr, half of the interval has passed.
    let now = Time::from_duration_since_epoch(addr_list_request_interval);
    let mut crawler = test_crawler(
        config,
        [
            (
                peer1_addr,
                AddressInfo {
                    software_info: SoftwareInfo::current(&chain_config),
                    last_addr_list_request_time: Some(Duration::ZERO),
                },
            ),
            (
                peer2_addr,
                AddressInfo {
                    software_info: SoftwareInfo::current(&chain_config),
                    last_addr_list_request_time: Some(addr_list_request_interval / 2),
                },
            ),
        ]
        .into_iter()
        .collect(),
        BTreeMap::new(),
        BTreeSet::new(),
        now,
    );

    let peer1_connected_event = CrawlerEvent::Connected {
        address: peer1_addr,
        peer_info: make_peer_info(peer_id1, &chain_config),
    };
    let peer2_connected_event = CrawlerEvent::Connected {
        address: peer2_addr,
        peer_info: make_peer_info(peer_id2, &chain_config),
    };

    crawler.timer(Duration::ZERO, &mut rng);
    crawler.assert_pending_connects(&[peer1_addr, peer2_addr]);

    crawler.step(peer1_connected_event.clone(), &mut rng);
    crawler.step(peer2_connected_event.clone(), &mut rng);

    // Only the first peer has been asked for addresses.
    crawler.assert_address_request_counts(&[(peer_id1, 1)]);

    // Respond with addresses from both peers. The response from the second peer should be ignored.
    crawler.step(
        CrawlerEvent::AddressListResponse {
            addresses: vec![another_addr1],
            sender: peer_id1,
        },
        &mut rng,
    );
    crawler.step(
        CrawlerEvent::AddressListResponse {
            addresses: vec![another_addr2],
            sender: peer_id2,
        },
        &mut rng,
    );

    crawler.timer(Duration::ZERO, &mut rng);
    // The crawler attempts to connect to another_addr1, but not to another_addr2.
    crawler.assert_pending_connects(&[another_addr1]);

    // The addr request counts stay the same.
    crawler.assert_address_request_counts(&[(peer_id1, 1)]);

    crawler.step(CrawlerEvent::Disconnected { peer_id: peer_id1 }, &mut rng);
    crawler.step(CrawlerEvent::Disconnected { peer_id: peer_id2 }, &mut rng);

    // Make a quarter of the interval pass; nothing should change.
    crawler.timer(addr_list_request_interval / 4, &mut rng);
    crawler.assert_pending_connects(&[peer1_addr, peer2_addr, another_addr1]);
    crawler.step(peer1_connected_event.clone(), &mut rng);
    crawler.step(peer2_connected_event.clone(), &mut rng);
    // The addr request counts stay the same.
    crawler.assert_address_request_counts(&[(peer_id1, 1)]);

    crawler.step(CrawlerEvent::Disconnected { peer_id: peer_id1 }, &mut rng);
    crawler.step(CrawlerEvent::Disconnected { peer_id: peer_id2 }, &mut rng);

    // Make another quarter of the interval pass; now an addr request should be sent to
    // the second peer too.
    crawler.timer(addr_list_request_interval / 4, &mut rng);
    crawler.assert_pending_connects(&[peer1_addr, peer2_addr, another_addr1]);
    crawler.step(peer1_connected_event.clone(), &mut rng);
    crawler.step(peer2_connected_event.clone(), &mut rng);
    crawler.assert_address_request_counts(&[(peer_id1, 1), (peer_id2, 1)]);

    crawler.step(CrawlerEvent::Disconnected { peer_id: peer_id1 }, &mut rng);
    crawler.step(CrawlerEvent::Disconnected { peer_id: peer_id2 }, &mut rng);

    // Make another half of the interval pass; now an addr request should be sent to
    // the first peer again.
    crawler.timer(addr_list_request_interval / 2, &mut rng);
    crawler.assert_pending_connects(&[peer1_addr, peer2_addr, another_addr1]);
    crawler.step(peer1_connected_event.clone(), &mut rng);
    crawler.step(peer2_connected_event.clone(), &mut rng);
    crawler.assert_address_request_counts(&[(peer_id1, 2), (peer_id2, 1)]);
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn randomized(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let chain_config = common::chain::config::create_mainnet();

    let nodes = (0..rng.random_range(0..200))
        .map(|_| {
            if rng.random_bool(0.8) {
                SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::new(rng.random(), rng.random(), rng.random(), rng.random()),
                    chain_config.p2p_port(),
                ))
            } else {
                SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::new(
                        rng.random(),
                        rng.random(),
                        rng.random(),
                        rng.random(),
                        rng.random(),
                        rng.random(),
                        rng.random(),
                        rng.random(),
                    ),
                    chain_config.p2p_port(),
                    0,
                    0,
                ))
            }
        })
        .map(SocketAddress::new)
        .collect::<Vec<_>>();

    let reserved_count = rng.random_range(0..5);
    let reserved_nodes = nodes.sample(&mut rng, reserved_count).cloned().collect();

    let loaded_count = rng.random_range(0..10);
    let loaded_nodes = nodes
        .sample(&mut rng, loaded_count)
        .cloned()
        .map(|addr| {
            (
                addr,
                AddressInfo {
                    software_info: SoftwareInfo::current(&chain_config),
                    last_addr_list_request_time: None,
                },
            )
        })
        .collect();

    let mut crawler = test_crawler(
        make_config(),
        loaded_nodes,
        BTreeMap::new(),
        reserved_nodes,
        Time::from_duration_since_epoch(Duration::ZERO),
    );

    for _ in 0..rng.random_range(0..100000) {
        crawler.timer(Duration::from_secs(rng.random_range(0..100)), &mut rng);

        // Randomly report a pending outbound connections as failed
        if !crawler.pending_connects.is_empty() && rng.random_bool(0.5) {
            let address = crawler.pending_connects.iter().choose(&mut rng).cloned().unwrap();
            crawler.step(
                CrawlerEvent::ConnectionError {
                    address,
                    error: P2pError::DialError(DialError::ConnectionRefusedOrTimedOut),
                },
                &mut rng,
            )
        }

        // Randomly report a pending outbound connection as successful
        if !crawler.pending_connects.is_empty() && rng.random_bool(0.01) {
            let address = crawler.pending_connects.iter().choose(&mut rng).cloned().unwrap();
            crawler.step(
                CrawlerEvent::Connected {
                    address,
                    peer_info: make_peer_info(PeerId::new(), &chain_config),
                },
                &mut rng,
            )
        }

        // Randomly report a pending outbound connection as successful to an incompatible node
        if !crawler.pending_connects.is_empty() && rng.random_bool(0.001) {
            let address = crawler.pending_connects.iter().choose(&mut rng).cloned().unwrap();
            crawler.step(
                CrawlerEvent::Connected {
                    address,
                    peer_info: make_peer_info(PeerId::new(), &chain_config),
                },
                &mut rng,
            )
        }

        // Randomly report a pending disconnect request as complete
        if !crawler.pending_disconnects.is_empty() && rng.random_bool(0.1) {
            let peer_id = crawler.pending_disconnects.iter().choose(&mut rng).cloned().unwrap();
            crawler.step(CrawlerEvent::Disconnected { peer_id }, &mut rng)
        }

        // Randomly send an address announcement request
        if !crawler.peers.is_empty() && rng.random_bool(0.01) {
            let address = nodes.iter().choose(&mut rng).cloned().unwrap();
            let sender = crawler.peers.keys().choose(&mut rng).cloned().unwrap();
            crawler.step(
                CrawlerEvent::AddressAnnouncement { address, sender },
                &mut rng,
            )
        }

        if !crawler.peers.is_empty() && rng.random_bool(0.001) {
            let peer_id = crawler.peers.keys().choose(&mut rng).cloned().unwrap();
            crawler.step(CrawlerEvent::Disconnected { peer_id }, &mut rng)
        }
    }
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn incompatible_node(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let node1: SocketAddress = "1.2.3.4:3031".parse().unwrap();
    let peer1 = PeerId::new();
    let chain_config = common::chain::config::create_mainnet();
    let mut crawler = test_crawler(
        make_config(),
        BTreeMap::new(),
        BTreeMap::new(),
        [node1].into_iter().collect(),
        Time::from_duration_since_epoch(Duration::ZERO),
    );

    // Crawler attempts to connect to the specified node
    crawler.timer(Duration::from_secs(100), &mut rng);
    assert!(crawler.pending_connects.contains(&node1));

    // Connection to the node is successful
    crawler.step(
        CrawlerEvent::Connected {
            address: node1,
            peer_info: PeerInfo {
                peer_id: peer1,
                protocol_version: TEST_PROTOCOL_VERSION,
                network: MagicBytes::new([255, 255, 255, 255]),
                software_version: *chain_config.software_version(),
                user_agent: mintlayer_core_user_agent(),
                common_services: NodeType::DnsServer.into(),
            },
        },
        &mut rng,
    );

    // Connection to incompatible node is closed
    assert!(crawler.pending_disconnects.contains(&peer1));
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn long_offline(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let chain_config = common::chain::config::create_mainnet();
    let loaded_node: SocketAddress = "1.0.0.0:3031".parse().unwrap();
    let added_node: SocketAddress = "2.0.0.0:3031".parse().unwrap();
    let mut crawler = test_crawler(
        make_config(),
        [(
            loaded_node,
            AddressInfo {
                software_info: SoftwareInfo::current(&chain_config),
                last_addr_list_request_time: None,
            },
        )]
        .into_iter()
        .collect(),
        BTreeMap::new(),
        [added_node].into_iter().collect(),
        Time::from_duration_since_epoch(Duration::ZERO),
    );
    assert!(crawler.persistent.contains(&loaded_node));

    // Reachable and reserved nodes are offline for two month
    for _ in 0..24 * 60 {
        crawler.timer(Duration::from_secs(3600), &mut rng);
        for address in crawler.pending_connects.clone() {
            crawler.step(
                CrawlerEvent::ConnectionError {
                    address,
                    error: P2pError::DialError(DialError::ConnectionRefusedOrTimedOut),
                },
                &mut rng,
            );
        }
    }
    // Check that there were `PURGE_REACHABLE_FAIL_COUNT` connection attempts
    assert_eq!(
        crawler.connect_requests.iter().filter(|addr| **addr == loaded_node).count() as u32,
        crate::crawler_p2p::crawler::address_data::PURGE_REACHABLE_FAIL_COUNT
    );
    crawler.connect_requests.clear();
    // Old reachable node is removed
    assert!(!crawler.persistent.contains(&loaded_node));

    // Check that the crawler still tries to connect to the added node, but not to the now unreachable node
    for _ in 0..24 * 7 {
        crawler.timer(Duration::from_secs(3600), &mut rng);
    }
    assert!(!crawler.connect_requests.contains(&loaded_node));
    assert!(crawler.connect_requests.contains(&added_node));
    crawler.connect_requests.clear();
}

// Connect to two peers and then send CrawlerEvent::Misbehaved for one of them several times,
// making sure that the ban score is updated accordingly and that eventually the peer is banned.
// Also check that we don't reconnect to the banned peer until the ban end is reached.
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn ban_misbehaved_peer(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let node1: SocketAddress = "1.2.3.4:1234".parse().unwrap();
    let peer1 = PeerId::new();
    let node2: SocketAddress = "2.3.4.5:2345".parse().unwrap();
    let peer2 = PeerId::new();

    let test_error = P2pError::ProtocolError(ProtocolError::UnexpectedMessage("".to_owned()));
    let test_error_ban_score = test_error.ban_score();
    assert!(test_error_ban_score > 0);
    let ban_threshold = test_error_ban_score * 2;

    let chain_config = common::chain::config::create_mainnet();
    let mut crawler = test_crawler(
        CrawlerConfig {
            ban_duration: BAN_DURATION.into(),
            ban_threshold: ban_threshold.into(),
            addr_list_request_interval: Default::default(),
        },
        BTreeMap::new(),
        BTreeMap::new(),
        [node1, node2].into_iter().collect(),
        Time::from_duration_since_epoch(Duration::ZERO),
    );

    let times_step = Duration::from_secs(100);

    crawler.timer(times_step, &mut rng);

    crawler.assert_pending_connects(&[node1, node2]);
    crawler.assert_pending_disconnects(&[]);
    crawler.assert_connected_peers(&[]);
    crawler.assert_ban_scores(&[]);
    crawler.assert_banned_addresses(&[]);

    crawler.step(
        CrawlerEvent::Connected {
            address: node1,
            peer_info: make_peer_info(peer1, &chain_config),
        },
        &mut rng,
    );

    crawler.step(
        CrawlerEvent::Connected {
            address: node2,
            peer_info: make_peer_info(peer2, &chain_config),
        },
        &mut rng,
    );

    crawler.assert_pending_connects(&[]);
    crawler.assert_pending_disconnects(&[]);
    crawler.assert_connected_peers(&[peer1, peer2]);
    crawler.assert_ban_scores(&[]);
    crawler.assert_banned_addresses(&[]);

    crawler.step(
        CrawlerEvent::Misbehaved {
            peer_id: peer1,
            error: test_error.clone(),
        },
        &mut rng,
    );

    crawler.assert_pending_connects(&[]);
    crawler.assert_pending_disconnects(&[]);
    crawler.assert_connected_peers(&[peer1, peer2]);
    crawler.assert_ban_scores(&[(peer1, test_error_ban_score)]);
    crawler.assert_banned_addresses(&[]);

    let ban_start_time = crawler.now();
    let ban_end_time = (ban_start_time + BAN_DURATION).unwrap();

    crawler.step(
        CrawlerEvent::Misbehaved {
            peer_id: peer1,
            error: test_error,
        },
        &mut rng,
    );

    // The peer is banned.
    crawler.assert_pending_connects(&[]);
    crawler.assert_pending_disconnects(&[peer1]);
    crawler.assert_connected_peers(&[peer1, peer2]);
    crawler.assert_ban_scores(&[(peer1, test_error_ban_score * 2)]);
    crawler.assert_banned_addresses(&[(node1.as_bannable(), ban_end_time)]);

    crawler.step(CrawlerEvent::Disconnected { peer_id: peer1 }, &mut rng);

    // The peer has become disconnected and its ban score was lost. But it's still banned.
    crawler.assert_pending_connects(&[]);
    crawler.assert_pending_disconnects(&[]);
    crawler.assert_connected_peers(&[peer2]);
    crawler.assert_ban_scores(&[]);
    crawler.assert_banned_addresses(&[(node1.as_bannable(), ban_end_time)]);

    // Wait some (small) time, the peer should still be banned.
    crawler.timer(times_step, &mut rng);

    crawler.assert_pending_connects(&[]);
    crawler.assert_pending_disconnects(&[]);
    crawler.assert_connected_peers(&[peer2]);
    crawler.assert_ban_scores(&[(peer1, test_error_ban_score * 10)]);
    crawler.assert_banned_addresses(&[(node1.as_bannable(), ban_end_time)]);

    // Sanity check
    assert!(crawler.now() < ban_end_time);

    // Wait for the remaining ban time.
    crawler.timer((ban_end_time - crawler.now()).unwrap(), &mut rng);

    // The peer is no longer banned; instead, it is being connected to.
    crawler.assert_pending_connects(&[node1]);
    crawler.assert_pending_disconnects(&[]);
    crawler.assert_connected_peers(&[peer2]);
    crawler.assert_ban_scores(&[]);
    crawler.assert_banned_addresses(&[]);
}

// Connect to three peers, where two of them share the same ip address, and then send
// CrawlerEvent::Misbehaved for one of those. Make sure that both peers get disconnected and
// no connect attempts are made until the ban end is reached.
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn ban_misbehaved_peers_with_same_address(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let node1: SocketAddress = "1.2.3.4:1234".parse().unwrap();
    let peer1 = PeerId::new();
    let node2: SocketAddress = "2.3.4.5:2345".parse().unwrap();
    let peer2 = PeerId::new();
    let node3: SocketAddress = "1.2.3.4:4321".parse().unwrap();
    let peer3 = PeerId::new();

    assert_eq!(node3.as_bannable(), node1.as_bannable());

    let test_error = P2pError::ProtocolError(ProtocolError::UnexpectedMessage("".to_owned()));
    let test_error_ban_score = test_error.ban_score();
    assert!(test_error_ban_score > 0);
    let ban_threshold = test_error_ban_score;

    let chain_config = common::chain::config::create_mainnet();
    let mut crawler = test_crawler(
        CrawlerConfig {
            ban_duration: BAN_DURATION.into(),
            ban_threshold: ban_threshold.into(),
            addr_list_request_interval: Default::default(),
        },
        BTreeMap::new(),
        BTreeMap::new(),
        [node1, node2, node3].into_iter().collect(),
        Time::from_duration_since_epoch(Duration::ZERO),
    );

    let times_step = Duration::from_secs(100);

    crawler.timer(times_step, &mut rng);

    crawler.assert_pending_connects(&[node1, node2, node3]);
    crawler.assert_pending_disconnects(&[]);
    crawler.assert_connected_peers(&[]);
    crawler.assert_ban_scores(&[]);
    crawler.assert_banned_addresses(&[]);

    crawler.step(
        CrawlerEvent::Connected {
            address: node1,
            peer_info: make_peer_info(peer1, &chain_config),
        },
        &mut rng,
    );

    crawler.step(
        CrawlerEvent::Connected {
            address: node2,
            peer_info: make_peer_info(peer2, &chain_config),
        },
        &mut rng,
    );

    crawler.step(
        CrawlerEvent::Connected {
            address: node3,
            peer_info: make_peer_info(peer3, &chain_config),
        },
        &mut rng,
    );

    crawler.assert_pending_connects(&[]);
    crawler.assert_pending_disconnects(&[]);
    crawler.assert_connected_peers(&[peer1, peer2, peer3]);
    crawler.assert_ban_scores(&[]);
    crawler.assert_banned_addresses(&[]);

    let ban_start_time = crawler.now();
    let ban_end_time = (ban_start_time + BAN_DURATION).unwrap();

    crawler.step(
        CrawlerEvent::Misbehaved {
            peer_id: peer1,
            error: test_error.clone(),
        },
        &mut rng,
    );

    // The peer1's address is banned; peer1 and peer3 are being disconnected.
    crawler.assert_pending_connects(&[]);
    crawler.assert_pending_disconnects(&[peer1, peer3]);
    crawler.assert_connected_peers(&[peer1, peer2, peer3]);
    crawler.assert_ban_scores(&[(peer1, test_error_ban_score)]);
    crawler.assert_banned_addresses(&[(node1.as_bannable(), ban_end_time)]);

    crawler.step(CrawlerEvent::Disconnected { peer_id: peer1 }, &mut rng);
    crawler.step(CrawlerEvent::Disconnected { peer_id: peer3 }, &mut rng);

    // peer1 and peer3 are now disconnected; the ban score was lost, but the address is still banned.
    crawler.assert_pending_connects(&[]);
    crawler.assert_pending_disconnects(&[]);
    crawler.assert_connected_peers(&[peer2]);
    crawler.assert_ban_scores(&[]);
    crawler.assert_banned_addresses(&[(node1.as_bannable(), ban_end_time)]);

    // Wait some (small) time, the address should still be banned.
    crawler.timer(times_step, &mut rng);

    crawler.assert_pending_connects(&[]);
    crawler.assert_pending_disconnects(&[]);
    crawler.assert_connected_peers(&[peer2]);
    crawler.assert_ban_scores(&[(peer1, test_error_ban_score * 10)]);
    crawler.assert_banned_addresses(&[(node1.as_bannable(), ban_end_time)]);

    // Sanity check
    assert!(crawler.now() < ban_end_time);

    // Wait for the remaining ban time.
    crawler.timer((ban_end_time - crawler.now()).unwrap(), &mut rng);

    // The address is no longer banned; instead, both peer1 and peer3 are being connected to.
    crawler.assert_pending_connects(&[node1, node3]);
    crawler.assert_pending_disconnects(&[]);
    crawler.assert_connected_peers(&[peer2]);
    crawler.assert_ban_scores(&[]);
    crawler.assert_banned_addresses(&[]);
}

// Create a crawler with 2 addresses and mark one of them as banned.
// Make sure it doesn't try to connect to the banned address.
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn dont_connect_to_initially_banned_peer(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let node1: SocketAddress = "1.2.3.4:1234".parse().unwrap();
    let node2: SocketAddress = "2.3.4.5:2345".parse().unwrap();

    let ban_end_time = Time::from_duration_since_epoch(BAN_DURATION);

    let mut crawler = test_crawler(
        make_config(),
        BTreeMap::new(),
        [(node1.as_bannable(), ban_end_time)].into_iter().collect(),
        [node1, node2].into_iter().collect(),
        Time::from_duration_since_epoch(Duration::ZERO),
    );

    crawler.timer(Duration::from_secs(100), &mut rng);

    crawler.assert_pending_connects(&[node2]);
    crawler.assert_pending_disconnects(&[]);
    crawler.assert_connected_peers(&[]);
    crawler.assert_ban_scores(&[]);
    crawler.assert_banned_addresses(&[(node1.as_bannable(), ban_end_time)]);
}

// Check that a peer is banned on CrawlerEvent::MisbehavedOnHandshake.
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn ban_on_misbehavior_during_handshake(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let node1: SocketAddress = "1.2.3.4:1234".parse().unwrap();
    let peer1 = PeerId::new();
    let node2: SocketAddress = "2.3.4.5:2345".parse().unwrap();

    let test_error = P2pError::ProtocolError(ProtocolError::HandshakeExpected);
    let test_error_ban_score = test_error.ban_score();
    assert!(test_error_ban_score > 0);
    let ban_threshold = test_error_ban_score;

    let chain_config = common::chain::config::create_mainnet();
    let mut crawler = test_crawler(
        CrawlerConfig {
            ban_duration: BAN_DURATION.into(),
            ban_threshold: ban_threshold.into(),
            addr_list_request_interval: Default::default(),
        },
        BTreeMap::new(),
        BTreeMap::new(),
        [node1, node2].into_iter().collect(),
        Time::from_duration_since_epoch(Duration::ZERO),
    );

    let times_step = Duration::from_secs(100);

    crawler.timer(times_step, &mut rng);

    crawler.assert_pending_connects(&[node1, node2]);
    crawler.assert_pending_disconnects(&[]);
    crawler.assert_connected_peers(&[]);
    crawler.assert_ban_scores(&[]);
    crawler.assert_banned_addresses(&[]);

    crawler.step(
        CrawlerEvent::Connected {
            address: node1,
            peer_info: make_peer_info(peer1, &chain_config),
        },
        &mut rng,
    );

    crawler.step(
        CrawlerEvent::MisbehavedOnHandshake {
            address: node2,
            error: test_error.clone(),
        },
        &mut rng,
    );

    // Note: ConnectionError is still expected and is needed for the peer to become disconnected.
    // Moreover, we want to check that sending both MisbehavedOnHandshake and ConnectionError won't
    // cause any problems (e.g. won't lead to a crash).
    crawler.step(
        CrawlerEvent::ConnectionError {
            address: node2,
            error: test_error,
        },
        &mut rng,
    );

    let ban_start_time = crawler.now();
    let ban_end_time = (ban_start_time + BAN_DURATION).unwrap();

    // The ban score is not recorded, but the peer is banned.
    crawler.assert_pending_connects(&[]);
    crawler.assert_pending_disconnects(&[]);
    crawler.assert_connected_peers(&[peer1]);
    crawler.assert_ban_scores(&[]);
    crawler.assert_banned_addresses(&[(node2.as_bannable(), ban_end_time)]);
}

// Check that a peer is not banned on CrawlerEvent::ConnectionError if it's not accompanied
// by CrawlerEvent::MisbehavedOnHandshake.
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn no_ban_on_connection_error(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let node1: SocketAddress = "1.2.3.4:1234".parse().unwrap();
    let peer1 = PeerId::new();
    let node2: SocketAddress = "2.3.4.5:2345".parse().unwrap();

    let test_error = P2pError::ProtocolError(ProtocolError::HandshakeExpected);
    let test_error_ban_score = test_error.ban_score();
    assert!(test_error_ban_score > 0);
    let ban_threshold = test_error_ban_score;

    let chain_config = common::chain::config::create_mainnet();
    let mut crawler = test_crawler(
        CrawlerConfig {
            ban_duration: BAN_DURATION.into(),
            ban_threshold: ban_threshold.into(),
            addr_list_request_interval: Default::default(),
        },
        BTreeMap::new(),
        BTreeMap::new(),
        [node1, node2].into_iter().collect(),
        Time::from_duration_since_epoch(Duration::ZERO),
    );

    let times_step = Duration::from_secs(100);

    crawler.timer(times_step, &mut rng);

    crawler.assert_pending_connects(&[node1, node2]);
    crawler.assert_pending_disconnects(&[]);
    crawler.assert_connected_peers(&[]);
    crawler.assert_ban_scores(&[]);
    crawler.assert_banned_addresses(&[]);

    crawler.step(
        CrawlerEvent::Connected {
            address: node1,
            peer_info: make_peer_info(peer1, &chain_config),
        },
        &mut rng,
    );

    crawler.step(
        CrawlerEvent::ConnectionError {
            address: node2,
            error: test_error,
        },
        &mut rng,
    );

    // The peer is not banned.
    crawler.assert_pending_connects(&[]);
    crawler.assert_pending_disconnects(&[]);
    crawler.assert_connected_peers(&[peer1]);
    crawler.assert_ban_scores(&[]);
    crawler.assert_banned_addresses(&[]);
}

const BAN_DURATION: Duration = Duration::from_secs(1000);
const BAN_THRESHOLD: u32 = 100;
const ADDR_LIST_REQUEST_INTERVAL: Duration = Duration::from_secs(1000);

fn make_config() -> CrawlerConfig {
    CrawlerConfig {
        ban_duration: BAN_DURATION.into(),
        ban_threshold: BAN_THRESHOLD.into(),
        addr_list_request_interval: ADDR_LIST_REQUEST_INTERVAL.into(),
    }
}

fn make_peer_info(peer_id: PeerId, chain_config: &ChainConfig) -> PeerInfo {
    PeerInfo {
        peer_id,
        protocol_version: TEST_PROTOCOL_VERSION,
        network: *chain_config.magic_bytes(),
        software_version: *chain_config.software_version(),
        user_agent: mintlayer_core_user_agent(),
        common_services: NodeType::DnsServer.into(),
    }
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn unreachable_address_negative_cache_is_retained_until_expiry(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let peer1 = PeerId::new();
    let seed_node: SocketAddress = "1.2.3.4:3031".parse().unwrap();
    let dead_node: SocketAddress = "5.6.7.8:3031".parse().unwrap();
    let chain_config = common::chain::config::create_mainnet();

    let mut crawler = test_crawler(
        make_config(),
        BTreeMap::new(),
        BTreeMap::new(),
        [seed_node].into_iter().collect(),
        Time::from_duration_since_epoch(Duration::ZERO),
    );

    crawler.timer(Duration::from_secs(5), &mut rng);
    crawler.step(
        CrawlerEvent::Connected {
            address: seed_node,
            peer_info: make_peer_info(peer1, &chain_config),
        },
        &mut rng,
    );

    // Announce a never-reachable address and let the first connection attempt fail.
    crawler.step(
        CrawlerEvent::AddressAnnouncement {
            address: dead_node,
            sender: peer1,
        },
        &mut rng,
    );
    crawler.timer(Duration::from_secs(5), &mut rng);
    assert!(crawler.pending_connects.contains(&dead_node));
    crawler.step(
        CrawlerEvent::ConnectionError {
            address: dead_node,
            error: P2pError::DialError(DialError::ConnectionRefusedOrTimedOut),
        },
        &mut rng,
    );
    crawler.connect_requests.clear();

    // Negative cache must retain the Unreachable entry across short heartbeats so the same
    // dead address cannot be re-announced and probed every 5 seconds.
    for _ in 0..10 {
        crawler.timer(Duration::from_secs(5), &mut rng);
        crawler.step(
            CrawlerEvent::AddressAnnouncement {
                address: dead_node,
                sender: peer1,
            },
            &mut rng,
        );
        crawler.timer(Duration::from_secs(60), &mut rng);
    }
    assert!(!crawler.connect_requests.contains(&dead_node));

    // Once PURGE_UNREACHABLE_TIME elapses, the negative-cache entry is purged and can be
    // re-added cleanly if announced again later.
    crawler.timer(
        crate::crawler_p2p::crawler::address_data::PURGE_UNREACHABLE_TIME,
        &mut rng,
    );
    crawler.step(
        CrawlerEvent::AddressAnnouncement {
            address: dead_node,
            sender: peer1,
        },
        &mut rng,
    );
    crawler.timer(Duration::from_secs(5), &mut rng);
    assert!(crawler.connect_requests.contains(&dead_node));
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn crawler_addresses_bound_evicts_unverified_and_preserves_active(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let peer1 = PeerId::new();
    let seed_node: SocketAddress = "1.2.3.4:3031".parse().unwrap();
    let addr1: SocketAddress = "8.8.8.1:3031".parse().unwrap();
    let addr2: SocketAddress = "8.8.8.2:3031".parse().unwrap();
    let addr3: SocketAddress = "8.8.8.3:3031".parse().unwrap();
    let addr4: SocketAddress = "8.8.8.4:3031".parse().unwrap();
    let chain_config = common::chain::config::create_mainnet();

    let mut crawler = test_crawler(
        make_config(),
        BTreeMap::new(),
        BTreeMap::new(),
        [seed_node].into_iter().collect(),
        Time::from_duration_since_epoch(Duration::ZERO),
    );
    // Move `seed_node` to `Connected`.
    crawler.timer(Duration::from_secs(1), &mut rng);
    crawler.step(
        CrawlerEvent::Connected {
            address: seed_node,
            peer_info: make_peer_info(peer1, &chain_config),
        },
        &mut rng,
    );

    // Move `addr1` to `Unreachable` (never-reachable negative cache).
    crawler.crawler.add_new_address_with_max(addr1, 4);
    crawler.timer(Duration::from_secs(5), &mut rng);
    crawler.step(
        CrawlerEvent::ConnectionError {
            address: addr1,
            error: P2pError::DialError(DialError::ConnectionRefusedOrTimedOut),
        },
        &mut rng,
    );

    // Move `addr2` to stale persistent `Disconnected` (`last_connection_info: Some(_)`).
    crawler.crawler.add_new_address_with_max(addr2, 4);
    crawler.timer(Duration::from_secs(5), &mut rng);
    crawler.step(
        CrawlerEvent::Connected {
            address: addr2,
            peer_info: make_peer_info(PeerId::new(), &chain_config),
        },
        &mut rng,
    );
    let peer2 = *crawler.peer_addresses.get(&addr2).unwrap();
    crawler.step(CrawlerEvent::Disconnected { peer_id: peer2 }, &mut rng);
    assert!(crawler.crawler.addresses.get(&addr2).unwrap().state.is_persistent());

    // Fill the 4th slot with an untried `Disconnected` entry `addr3`.
    crawler.crawler.add_new_address_with_max(addr3, 4);
    assert_eq!(crawler.crawler.addresses.len(), 4);

    // Tier 0: adding `addr4` at capacity evicts untried `Disconnected` (`addr3`) first while
    // preserving negative-cache `addr1`, stale persistent `addr2`, and active `seed_node`.
    crawler.crawler.add_new_address_with_max(addr4, 4);
    assert_eq!(crawler.crawler.addresses.len(), 4);
    assert!(crawler.crawler.addresses.contains_key(&seed_node));
    assert!(crawler.crawler.addresses.contains_key(&addr1));
    assert!(crawler.crawler.addresses.contains_key(&addr2));
    assert!(!crawler.crawler.addresses.contains_key(&addr3));
    assert!(crawler.crawler.addresses.contains_key(&addr4));

    // Advance `addr4` into `Connecting` so only stale persistent `addr2` and `Unreachable` `addr1`
    // remain evictable.
    crawler.timer(Duration::from_secs(5), &mut rng);
    assert!(crawler.pending_connects.contains(&addr4));

    // Tier 1: adding a new address now evicts stale persistent `addr2`, keeping `Unreachable`
    // negative cache `addr1` intact so dead IPs are not immediately re-probed.
    let addr5: SocketAddress = "8.8.8.5:3031".parse().unwrap();
    crawler.crawler.add_new_address_with_max(addr5, 4);
    assert_eq!(crawler.crawler.addresses.len(), 4);
    assert!(crawler.crawler.addresses.contains_key(&seed_node));
    assert!(crawler.crawler.addresses.contains_key(&addr1));
    assert!(!crawler.crawler.addresses.contains_key(&addr2));
    assert!(crawler.crawler.addresses.contains_key(&addr4));
    assert!(crawler.crawler.addresses.contains_key(&addr5));

    // Advance `addr5` into `Connecting`; now only `Unreachable` `addr1` is evictable.
    crawler.timer(Duration::from_secs(5), &mut rng);
    let addr6: SocketAddress = "8.8.8.6:3031".parse().unwrap();
    crawler.crawler.add_new_address_with_max(addr6, 4);
    assert_eq!(crawler.crawler.addresses.len(), 4);
    assert!(!crawler.crawler.addresses.contains_key(&addr1));
    assert!(crawler.crawler.addresses.contains_key(&addr6));

    // Once all 4 slots are active (`Connected`/`Connecting`), new additions are safely dropped.
    crawler.timer(Duration::from_secs(5), &mut rng);
    let addr7: SocketAddress = "8.8.8.7:3031".parse().unwrap();
    crawler.crawler.add_new_address_with_max(addr7, 4);
    assert_eq!(crawler.crawler.addresses.len(), 4);
    assert!(!crawler.crawler.addresses.contains_key(&addr7));
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn duplicate_misbehaved_and_incompatible_disconnect_do_not_panic(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let chain_config = common::chain::config::create_mainnet();

    let node1: SocketAddress = "1.2.3.4:3031".parse().unwrap();
    let node2: SocketAddress = "2.3.4.5:3031".parse().unwrap();
    let peer1 = PeerId::new();
    let peer2 = PeerId::new();

    let ban_error = P2pError::ProtocolError(ProtocolError::UnexpectedMessage("bad".to_owned()));
    let mut config = make_config();
    config.ban_threshold = ban_error.ban_score().into();

    let mut crawler = test_crawler(
        config,
        BTreeMap::new(),
        BTreeMap::new(),
        [node1, node2].into_iter().collect(),
        Time::from_duration_since_epoch(Duration::ZERO),
    );

    crawler.timer(Duration::from_secs(5), &mut rng);

    // Connect peer1 (compatible) and peer2 (incompatible -> immediately Disconnecting).
    crawler.step(
        CrawlerEvent::Connected {
            address: node1,
            peer_info: make_peer_info(peer1, &chain_config),
        },
        &mut rng,
    );
    crawler.step(
        CrawlerEvent::Connected {
            address: node2,
            peer_info: PeerInfo {
                peer_id: peer2,
                protocol_version: TEST_PROTOCOL_VERSION,
                network: MagicBytes::new([255, 255, 255, 255]),
                software_version: *chain_config.software_version(),
                user_agent: mintlayer_core_user_agent(),
                common_services: NodeType::DnsServer.into(),
            },
        },
        &mut rng,
    );
    crawler.assert_pending_disconnects(&[peer2]);

    // Summarizing versions while an incompatible Disconnecting peer has no connection_info
    // must not panic.
    let summary = crawler.crawler.current_peers_version_summary();
    assert_eq!(summary.values().sum::<usize>(), 1);

    // A pipelined Misbehaved event hitting peer2 while it is already Disconnecting must not
    // panic or emit a second Disconnect command.
    crawler.step(
        CrawlerEvent::Misbehaved {
            peer_id: peer2,
            error: ban_error.clone(),
        },
        &mut rng,
    );
    crawler.assert_pending_disconnects(&[peer2]);

    // Two consecutive Misbehaved events on peer1 before Disconnected completes must likewise
    // remain idempotent and panic-free.
    crawler.step(
        CrawlerEvent::Misbehaved {
            peer_id: peer1,
            error: ban_error.clone(),
        },
        &mut rng,
    );
    crawler.step(
        CrawlerEvent::Misbehaved {
            peer_id: peer1,
            error: ban_error,
        },
        &mut rng,
    );
    crawler.assert_pending_disconnects(&[peer1, peer2]);

    crawler.step(CrawlerEvent::Disconnected { peer_id: peer1 }, &mut rng);
    crawler.step(CrawlerEvent::Disconnected { peer_id: peer2 }, &mut rng);
    crawler.assert_pending_disconnects(&[]);
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn crawler_handles_large_timer_jump(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let mut crawler = test_crawler(
        make_config(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeSet::new(),
        Time::from_duration_since_epoch(Duration::from_secs(1_000)),
    );

    crawler.timer(Duration::from_secs(365 * 24 * 3600), &mut rng);
    assert_eq!(
        crawler.now(),
        Time::from_duration_since_epoch(Duration::from_secs(1_000) + super::MAX_TIMER_STEP)
    );
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn crawler_caps_outbound_peers_and_per_prefix_connections(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let chain_config = common::chain::config::create_mainnet();

    // Test per-prefix cap: 5 non-reserved addresses inside one IPv6 /64 prefix.
    let same_prefix: Vec<SocketAddress> = (1u16..=5)
        .map(|host| format!("[2a00:1234::{host}]:{}", chain_config.p2p_port()).parse().unwrap())
        .collect();
    let mut prefix_crawler = test_crawler(
        make_config(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeSet::new(),
        Time::from_duration_since_epoch(Duration::ZERO),
    );
    prefix_crawler.crawler.add_new_addresses_batch(same_prefix, &mut |_| {});
    prefix_crawler.timer(Duration::from_secs(5), &mut rng);
    assert_eq!(
        prefix_crawler.pending_connects.len(),
        super::MAX_NON_RESERVED_OUTBOUND_PER_PREFIX
    );

    // Additional heartbeats still respect the per-prefix active connection cap.
    prefix_crawler.timer(Duration::from_secs(5), &mut rng);
    assert_eq!(
        prefix_crawler.pending_connects.len(),
        super::MAX_NON_RESERVED_OUTBOUND_PER_PREFIX
    );

    // Test global non-reserved outbound cap while still dialing reserved nodes.
    let reserved_node: SocketAddress = "8.8.4.4:3031".parse().unwrap();
    let mut global_crawler = test_crawler(
        make_config(),
        BTreeMap::new(),
        BTreeMap::new(),
        [reserved_node].into_iter().collect(),
        Time::from_duration_since_epoch(Duration::ZERO),
    );
    let distinct_non_reserved: Vec<SocketAddress> = (0..265u16)
        .map(|i| {
            SocketAddress::new(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(1, 1, (i / 256) as u8, (i % 256) as u8),
                chain_config.p2p_port(),
            )))
        })
        .collect();
    global_crawler
        .crawler
        .add_new_addresses_batch(distinct_non_reserved.clone(), &mut |_| {});

    for _ in 0..20 {
        global_crawler.timer(Duration::from_secs(5), &mut rng);
        while let Some(addr) = global_crawler.pending_connects.iter().next().copied() {
            global_crawler.step(
                CrawlerEvent::Connected {
                    address: addr,
                    peer_info: make_peer_info(PeerId::new(), &chain_config),
                },
                &mut rng,
            );
        }
    }

    assert!(global_crawler.peer_addresses.contains_key(&reserved_node));
    // Reserved node + at most MAX_OUTBOUND_PEERS - 1 non-reserved peers (exact 256 total).
    assert_eq!(global_crawler.peers.len(), super::MAX_OUTBOUND_PEERS);

    // Wait past MIN_PEER_ROTATION_AGE while unprobed candidates still exist: oldest non-reserved
    // peers rotate so crawling never stalls permanently when the table fills to capacity.
    global_crawler.timer(super::MIN_PEER_ROTATION_AGE, &mut rng);
    assert!(!global_crawler.pending_disconnects.is_empty());
    let reserved_peer = *global_crawler.peer_addresses.get(&reserved_node).unwrap();
    assert!(!global_crawler.pending_disconnects.contains(&reserved_peer));

    let rotated_ids: Vec<PeerId> = global_crawler.pending_disconnects.iter().copied().collect();
    for peer_id in rotated_ids {
        global_crawler.step(CrawlerEvent::Disconnected { peer_id }, &mut rng);
    }

    global_crawler.timer(Duration::from_secs(5), &mut rng);
    assert!(!global_crawler.pending_connects.is_empty());
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn non_dns_eligible_peer_is_retired_after_hold_duration(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let chain_config = common::chain::config::create_mainnet();

    let seed_node: SocketAddress = "8.8.8.8:3031".parse().unwrap();
    let non_default_port: SocketAddress = "8.8.8.9:12345".parse().unwrap();
    let seed_peer = PeerId::new();
    let non_dns_peer = PeerId::new();

    let mut crawler = test_crawler(
        make_config(),
        BTreeMap::new(),
        BTreeMap::new(),
        [seed_node].into_iter().collect(),
        Time::from_duration_since_epoch(Duration::ZERO),
    );

    crawler.timer(Duration::from_secs(5), &mut rng);
    crawler.step(
        CrawlerEvent::Connected {
            address: seed_node,
            peer_info: make_peer_info(seed_peer, &chain_config),
        },
        &mut rng,
    );

    crawler.step(
        CrawlerEvent::AddressAnnouncement {
            address: non_default_port,
            sender: seed_peer,
        },
        &mut rng,
    );
    crawler.timer(Duration::from_secs(5), &mut rng);
    assert!(crawler.pending_connects.contains(&non_default_port));

    crawler.step(
        CrawlerEvent::Connected {
            address: non_default_port,
            peer_info: make_peer_info(non_dns_peer, &chain_config),
        },
        &mut rng,
    );
    crawler.assert_pending_disconnects(&[]);

    // Advancing past NON_DNS_PEER_HOLD_DURATION retires the non-reserved non-default-port
    // peer while leaving the reserved seed node connected.
    crawler.timer(super::NON_DNS_PEER_HOLD_DURATION, &mut rng);
    crawler.assert_pending_disconnects(&[non_dns_peer]);
    assert!(!crawler.pending_disconnects.contains(&seed_peer));
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn stale_persistent_eviction_deletes_storage_and_startup_bounds_loaded_maps(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let chain_config = common::chain::config::create_mainnet();
    let now = Time::from_duration_since_epoch(Duration::from_secs(10_000));

    let seed_node: SocketAddress = "1.2.3.4:3031".parse().unwrap();
    let stale_persistent: SocketAddress = "1.2.3.5:3031".parse().unwrap();
    let fresh_addr: SocketAddress = "1.2.3.6:3031".parse().unwrap();

    let mut crawler = test_crawler(
        make_config(),
        [(
            stale_persistent,
            AddressInfo {
                software_info: SoftwareInfo::current(&chain_config),
                last_addr_list_request_time: None,
            },
        )]
        .into_iter()
        .collect(),
        BTreeMap::new(),
        [seed_node].into_iter().collect(),
        now,
    );

    crawler.timer(Duration::from_secs(5), &mut rng);
    assert!(crawler.pending_connects.contains(&seed_node));
    crawler.step(
        CrawlerEvent::Connected {
            address: seed_node,
            peer_info: make_peer_info(PeerId::new(), &chain_config),
        },
        &mut rng,
    );
    // Drive `stale_persistent` to Connecting and back to Disconnected so `seed_node` stays
    // Connected while `stale_persistent` becomes an evictable StalePersistent entry.
    crawler.step(
        CrawlerEvent::Connected {
            address: stale_persistent,
            peer_info: make_peer_info(PeerId::new(), &chain_config),
        },
        &mut rng,
    );
    let stale_peer = *crawler.peer_addresses.get(&stale_persistent).unwrap();
    crawler.step(
        CrawlerEvent::Disconnected {
            peer_id: stale_peer,
        },
        &mut rng,
    );

    let mut evicted_updates = Vec::new();
    crawler.crawler.add_new_addresses_batch_with_callback(
        std::iter::once(fresh_addr),
        2,
        &mut |cmd| {
            if let super::CrawlerCommand::UpdateAddress {
                address,
                old_state,
                new_state,
            } = cmd
            {
                evicted_updates.push((
                    address,
                    old_state.is_persistent(),
                    new_state.is_persistent(),
                ));
            }
        },
    );
    assert_eq!(evicted_updates, vec![(stale_persistent, true, false)]);

    // Oversized persisted tables are truncated to hard bounds on startup while keeping reserved nodes.
    let mut huge_loaded = BTreeMap::new();
    for i in 0..(super::MAX_CRAWLER_ADDRESSES as u32 + 5) {
        let octets = (i + 1).to_be_bytes();
        let addr = SocketAddress::new(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(octets[0].max(1), octets[1], octets[2], octets[3]),
            3031,
        )));
        huge_loaded.insert(
            addr,
            AddressInfo {
                software_info: SoftwareInfo::current(&chain_config),
                last_addr_list_request_time: Some(Duration::from_secs(u64::from(i))),
            },
        );
    }

    let mut huge_banned = BTreeMap::new();
    for i in 0..(super::MAX_CRAWLER_BANNED_ADDRESSES as u32 + 5) {
        let octets = (i + 1).to_be_bytes();
        let bannable: p2p::types::bannable_address::BannableAddress = format!(
            "{}.{}.{}.{}",
            octets[0].max(1),
            octets[1],
            octets[2],
            octets[3]
        )
        .parse()
        .unwrap();
        huge_banned.insert(
            bannable,
            now.saturating_duration_add(Duration::from_secs(u64::from(i) + 100)),
        );
    }

    let bounded_crawler = super::Crawler::new(
        now,
        std::sync::Arc::new(chain_config),
        make_config(),
        huge_loaded,
        huge_banned,
        [seed_node].into_iter().collect(),
    );
    assert_eq!(
        bounded_crawler.addresses.len(),
        super::MAX_CRAWLER_ADDRESSES
    );
    assert!(bounded_crawler.addresses.contains_key(&seed_node));
    assert_eq!(
        bounded_crawler.banned_addresses.len(),
        super::MAX_CRAWLER_BANNED_ADDRESSES
    );
}
