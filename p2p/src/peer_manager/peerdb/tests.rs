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

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Debug,
    sync::Arc,
    time::Duration,
};

use itertools::Itertools;
use rstest::rstest;
use strum::IntoEnumIterator as _;

use ::test_utils::{
    BasicTestTimeGetter,
    random::{Seed, make_seedable_rng},
};
use common::{chain::config::create_unit_test_config, primitives::time::Time};
use networking::test_helpers::TestAddressMaker;
use p2p_types::socket_addr_ext::SocketAddrExt;
use randomness::{Rng, RngExt as _, seq::IteratorRandom as _};

use crate::{
    ban_config::BanConfig,
    net::types::OutboundPeerRole,
    peer_manager::{
        peerdb::{
            address_data::{self, PURGE_REACHABLE_FAIL_COUNT, PURGE_UNREACHABLE_TIME},
            salt::Salt,
            storage::{KnownAddressState, PeerDbStorageRead},
        },
        peerdb_common::Transactional,
    },
    test_helpers::{
        peerdb_inmemory_store, test_p2p_config, test_p2p_config_with_ban_config,
        test_p2p_config_with_peer_db_config,
    },
};

use super::{
    PeerDb,
    address_tables::{
        table::Table,
        test_utils::{make_non_colliding_addresses, make_random_address},
    },
    config::PeerDbConfig,
    storage::PeerDbStorage,
};

// Ban the peer, check that it's banned.
// Wait for the duration of the ban, check that it's no longer banned.
#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn ban_peer(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let db_store = peerdb_inmemory_store();
    let time_getter = BasicTestTimeGetter::new();
    let chain_config = create_unit_test_config();
    let ban_duration = Duration::from_secs(60);
    let mut peerdb = PeerDb::<_>::new(
        &chain_config,
        Arc::new(test_p2p_config_with_ban_config(BanConfig {
            discouragement_duration: Duration::from_secs(600).into(),
            discouragement_threshold: Default::default(),
        })),
        time_getter.get_time_getter(),
        db_store,
        &mut rng,
    )
    .unwrap();

    let address = TestAddressMaker::new_random_address(&mut rng);
    peerdb.ban(address.as_bannable(), ban_duration);

    // The address is banned.
    assert!(peerdb.is_address_banned(&address.as_bannable()));
    let banned_addresses = peerdb.storage.transaction_ro().unwrap().get_banned_addresses().unwrap();
    assert_eq!(banned_addresses.len(), 1);
    assert_eq!(banned_addresses[0].0, address.as_bannable());
    assert_eq!(
        banned_addresses[0].1,
        (time_getter.get_time_getter().get_time() + ban_duration).unwrap()
    );

    // But not discouraged.
    assert!(!peerdb.is_address_discouraged(&address.as_bannable()));
    let discouraged_addresses =
        peerdb.storage.transaction_ro().unwrap().get_discouraged_addresses().unwrap();
    assert_eq!(discouraged_addresses.len(), 0);

    time_getter.advance_time(ban_duration);

    // Banned addresses are updated in the `heartbeat` function
    peerdb.heartbeat();

    // The address is no longer banned.
    assert!(!peerdb.is_address_banned(&address.as_bannable()));
    let banned_addresses = peerdb.storage.transaction_ro().unwrap().get_banned_addresses().unwrap();
    assert_eq!(banned_addresses.len(), 0);

    // And still not discouraged.
    assert!(!peerdb.is_address_discouraged(&address.as_bannable()));
    let discouraged_addresses =
        peerdb.storage.transaction_ro().unwrap().get_discouraged_addresses().unwrap();
    assert_eq!(discouraged_addresses.len(), 0);

    assert_addr_consistency(&peerdb);
}

#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn unban_peer_manually(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let db_store = peerdb_inmemory_store();
    let time_getter = BasicTestTimeGetter::new();
    let chain_config = create_unit_test_config();
    let ban_duration = Duration::from_secs(60);
    let mut peerdb = PeerDb::<_>::new(
        &chain_config,
        Arc::new(test_p2p_config_with_ban_config(BanConfig {
            discouragement_duration: Duration::from_secs(600).into(),
            discouragement_threshold: Default::default(),
        })),
        time_getter.get_time_getter(),
        db_store,
        &mut rng,
    )
    .unwrap();

    let address = TestAddressMaker::new_random_address(&mut rng);
    peerdb.ban(address.as_bannable(), ban_duration);

    // The address is banned.
    assert!(peerdb.is_address_banned(&address.as_bannable()));
    let banned_addresses = peerdb.storage.transaction_ro().unwrap().get_banned_addresses().unwrap();
    assert_eq!(banned_addresses.len(), 1);
    assert_eq!(banned_addresses[0].0, address.as_bannable());
    assert_eq!(
        banned_addresses[0].1,
        (time_getter.get_time_getter().get_time() + ban_duration).unwrap()
    );

    peerdb.unban(&address.as_bannable()).unwrap();

    // The address is no longer banned.
    assert!(!peerdb.is_address_banned(&address.as_bannable()));
    let banned_addresses = peerdb.storage.transaction_ro().unwrap().get_banned_addresses().unwrap();
    assert_eq!(banned_addresses.len(), 0);

    assert_addr_consistency(&peerdb);
}

// Ban the peer twice, check that the second duration overrides the first one.
#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn ban_peer_twice(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let db_store = peerdb_inmemory_store();
    let time_getter = BasicTestTimeGetter::new();
    let chain_config = create_unit_test_config();
    let ban_duration1 = Duration::from_secs(60);
    let ban_duration2 = Duration::from_secs(120);
    let mut peerdb = PeerDb::<_>::new(
        &chain_config,
        Arc::new(test_p2p_config_with_ban_config(BanConfig {
            discouragement_duration: Duration::from_secs(600).into(),
            discouragement_threshold: Default::default(),
        })),
        time_getter.get_time_getter(),
        db_store,
        &mut rng,
    )
    .unwrap();

    let address = TestAddressMaker::new_random_address(&mut rng);

    peerdb.ban(address.as_bannable(), ban_duration1);

    // The address is banned for ban_duration1.
    assert!(peerdb.is_address_banned(&address.as_bannable()));
    let banned_addresses = peerdb.storage.transaction_ro().unwrap().get_banned_addresses().unwrap();
    assert_eq!(banned_addresses.len(), 1);
    assert_eq!(banned_addresses[0].0, address.as_bannable());
    assert_eq!(
        banned_addresses[0].1,
        (time_getter.get_time_getter().get_time() + ban_duration1).unwrap()
    );

    peerdb.ban(address.as_bannable(), ban_duration2);

    // The address is banned for ban_duration2.
    assert!(peerdb.is_address_banned(&address.as_bannable()));
    let banned_addresses = peerdb.storage.transaction_ro().unwrap().get_banned_addresses().unwrap();
    assert_eq!(banned_addresses.len(), 1);
    assert_eq!(banned_addresses[0].0, address.as_bannable());
    assert_eq!(
        banned_addresses[0].1,
        (time_getter.get_time_getter().get_time() + ban_duration2).unwrap()
    );

    assert_addr_consistency(&peerdb);
}

// Ban the peer for Duration::MAX; the ban end time should be the maximum possible time.
#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn ban_for_max_duration(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let db_store = peerdb_inmemory_store();
    let time_getter = BasicTestTimeGetter::new();
    let chain_config = create_unit_test_config();
    let mut peerdb = PeerDb::<_>::new(
        &chain_config,
        Arc::new(test_p2p_config()),
        time_getter.get_time_getter(),
        db_store,
        &mut rng,
    )
    .unwrap();

    let address = TestAddressMaker::new_random_address(&mut rng);

    peerdb.ban(address.as_bannable(), Duration::MAX);

    // The address is banned until the maximum possible time.
    assert!(peerdb.is_address_banned(&address.as_bannable()));
    let banned_addresses = peerdb.storage.transaction_ro().unwrap().get_banned_addresses().unwrap();
    assert_eq!(banned_addresses.len(), 1);
    assert_eq!(banned_addresses[0].0, address.as_bannable());
    assert_eq!(
        banned_addresses[0].1,
        Time::from_duration_since_epoch(Duration::MAX)
    );

    assert_addr_consistency(&peerdb);
}

// Discourage the peer, check that it's discouraged.
// Wait for the duration of the discouragement, check that it's no longer discouraged.
#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn discourage_peer(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let db_store = peerdb_inmemory_store();
    let time_getter = BasicTestTimeGetter::new();
    let chain_config = create_unit_test_config();
    let discouragement_duration = Duration::from_secs(60);
    let mut peerdb = PeerDb::<_>::new(
        &chain_config,
        Arc::new(test_p2p_config_with_ban_config(BanConfig {
            discouragement_duration: discouragement_duration.into(),
            discouragement_threshold: Default::default(),
        })),
        time_getter.get_time_getter(),
        db_store,
        &mut rng,
    )
    .unwrap();

    let address = TestAddressMaker::new_random_address(&mut rng);
    peerdb.discourage(address.as_bannable());

    // The address is discouraged.
    assert!(peerdb.is_address_discouraged(&address.as_bannable()));
    let discouraged_addresses =
        peerdb.storage.transaction_ro().unwrap().get_discouraged_addresses().unwrap();
    assert_eq!(discouraged_addresses.len(), 1);
    assert_eq!(discouraged_addresses[0].0, address.as_bannable());
    assert_eq!(
        discouraged_addresses[0].1,
        (time_getter.get_time_getter().get_time() + discouragement_duration).unwrap()
    );

    // But not banned.
    assert!(!peerdb.is_address_banned(&address.as_bannable()));
    let banned_addresses = peerdb.storage.transaction_ro().unwrap().get_banned_addresses().unwrap();
    assert_eq!(banned_addresses.len(), 0);

    time_getter.advance_time(discouragement_duration);

    // Discouraged addresses are updated in the `heartbeat` function
    peerdb.heartbeat();

    // The address is no longer discouraged.
    assert!(!peerdb.is_address_discouraged(&address.as_bannable()));
    let discouraged_addresses =
        peerdb.storage.transaction_ro().unwrap().get_discouraged_addresses().unwrap();
    assert_eq!(discouraged_addresses.len(), 0);

    // And still not banned.
    assert!(!peerdb.is_address_banned(&address.as_bannable()));
    let banned_addresses = peerdb.storage.transaction_ro().unwrap().get_banned_addresses().unwrap();
    assert_eq!(banned_addresses.len(), 0);

    assert_addr_consistency(&peerdb);
}

#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn undiscourage_peer_manually(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let db_store = peerdb_inmemory_store();
    let time_getter = BasicTestTimeGetter::new();
    let chain_config = create_unit_test_config();
    let discouragement_duration = Duration::from_secs(60);
    let mut peerdb = PeerDb::<_>::new(
        &chain_config,
        Arc::new(test_p2p_config_with_ban_config(BanConfig {
            discouragement_duration: discouragement_duration.into(),
            discouragement_threshold: Default::default(),
        })),
        time_getter.get_time_getter(),
        db_store,
        &mut rng,
    )
    .unwrap();

    let address = TestAddressMaker::new_random_address(&mut rng);
    peerdb.discourage(address.as_bannable());

    // The address is discouraged.
    assert!(peerdb.is_address_discouraged(&address.as_bannable()));
    let discouraged_addresses =
        peerdb.storage.transaction_ro().unwrap().get_discouraged_addresses().unwrap();
    assert_eq!(discouraged_addresses.len(), 1);
    assert_eq!(discouraged_addresses[0].0, address.as_bannable());
    assert_eq!(
        discouraged_addresses[0].1,
        (time_getter.get_time_getter().get_time() + discouragement_duration).unwrap()
    );

    peerdb.undiscourage(&address.as_bannable()).unwrap();

    // The address is no longer discouraged.
    assert!(!peerdb.is_address_discouraged(&address.as_bannable()));
    let discouraged_addresses =
        peerdb.storage.transaction_ro().unwrap().get_discouraged_addresses().unwrap();
    assert_eq!(discouraged_addresses.len(), 0);

    assert_addr_consistency(&peerdb);
}

// Discourage the peer, wait for some time then discourage it again. The discouragement duration
// should be refreshed.
#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn discourage_peer_twice(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let db_store = peerdb_inmemory_store();
    let time_getter = BasicTestTimeGetter::new();
    let chain_config = create_unit_test_config();
    let discouragement_duration = Duration::from_secs(60);
    let mut peerdb = PeerDb::<_>::new(
        &chain_config,
        Arc::new(test_p2p_config_with_ban_config(BanConfig {
            discouragement_duration: discouragement_duration.into(),
            discouragement_threshold: Default::default(),
        })),
        time_getter.get_time_getter(),
        db_store,
        &mut rng,
    )
    .unwrap();

    let address = TestAddressMaker::new_random_address(&mut rng);

    peerdb.discourage(address.as_bannable());

    // The address is discouraged for discouragement_duration.
    assert!(peerdb.is_address_discouraged(&address.as_bannable()));
    let discouraged_addresses =
        peerdb.storage.transaction_ro().unwrap().get_discouraged_addresses().unwrap();
    assert_eq!(discouraged_addresses.len(), 1);
    assert_eq!(discouraged_addresses[0].0, address.as_bannable());
    assert_eq!(
        discouraged_addresses[0].1,
        (time_getter.get_time_getter().get_time() + discouragement_duration).unwrap()
    );

    time_getter.advance_time(discouragement_duration / 2);

    // The peer is still discouraged, the remaining duration is discouragement_duration/2.
    assert!(peerdb.is_address_discouraged(&address.as_bannable()));
    let discouraged_addresses =
        peerdb.storage.transaction_ro().unwrap().get_discouraged_addresses().unwrap();
    assert_eq!(discouraged_addresses.len(), 1);
    assert_eq!(discouraged_addresses[0].0, address.as_bannable());
    assert_eq!(
        discouraged_addresses[0].1,
        (time_getter.get_time_getter().get_time() + discouragement_duration / 2).unwrap()
    );

    // Discourage it the second time
    peerdb.discourage(address.as_bannable());

    // The address is again discouraged for the full discouragement_duration.
    assert!(peerdb.is_address_discouraged(&address.as_bannable()));
    let discouraged_addresses =
        peerdb.storage.transaction_ro().unwrap().get_discouraged_addresses().unwrap();
    assert_eq!(discouraged_addresses.len(), 1);
    assert_eq!(discouraged_addresses[0].0, address.as_bannable());
    assert_eq!(
        discouraged_addresses[0].1,
        (time_getter.get_time_getter().get_time() + discouragement_duration).unwrap()
    );

    assert_addr_consistency(&peerdb);
}

// Discourage the peer for Duration::MAX; the discouragement end time should be
// the maximum possible time.
#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn discourage_for_max_duration(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let db_store = peerdb_inmemory_store();
    let time_getter = BasicTestTimeGetter::new();
    let chain_config = create_unit_test_config();
    let mut peerdb = PeerDb::<_>::new(
        &chain_config,
        Arc::new(test_p2p_config_with_ban_config(BanConfig {
            discouragement_duration: Duration::MAX.into(),
            discouragement_threshold: Default::default(),
        })),
        time_getter.get_time_getter(),
        db_store,
        &mut rng,
    )
    .unwrap();

    let address = TestAddressMaker::new_random_address(&mut rng);
    peerdb.discourage(address.as_bannable());

    // The address is discouraged until the maximum possible time.
    assert!(peerdb.is_address_discouraged(&address.as_bannable()));
    let discouraged_addresses =
        peerdb.storage.transaction_ro().unwrap().get_discouraged_addresses().unwrap();
    assert_eq!(discouraged_addresses.len(), 1);
    assert_eq!(discouraged_addresses[0].0, address.as_bannable());
    assert_eq!(
        discouraged_addresses[0].1,
        Time::from_duration_since_epoch(Duration::MAX)
    );

    assert_addr_consistency(&peerdb);
}

#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn connected_unreachable(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let db_store = peerdb_inmemory_store();
    let time_getter = BasicTestTimeGetter::new();
    let p2p_config = Arc::new(test_p2p_config());
    let chain_config = create_unit_test_config();
    let mut peerdb = PeerDb::new(
        &chain_config,
        p2p_config,
        time_getter.get_time_getter(),
        db_store,
        &mut rng,
    )
    .unwrap();

    let address = TestAddressMaker::new_random_address(&mut rng).into();
    peerdb.peer_discovered(address);
    peerdb.report_outbound_failure(address, &mut rng);
    assert!(peerdb.addresses.get(&address).unwrap().is_unreachable());

    // PeerManager attempts a connection to a currently unreachable node and the connection succeeds.
    // PeerDb should process that normally.
    let peer_role = OutboundPeerRole::iter().choose(&mut rng).unwrap();
    peerdb.outbound_peer_connected(address, peer_role, &mut rng);
    assert!(peerdb.addresses.get(&address).unwrap().is_connected());

    assert_addr_consistency(&peerdb);
}

#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn connected_unknown(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let db_store = peerdb_inmemory_store();
    let time_getter = BasicTestTimeGetter::new();
    let chain_config = create_unit_test_config();
    let p2p_config = Arc::new(test_p2p_config());
    let mut peerdb = PeerDb::new(
        &chain_config,
        p2p_config,
        time_getter.get_time_getter(),
        db_store,
        &mut rng,
    )
    .unwrap();

    let address = TestAddressMaker::new_random_address(&mut rng).into();

    // PeerManager attempts a connection to some unknown node and the connection succeeds.
    // PeerDb should process that normally.
    let peer_role = OutboundPeerRole::iter().choose(&mut rng).unwrap();
    peerdb.outbound_peer_connected(address, peer_role, &mut rng);
    assert!(peerdb.addresses.get(&address).unwrap().is_connected());

    assert_addr_consistency(&peerdb);
}

#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn anchor_peers(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let db_store = peerdb_inmemory_store();
    let time_getter = BasicTestTimeGetter::new();
    let chain_config = create_unit_test_config();
    let p2p_config = Arc::new(test_p2p_config());

    let mut peerdb = PeerDb::new(
        &chain_config,
        Arc::clone(&p2p_config),
        time_getter.get_time_getter(),
        db_store,
        &mut rng,
    )
    .unwrap();

    let mut anchors = [
        TestAddressMaker::new_random_address(&mut rng).into(),
        TestAddressMaker::new_random_address(&mut rng).into(),
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();

    peerdb.set_anchors(anchors.clone());
    assert_eq!(*peerdb.anchors(), anchors);

    let new_address = TestAddressMaker::new_random_address(&mut rng).into();
    anchors.insert(new_address);
    peerdb.set_anchors(anchors.clone());
    assert_eq!(*peerdb.anchors(), anchors);

    let mut peerdb = PeerDb::new(
        &chain_config,
        Arc::clone(&p2p_config),
        time_getter.get_time_getter(),
        peerdb.storage,
        &mut rng,
    )
    .unwrap();
    assert_eq!(*peerdb.anchors(), anchors);

    anchors.remove(&new_address);
    peerdb.set_anchors(anchors.clone());
    assert_eq!(*peerdb.anchors(), anchors);
    let peerdb = PeerDb::new(
        &chain_config,
        Arc::clone(&p2p_config),
        time_getter.get_time_getter(),
        peerdb.storage,
        &mut rng,
    )
    .unwrap();
    assert_eq!(*peerdb.anchors(), anchors);

    assert_addr_consistency(&peerdb);
}

// Call 'remove_address' on new and tried addresses, check that the db is in a consistent state.
#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn remove_addr(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let db_store = peerdb_inmemory_store();
    let time_getter = BasicTestTimeGetter::new();
    let chain_config = create_unit_test_config();
    let p2p_config = Arc::new(test_p2p_config_with_peer_db_config(PeerDbConfig {
        addr_tables_bucket_size: 10.into(),
        new_addr_table_bucket_count: 10.into(),
        tried_addr_table_bucket_count: 10.into(),
        salt: Some(Salt::new_random(&mut rng)),
    }));

    let mut peerdb = PeerDb::new(
        &chain_config,
        Arc::clone(&p2p_config),
        time_getter.get_time_getter(),
        db_store,
        &mut rng,
    )
    .unwrap();

    let addr_count = 10;

    let new_addrs = make_non_colliding_addresses(&[new_addr_table(&peerdb)], addr_count, &mut rng);
    let tried_addrs =
        make_non_colliding_addresses(&[tried_addr_table(&peerdb)], addr_count, &mut rng);

    let (new_addrs_to_remove, new_addrs_to_keep) = split_in_two_sets(&new_addrs, &mut rng);
    let (tried_addrs_to_remove, tried_addrs_to_keep) = split_in_two_sets(&tried_addrs, &mut rng);

    // Reserved addresses are often treated differently, so mark two of the to-remove addresses
    // as reserved.
    peerdb.add_reserved_node(*new_addrs_to_remove.first().unwrap(), &mut rng);
    peerdb.add_reserved_node(*tried_addrs_to_remove.first().unwrap(), &mut rng);

    for addr in &new_addrs {
        peerdb.peer_discovered(*addr);
    }

    for addr in &tried_addrs {
        let peer_role = OutboundPeerRole::iter().choose(&mut rng).unwrap();
        peerdb.outbound_peer_connected(*addr, peer_role, &mut rng);
    }

    for addr in new_addrs_to_remove.iter().chain(tried_addrs_to_remove.iter()) {
        peerdb.remove_address(addr);
    }

    let new_addrs_remaining = new_addr_table(&peerdb).addr_iter().copied().collect::<BTreeSet<_>>();
    let tried_addrs_remaining =
        tried_addr_table(&peerdb).addr_iter().copied().collect::<BTreeSet<_>>();
    assert_eq_sets(new_addrs_remaining.iter(), new_addrs_to_keep.iter());
    assert_eq_sets(tried_addrs_remaining.iter(), tried_addrs_to_keep.iter());
    assert_addr_consistency(&peerdb);
}

// Generate some Unreachable addresses, check that they are removed by 'heartbeat' once the
// corresponding conditions are met.
#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn remove_unreachable(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let db_store = peerdb_inmemory_store();
    let time_getter = BasicTestTimeGetter::new();
    let chain_config = create_unit_test_config();
    let p2p_config = Arc::new(test_p2p_config_with_peer_db_config(PeerDbConfig {
        addr_tables_bucket_size: 10.into(),
        new_addr_table_bucket_count: 10.into(),
        tried_addr_table_bucket_count: 10.into(),
        salt: Some(Salt::new_random(&mut rng)),
    }));

    let mut peerdb = PeerDb::new(
        &chain_config,
        Arc::clone(&p2p_config),
        time_getter.get_time_getter(),
        db_store,
        &mut rng,
    )
    .unwrap();

    let addr_count = 10;

    let new_addrs = make_non_colliding_addresses(&[new_addr_table(&peerdb)], addr_count, &mut rng);
    let tried_addrs =
        make_non_colliding_addresses(&[tried_addr_table(&peerdb)], addr_count, &mut rng);
    let tried_addrs_as_set = tried_addrs.iter().copied().collect::<BTreeSet<_>>();

    for addr in &new_addrs {
        peerdb.peer_discovered(*addr);
    }

    for addr in &tried_addrs {
        let peer_role = OutboundPeerRole::iter().choose(&mut rng).unwrap();
        peerdb.outbound_peer_connected(*addr, peer_role, &mut rng);
    }

    assert_eq!(new_addr_table(&peerdb).addr_count(), addr_count);
    assert_eq!(tried_addr_table(&peerdb).addr_count(), addr_count);
    assert_addr_consistency(&peerdb);

    let (new_addrs_unreachable, new_addrs_reachable) = split_in_two_sets(&new_addrs, &mut rng);
    let (tried_addrs_unreachable, tried_addrs_reachable) =
        split_in_two_sets(&tried_addrs, &mut rng);

    for addr in &new_addrs_unreachable {
        peerdb.report_outbound_failure(*addr, &mut rng);
    }

    for addr in &tried_addrs_unreachable {
        peerdb.outbound_peer_disconnected(*addr, &mut rng);
        peerdb.report_outbound_failure(*addr, &mut rng);
    }

    assert_addr_consistency(&peerdb);

    time_getter.advance_time(PURGE_UNREACHABLE_TIME);
    peerdb.heartbeat();

    // The failed "new" addresses have been removed, but the "tried" ones are still there, because
    // they were reachable once.
    let new_addrs_remaining = new_addr_table(&peerdb).addr_iter().copied().collect::<BTreeSet<_>>();
    let tried_addrs_remaining =
        tried_addr_table(&peerdb).addr_iter().copied().collect::<BTreeSet<_>>();
    assert_eq_sets(new_addrs_remaining.iter(), new_addrs_reachable.iter());
    assert_eq_sets(tried_addrs_remaining.iter(), tried_addrs_as_set.iter());
    assert_addr_consistency(&peerdb);

    // Call report_outbound_failure until the fail count reaches the limit.
    for addr in &tried_addrs_unreachable {
        for _ in 0..PURGE_REACHABLE_FAIL_COUNT - 1 {
            peerdb.report_outbound_failure(*addr, &mut rng);
        }
    }

    time_getter.advance_time(PURGE_UNREACHABLE_TIME);
    peerdb.heartbeat();

    // Now the failed "tried" addresses are also removed.
    let new_addrs_remaining = new_addr_table(&peerdb).addr_iter().copied().collect::<BTreeSet<_>>();
    let tried_addrs_remaining =
        tried_addr_table(&peerdb).addr_iter().copied().collect::<BTreeSet<_>>();
    assert_eq_sets(new_addrs_remaining.iter(), new_addrs_reachable.iter());
    assert_eq_sets(tried_addrs_remaining.iter(), tried_addrs_reachable.iter());
    assert_addr_consistency(&peerdb);
}

// Check that "new" addresses are correctly evicted from the table when the address count limit
// is exceeded.
#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn new_addr_count_limit(#[case] seed: Seed, #[values(true, false)] use_reserved_nodes: bool) {
    let mut rng = make_seedable_rng(seed);

    let db_store = peerdb_inmemory_store();
    let time_getter = BasicTestTimeGetter::new();
    let chain_config = create_unit_test_config();

    let bucket_size = 10;
    let bucket_count = 10;
    let max_addrs_in_one_table = bucket_count * bucket_size;
    let p2p_config = Arc::new(test_p2p_config_with_peer_db_config(PeerDbConfig {
        addr_tables_bucket_size: bucket_size.into(),
        new_addr_table_bucket_count: bucket_count.into(),
        tried_addr_table_bucket_count: bucket_count.into(),
        salt: Some(Salt::new_random(&mut rng)),
    }));

    let mut peerdb = PeerDb::new(
        &chain_config,
        Arc::clone(&p2p_config),
        time_getter.get_time_getter(),
        db_store,
        &mut rng,
    )
    .unwrap();

    assert_eq!(new_addr_table(&peerdb).addr_count(), 0);
    assert_eq!(tried_addr_table(&peerdb).addr_count(), 0);

    for i in 0..max_addrs_in_one_table * 10 {
        let addr = make_random_address(&mut rng);

        if use_reserved_nodes && i % 3 == 0 {
            peerdb.add_reserved_node(addr, &mut rng);
        }

        peerdb.peer_discovered(addr);

        if use_reserved_nodes && i % 3 == 1 {
            peerdb.add_reserved_node(addr, &mut rng);
        }

        let new_addr_count = new_addr_table(&peerdb).addr_count();

        if !use_reserved_nodes || i >= 3 {
            assert!(new_addr_count > 0);
        }

        assert!(new_addr_count <= max_addrs_in_one_table);
        assert_eq!(tried_addr_table(&peerdb).addr_count(), 0);
        assert_addr_consistency(&peerdb);
    }
}

// Check that "tried" addresses are correctly evicted from the table when the address count limit
// is exceeded.
#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn tried_addr_count_limit(#[case] seed: Seed, #[values(true, false)] use_reserved_nodes: bool) {
    let mut rng = make_seedable_rng(seed);

    let db_store = peerdb_inmemory_store();
    let time_getter = BasicTestTimeGetter::new();
    let chain_config = create_unit_test_config();

    let bucket_size = 10;
    let bucket_count = 10;
    let max_addrs_in_one_table = bucket_count * bucket_size;
    let p2p_config = Arc::new(test_p2p_config_with_peer_db_config(PeerDbConfig {
        addr_tables_bucket_size: bucket_size.into(),
        new_addr_table_bucket_count: bucket_count.into(),
        tried_addr_table_bucket_count: bucket_count.into(),
        salt: Some(Salt::new_random(&mut rng)),
    }));

    let mut peerdb = PeerDb::new(
        &chain_config,
        Arc::clone(&p2p_config),
        time_getter.get_time_getter(),
        db_store,
        &mut rng,
    )
    .unwrap();

    assert_eq!(new_addr_table(&peerdb).addr_count(), 0);
    assert_eq!(tried_addr_table(&peerdb).addr_count(), 0);

    for i in 0..max_addrs_in_one_table * 10 {
        let addr = make_random_address(&mut rng);

        if use_reserved_nodes && i % 3 == 0 {
            peerdb.add_reserved_node(addr, &mut rng);
        }

        let peer_role = OutboundPeerRole::iter().choose(&mut rng).unwrap();
        peerdb.outbound_peer_connected(addr, peer_role, &mut rng);

        if use_reserved_nodes && i % 3 == 1 {
            peerdb.add_reserved_node(addr, &mut rng);
        }

        let tried_addr_count = tried_addr_table(&peerdb).addr_count();
        assert!(tried_addr_count > 0);
        assert!(tried_addr_count <= max_addrs_in_one_table);
        assert!(new_addr_table(&peerdb).addr_count() <= max_addrs_in_one_table);
        assert_addr_consistency(&peerdb);
    }
}

// Check that `select_non_reserved_outbound_addresses` selects roughly the same number of new and
// tried addresses, even if the number of existing addresses differ significantly.
// Note that this test can't be random, so we choose a predefined seed for it and repeat the
// body several times.
#[tracing::instrument]
#[rstest]
#[trace]
fn new_tried_addr_selection_frequency() {
    let mut rng = make_seedable_rng(Seed(123));

    let bucket_size = 1000;
    let bucket_count = 100;
    let addr_count1 = 1000;
    let addr_count2 = 100;
    let count_to_select_range = 50..100;
    let empty_addr_groups_set = BTreeSet::<_>::new();

    for _ in 0..3 {
        for (new_addr_count, tried_addr_count) in
            [(addr_count1, addr_count2), (addr_count2, addr_count1)]
        {
            let db_store = peerdb_inmemory_store();
            let time_getter = BasicTestTimeGetter::new();
            let chain_config = create_unit_test_config();

            let p2p_config = Arc::new(test_p2p_config_with_peer_db_config(PeerDbConfig {
                addr_tables_bucket_size: bucket_size.into(),
                new_addr_table_bucket_count: bucket_count.into(),
                tried_addr_table_bucket_count: bucket_count.into(),
                salt: Some(Salt::new_random(&mut rng)),
            }));

            let mut peerdb = PeerDb::new(
                &chain_config,
                Arc::clone(&p2p_config),
                time_getter.get_time_getter(),
                db_store,
                &mut rng,
            )
            .unwrap();
            // We'll be adding lots of addresses and the checks will cause a huge slowdown.
            peerdb.address_tables.set_should_check_consistency(false);

            let new_addrs = make_non_colliding_addresses(
                &[peerdb.address_tables.new_addr_table()],
                new_addr_count,
                &mut rng,
            );
            let tried_addrs = make_non_colliding_addresses(
                &[peerdb.address_tables.tried_addr_table()],
                tried_addr_count,
                &mut rng,
            );

            for addr in new_addrs {
                peerdb.peer_discovered(addr);
            }
            for addr in tried_addrs {
                let peer_role = OutboundPeerRole::iter().choose(&mut rng).unwrap();
                peerdb.outbound_peer_connected(addr, peer_role, &mut rng);

                // Mark the address as disconnected, otherwise it won't be selected by
                // select_non_reserved_outbound_addresses.
                peerdb.outbound_peer_disconnected(addr, &mut rng);
            }

            // Advance time, so that previously connected addresses can be selected again.
            time_getter.advance_time(address_data::MAX_DELAY_REACHABLE);

            let mut total_selected_new_addrs = 0;
            let mut total_selected_tried_addrs = 0;
            for _ in 0..100 {
                let count_to_select = rng.random_range(count_to_select_range.clone());
                let selected_addrs = peerdb.select_non_reserved_outbound_addresses(
                    &empty_addr_groups_set,
                    &|_| true,
                    count_to_select,
                    &mut rng,
                );

                let mut selected_new_addrs = 0;
                let mut selected_tried_addrs = 0;

                for addr in selected_addrs {
                    let is_in_new = peerdb.address_tables.is_in_new(&addr);
                    let is_in_tried = peerdb.address_tables.is_in_tried(&addr);

                    // Sanity check
                    assert_ne!(is_in_new, is_in_tried);

                    if is_in_new {
                        selected_new_addrs += 1;
                    } else {
                        selected_tried_addrs += 1;
                    }
                }

                total_selected_new_addrs += selected_new_addrs;
                total_selected_tried_addrs += selected_tried_addrs;
            }

            let min = std::cmp::min(total_selected_new_addrs, total_selected_tried_addrs);
            let max = std::cmp::max(total_selected_new_addrs, total_selected_tried_addrs);
            let ratio = max as f64 / min as f64;
            assert!(ratio <= 1.1);
        }
    }
}

fn assert_eq_sets<T, I1, I2>(iter1: I1, iter2: I2)
where
    I1: Iterator<Item = T>,
    I2: Iterator<Item = T>,
    T: Eq + Debug,
{
    assert_eq!(iter1.zip_eq(iter2).find(|(val1, val2)| val1 != val2), None);
}

fn assert_eq_sets_if_not_in<T, I1, I2>(iter1: I1, iter2: I2, items_to_ignore: &BTreeSet<T>)
where
    I1: Iterator<Item = T>,
    I2: Iterator<Item = T>,
    T: Eq + Ord + Debug,
{
    assert_eq_sets(
        iter1.filter(|a| !items_to_ignore.contains(a)),
        iter2.filter(|a| !items_to_ignore.contains(a)),
    );
}

/// Split the passed items into two sets of random (but usually roughly equal) sizes.
/// The first set is guaranteed to be non-empty (unless `items` is itself empty).
fn split_in_two_sets<T>(items: &[T], rng: &mut impl Rng) -> (BTreeSet<T>, BTreeSet<T>)
where
    T: Eq + Ord + Clone,
{
    let mut first = BTreeSet::new();
    let mut second = BTreeSet::new();

    for (idx, item) in items.iter().enumerate() {
        let is_last = idx == items.len() - 1;
        if rng.random::<u32>() % 2 == 0 || (is_last && first.is_empty()) {
            first.insert(item.clone());
        } else {
            second.insert(item.clone());
        }
    }

    (first, second)
}

fn assert_addr_consistency<S: PeerDbStorage>(peerdb: &PeerDb<S>) {
    // Check that addresses in the new table are distinct.
    let new_addr_count = new_addr_table(peerdb).addr_count();
    let new_addrs = new_addr_table(peerdb).addr_iter().copied().collect::<BTreeSet<_>>();
    assert_eq!(new_addrs.len(), new_addr_count);
    // Check that addresses in the tried table are distinct.
    let tried_addr_count = tried_addr_table(peerdb).addr_count();
    let tried_addrs = tried_addr_table(peerdb).addr_iter().copied().collect::<BTreeSet<_>>();
    assert_eq!(tried_addrs.len(), tried_addr_count);
    // Check that the tables are disjoint.
    assert!(new_addrs.is_disjoint(&tried_addrs));

    let addrs_in_both_tables = new_addrs.union(&tried_addrs).copied().collect::<BTreeSet<_>>();
    let db_addrs = {
        let tx = peerdb.storage.transaction_ro().unwrap();
        tx.get_known_addresses().unwrap().iter().copied().collect::<BTreeMap<_, _>>()
    };

    // Addresses in the db and in peerdb.addresses are the same, if not taking "reserved"
    // ones into account.
    assert_eq_sets_if_not_in(
        db_addrs.keys().copied(),
        peerdb.addresses.keys().copied(),
        &peerdb.reserved_nodes,
    );

    // Addresses in the db and in the tables are the same, if not taking "reserved"
    // ones into account.
    assert_eq_sets_if_not_in(
        db_addrs.keys().copied(),
        addrs_in_both_tables.iter().copied(),
        &peerdb.reserved_nodes,
    );

    // Check that all "reserved" addresses are also in peerdb.addresses.
    for addr in &peerdb.reserved_nodes {
        assert!(peerdb.addresses.contains_key(addr));
    }

    // Check that addresses in a table are represented in the db with the correct "state".
    for addr in &new_addrs {
        assert_eq!(*db_addrs.get(addr).unwrap(), KnownAddressState::New);
    }
    for addr in &tried_addrs {
        assert_eq!(*db_addrs.get(addr).unwrap(), KnownAddressState::Tried);
    }
}

fn new_addr_table<S>(peerdb: &PeerDb<S>) -> &Table {
    peerdb.address_tables.new_addr_table()
}

fn tried_addr_table<S>(peerdb: &PeerDb<S>) -> &Table {
    peerdb.address_tables.tried_addr_table()
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn normalize_legacy_mapped_address_keys_reports_whether_it_rewrote(#[case] seed: Seed) {
    use crate::peer_manager::peerdb::storage::PeerDbStorageWrite;
    use crate::peer_manager::peerdb::storage_impl::{DBBannedAddresses, DBKnownAddresses};
    use crate::peer_manager::peerdb::{CURRENT_STORAGE_VERSION, salt::Salt};
    use crate::peer_manager::peerdb_common::storage::TransactionRw as _;

    let mut rng = make_seedable_rng(seed);
    let db_store = peerdb_inmemory_store();

    {
        let mut tx = db_store.transaction_rw().unwrap();
        tx.set_version(CURRENT_STORAGE_VERSION).unwrap();
        tx.set_salt(Salt::new_random(&mut rng)).unwrap();
        tx.commit().unwrap();
    }

    // A store whose keys are already canonical needs no rewrites, so the caller can
    // skip committing the migration transaction.
    {
        let mut tx = db_store.transaction_rw().unwrap();
        assert!(!tx.normalize_legacy_mapped_address_keys().unwrap());
    }

    {
        let mut tx = db_store.transaction_rw().unwrap();
        let mut known = tx.storage().get_mut::<DBKnownAddresses, _>();
        known.put("[::ffff:1.2.3.4]:12345".to_owned(), KnownAddressState::New).unwrap();
        tx.storage()
            .get_mut::<DBBannedAddresses, _>()
            .put("::ffff:1.2.3.4".to_owned(), Duration::from_secs(60))
            .unwrap();
        tx.commit().unwrap();
    }

    {
        let mut tx = db_store.transaction_rw().unwrap();
        assert!(tx.normalize_legacy_mapped_address_keys().unwrap());
        tx.commit().unwrap();
    }

    // Pin the other half of the contract: committing a `true` result persists the rewrite.
    {
        use storage::MakeMapRef as _;

        let tx = db_store.transaction_ro().unwrap();
        let known = tx.storage().get::<DBKnownAddresses, _>();
        assert!(known.get("[::ffff:1.2.3.4]:12345").unwrap().is_none());
        assert!(known.get("1.2.3.4:12345").unwrap().is_some());
        let banned = tx.storage().get::<DBBannedAddresses, _>();
        assert!(banned.get("::ffff:1.2.3.4").unwrap().is_none());
        assert!(banned.get("1.2.3.4").unwrap().is_some());
    }
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn legacy_mapped_address_rows_are_folded_on_load(#[case] seed: Seed) {
    use crate::peer_manager::peerdb::storage::PeerDbStorageWrite;
    use crate::peer_manager::peerdb::storage_impl::{DBBannedAddresses, DBKnownAddresses};
    use crate::peer_manager::peerdb::storage_load::LoadedStorage;
    use crate::peer_manager::peerdb::{CURRENT_STORAGE_VERSION, salt::Salt};
    use crate::peer_manager::peerdb_common::storage::TransactionRw as _;
    use p2p_types::{bannable_address::BannableAddress, socket_address::SocketAddress};
    use storage::MakeMapRef as _;

    let mut rng = make_seedable_rng(seed);
    let db_store = peerdb_inmemory_store();

    // Seed the store with rows keyed by the mapped spelling, as an older version could
    // have written them before the canonicalization was introduced.
    {
        let mut tx = db_store.transaction_rw().unwrap();
        tx.set_version(CURRENT_STORAGE_VERSION).unwrap();
        tx.set_salt(Salt::new_random(&mut rng)).unwrap();
        tx.storage()
            .get_mut::<DBKnownAddresses, _>()
            .put("[::ffff:1.2.3.4]:12345".to_owned(), KnownAddressState::New)
            .unwrap();
        tx.storage()
            .get_mut::<DBBannedAddresses, _>()
            .put("::ffff:1.2.3.4".to_owned(), Duration::from_secs(60))
            .unwrap();
        // A legacy mapped key that no longer parses cannot be loaded by the regular
        // read path either; the fold must drop it instead of failing every startup.
        tx.storage()
            .get_mut::<DBKnownAddresses, _>()
            .put(
                "[::ffff:not-an-address]:12345".to_owned(),
                KnownAddressState::New,
            )
            .unwrap();
        tx.storage()
            .get_mut::<DBBannedAddresses, _>()
            .put("::ffff:not-an-ip".to_owned(), Duration::from_secs(60))
            .unwrap();
        tx.commit().unwrap();
    }

    let peerdb_config = test_p2p_config().peer_manager_config.peerdb_config;
    LoadedStorage::load_storage(&db_store, &peerdb_config, &mut rng).unwrap();

    let tx = db_store.transaction_ro().unwrap();
    assert!(
        tx.storage()
            .get::<DBKnownAddresses, _>()
            .get("[::ffff:1.2.3.4]:12345")
            .unwrap()
            .is_none()
    );
    assert!(
        tx.storage()
            .get::<DBKnownAddresses, _>()
            .get("[::ffff:not-an-address]:12345")
            .unwrap()
            .is_none()
    );
    assert!(
        tx.storage()
            .get::<DBBannedAddresses, _>()
            .get("::ffff:not-an-ip")
            .unwrap()
            .is_none()
    );
    assert!(
        tx.storage()
            .get::<DBKnownAddresses, _>()
            .get("1.2.3.4:12345")
            .unwrap()
            .is_some()
    );
    assert!(
        tx.storage()
            .get::<DBBannedAddresses, _>()
            .get("::ffff:1.2.3.4")
            .unwrap()
            .is_none()
    );
    assert!(tx.storage().get::<DBBannedAddresses, _>().get("1.2.3.4").unwrap().is_some());

    // Sanity check on the canonical spellings, mirroring what the runtime writes.
    let canonical_socket: SocketAddress = "1.2.3.4:12345".parse().unwrap();
    assert_eq!(canonical_socket.to_string(), "1.2.3.4:12345");
    let canonical_bannable: BannableAddress = "1.2.3.4".parse().unwrap();
    assert_eq!(canonical_bannable.to_string(), "1.2.3.4");
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn folded_legacy_rows_merge_with_canonical_ones(#[case] seed: Seed) {
    use crate::peer_manager::peerdb::storage::PeerDbStorageWrite;
    use crate::peer_manager::peerdb::storage_impl::{
        DBAnchorAddresses, DBBannedAddresses, DBDiscouragedAddresses, DBKnownAddresses,
    };
    use crate::peer_manager::peerdb::storage_load::LoadedStorage;
    use crate::peer_manager::peerdb::{CURRENT_STORAGE_VERSION, salt::Salt};
    use crate::peer_manager::peerdb_common::storage::TransactionRw as _;
    use storage::MakeMapRef as _;

    let mut rng = make_seedable_rng(seed);
    let db_store = peerdb_inmemory_store();

    {
        let mut tx = db_store.transaction_rw().unwrap();
        tx.set_version(CURRENT_STORAGE_VERSION).unwrap();
        tx.set_salt(Salt::new_random(&mut rng)).unwrap();
        let mut known = tx.storage().get_mut::<DBKnownAddresses, _>();
        known
            .put(
                "[::ffff:1.2.3.4]:12345".to_owned(),
                KnownAddressState::Tried,
            )
            .unwrap();
        known.put("1.2.3.4:12345".to_owned(), KnownAddressState::New).unwrap();
        known.put("[::ffff:9.9.9.9]:9999".to_owned(), KnownAddressState::New).unwrap();
        known.put("9.9.9.9:9999".to_owned(), KnownAddressState::Tried).unwrap();

        let mut banned = tx.storage().get_mut::<DBBannedAddresses, _>();
        banned.put("::ffff:1.2.3.4".to_owned(), Duration::from_secs(60)).unwrap();
        banned.put("1.2.3.4".to_owned(), Duration::from_secs(120)).unwrap();
        banned.put("::ffff:5.6.7.8".to_owned(), Duration::from_secs(300)).unwrap();
        banned.put("5.6.7.8".to_owned(), Duration::from_secs(120)).unwrap();

        tx.storage()
            .get_mut::<DBDiscouragedAddresses, _>()
            .put("::ffff:7.7.7.7".to_owned(), Duration::from_secs(30))
            .unwrap();
        tx.storage()
            .get_mut::<DBDiscouragedAddresses, _>()
            .put("7.7.7.7".to_owned(), Duration::from_secs(90))
            .unwrap();
        tx.storage()
            .get_mut::<DBAnchorAddresses, _>()
            .put("[::ffff:8.8.8.8]:8888".to_owned(), ())
            .unwrap();
        tx.commit().unwrap();
    }

    let peerdb_config = test_p2p_config().peer_manager_config.peerdb_config;
    LoadedStorage::load_storage(&db_store, &peerdb_config, &mut rng).unwrap();

    let tx = db_store.transaction_ro().unwrap();
    // The legacy Tried state merges over the canonical New state.
    assert_eq!(
        tx.storage()
            .get::<DBKnownAddresses, _>()
            .get("1.2.3.4:12345")
            .unwrap()
            .unwrap()
            .decode(),
        KnownAddressState::Tried
    );
    // The reverse pair: a legacy New row must not downgrade a canonical Tried row.
    assert_eq!(
        tx.storage()
            .get::<DBKnownAddresses, _>()
            .get("9.9.9.9:9999")
            .unwrap()
            .unwrap()
            .decode(),
        KnownAddressState::Tried
    );
    assert!(
        tx.storage()
            .get::<DBKnownAddresses, _>()
            .get("[::ffff:1.2.3.4]:12345")
            .unwrap()
            .is_none()
    );

    // The same merge rule applies to ban rows: the later unban time wins, regardless of
    // whether it comes from the legacy or the canonical row.
    assert_eq!(
        tx.storage()
            .get::<DBBannedAddresses, _>()
            .get("1.2.3.4")
            .unwrap()
            .unwrap()
            .decode(),
        Duration::from_secs(120)
    );
    assert_eq!(
        tx.storage()
            .get::<DBBannedAddresses, _>()
            .get("5.6.7.8")
            .unwrap()
            .unwrap()
            .decode(),
        Duration::from_secs(300)
    );
    assert!(
        tx.storage()
            .get::<DBBannedAddresses, _>()
            .get("::ffff:5.6.7.8")
            .unwrap()
            .is_none()
    );
    assert!(
        tx.storage()
            .get::<DBBannedAddresses, _>()
            .get("::ffff:1.2.3.4")
            .unwrap()
            .is_none()
    );

    // Discouraged rows follow the same later-time-wins rule, and anchor rows keep
    // their unit value when folded.
    assert_eq!(
        tx.storage()
            .get::<DBDiscouragedAddresses, _>()
            .get("7.7.7.7")
            .unwrap()
            .unwrap()
            .decode(),
        Duration::from_secs(90)
    );
    assert!(
        tx.storage()
            .get::<DBDiscouragedAddresses, _>()
            .get("::ffff:7.7.7.7")
            .unwrap()
            .is_none()
    );
    assert!(
        tx.storage()
            .get::<DBAnchorAddresses, _>()
            .get("8.8.8.8:8888")
            .unwrap()
            .is_some()
    );
    assert!(
        tx.storage()
            .get::<DBAnchorAddresses, _>()
            .get("[::ffff:8.8.8.8]:8888")
            .unwrap()
            .is_none()
    );
}

#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn discouraged_and_recent_offenses_respect_bounds_and_heartbeat_batches_cleanup(
    #[case] seed: Seed,
) {
    let mut rng = make_seedable_rng(seed);

    let db_store = peerdb_inmemory_store();
    let time_getter = BasicTestTimeGetter::new();
    let chain_config = create_unit_test_config();
    let discouragement_duration = Duration::from_secs(60);
    let mut peerdb = PeerDb::<_>::new(
        &chain_config,
        Arc::new(test_p2p_config_with_ban_config(BanConfig {
            discouragement_duration: discouragement_duration.into(),
            discouragement_threshold: Default::default(),
        })),
        time_getter.get_time_getter(),
        db_store,
        &mut rng,
    )
    .unwrap();

    let addr1 = TestAddressMaker::new_random_address(&mut rng).as_bannable();
    let addr2 = TestAddressMaker::new_random_address(&mut rng).as_bannable();
    let addr3 = TestAddressMaker::new_random_address(&mut rng).as_bannable();

    // Discouragement table respects its capacity limit by evicting the earliest-expiring entry.
    peerdb.discourage_with_max(addr1, 2);
    time_getter.advance_time(Duration::from_secs(5));
    peerdb.discourage_with_max(addr2, 2);
    time_getter.advance_time(Duration::from_secs(5));
    peerdb.discourage_with_max(addr3, 2);

    assert!(!peerdb.is_address_discouraged(&addr1));
    assert!(peerdb.is_address_discouraged(&addr2));
    assert!(peerdb.is_address_discouraged(&addr3));
    let stored_discouraged =
        peerdb.storage.transaction_ro().unwrap().get_discouraged_addresses().unwrap();
    assert_eq!(stored_discouraged.len(), 2);

    // Recent offenses table respects its capacity limit by evicting the oldest entry.
    peerdb.record_recent_offense_with_max(addr1, 10, 2);
    time_getter.advance_time(Duration::from_secs(1));
    peerdb.record_recent_offense_with_max(addr2, 20, 2);
    time_getter.advance_time(Duration::from_secs(1));
    peerdb.record_recent_offense_with_max(addr3, 30, 2);

    assert_eq!(peerdb.recent_offenses.len(), 2);
    assert_eq!(peerdb.inherited_recent_offense_score(&addr1), 0);
    assert_eq!(peerdb.inherited_recent_offense_score(&addr2), 10);
    assert_eq!(peerdb.inherited_recent_offense_score(&addr3), 15);

    // Heartbeat cleans up all expired discouraged and banned entries in one pass.
    peerdb.ban(addr1, Duration::from_secs(10));
    time_getter.advance_time(discouragement_duration + Duration::from_secs(1));
    peerdb.heartbeat();

    assert_eq!(peerdb.list_discouraged().count(), 0);
    assert_eq!(peerdb.list_banned().count(), 0);
    assert!(
        peerdb
            .storage
            .transaction_ro()
            .unwrap()
            .get_discouraged_addresses()
            .unwrap()
            .is_empty()
    );
    assert!(
        peerdb
            .storage
            .transaction_ro()
            .unwrap()
            .get_banned_addresses()
            .unwrap()
            .is_empty()
    );
}

#[tracing::instrument(skip(seed))]
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn discouraged_and_offenses_isolate_ipv6_prefix_64(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let db_store = peerdb_inmemory_store();
    let time_getter = BasicTestTimeGetter::new();
    let chain_config = create_unit_test_config();
    let mut peerdb = PeerDb::<_>::new(
        &chain_config,
        Arc::new(test_p2p_config()),
        time_getter.get_time_getter(),
        db_store,
        &mut rng,
    )
    .unwrap();

    // Unrelated IPv4 must never be evicted when a single IPv6 /64 rotates /128 addresses.
    let v4_addr: crate::types::bannable_address::BannableAddress = "198.51.100.5".parse().unwrap();
    peerdb.discourage_with_max(v4_addr, 12);

    let mut v6_addrs = Vec::new();
    for host in 1..=super::MAX_ENTRIES_PER_IPV6_PREFIX + 3 {
        time_getter.advance_time(Duration::from_secs(1));
        let addr: crate::types::bannable_address::BannableAddress =
            format!("2001:db8:0:1::{host}").parse().unwrap();
        peerdb.discourage_with_max(addr, 12);
        v6_addrs.push(addr);
    }

    assert!(peerdb.is_address_discouraged(&v4_addr));
    let retained_in_prefix =
        v6_addrs.iter().filter(|addr| peerdb.is_address_discouraged(addr)).count();
    assert_eq!(retained_in_prefix, super::MAX_ENTRIES_PER_IPV6_PREFIX);

    // Recent offense scores accumulate across distinct /128s inside the same /64.
    let sibling1: crate::types::bannable_address::BannableAddress =
        "2001:db8:0:2::1".parse().unwrap();
    let sibling2: crate::types::bannable_address::BannableAddress =
        "2001:db8:0:2::2".parse().unwrap();
    let sibling3: crate::types::bannable_address::BannableAddress =
        "2001:db8:0:2::3".parse().unwrap();
    assert_eq!(peerdb.record_recent_offense_with_max(sibling1, 60, 12), 60);
    assert_eq!(peerdb.record_recent_offense_with_max(sibling2, 60, 12), 120);
    assert_eq!(peerdb.inherited_recent_offense_score(&sibling3), 60);
}

#[test]
fn unban_and_undiscourage_preserve_in_memory_state_on_db_failure() {
    use std::sync::atomic::{AtomicBool, Ordering};

    use p2p_types::bannable_address::BannableAddress;

    use crate::peer_manager::{peerdb::storage::PeerDbStorageWrite, peerdb_common::TransactionRw};

    struct FailDeleteStorage<S> {
        inner: S,
        fail_deletes: Arc<AtomicBool>,
    }

    struct FailDeleteTxRw<Tx> {
        inner: Tx,
        fail_deletes: Arc<AtomicBool>,
    }

    impl<'t, S: PeerDbStorage + 'static> Transactional<'t> for FailDeleteStorage<S> {
        type TransactionRo = <S as Transactional<'t>>::TransactionRo;
        type TransactionRw = FailDeleteTxRw<<S as Transactional<'t>>::TransactionRw>;

        fn transaction_ro<'s: 't>(&'s self) -> Result<Self::TransactionRo, storage::Error> {
            self.inner.transaction_ro()
        }

        fn transaction_rw<'s: 't>(&'s self) -> Result<Self::TransactionRw, storage::Error> {
            Ok(FailDeleteTxRw {
                inner: self.inner.transaction_rw()?,
                fail_deletes: Arc::clone(&self.fail_deletes),
            })
        }
    }

    impl<Tx: TransactionRw> TransactionRw for FailDeleteTxRw<Tx> {
        fn abort(self) {
            self.inner.abort();
        }

        fn commit(self) -> Result<(), storage::Error> {
            self.inner.commit()
        }
    }

    impl<Tx: PeerDbStorageWrite> PeerDbStorageWrite for FailDeleteTxRw<Tx> {
        fn set_version(
            &mut self,
            version: crate::peer_manager::peerdb_common::StorageVersion,
        ) -> crate::Result<()> {
            self.inner.set_version(version)
        }

        fn set_salt(&mut self, salt: Salt) -> crate::Result<()> {
            self.inner.set_salt(salt)
        }

        fn add_known_address(
            &mut self,
            address: &p2p_types::socket_address::SocketAddress,
            state: KnownAddressState,
        ) -> crate::Result<()> {
            self.inner.add_known_address(address, state)
        }

        fn del_known_address(
            &mut self,
            address: &p2p_types::socket_address::SocketAddress,
        ) -> crate::Result<()> {
            self.inner.del_known_address(address)
        }

        fn add_banned_address(
            &mut self,
            address: &BannableAddress,
            time: Time,
        ) -> crate::Result<()> {
            self.inner.add_banned_address(address, time)
        }

        fn del_banned_address(&mut self, address: &BannableAddress) -> crate::Result<()> {
            if self.fail_deletes.load(Ordering::Relaxed) {
                return Err(storage::Error::Fatal(storage::error::Fatal::DatabaseCorrupted).into());
            }
            self.inner.del_banned_address(address)
        }

        fn add_discouraged_address(
            &mut self,
            address: &BannableAddress,
            time: Time,
        ) -> crate::Result<()> {
            self.inner.add_discouraged_address(address, time)
        }

        fn del_discouraged_address(&mut self, address: &BannableAddress) -> crate::Result<()> {
            if self.fail_deletes.load(Ordering::Relaxed) {
                return Err(storage::Error::Fatal(storage::error::Fatal::DatabaseCorrupted).into());
            }
            self.inner.del_discouraged_address(address)
        }

        fn add_anchor_address(
            &mut self,
            address: &p2p_types::socket_address::SocketAddress,
        ) -> crate::Result<()> {
            self.inner.add_anchor_address(address)
        }

        fn del_anchor_address(
            &mut self,
            address: &p2p_types::socket_address::SocketAddress,
        ) -> crate::Result<()> {
            self.inner.del_anchor_address(address)
        }

        fn normalize_legacy_mapped_address_keys(&mut self) -> crate::Result<bool> {
            self.inner.normalize_legacy_mapped_address_keys()
        }
    }

    impl<S: PeerDbStorage + 'static> PeerDbStorage for FailDeleteStorage<S> {}

    let mut rng = make_seedable_rng(Seed::from_entropy());
    let fail_deletes = Arc::new(AtomicBool::new(false));
    let db_store = FailDeleteStorage {
        inner: peerdb_inmemory_store(),
        fail_deletes: Arc::clone(&fail_deletes),
    };
    let time_getter = BasicTestTimeGetter::new();
    let chain_config = create_unit_test_config();
    let mut peerdb = PeerDb::<_>::new(
        &chain_config,
        Arc::new(test_p2p_config()),
        time_getter.get_time_getter(),
        db_store,
        &mut rng,
    )
    .unwrap();

    let banned_addr: BannableAddress = "198.51.100.10".parse().unwrap();
    let discouraged_addr: BannableAddress = "198.51.100.11".parse().unwrap();
    peerdb.ban(banned_addr, Duration::from_secs(600));
    peerdb.discourage(discouraged_addr);

    fail_deletes.store(true, Ordering::Relaxed);
    assert!(peerdb.unban(&banned_addr).is_err());
    assert!(peerdb.is_address_banned(&banned_addr));
    assert!(peerdb.undiscourage(&discouraged_addr).is_err());
    assert!(peerdb.is_address_discouraged(&discouraged_addr));

    fail_deletes.store(false, Ordering::Relaxed);
    peerdb.unban(&banned_addr).unwrap();
    assert!(!peerdb.is_address_banned(&banned_addr));
    peerdb.undiscourage(&discouraged_addr).unwrap();
    assert!(!peerdb.is_address_discouraged(&discouraged_addr));
    assert_eq!(
        peerdb.storage.transaction_ro().unwrap().get_banned_addresses().unwrap().len(),
        0,
    );
    assert_eq!(
        peerdb
            .storage
            .transaction_ro()
            .unwrap()
            .get_discouraged_addresses()
            .unwrap()
            .len(),
        0,
    );
}
