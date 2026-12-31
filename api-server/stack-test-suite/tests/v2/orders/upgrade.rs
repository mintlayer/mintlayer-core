// Copyright (c) 2026 RBB S.r.l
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

use super::*;
use api_server_backend_test_suite::podman::{Container, Podman};
use api_server_common::storage::{
    impls::postgres::TransactionalApiServerPostgresStorage,
    storage_api::{ApiServerStorageRead, ApiServerTransactionRo},
};
use common::chain::{Block, ChainConfig, OrderId};
use serialization::Encode;

/// Compare a fresh scan to a restarted schema-31 upgrade of the same V0/V1 history.
pub(super) async fn check(cfg: Arc<ChainConfig>, blocks: Vec<Block>, id: OrderId) {
    let (_container, port) = tokio::task::spawn_blocking(|| {
        let mut pg = Podman::new("MintlayerOrderUpgrade", Container::PostgresFromDockerHub)
            .with_env("POSTGRES_HOST_AUTH_METHOD", "trust")
            .with_port_mapping(None, 5432);
        pg.run();
        let port = pg.get_port_mapping(5432).unwrap();
        (pg, port)
    })
    .await
    .unwrap();
    let (client, connection) = tokio::time::timeout(std::time::Duration::from_secs(60), async {
        loop {
            if let Ok(ready) = tokio_postgres::Config::new()
                .host("127.0.0.1")
                .port(port)
                .user("postgres")
                .dbname("postgres")
                .connect(tokio_postgres::NoTls)
                .await
            {
                break ready;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
    })
    .await
    .unwrap();
    let connection = tokio::spawn(connection);
    let connect = || {
        TransactionalApiServerPostgresStorage::new(
            "127.0.0.1",
            port,
            "postgres",
            None,
            Some("postgres"),
            5,
            cfg.clone(),
        )
    };
    let mut storage = connect().await.unwrap();
    let mut tx = storage.transaction_rw().await.unwrap();
    tx.reinitialize_storage(&cfg).await.unwrap();
    tx.commit().await.unwrap();
    let mut scanner = BlockchainState::new(cfg.clone(), storage);
    scanner.scan_genesis(cfg.genesis_block()).await.unwrap();
    scanner.scan_blocks(BlockHeight::zero(), blocks).await.unwrap();
    drop(scanner);
    let mut storage = connect().await.unwrap();
    let expected = storage.transaction_ro().await.unwrap().get_order(id).await.unwrap().unwrap();
    assert!(expected.is_concluded);

    client.batch_execute("ALTER TABLE ml.orders DROP COLUMN concluded;
        ALTER TABLE ml.latest_orders_cache DROP COLUMN concluded, DROP COLUMN conclude_destination;").await.unwrap();
    client
        .execute(
            "UPDATE ml.misc_data SET value = $1 WHERE name = 'version'",
            &[&31u32.encode()],
        )
        .await
        .unwrap();
    let mut tx = storage.transaction_rw().await.unwrap();
    tx.upgrade_order_index().await.unwrap();
    tx.commit().await.unwrap();
    // A missing canonical block must stop the upgrade, not mark a row unconcluded.
    client
        .execute(
            "UPDATE ml.blocks SET block_height = NULL WHERE block_height = 5",
            &[],
        )
        .await
        .unwrap();
    let mut tx = storage.transaction_rw().await.unwrap();
    assert!(tx.upgrade_order_index().await.is_err());
    tx.rollback().await.unwrap();
    client
        .execute(
            "UPDATE ml.blocks SET block_height = 5 WHERE block_height IS NULL",
            &[],
        )
        .await
        .unwrap();
    for version in [31, 32] {
        let mut tx = storage.transaction_rw().await.unwrap();
        tx.upgrade_order_index().await.unwrap();
        assert_eq!(tx.get_storage_version().await.unwrap(), Some(version));
        tx.commit().await.unwrap();
    }
    let owner = &expected.conclude_destination;
    let tx = storage.transaction_ro().await.unwrap();
    tx.pin_snapshot().await.unwrap();
    assert_eq!(tx.get_order(id).await.unwrap().unwrap(), expected);
    assert!(tx.get_orders_by_destination(owner, None, 10).await.unwrap().is_empty());
    let mut writer = connect().await.unwrap();
    let mut rollback = writer.transaction_rw().await.unwrap();
    rollback.del_orders_above_height(BlockHeight::new(4)).await.unwrap();
    rollback.commit().await.unwrap();
    // A concurrent rollback must not change the results of a pinned page.
    assert!(tx.get_orders_by_destination(owner, None, 10).await.unwrap().is_empty());
    tx.close().await.unwrap();
    let mut tx = storage.transaction_rw().await.unwrap();
    let restored = tx.get_orders_by_destination(owner, None, 10).await.unwrap();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].0, id);
    assert!(!restored[0].1.is_concluded);
    assert_eq!(restored[0].1.ask_balance, Amount::from_atoms(9));
    let mut rng = make_seedable_rng(Seed::from_u64(502));
    let order = &restored[0].1;
    let mut expected = vec![Address::new(&cfg, id).unwrap().into_string()];
    for _ in 0..100 {
        let id = OrderId::random_using(&mut rng);
        tx.set_order_at_height(id, order, BlockHeight::new(4)).await.unwrap();
        expected.push(Address::new(&cfg, id).unwrap().into_string());
    }
    expected.sort_unstable_by(|a, b| b.cmp(a));
    let mut before = None;
    for chunk in expected.chunks(50) {
        let page = tx.get_orders_by_destination(owner, before, 50).await.unwrap();
        let ids = page
            .iter()
            .map(|(id, _)| Address::new(&cfg, *id).unwrap().into_string())
            .collect::<Vec<_>>();
        assert_eq!(ids, chunk);
        before = Some((order.creation_block_height, ids.last().unwrap().clone()));
    }
    assert!(tx.get_orders_by_destination(owner, before, 50).await.unwrap().is_empty());
    tx.rollback().await.unwrap();
    drop(client);
    connection.await.unwrap().unwrap();
}
