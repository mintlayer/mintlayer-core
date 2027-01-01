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

async fn database(name: &'static str) -> (Podman, u16, tokio_postgres::Client) {
    let (container, port) = tokio::task::spawn_blocking(move || {
        let mut pg = Podman::new(name, Container::PostgresFromDockerHub)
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
    tokio::spawn(connection);
    (container, port, client)
}

async fn uninitialized_discovery(
    cfg: Arc<ChainConfig>,
    storage: TransactionalApiServerPostgresStorage,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let owner = Address::new(&cfg, Destination::AnyoneCanSpend).unwrap();
    let state = ApiServerWebServerState {
        db: Arc::new(storage),
        chain_config: cfg,
        rpc: Arc::new(DummyRPC {}),
        cached_values: Arc::new(CachedValues {
            feerate_points: RwLock::new((get_time(), vec![])),
        }),
        time_getter: Default::default(),
        stream_events: Default::default(),
    };
    let task = tokio::spawn(async move { web_server(listener, state, true).await.unwrap() });
    let response = reqwest::get(format!("http://{addr}/api/v2/address/{owner}/orders"))
        .await
        .unwrap();
    assert_eq!(response.status(), 503);
    shutdown_task(task).await;
}

async fn restore_v31_layout(client: &tokio_postgres::Client) {
    client.batch_execute("ALTER TABLE ml.orders DROP COLUMN concluded;
        ALTER TABLE ml.latest_orders_cache DROP COLUMN concluded, DROP COLUMN conclude_destination;").await.unwrap();
    client
        .execute(
            "UPDATE ml.misc_data SET value = $1 WHERE name = 'version'",
            &[&31u32.encode()],
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn scanner_resumes_committed_order_batch() {
    if std::env::var_os("ML_CONTAINERIZED_TESTS").is_none() {
        return;
    }
    let (cfg, blocks) = history::order_history();
    let (_container, port, client) = database("MintlayerOrderBatches").await;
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
    let mut reference = BlockchainState::new(
        cfg.clone(),
        TransactionalApiServerInMemoryStorage::new(&cfg),
    );
    reference.scan_genesis(cfg.genesis_block()).await.unwrap();
    reference.scan_blocks(BlockHeight::zero(), blocks.clone()).await.unwrap();
    let expected = reference
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_all_orders(200, 0)
        .await
        .unwrap();
    assert_eq!(expected.len(), 129);

    let mut storage = connect().await.unwrap();
    // A separate compatibility run can preload a dump from the released scanner
    // into this disposable container. Ordinary CI constructs the same layout.
    if !storage.transaction_ro().await.unwrap().is_initialized().await.unwrap() {
        let mut tx = storage.transaction_rw().await.unwrap();
        tx.reinitialize_storage(&cfg).await.unwrap();
        tx.commit().await.unwrap();
        let mut scanner = BlockchainState::new(cfg.clone(), storage);
        scanner.scan_genesis(cfg.genesis_block()).await.unwrap();
        scanner.scan_blocks(BlockHeight::zero(), blocks).await.unwrap();
        drop(scanner);
        restore_v31_layout(&client).await;
        storage = connect().await.unwrap();
    }
    let tip = storage.transaction_ro().await.unwrap().get_best_block().await.unwrap();
    assert_eq!(tip.block_height(), BlockHeight::new(131));
    // Check the settings inside the migration, including final publication.
    client.batch_execute("CREATE FUNCTION check_timeouts() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF current_setting('statement_timeout') <> '15min' OR current_setting('lock_timeout') <> '5s' THEN
                RAISE EXCEPTION 'migration timeout settings missing';
            END IF;
            RETURN NEW;
        END $$;
        CREATE TRIGGER check_backfill BEFORE UPDATE ON ml.orders FOR EACH ROW EXECUTE FUNCTION check_timeouts();
        CREATE TRIGGER check_publication BEFORE UPDATE ON ml.misc_data FOR EACH ROW WHEN (NEW.name = 'version') EXECUTE FUNCTION check_timeouts();").await.unwrap();
    for remaining in [129_i64, 1] {
        let mut tx = storage.transaction_rw().await.unwrap();
        assert_eq!(tx.get_storage_version().await.unwrap(), Some(31));
        tx.upgrade_order_index().await.unwrap();
        tx.commit().await.unwrap();
        let count: i64 = client
            .query_one(
                "SELECT count(*) FROM ml.orders WHERE concluded IS NULL",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(count, remaining);
    }
    drop(storage);
    // The first attempted node connection happens only after the real scanner
    // startup has committed the final batch and published the index.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let restarted = connect().await.unwrap();
    let _lock = restarted.acquire_single_writer_lock().await.unwrap();
    tokio::select! {
        result = api_blockchain_scanner_daemon::run(&cfg, listener.local_addr().unwrap().to_string(), rpc::RpcAuthData::None, restarted) => panic!("scanner exited: {result:?}"),
        connected = tokio::time::timeout(std::time::Duration::from_secs(30), listener.accept()) => { connected.unwrap().unwrap(); }
    }
    let storage = connect().await.unwrap();
    let tx = storage.transaction_ro().await.unwrap();
    assert_eq!(tx.get_storage_version().await.unwrap(), Some(32));
    assert_eq!(tx.get_best_block().await.unwrap(), tip);
    assert_eq!(tx.get_all_orders(200, 0).await.unwrap(), expected);
    assert_eq!(
        tx.get_orders_by_destination(&Destination::AnyoneCanSpend, None, 200)
            .await
            .unwrap(),
        expected
    );
}

/// Compare a fresh scan to a restarted schema-31 upgrade of the same V0/V1 history.
pub(super) async fn check(cfg: Arc<ChainConfig>, blocks: Vec<Block>, id: OrderId) {
    let (_container, port, client) = database("MintlayerOrderUpgrade").await;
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
    uninitialized_discovery(cfg.clone(), connect().await.unwrap()).await;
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

    restore_v31_layout(&client).await;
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
}
