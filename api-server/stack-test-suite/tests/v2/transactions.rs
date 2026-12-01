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

use serde_json::Value;

use api_server_common::storage::storage_api::{
    TransactionInfo, TxAdditionalInfo, block_aux_data::BlockAuxData,
};
use api_web_server::api::json_helpers::to_tx_json_with_block_info;

use super::*;

#[tokio::test]
async fn invalid_offset() {
    let (task, response) = spawn_webserver("/api/v2/transaction?offset=asd").await;

    assert_eq!(response.status(), 400);

    let body = response.text().await.unwrap();
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();

    assert_eq!(body["error"].as_str().unwrap(), "Invalid offset");

    shutdown_task(task).await;
}

#[tokio::test]
async fn invalid_before_tx_global_index() {
    let (task, response) = spawn_webserver("/api/v2/transaction?offset_mode=asd").await;

    assert_eq!(response.status(), 400);

    let body = response.text().await.unwrap();
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();

    assert_eq!(body["error"].as_str().unwrap(), "Invalid offset mode");

    shutdown_task(task).await;
}

#[tokio::test]
async fn invalid_num_items() {
    let (task, response) = spawn_webserver("/api/v2/transaction?items=asd").await;

    assert_eq!(response.status(), 400);

    let body = response.text().await.unwrap();
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();

    assert_eq!(body["error"].as_str().unwrap(), "Invalid number of items");

    shutdown_task(task).await;
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test]
async fn invalid_num_items_max(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let more_than_max = rng.random_range(101..1000);
    let (task, response) =
        spawn_webserver(&format!("/api/v2/transaction?items={more_than_max}")).await;

    assert_eq!(response.status(), 400);

    let body = response.text().await.unwrap();
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();

    assert_eq!(body["error"].as_str().unwrap(), "Invalid number of items");

    shutdown_task(task).await;
}

/// The legacy offset pagination is capped: an offset past the documented maximum
/// is rejected as a client error whose message names the cap and points at the
/// cursor pagination, instead of making the backend produce and discard that many
/// rows per request.
#[tokio::test]
async fn offset_beyond_cap() {
    let (task, response) = spawn_webserver("/api/v2/transaction?offset=1000001&items=1").await;

    assert_eq!(response.status(), 400);

    let body = response.text().await.unwrap();
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();

    assert_eq!(
        body["error"].as_str().unwrap(),
        "Offset too large: legacy offset pagination is capped at 1000000, use cursor pagination"
    );

    shutdown_task(task).await;
}

/// The boundary value of the offset cap passes and is served as a (here empty)
/// page.
#[tokio::test]
async fn offset_at_cap_boundary() {
    let (task, response) = spawn_webserver("/api/v2/transaction?offset=1000000&items=1").await;

    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "[]");

    shutdown_task(task).await;
}

/// The absolute offset mode is exempt from the skip cap: its offset parameter is
/// a transaction global index bound the backend seeks with, not a skip count, so
/// an index past the cap is served as a (here empty) page instead of being
/// rejected.
#[tokio::test]
async fn absolute_offset_beyond_skip_cap() {
    let (task, response) =
        spawn_webserver("/api/v2/transaction?offset_mode=absolute&offset=1000001&items=1").await;

    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "[]");

    shutdown_task(task).await;
}

/// The boundary of the absolute offset mode range — the signed 64-bit range the
/// transaction index occupies in the storage — passes and is served as a (here
/// empty) page.
#[tokio::test]
async fn absolute_offset_at_index_range_boundary() {
    let (task, response) = spawn_webserver(&format!(
        "/api/v2/transaction?offset_mode=absolute&offset={}&items=1",
        i64::MAX
    ))
    .await;

    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "[]");

    shutdown_task(task).await;
}

/// A transaction global index past the signed 64-bit range of the index is
/// rejected as a client error naming the bound, instead of surfacing as the
/// storage-layer overflow this used to map to an internal server error.
#[tokio::test]
async fn absolute_offset_beyond_index_range() {
    let (task, response) = spawn_webserver(&format!(
        "/api/v2/transaction?offset_mode=absolute&offset={}&items=1",
        i64::MAX as u64 + 1
    ))
    .await;

    assert_eq!(response.status(), 400);

    let body = response.text().await.unwrap();
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();

    assert_eq!(
        body["error"].as_str().unwrap(),
        format!(
            "Offset too large: in the absolute offset mode the offset is a transaction global index, which cannot exceed {}",
            i64::MAX
        )
    );

    shutdown_task(task).await;
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test]
async fn ok(#[case] seed: Seed) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (tx, rx) = tokio::sync::oneshot::channel();

    let mut task = tokio::spawn(async move {
        let web_server_state = {
            let mut rng = make_seedable_rng(seed);
            let n_blocks = rng.random_range(3..100);
            let num_tx = rng.random_range(2..n_blocks);

            let chain_config = create_unit_test_config();

            let chainstate_blocks = {
                let mut tf = TestFramework::builder(&mut rng)
                    .with_chain_config(chain_config.clone())
                    .build();

                let chainstate_block_ids = tf
                    .create_chain_return_ids(&tf.genesis().get_id().into(), n_blocks, &mut rng)
                    .unwrap();

                let mut num_txs: usize = chainstate_block_ids
                    .iter()
                    .map(|id| {
                        let block_id = tf.to_chain_block_id(id);
                        let block = tf.block(block_id);
                        block.transactions().len()
                    })
                    .sum();

                let txs: Vec<serde_json::Value> = chainstate_block_ids
                    .windows(2)
                    .rev()
                    .enumerate()
                    .map(|(idx, ids)| {
                        let block_id = tf.to_chain_block_id(&ids[1]);
                        let block = tf.block(block_id);
                        let prev_block = tf.block(tf.to_chain_block_id(&ids[0]));
                        let prev_tx = &prev_block.transactions()[0];

                        let transaction_index = rng.random_range(0..block.transactions().len());
                        let signed_transaction = &block.transactions()[transaction_index];
                        let transaction = signed_transaction.transaction();

                        let utxos = transaction
                            .inputs()
                            .iter()
                            .map(|inp| match inp {
                                TxInput::Utxo(outpoint) => Some(
                                    prev_tx.outputs()[outpoint.output_index() as usize].clone(),
                                ),
                                TxInput::Account(_)
                                | TxInput::AccountCommand(_, _)
                                | TxInput::OrderAccountCommand(_) => None,
                            })
                            .collect();

                        let tx_global_index =
                            num_txs - block.transactions().len() + transaction_index;
                        num_txs -= block.transactions().len();
                        to_tx_json_with_block_info(
                            &TransactionInfo {
                                tx: signed_transaction.clone(),
                                additional_info: TxAdditionalInfo {
                                    input_utxos: utxos,
                                    fee: Amount::ZERO,
                                    token_decimals: BTreeMap::new(),
                                },
                            },
                            &chain_config,
                            BlockHeight::new(n_blocks as u64),
                            BlockAuxData::new(
                                block_id.into(),
                                BlockHeight::new((n_blocks - idx) as u64),
                                block.timestamp(),
                            ),
                            tx_global_index as u64,
                        )
                    })
                    .take(num_tx)
                    .collect();

                _ = tx.send(txs);

                chainstate_block_ids
                    .iter()
                    .map(|id| tf.block(tf.to_chain_block_id(id)))
                    .collect::<Vec<_>>()
            };

            let storage = {
                let mut storage = TransactionalApiServerInMemoryStorage::new(&chain_config);

                let mut db_tx = storage.transaction_rw().await.unwrap();
                db_tx.reinitialize_storage(&chain_config).await.unwrap();
                db_tx.commit().await.unwrap();

                storage
            };

            let chain_config = Arc::new(chain_config);
            let mut local_node = BlockchainState::new(Arc::clone(&chain_config), storage);
            local_node.scan_genesis(chain_config.genesis_block()).await.unwrap();
            local_node.scan_blocks(BlockHeight::new(0), chainstate_blocks).await.unwrap();

            ApiServerWebServerState {
                db: Arc::new(local_node.storage().clone_storage().await),
                chain_config: Arc::clone(&chain_config),
                rpc: Arc::new(DummyRPC {}),
                cached_values: Arc::new(CachedValues {
                    feerate_points: RwLock::new((get_time(), vec![])),
                }),
                time_getter: Default::default(),
                stream_events: Default::default(),
            }
        };

        web_server(listener, web_server_state, true).await.expect("web server failed");
    });

    let expected_transactions = rx.await.unwrap();
    let num_tx = expected_transactions.len();

    let url = format!("/api/v2/transaction?offset=0&items={num_tx}");

    let response = wait_for_web_server(&mut task, addr, &url).await;

    assert_eq!(response.status(), 200);

    let body = response.text().await.unwrap();
    eprintln!("body: {}", body);
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    let arr_body = body.as_array().unwrap();

    assert_eq!(arr_body.len(), num_tx);
    for (expected_transaction, body) in expected_transactions.iter().zip(arr_body) {
        compare_body(body, expected_transaction);
    }

    let mut rng = make_seedable_rng(seed);
    let offset = rng.random_range(1..num_tx);
    let items = num_tx - offset;
    let url = format!("/api/v2/transaction?offset={offset}&items={items}");

    let response = reqwest::get(format!("http://{}:{}{url}", addr.ip(), addr.port()))
        .await
        .unwrap();

    assert_eq!(response.status(), 200);

    let body = response.text().await.unwrap();
    eprintln!("body: {}", body);
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    let arr_body = body.as_array().unwrap();

    assert_eq!(arr_body.len(), num_tx - offset);
    for (expected_transaction, body) in expected_transactions[offset..].iter().zip(arr_body) {
        compare_body(body, expected_transaction);
    }

    // test before_tx_global_index instead of offset
    let tx_global_index = &expected_transactions[offset - 1]["tx_global_index"].as_str().unwrap();
    eprintln!("tx_global_index: '{tx_global_index}'");
    let url =
        format!("/api/v2/transaction?offset={tx_global_index}&items={items}&offset_mode=absolute");

    let response = reqwest::get(format!("http://{}:{}{url}", addr.ip(), addr.port()))
        .await
        .unwrap();

    assert_eq!(response.status(), 200);

    let body = response.text().await.unwrap();
    eprintln!("body: {}", body);
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    let arr_body = body.as_array().unwrap();

    assert_eq!(arr_body.len(), num_tx - offset);
    for (expected_transaction, body) in expected_transactions[offset..].iter().zip(arr_body) {
        compare_body(body, expected_transaction);
    }

    shutdown_task(task).await;
}

#[track_caller]
fn compare_body(body: &Value, expected_transaction: &Value) {
    assert_eq!(
        body.get("block_id").unwrap(),
        &expected_transaction["block_id"]
    );
    assert_eq!(
        body.get("version_byte").unwrap(),
        &expected_transaction["version_byte"]
    );
    assert_eq!(
        body.get("is_replaceable").unwrap(),
        &expected_transaction["is_replaceable"]
    );
    assert_eq!(body.get("flags").unwrap(), &expected_transaction["flags"]);
    assert_eq!(body.get("inputs").unwrap(), &expected_transaction["inputs"]);
    assert_eq!(
        body.get("outputs").unwrap(),
        &expected_transaction["outputs"]
    );
    assert_eq!(
        body.get("timestamp").unwrap(),
        &expected_transaction["timestamp"]
    );
    assert_eq!(
        body.get("confirmations").unwrap(),
        &expected_transaction["confirmations"]
    );
    assert_eq!(
        body.get("tx_global_index").unwrap(),
        &expected_transaction["tx_global_index"]
    );
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test]
async fn cursor_pagination(#[case] seed: Seed) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (tx, rx) = tokio::sync::oneshot::channel();

    let task = tokio::spawn(async move {
        let web_server_state = {
            let mut rng = make_seedable_rng(seed);
            let n_blocks = 10;

            let chain_config = create_unit_test_config();

            let chainstate_blocks = {
                let mut tf = TestFramework::builder(&mut rng)
                    .with_chain_config(chain_config.clone())
                    .build();

                let chainstate_block_ids = tf
                    .create_chain_return_ids(&tf.genesis().get_id().into(), n_blocks, &mut rng)
                    .unwrap();

                _ = tx.send(());

                chainstate_block_ids
                    .iter()
                    .map(|id| tf.block(tf.to_chain_block_id(id)))
                    .collect::<Vec<_>>()
            };

            let storage = {
                let mut storage = TransactionalApiServerInMemoryStorage::new(&chain_config);

                let mut db_tx = storage.transaction_rw().await.unwrap();
                db_tx.reinitialize_storage(&chain_config).await.unwrap();
                db_tx.commit().await.unwrap();

                storage
            };

            let chain_config = Arc::new(chain_config);
            let mut local_node = BlockchainState::new(Arc::clone(&chain_config), storage);
            local_node.scan_genesis(chain_config.genesis_block()).await.unwrap();
            local_node.scan_blocks(BlockHeight::new(0), chainstate_blocks).await.unwrap();

            ApiServerWebServerState {
                db: Arc::new(local_node.storage().clone_storage().await),
                chain_config: Arc::clone(&chain_config),
                rpc: Arc::new(DummyRPC {}),
                cached_values: Arc::new(CachedValues {
                    feerate_points: RwLock::new((get_time(), vec![])),
                }),
                time_getter: Default::default(),
                stream_events: Default::default(),
            }
        };

        web_server(listener, web_server_state, true).await.expect("web server failed")
    });

    let () = rx.await.unwrap();

    let get_json = |url: String| async move {
        let response = reqwest::get(format!("http://{}:{}{url}", addr.ip(), addr.port()))
            .await
            .unwrap();
        (response.status(), response.text().await.unwrap())
    };

    // the whole list, unpaged
    let (status, body) = get_json("/api/v2/transaction?offset=0&items=100".to_owned()).await;
    assert_eq!(status, 200);
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    let arr = body.as_array().unwrap();
    let expected_txs =
        arr.iter().map(|tx| tx["id"].as_str().unwrap().to_owned()).collect::<Vec<_>>();
    assert!(!expected_txs.is_empty());
    let num_tx = expected_txs.len();
    // the baseline is fetched with the server's maximum page size; a larger list
    // would be silently truncated and the comparison below would be vacuous
    assert!(
        num_tx < 100,
        "the baseline fetch was truncated by the server page cap (MAX_NUM_ITEMS)"
    );

    // the same list, walked with the cursor; the walk is bounded by the known
    // baseline length so a self-referencing cursor fails instead of hanging
    let mut url = "/api/v2/transaction?items=1&cursor=".to_owned();
    let mut paged_txs = vec![];
    loop {
        assert!(
            paged_txs.len() < num_tx,
            "the cursor walk exceeded the expected number of transactions"
        );
        let (status, body) = get_json(url.clone()).await;
        assert_eq!(status, 200);
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();

        let items = body["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        paged_txs.push(items[0]["id"].as_str().unwrap().to_owned());

        match body["next_cursor"].as_str() {
            Some(cursor) => url = format!("/api/v2/transaction?items=1&cursor={cursor}"),
            None => break,
        }
    }
    assert_eq!(paged_txs.len(), num_tx);
    assert_eq!(paged_txs, expected_txs);

    // an offset mode cannot be combined with a cursor
    {
        let (status, body) =
            get_json("/api/v2/transaction?offset_mode=legacy&cursor=xyz".to_owned()).await;
        assert_eq!(status, 400);
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["error"].as_str().unwrap(), "Bad request");
    }

    // an invalid cursor is rejected
    {
        let (status, body) = get_json("/api/v2/transaction?cursor=garbage".to_owned()).await;
        assert_eq!(status, 400);
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["error"].as_str().unwrap(), "Invalid cursor");
    }

    // a zero page size is rejected
    {
        let (status, body) = get_json("/api/v2/transaction?items=0".to_owned()).await;
        assert_eq!(status, 400);
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["error"].as_str().unwrap(), "Invalid number of items");
    }

    // a cursor minted by another endpoint is rejected instead of silently misread
    {
        let (status, tx_body) = get_json("/api/v2/transaction?items=1&cursor=".to_owned()).await;
        assert_eq!(status, 200);
        let tx_body: serde_json::Value = serde_json::from_str(&tx_body).unwrap();
        let foreign_cursor = tx_body["next_cursor"].as_str().unwrap();
        let (status, body) =
            get_json(format!("/api/v2/pool?items=1&cursor={foreign_cursor}")).await;
        assert_eq!(status, 400);
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["error"].as_str().unwrap(), "Invalid cursor");
    }

    shutdown_task(task).await;
}
