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

use api_web_server::api::json_helpers::amount_to_json;
use common::chain::{
    AccountCommand, AccountNonce, ChainstateUpgradeBuilder, OrderAccountCommand, OrderData,
    OrdersVersion, make_order_id,
};

use super::*;

mod discovery;
mod history;
mod upgrade;

async fn get_json(url: &str) -> serde_json::Value {
    let response = reqwest::get(url).await.unwrap();
    assert_eq!(response.status(), 200, "{url}");
    serde_json::from_str(&response.text().await.unwrap()).unwrap()
}

#[rstest]
#[case(Seed::from_entropy(), OrdersVersion::V0)]
#[case(Seed::from_entropy(), OrdersVersion::V1)]
#[trace]
#[tokio::test]
async fn create_fill_conclude_order(#[case] seed: Seed, #[case] version: OrdersVersion) {
    use common::chain::config::create_unit_test_config_builder;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (tx, rx) = tokio::sync::oneshot::channel();

    let task = tokio::spawn(async move {
        let web_server_state = {
            let mut rng = make_seedable_rng(seed);

            let chain_config = create_unit_test_config_builder()
                .chainstate_upgrades(
                    common::chain::NetUpgrades::initialize(vec![(
                        BlockHeight::zero(),
                        ChainstateUpgradeBuilder::latest().orders_version(version).build(),
                    )])
                    .expect("cannot fail"),
                )
                .build();

            let chainstate_blocks = {
                let mut tf = TestFramework::builder(&mut rng)
                    .with_chain_config(chain_config.clone())
                    .build();

                // Issue and mint some tokens to create an order with different currencies
                let tokens_amount = Amount::from_atoms(10);
                let issue_and_mint_result =
                    helpers::issue_and_mint_tokens_from_genesis(tokens_amount, &mut rng, &mut tf);

                // Create order
                let order_data = OrderData::new(
                    Destination::AnyoneCanSpend,
                    OutputValue::Coin(Amount::from_atoms(10)),
                    OutputValue::TokenV1(issue_and_mint_result.token_id, tokens_amount),
                );
                let tx_1 = TransactionBuilder::new()
                    .add_input(
                        TxInput::Utxo(issue_and_mint_result.tokens_outpoint),
                        InputWitness::NoSignature(None),
                    )
                    .add_output(TxOutput::CreateOrder(Box::new(order_data)))
                    .build();
                let order_id = make_order_id(tx_1.inputs()).unwrap();
                let tx_1_id = tx_1.transaction().get_id();

                let block1 = tf.make_block_builder().add_transaction(tx_1.clone()).build(&mut rng);
                tf.process_block(block1.clone(), BlockSource::Local).unwrap();

                // Fill order
                let fill_input = match version {
                    OrdersVersion::V0 => TxInput::AccountCommand(
                        AccountNonce::new(0),
                        AccountCommand::FillOrder(
                            order_id,
                            Amount::from_atoms(1),
                            Destination::AnyoneCanSpend,
                        ),
                    ),
                    OrdersVersion::V1 => TxInput::OrderAccountCommand(
                        OrderAccountCommand::FillOrder(order_id, Amount::from_atoms(1)),
                    ),
                };
                let tx2 = TransactionBuilder::new()
                    .add_input(
                        TxInput::Utxo(issue_and_mint_result.change_outpoint),
                        InputWitness::NoSignature(None),
                    )
                    .add_input(fill_input, InputWitness::NoSignature(None))
                    .add_output(TxOutput::Transfer(
                        OutputValue::TokenV1(issue_and_mint_result.token_id, Amount::from_atoms(1)),
                        Destination::AnyoneCanSpend,
                    ))
                    .build();
                let tx_2_id = tx2.transaction().get_id();

                let block2 = tf.make_block_builder().add_transaction(tx2).build(&mut rng);
                tf.process_block(block2.clone(), BlockSource::Local).unwrap();

                // Conclude order
                let conclude_input = match version {
                    OrdersVersion::V0 => TxInput::AccountCommand(
                        AccountNonce::new(1),
                        AccountCommand::ConcludeOrder(order_id),
                    ),
                    OrdersVersion::V1 => {
                        TxInput::OrderAccountCommand(OrderAccountCommand::ConcludeOrder(order_id))
                    }
                };
                let tx3 = TransactionBuilder::new()
                    .add_input(conclude_input, InputWitness::NoSignature(None))
                    .add_output(TxOutput::Transfer(
                        OutputValue::Coin(Amount::from_atoms(1)),
                        Destination::AnyoneCanSpend,
                    ))
                    .add_output(TxOutput::Transfer(
                        OutputValue::TokenV1(issue_and_mint_result.token_id, Amount::from_atoms(9)),
                        Destination::AnyoneCanSpend,
                    ))
                    .build();
                let tx_3_id = tx3.transaction().get_id();

                let block3 = tf.make_block_builder().add_transaction(tx3).build(&mut rng);
                tf.process_block(block3.clone(), BlockSource::Local).unwrap();

                let ids = (
                    block1.get_id().to_hash().encode_hex::<String>(),
                    tx_1_id.to_hash().encode_hex::<String>(),
                    block2.get_id().to_hash().encode_hex::<String>(),
                    tx_2_id.to_hash().encode_hex::<String>(),
                    block3.get_id().to_hash().encode_hex::<String>(),
                    tx_3_id.to_hash().encode_hex::<String>(),
                );

                let blocks = vec![
                    issue_and_mint_result.issue_block,
                    issue_and_mint_result.mint_block,
                    block1,
                    block2,
                    block3,
                ];
                if std::env::var_os("ML_CONTAINERIZED_TESTS").is_some() {
                    upgrade::check(Arc::new(chain_config.clone()), blocks.clone(), order_id).await;
                }
                _ = tx.send(ids);
                blocks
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

    let (block1_id, tx1_id, block2_id, tx2_id, block3_id, tx3_id) = rx.await.unwrap();

    let check_url = |url| async move {
        let response = reqwest::get(format!("http://{}:{}{url}", addr.ip(), addr.port()))
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
    };

    check_url(format!("/api/v2/block/{block1_id}")).await;
    check_url(format!("/api/v2/block/{block2_id}")).await;
    check_url(format!("/api/v2/block/{block3_id}")).await;

    check_url(format!("/api/v2/transaction/{tx1_id}")).await;
    check_url(format!("/api/v2/transaction/{tx2_id}")).await;
    check_url(format!("/api/v2/transaction/{tx3_id}")).await;

    let listing = get_json(&format!("http://{addr}/api/v2/order")).await;
    assert_eq!(listing[0]["concluded"], true);
    let owner = listing[0]["conclude_destination"].as_str().unwrap();
    let live = get_json(&format!("http://{addr}/api/v2/address/{owner}/orders")).await;
    assert_eq!(live["orders"], json!([]));
    assert_eq!(live["complete"], true);
    shutdown_task(task).await;
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test]
async fn order_pair_book(#[case] seed: Seed) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (tx, rx) = tokio::sync::oneshot::channel();

    let task = tokio::spawn(async move {
        let web_server_state = {
            let mut rng = make_seedable_rng(seed);
            let chain_config = create_unit_test_config();

            let chainstate_blocks = {
                let mut tf = TestFramework::builder(&mut rng)
                    .with_chain_config(chain_config.clone())
                    .build();

                // Issue and mint some tokens to create orders of both sides of the
                // coin/token pair
                let tokens_amount = Amount::from_atoms(1000);
                let issue_and_mint_result =
                    helpers::issue_and_mint_tokens_from_genesis(tokens_amount, &mut rng, &mut tf);
                let token_id = issue_and_mint_result.token_id;
                let minted = issue_and_mint_result.minted_tokens;

                let ask_coin = Amount::from_atoms(10);

                // asks 10 coins for 10 tokens (a price of 1 token per coin)
                let tx_1 = TransactionBuilder::new()
                    .add_input(
                        TxInput::Utxo(issue_and_mint_result.tokens_outpoint),
                        InputWitness::NoSignature(None),
                    )
                    .add_output(TxOutput::CreateOrder(Box::new(OrderData::new(
                        Destination::AnyoneCanSpend,
                        OutputValue::Coin(ask_coin),
                        OutputValue::TokenV1(token_id, ask_coin),
                    ))))
                    .add_output(TxOutput::Transfer(
                        OutputValue::TokenV1(token_id, (minted - ask_coin).unwrap()),
                        Destination::AnyoneCanSpend,
                    ))
                    .build();
                let block1 = tf.make_block_builder().add_transaction(tx_1.clone()).build(&mut rng);
                tf.process_block(block1.clone(), BlockSource::Local).unwrap();

                // asks 10 coins for 30 tokens (a price of 3 tokens per coin)
                let tx_2 = TransactionBuilder::new()
                    .add_input(
                        TxInput::from_utxo(
                            OutPointSourceId::Transaction(tx_1.transaction().get_id()),
                            1,
                        ),
                        InputWitness::NoSignature(None),
                    )
                    .add_output(TxOutput::CreateOrder(Box::new(OrderData::new(
                        Destination::AnyoneCanSpend,
                        OutputValue::Coin(ask_coin),
                        OutputValue::TokenV1(token_id, Amount::from_atoms(30)),
                    ))))
                    .add_output(TxOutput::Transfer(
                        OutputValue::TokenV1(
                            token_id,
                            ((minted - ask_coin).unwrap() - Amount::from_atoms(30)).unwrap(),
                        ),
                        Destination::AnyoneCanSpend,
                    ))
                    .build();
                let block2 = tf.make_block_builder().add_transaction(tx_2).build(&mut rng);
                tf.process_block(block2.clone(), BlockSource::Local).unwrap();

                // a bid of the coin/token pair: asks 5 tokens for 5 coins
                let tx_3 = TransactionBuilder::new()
                    .add_input(
                        TxInput::Utxo(issue_and_mint_result.change_outpoint.clone()),
                        InputWitness::NoSignature(None),
                    )
                    .add_output(TxOutput::CreateOrder(Box::new(OrderData::new(
                        Destination::AnyoneCanSpend,
                        OutputValue::TokenV1(token_id, Amount::from_atoms(5)),
                        OutputValue::Coin(Amount::from_atoms(5)),
                    ))))
                    .add_output(TxOutput::Transfer(
                        OutputValue::Coin(
                            (chainstate_test_framework::get_output_value(
                                tf.chainstate
                                    .utxo(&issue_and_mint_result.change_outpoint)
                                    .unwrap()
                                    .unwrap()
                                    .output(),
                            )
                            .unwrap()
                            .coin_amount()
                            .unwrap()
                                - Amount::from_atoms(5))
                            .unwrap(),
                        ),
                        Destination::AnyoneCanSpend,
                    ))
                    .build();
                let block3 = tf.make_block_builder().add_transaction(tx_3).build(&mut rng);
                tf.process_block(block3.clone(), BlockSource::Local).unwrap();

                _ = tx.send((
                    chain_config.coin_ticker().to_owned(),
                    Address::new(&chain_config, token_id).unwrap().into_string(),
                    chain_config.coin_decimals(),
                ));

                vec![
                    issue_and_mint_result.issue_block,
                    issue_and_mint_result.mint_block,
                    block1,
                    block2,
                    block3,
                ]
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

    let (ml, tkn, coin_decimals) =
        rx.await.expect("the web server task sends the decimals parameters");

    let get_json = |url: String| async move {
        let response = reqwest::get(format!("http://{}:{}{url}", addr.ip(), addr.port()))
            .await
            .unwrap();
        (response.status(), response.text().await.unwrap())
    };

    // the ask book of ML_TKN, paginated by one level per request
    {
        let url = format!("/api/v2/order/pair/{ml}_{tkn}/book?side=ask&items=1");
        let (status, body) = get_json(url).await;
        assert_eq!(status, 200);
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();

        assert!(body["next_cursor"].as_str().is_some());
        let items = body["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["price"]["atoms"], "1/1");
        assert_eq!(
            items[0]["amount"],
            amount_to_json(Amount::from_atoms(10), coin_decimals)
        );

        // the next page
        let cursor = body["next_cursor"].as_str().unwrap();
        let url = format!("/api/v2/order/pair/{ml}_{tkn}/book?side=ask&items=1&cursor={cursor}");
        let (status, body) = get_json(url).await;
        assert_eq!(status, 200);
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();

        assert!(body["next_cursor"].as_str().is_none());
        let items = body["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["price"]["atoms"], "3/1");
        assert_eq!(
            items[0]["amount"],
            amount_to_json(Amount::from_atoms(10), coin_decimals)
        );
    }

    // the bid book of ML_TKN has the single reversed order
    {
        let url = format!("/api/v2/order/pair/{ml}_{tkn}/book?side=bid");
        let (status, body) = get_json(url).await;
        assert_eq!(status, 200);
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();

        assert!(body["next_cursor"].as_str().is_none());
        let items = body["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["price"]["atoms"], "1/1");
        assert_eq!(
            items[0]["amount"],
            amount_to_json(Amount::from_atoms(5), coin_decimals)
        );
    }

    // the reversed pair sees the bid order as its ask
    {
        let url = format!("/api/v2/order/pair/{tkn}_{ml}/book?side=ask");
        let (status, body) = get_json(url).await;
        assert_eq!(status, 200);
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();

        let items = body["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["price"]["atoms"], "1/1");
    }

    // an invalid side is rejected
    {
        let url = format!("/api/v2/order/pair/{ml}_{tkn}/book?side=nonsense");
        let (status, body) = get_json(url).await;
        assert_eq!(status, 400);
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["error"].as_str().unwrap(), "Bad request");
    }

    // an invalid cursor is rejected
    {
        let url = format!("/api/v2/order/pair/{ml}_{tkn}/book?side=ask&cursor=garbage");
        let (status, body) = get_json(url).await;
        assert_eq!(status, 400);
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["error"].as_str().unwrap(), "Invalid cursor");
    }

    // a cursor with the wrong number of keys is rejected, not silently misread: the book
    // cursor keys are exactly (numerator, denominator), so a cursor carrying fewer or
    // more keys than that is a client error even when its tag matches
    for keys in [vec!["1"], vec!["1", "1", "1"]] {
        let keys = keys.into_iter().map(str::to_owned).collect();
        let cursor = Cursor::new("book-ask", keys, "".to_owned()).encode();
        let url = format!("/api/v2/order/pair/{ml}_{tkn}/book?side=ask&cursor={cursor}");
        let (status, body) = get_json(url).await;
        assert_eq!(status, 400);
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["error"].as_str().unwrap(), "Invalid cursor");
    }

    shutdown_task(task).await;
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
#[tokio::test]
async fn order_pairs(#[case] seed: Seed) {
    use common::{chain::tokens::TokenId, primitives::H256};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (tx, rx) = tokio::sync::oneshot::channel();

    let task = tokio::spawn(async move {
        let web_server_state = {
            let mut rng = make_seedable_rng(seed);

            let chain_config = create_unit_test_config();

            let chainstate_blocks = {
                let mut tf = TestFramework::builder(&mut rng)
                    .with_chain_config(chain_config.clone())
                    .build();

                // Issue and mint some tokens to create an order with different currencies
                let tokens_amount = Amount::from_atoms(10);
                let issue_and_mint_result =
                    helpers::issue_and_mint_tokens_from_genesis(tokens_amount, &mut rng, &mut tf);

                // Create order
                let order_data = OrderData::new(
                    Destination::AnyoneCanSpend,
                    OutputValue::Coin(Amount::from_atoms(10)),
                    OutputValue::TokenV1(issue_and_mint_result.token_id, tokens_amount),
                );
                let tx_1 = TransactionBuilder::new()
                    .add_input(
                        TxInput::Utxo(issue_and_mint_result.tokens_outpoint),
                        InputWitness::NoSignature(None),
                    )
                    .add_output(TxOutput::CreateOrder(Box::new(order_data)))
                    .build();
                let order_id = make_order_id(tx_1.inputs()).unwrap();

                let block1 = tf.make_block_builder().add_transaction(tx_1.clone()).build(&mut rng);
                tf.process_block(block1.clone(), BlockSource::Local).unwrap();

                _ = tx.send((
                    Address::new(&chain_config, order_id).unwrap().into_string(),
                    chain_config.coin_ticker().to_owned(),
                    Address::new(&chain_config, issue_and_mint_result.token_id)
                        .unwrap()
                        .into_string(),
                ));

                vec![issue_and_mint_result.issue_block, issue_and_mint_result.mint_block, block1]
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

    let (order_id, ml, tkn) = rx.await.unwrap();

    let get = |path: String| async move { get_json(&format!("http://{addr}/api/v2/{path}")).await };
    let row = get(format!("order/{order_id}")).await;
    assert_eq!(row["frozen"], false);
    assert_eq!(row["concluded"], false);
    assert_eq!(row["ask_decimals"], 11);
    assert!(row["give_decimals"].is_u64());
    assert_eq!(get("order".to_owned()).await, json!([row]));
    assert_eq!(get(format!("order/pair/{ml}_{tkn}")).await, json!([row]));

    // ML_TKN
    {
        let url = format!("/api/v2/order/pair/{}_{}?offset=0&items={}", ml, tkn, 1);

        let response = reqwest::get(format!("http://{}:{}{url}", addr.ip(), addr.port()))
            .await
            .unwrap();
        assert_eq!(response.status(), 200);

        let body = response.text().await.unwrap();
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        let arr_body = body.as_array().unwrap();

        assert_eq!(arr_body.len(), 1);
        assert_eq!(
            arr_body[0].as_object().unwrap().get("order_id").unwrap(),
            &serde_json::Value::String(order_id.clone())
        );
    }

    // TKN_ML
    {
        let url = format!("/api/v2/order/pair/{}_{}?offset=0&items={}", tkn, ml, 1);

        let response = reqwest::get(format!("http://{}:{}{url}", addr.ip(), addr.port()))
            .await
            .unwrap();
        assert_eq!(response.status(), 200);

        let body = response.text().await.unwrap();
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        let arr_body = body.as_array().unwrap();

        assert_eq!(arr_body.len(), 1);
        assert_eq!(
            arr_body[0].as_object().unwrap().get("order_id").unwrap(),
            &serde_json::Value::String(order_id)
        );
    }

    let mut rng = make_seedable_rng(seed);

    // Random ticker
    let random_ticker = test_utils::random_ascii_alphanumeric_string(&mut rng, 3..5);
    let url = format!(
        "/api/v2/order/pair/{}_{}?offset=0&items={}",
        random_ticker, ml, 1
    );

    let response = reqwest::get(format!("http://{}:{}{url}", addr.ip(), addr.port()))
        .await
        .unwrap();
    assert_eq!(response.status(), 400);

    let body = response.text().await.unwrap();
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();

    assert_eq!(body["error"].as_str().unwrap(), "Invalid token Id");

    // Random token
    let chain_config = create_unit_test_config();
    let random_token_id = TokenId::new(H256::random_using(&mut rng));
    let random_token_id = Address::new(&chain_config, random_token_id).unwrap().into_string();

    let url = format!(
        "/api/v2/order/pair/{}_{}?offset=0&items={}",
        random_token_id, ml, 1
    );

    let response = reqwest::get(format!("http://{}:{}{url}", addr.ip(), addr.port()))
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let body = response.text().await.unwrap();
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    let arr_body = body.as_array().unwrap();
    assert!(arr_body.is_empty());

    shutdown_task(task).await;
}
