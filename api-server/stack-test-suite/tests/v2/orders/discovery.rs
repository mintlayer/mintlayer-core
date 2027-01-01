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
use api_server_common::storage::storage_api::{
    FungibleTokenData, Order, block_aux_data::BlockWithExtraData,
};
use common::{
    chain::{
        ChainConfig, OrderId,
        config::{create_mainnet, create_testnet},
        tokens::{IsTokenFreezable, IsTokenFrozen, TokenId, TokenTotalSupply},
    },
    primitives::{CoinOrTokenId, H256},
};

async fn serve(
    cfg: Arc<ChainConfig>,
    db: TransactionalApiServerInMemoryStorage,
) -> (tokio::task::JoinHandle<()>, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/api/v2", listener.local_addr().unwrap());
    let state = ApiServerWebServerState {
        db: Arc::new(db),
        chain_config: cfg,
        rpc: Arc::new(DummyRPC {}),
        cached_values: Arc::new(CachedValues {
            feerate_points: RwLock::new((get_time(), vec![])),
        }),
        time_getter: Default::default(),
        stream_events: Default::default(),
    };
    (
        tokio::spawn(async move { web_server(listener, state, true).await.unwrap() }),
        base,
    )
}

#[tokio::test]
async fn owners_and_snapshot_pages() {
    for (config, other) in
        [(create_mainnet(), create_testnet()), (create_testnet(), create_mainnet())]
    {
        let cfg = Arc::new(config);
        let fixtures: serde_json::Value = serde_json::from_str(include_str!("rows.json")).unwrap();
        let fixture = &fixtures[cfg.coin_ticker()];
        let mut rng = make_seedable_rng(Seed::from_u64(501));
        let (_, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
        let owner = Destination::PublicKeyHash(PublicKeyHash::from(&pk));
        let key = Destination::PublicKey(pk);
        let address = |dest: &Destination| Address::new(&cfg, dest.clone()).unwrap().into_string();
        let mut storage = TransactionalApiServerInMemoryStorage::new(&cfg);
        let mut tx = storage.transaction_rw().await.unwrap();
        let mut tf = TestFramework::builder(&mut rng).build();
        let block = tf.make_block_builder().build(&mut rng);
        let height = BlockHeight::new(1);
        let tip = block.get_id();
        let later = block.timestamp().add_int_seconds(1).unwrap();
        tx.set_mainchain_block(
            tip,
            height,
            &BlockWithExtraData {
                block,
                tx_additional_infos: vec![],
            },
        )
        .await
        .unwrap();
        let tokens = [
            TokenId::new(H256::from_low_u64_be(11)),
            Address::<TokenId>::from_string(
                &cfg,
                fixture["give_currency"]["token_id"].as_str().unwrap(),
            )
            .unwrap()
            .into_object(),
            TokenId::new(H256::from_low_u64_be(12)),
        ];
        for (id, scale) in [(tokens[0], 0), (tokens[1], 18)] {
            tx.set_fungible_token_issuance(
                id,
                height,
                FungibleTokenData {
                    token_ticker: b"XYZ".to_vec(),
                    number_of_decimals: scale,
                    metadata_uri: vec![],
                    circulating_supply: Amount::ZERO,
                    total_supply: TokenTotalSupply::Unlimited,
                    is_locked: false,
                    frozen: IsTokenFrozen::No(IsTokenFreezable::No),
                    authority: owner.clone(),
                    next_nonce: AccountNonce::new(0),
                },
            )
            .await
            .unwrap();
        }
        let mut expected = BTreeMap::new();
        for i in 0..103 {
            let id = if i == 1 {
                Address::<OrderId>::from_string(&cfg, fixture["order_id"].as_str().unwrap())
                    .unwrap()
                    .into_object()
            } else {
                OrderId::new(H256::from_low_u64_be(i as u64))
            };
            let order = Order {
                creation_block_height: height,
                conclude_destination: if i == 102 { key.clone() } else { owner.clone() },
                give_currency: CoinOrTokenId::TokenId(tokens[i % 3]),
                initially_given: Amount::from_atoms(5),
                give_balance: Amount::from_atoms(match i {
                    1 => 2,
                    3 => 4,
                    4 => 0,
                    _ => 5,
                }),
                ask_currency: CoinOrTokenId::Coin,
                initially_asked: Amount::from_atoms(3),
                ask_balance: Amount::from_atoms(match i {
                    1 | 4 => 0,
                    3 => 2,
                    _ => 3,
                }),
                is_frozen: i == 0,
                is_concluded: false,
                next_nonce: AccountNonce::new(u64::MAX),
            };
            let order = if i == 101 {
                Order {
                    next_nonce: AccountNonce::new(1),
                    ..order
                }
                .conclude()
                .unwrap()
            } else {
                order
            };
            tx.set_order_at_height(id, &order, height).await.unwrap();
            if i < 101 {
                expected.insert(Address::new(&cfg, id).unwrap().into_string(), i);
            }
        }
        tx.commit().await.unwrap();
        let (task, base) = serve(cfg.clone(), storage.clone_storage().await).await;
        let path = |dest: &Destination| format!("{base}/address/{}/orders", address(dest));
        let url = path(&owner);
        let mut legacy = BTreeMap::new();
        for offset in [0, 100] {
            let data = get_json(&format!("{base}/order?offset={offset}&items=100")).await;
            for row in data.as_array().unwrap() {
                legacy.insert(row["order_id"].as_str().unwrap().to_owned(), row.clone());
            }
        }
        assert_eq!(legacy.len(), 103);
        assert_eq!(
            legacy.values().filter(|row| row["concluded"] == true).count(),
            1
        );
        let missing = Address::new(&cfg, OrderId::new(H256::from_low_u64_be(103))).unwrap();
        assert_eq!(
            reqwest::get(format!("{base}/order/{missing}")).await.unwrap().status(),
            404
        );
        let mut ids = Vec::new();
        let mut cursor = String::new();
        let mut first_cursor = String::new();
        for n in 0..3 {
            let page = get_json(&format!("{url}?items=50&cursor={cursor}")).await;
            assert_eq!(page["block_id"], tip.to_hash().encode_hex::<String>());
            assert_eq!(page["block_height"], 1);
            assert_eq!(page["complete"], n == 2);
            let rows = page["orders"].as_array().unwrap();
            assert_eq!(rows.len(), if n == 2 { 1 } else { 50 });
            for row in rows {
                let id = row["order_id"].as_str().unwrap();
                let i = expected[id];
                assert_eq!(row["ask_decimals"], 11);
                assert_eq!(
                    row.get("give_decimals"),
                    Some(&[json!(0), json!(18), json!(null)][i % 3])
                );
                assert_eq!(row["frozen"], i == 0);
                assert_eq!(row["concluded"], false);
                assert_eq!(row["nonce"].as_u64(), Some(u64::MAX));
                assert_eq!(*row, legacy[id]);
                if i == 1 {
                    assert_eq!(row, fixture);
                    assert_eq!(row["ask_balance"]["atoms"], "0");
                    assert_eq!(row["give_balance"]["atoms"], "2");
                    assert_eq!(*row, get_json(&format!("{base}/order/{id}")).await);
                }
                ids.push(id.to_owned());
            }
            if n == 2 {
                assert_eq!(page.get("next_cursor"), Some(&json!(null)));
            } else {
                cursor = page["next_cursor"].as_str().unwrap().to_owned();
                if n == 0 {
                    first_cursor = cursor.clone();
                }
            }
        }
        assert_eq!(ids, expected.into_keys().rev().collect::<Vec<_>>());
        let resumed = get_json(&format!("{url}?items=50&cursor={first_cursor}")).await;
        assert_eq!(resumed["orders"][0]["order_id"], ids[50]);
        let key_url = path(&key);
        let single = get_json(&key_url).await;
        assert_eq!(single["orders"].as_array().unwrap().len(), 1);
        assert_eq!(single["orders"][0]["conclude_destination"], address(&key));
        let empty = get_json(&path(&Destination::AnyoneCanSpend)).await;
        assert_eq!(empty["orders"], json!([]));
        assert_eq!(empty["complete"], true);
        let foreign = Address::new(&other, owner.clone()).unwrap();
        for bad in [
            format!("{key_url}?cursor={first_cursor}"),
            format!("{base}/address/{foreign}/orders"),
            format!("{url}?cursor=!"),
            format!("{url}?offset=1"),
            format!("{url}?items=0"),
            format!("{url}?items=101"),
            format!("{url}?items=1&items=2"),
        ] {
            assert_eq!(reqwest::get(bad).await.unwrap().status(), 400);
        }
        shutdown_task(task).await;
        // Serve the same orders at a different block at the very same height.
        let replacement = tf.make_block_builder().with_timestamp(later).build(&mut rng);
        assert_ne!(tip, replacement.get_id());
        let mut tx = storage.transaction_rw().await.unwrap();
        tx.set_mainchain_block(
            replacement.get_id(),
            height,
            &BlockWithExtraData {
                block: replacement,
                tx_additional_infos: vec![],
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let (task, base) = serve(cfg.clone(), storage).await;
        let response = reqwest::get(format!(
            "{base}/address/{}/orders?cursor={first_cursor}",
            address(&owner)
        ))
        .await
        .unwrap();
        assert_eq!(response.status(), 409);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&response.text().await.unwrap()).unwrap()["error"],
            "stale_cursor"
        );
        shutdown_task(task).await;
    }
}
