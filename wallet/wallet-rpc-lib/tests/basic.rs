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

mod utils;

use common::{
    address::Address,
    chain::{Block, GenBlock, Transaction, TxOutput, UtxoOutPoint},
    primitives::{Amount, BlockHeight, Id},
};
use logging::log;
use utils::{
    ACCOUNT0_ARG, ACCOUNT1_ARG, ClientT, JsonValue, Seed, Subscription, SubscriptionClientT,
    make_seedable_rng,
};
use wallet_rpc_lib::{
    TxState,
    types::{
        AddressInfo, Balances, BlockInfo, NewAccountInfo, NewSubmittedTransaction, RpcAmountIn,
        RpcUtxoState, RpcUtxoType, TransactionOptions,
    },
};
use wallet_types::with_locked::WithLocked;

use rstest::*;
use tokio::time::{Duration, timeout};

#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn startup_shutdown(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let tf = utils::TestFramework::start(&mut rng).await;

    let wallet = tf.handle();
    assert!(wallet.is_running());

    let rpc_client = tf.rpc_client_http();
    let genesis_id = tf.chain_config().genesis_block_id();
    let best_block: BlockInfo =
        rpc_client.request("wallet_best_block", Vec::<u32>::new()).await.unwrap();
    assert_eq!(best_block.id, genesis_id);
    assert_eq!(best_block.height, BlockHeight::new(0));

    tf.stop().await;
    assert!(!wallet.is_running());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_yields_stalled_recovery_but_finishes_a_wallet_write() {
    use std::sync::Arc;
    use tokio::sync::{Notify, oneshot};
    let mut rng = make_seedable_rng(Seed::from_u64(504));
    let tf = utils::TestFramework::start(&mut rng).await;
    let handle = tf.handle();
    let genesis = tf.chain_config().genesis_block_id();
    tf.shutdown_trigger.initiate();
    tf.node_manager_task.join().await;

    // Accept the replacement handshake, then hold the first recovery read open.
    let gate = Arc::new((Notify::new(), Notify::new()));
    let mut methods = rpc::test_support::RpcModule::new(gate.clone());
    methods
        .register_method("chainstate_block_id_at_height", move |_, _, _| {
            Some(genesis)
        })
        .unwrap();
    methods
        .register_async_method("chainstate_info", |_, gate, _| async move {
            gate.0.notify_one();
            gate.1.notified().await;
        })
        .unwrap();
    let replacement = rpc::Builder::new(tf.node_rpc_addr, None)
        .register(methods)
        .build()
        .await
        .unwrap();
    timeout(Duration::from_secs(15), gate.0.notified()).await.unwrap();

    let (started, entered) = oneshot::channel();
    let (release, wait) = oneshot::channel();
    let write = handle.call_async(move |wallet| {
        Box::pin(async move {
            started.send(()).unwrap();
            wait.await.unwrap();
            wallet.update_account_name(
                wallet_controller::DEFAULT_ACCOUNT_INDEX,
                Some("renamed".into()),
            )
        })
    });
    // This command must enter well before the 60-second node timeout.
    timeout(Duration::from_secs(5), entered).await.unwrap().unwrap();
    tf.wallet_service.handle().stop().unwrap();
    assert!(timeout(Duration::from_millis(100), handle.closed()).await.is_err());
    release.send(()).unwrap();
    let (_, name) = timeout(Duration::from_secs(5), write).await.unwrap().unwrap().unwrap();
    assert_eq!(name.as_deref(), Some("renamed"));
    timeout(
        Duration::from_secs(5),
        wallet_rpc_lib::wait_for_shutdown(tf.wallet_service, tf.rpc_server),
    )
    .await
    .unwrap();
    gate.1.notify_waiters();
    replacement.shutdown().await;
    tf.test_root.delete();
}

const CREATED_BLOCKS: &str = "staking_list_created_block_ids";
const CREATED_BLOCKS_PAGE: &str = "staking_list_created_block_ids_paginated";

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn created_blocks_pagination_empty_and_invalid() {
    let mut rng = make_seedable_rng(Seed::from_entropy());
    let tf = utils::TestFramework::start(&mut rng).await;
    let rpc = tf.rpc_client_http();
    let legacy: JsonValue = rpc.request(CREATED_BLOCKS, [ACCOUNT0_ARG]).await.unwrap();
    assert_eq!(legacy, serde_json::json!([]));
    let empty: JsonValue = rpc.request(CREATED_BLOCKS_PAGE, [ACCOUNT0_ARG]).await.unwrap();
    assert_eq!(empty, serde_json::json!({"blocks": []}));

    let unknown_cursor =
        serde_json::json!({"height": 0, "id": tf.chain_config().genesis_block_id()});
    for params in [
        serde_json::json!([0, 0]),
        serde_json::json!([0, 1001]),
        serde_json::json!([0, -1]),
        serde_json::json!([0, 1, {"height": 1, "id": "not-a-block-id"}]),
        serde_json::json!([0, null, unknown_cursor]),
    ] {
        let error = rpc
            .request::<JsonValue, _>(CREATED_BLOCKS_PAGE, params.as_array().unwrap().as_slice())
            .await
            .unwrap_err();
        let rpc::ClientError::Call(error) = error else {
            panic!("{error:?}")
        };
        assert_eq!(error.code(), -32602, "{error:?}");
    }
    tf.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn created_blocks_pagination_preserves_legacy_contract() {
    let mut rng = make_seedable_rng(Seed::from_entropy());
    let tf = utils::TestFramework::start_with_staking_history(&mut rng, 6).await;
    let rpc = tf.rpc_client_http();
    let legacy: Vec<JsonValue> = rpc.request(CREATED_BLOCKS, [ACCOUNT0_ARG]).await.unwrap();
    assert_eq!(legacy.len(), 6);
    let key = |block: &JsonValue| {
        let id: Id<GenBlock> = serde_json::from_value(block["id"].clone()).unwrap();
        (block["height"].as_u64().unwrap(), id)
    };
    assert!(legacy.windows(2).all(|pair| key(&pair[0]).1 < key(&pair[1]).1));
    let TxOutput::CreateStakePool(pool_id, _) = &tf.chain_config().genesis_block().utxos()[1]
    else {
        panic!("expected the regtest genesis pool");
    };
    let pool_address = Address::new(tf.chain_config(), *pool_id).unwrap().to_string();
    for block in &legacy {
        assert_eq!(block.as_object().unwrap().len(), 3);
        assert_eq!(block["pool_id"], pool_address);
    }
    let mut expected = legacy;
    expected.sort_by_key(|block| std::cmp::Reverse(key(block)));

    let mut cursor = None::<JsonValue>;
    let mut actual = vec![];
    for index in 0..3 {
        let page: JsonValue =
            rpc.request(CREATED_BLOCKS_PAGE, (ACCOUNT0_ARG, 2, cursor)).await.unwrap();
        let blocks = page["blocks"].as_array().unwrap();
        assert_eq!(blocks.len(), 2);
        actual.extend_from_slice(blocks);
        cursor = page.get("next_cursor").cloned();
        if index < 2 {
            let cursor = cursor.as_ref().unwrap();
            assert_eq!(cursor["height"], blocks[1]["height"]);
            assert_eq!(cursor["id"], blocks[1]["id"]);
        } else {
            assert!(cursor.is_none());
        }
    }
    assert_eq!(actual, expected);
    tf.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn created_blocks_pagination_exceeds_legacy_response_limit() {
    const BLOCK_COUNT: usize = 70_001;
    let mut rng = make_seedable_rng(Seed::from_entropy());
    let tf = utils::TestFramework::start_with_staking_history(&mut rng, BLOCK_COUNT as u64).await;
    let rpc = tf.rpc_client_http();
    let error = rpc.request::<JsonValue, _>(CREATED_BLOCKS, [ACCOUNT0_ARG]).await.unwrap_err();
    let rpc::ClientError::Call(error) = error else {
        panic!("{error:?}")
    };
    assert_eq!(error.code(), -32008);
    assert_eq!(error.message(), "Response is too big");
    assert!(error.data().unwrap().get().contains("10485760"));

    let page: JsonValue = rpc.request(CREATED_BLOCKS_PAGE, [ACCOUNT0_ARG]).await.unwrap();
    assert_eq!(page["blocks"].as_array().unwrap().len(), 100);

    let mut cursor = None::<JsonValue>;
    let mut count = 0;
    let mut previous = None;
    // Check the first two maximum-sized pages, including a split within a tied height.
    // The small-history test walks to exhaustion and checks the full set against legacy.
    for _ in 0..2 {
        let page: JsonValue =
            rpc.request(CREATED_BLOCKS_PAGE, (ACCOUNT0_ARG, 1000, cursor)).await.unwrap();
        let blocks = page["blocks"].as_array().unwrap();
        assert_eq!(blocks.len(), 1000);
        for block in blocks {
            let id: Id<GenBlock> = serde_json::from_value(block["id"].clone()).unwrap();
            let height = (BLOCK_COUNT - count - 1) / 2 + 1;
            assert_eq!(block["height"], height);
            let key = (height, id);
            assert!(previous.is_none_or(|previous| previous > key));
            previous = Some(key);
            count += 1;
        }
        cursor = Some(page.get("next_cursor").unwrap().clone());
    }
    tf.stop().await;
}

#[derive(Eq, PartialEq, Clone, Debug)]
enum EventInfo {
    TxUpdated { id: Id<Transaction>, state: TxState },
    TxDropped { id: Id<Transaction> },
    RewardAdded,
    NewBlock,
}

impl EventInfo {
    fn from_json(evt_json: JsonValue) -> Self {
        log::trace!("Loading event {evt_json:#}");
        let (key, val) = evt_json.as_object().unwrap().iter().next().unwrap();
        let obj = val.as_object().unwrap();

        match key.as_str() {
            "TxUpdated" => {
                let id = serde_json::from_value(obj["tx_id"].clone()).unwrap();
                let state = serde_json::from_value(obj["state"].clone()).unwrap();
                EventInfo::TxUpdated { id, state }
            }
            "TxDropped" => {
                let id = serde_json::from_value(obj["tx_id"].clone()).unwrap();
                EventInfo::TxDropped { id }
            }
            "RewardAdded" => Self::RewardAdded,
            "NewBlock" => Self::NewBlock,
            _ => panic!("Unrecognized event"),
        }
    }

    fn tx_id(&self) -> Id<Transaction> {
        match self {
            EventInfo::TxUpdated { id, state: _ } => *id,
            EventInfo::TxDropped { id } => *id,
            EventInfo::RewardAdded | EventInfo::NewBlock => panic!("Not a transaction event"),
        }
    }
}

#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn stake_and_send_coins_to_acct1(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let tf = utils::TestFramework::start(&mut rng).await;

    let wallet_rpc = tf.rpc_client_ws().await;

    // Create a new account
    let addr_result: Result<AddressInfo, _> =
        wallet_rpc.request("address_new", [ACCOUNT1_ARG]).await;
    assert!(addr_result.is_err());
    let new_acct: NewAccountInfo =
        wallet_rpc.request("account_create", Vec::<u32>::new()).await.unwrap();
    assert_eq!(new_acct.account, 1);
    let acct1_addr: AddressInfo = wallet_rpc.request("address_new", [ACCOUNT1_ARG]).await.unwrap();
    log::debug!("acct1_addr: {acct1_addr:?}");

    // Start listening to the wallet events
    let mut wallet_events: Subscription<JsonValue> = wallet_rpc
        .subscribe(
            "subscribe_wallet_events",
            Vec::<u32>::new(),
            "unsubscribe_wallet_events",
        )
        .await
        .unwrap();

    let all_utxo_states = enum_iterator::all::<RpcUtxoState>().collect::<Vec<_>>();

    // Get balance info
    let balances: Balances = wallet_rpc
        .request("account_balance", (ACCOUNT0_ARG, &all_utxo_states))
        .await
        .unwrap();
    let coins_before = balances.coins().amount();
    log::debug!("Balances: {balances:?}");

    // Get UTXOs
    let utxos: JsonValue = wallet_rpc.request("account_utxos", [ACCOUNT0_ARG]).await.unwrap();
    log::trace!("UTXOs: {utxos:#}");
    let utxos = utxos.as_array().unwrap();
    assert_eq!(utxos.len(), 2);

    // Every utxo carries the state of its creating transaction (both are confirmed here)
    for utxo in utxos {
        assert_eq!(
            utxo["state"].as_str().unwrap(),
            "Confirmed",
            "unexpected utxo state: {utxo}"
        );
    }

    // Filtering by state must return the same set, and the coin sum must equal
    // the balance reported for the same filter (the documented invariant).
    let confirmed_utxos: JsonValue = wallet_rpc
        .request(
            "account_utxos",
            (
                ACCOUNT0_ARG,
                Vec::<RpcUtxoType>::new(),
                vec![RpcUtxoState::Confirmed],
                Option::<WithLocked>::None,
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        confirmed_utxos.as_array().unwrap().len(),
        utxos.len(),
        "confirmed-filtered utxo set must match the unfiltered set here"
    );
    for utxo in confirmed_utxos.as_array().unwrap() {
        assert_eq!(utxo["state"].as_str().unwrap(), "Confirmed");
    }

    // The documented invariant: the coin sum of the filtered utxo set equals
    // `account_balance` for the same filter.
    let confirmed_balances: Balances = wallet_rpc
        .request("account_balance", (ACCOUNT0_ARG, vec!["Confirmed"]))
        .await
        .unwrap();
    // Only coin outputs count towards the coin balance (e.g. the stake this
    // test creates is a CreateStakePool utxo with a different shape).
    let confirmed_coin_sum: u128 = confirmed_utxos
        .as_array()
        .unwrap()
        .iter()
        .filter(|utxo| utxo["output"]["type"].as_str() == Some("Transfer"))
        .map(|utxo| {
            let atoms = utxo["output"]["content"]["value"]["content"]["amount"]["atoms"]
                .as_str()
                .unwrap_or_else(|| panic!("unexpected transfer utxo shape: {utxo}"));
            atoms.parse::<u128>().expect("valid atoms amount")
        })
        .sum();
    assert_eq!(
        confirmed_coin_sum,
        confirmed_balances.coins().amount().into_atoms(),
        "documented invariant violated: filtered utxo coin sum != account_balance"
    );

    // Filtering by a state with no utxos returns an empty set
    let in_mempool_utxos: JsonValue = wallet_rpc
        .request(
            "account_utxos",
            (
                ACCOUNT0_ARG,
                Vec::<RpcUtxoType>::new(),
                vec![RpcUtxoState::InMempool],
                Option::<WithLocked>::None,
            ),
        )
        .await
        .unwrap();
    assert_eq!(in_mempool_utxos.as_array().unwrap().len(), 0);

    // An empty state filter behaves like the default (all states)
    let empty_filter: JsonValue = wallet_rpc
        .request(
            "account_utxos",
            (
                ACCOUNT0_ARG,
                Vec::<RpcUtxoType>::new(),
                Vec::<RpcUtxoState>::new(),
                Option::<WithLocked>::None,
            ),
        )
        .await
        .unwrap();
    assert_eq!(empty_filter.as_array().unwrap().len(), utxos.len());

    // Extract amount from the genesis UTXO
    let (utxo_amount, _outpoint0) = {
        let utxo0 = utxos[0].as_object().unwrap();
        let outpt = utxo0["outpoint"].as_object().unwrap();
        let id_obj = outpt["source_id"].as_object().unwrap()["content"].as_object().unwrap();
        let id = id_obj["block_id"].as_str().unwrap();
        let index = outpt["index"].as_u64().unwrap();
        assert_eq!(index, 0);

        let output = &utxo0["output"].as_object().unwrap()["content"].as_object().unwrap()["value"]
            .as_object()
            .unwrap();
        let amount_val =
            &output["content"].as_object().unwrap()["amount"].as_object().unwrap()["atoms"];
        let amount = amount_val.as_str().unwrap().parse::<u128>().unwrap();

        let source_id: Id<Block> = wallet_test_node::decode_hex(id);
        let outpt = UtxoOutPoint::new(source_id.into(), index as u32);
        (amount, outpt)
    };

    // Check the balance and UTXO amount matches
    assert_eq!(utxo_amount, coins_before.into_atoms());

    let to_send_amount = Amount::from_atoms(utxo_amount / 2);
    let _: NewSubmittedTransaction = {
        let send_to_addr = acct1_addr.address;
        let options = TransactionOptions {
            in_top_x_mb: Some(3),
            broadcast_to_mempool: Some(true),
        };
        let params = (
            ACCOUNT0_ARG,
            send_to_addr,
            RpcAmountIn::from_atoms(to_send_amount),
            Vec::<UtxoOutPoint>::new(),
            options,
        );
        wallet_rpc.request("address_send", params).await.unwrap()
    };

    let balances: Balances = wallet_rpc
        .request("account_balance", (ACCOUNT0_ARG, &all_utxo_states))
        .await
        .unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let evt1 = EventInfo::from_json(wallet_events.next().await.unwrap().unwrap());

    assert!(matches!(
        evt1,
        EventInfo::TxUpdated {
            // Note: The wallet does not currently track mempool.
            state: TxState::Inactive { .. },
            id: _,
        }
    ));

    let coins_after = balances.coins().amount();
    assert!(coins_after <= (coins_before / 2).unwrap());
    assert!(coins_after >= (coins_before / 3).unwrap());

    let balances: Balances = wallet_rpc
        .request("account_balance", (ACCOUNT1_ARG, &all_utxo_states))
        .await
        .unwrap();
    log::debug!("acct1 balances: {balances:?}");

    let _result: JsonValue = wallet_rpc
        .request("node_generate_block", (ACCOUNT0_ARG, [(); 0]))
        .await
        .unwrap();

    // Start staking on account 0 to hopefully create a block that contains our transaction
    let _: () = wallet_rpc.request("staking_start", [ACCOUNT0_ARG]).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let events = collect_until_confirmed(&mut wallet_events, evt1.tx_id(), Duration::from_secs(10))
        .await
        .unwrap();

    // Must have reward added
    assert!(events.iter().any(|e| matches!(e, EventInfo::RewardAdded)));

    // Tx must be confirmed
    assert!(events.iter().any(|e| {
        matches!(
            e,
            EventInfo::TxUpdated { id, state }
                if *id == evt1.tx_id() &&
                   matches!(state, TxState::Confirmed { .. })
        )
    }));

    // PoS block rewards are tracked as block data (see the RewardAdded event
    // above), not as utxos, so `account_utxos` never lists a
    // LockThenTransfer utxo in this wallet. Pin that design boundary: if the
    // wallet ever starts listing them, the Transfer-only coin-sum invariant
    // asserted above must be extended to include them.
    let lock_then_transfer_utxos: JsonValue = wallet_rpc
        .request(
            "account_utxos",
            (
                ACCOUNT0_ARG,
                vec![RpcUtxoType::LockThenTransfer],
                vec![RpcUtxoState::Confirmed],
                Some(WithLocked::Any),
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        lock_then_transfer_utxos.as_array().unwrap().len(),
        0,
        "LockThenTransfer utxos are not tracked by this wallet; extend the \
         balance-invariant test above if that changes"
    );

    std::mem::drop(wallet_rpc);
    tf.stop().await;
}

#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn no_hexified_destination(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let tf = utils::TestFramework::start(&mut rng).await;

    let wallet_rpc = tf.rpc_client_http();

    // Get balance info
    let utxos: JsonValue = wallet_rpc.request("account_utxos", [ACCOUNT0_ARG]).await.unwrap();
    log::trace!("UTXOs: {utxos:#}");

    // Should not contain any "Hexified" values as these should have been converted to bech32m.
    let utxos_string = utxos.to_string();
    assert!(!utxos_string.contains("Hexified"));

    tf.stop().await;
}

async fn collect_until_confirmed(
    wallet_events: &mut Subscription<JsonValue>,
    expected_tx_id: Id<Transaction>,
    max_wait: Duration,
) -> anyhow::Result<Vec<EventInfo>> {
    let mut events = Vec::new();

    timeout(max_wait, async {
        while let Some(raw_evt) = wallet_events.next().await {
            let raw_evt = raw_evt?;
            let evt = EventInfo::from_json(raw_evt);

            // store it
            events.push(evt.clone());

            // stop condition
            if matches!(
                evt,
                EventInfo::TxUpdated { id, state }
                    if id == expected_tx_id &&
                       matches!(state, TxState::Confirmed { .. })
            ) {
                break;
            }
        }

        Ok::<_, anyhow::Error>(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("Timed out waiting for confirmed tx"))??;

    Ok(events)
}
