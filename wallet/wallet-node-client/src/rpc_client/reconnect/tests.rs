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

use std::{
    net::SocketAddr,
    sync::atomic::{AtomicUsize, Ordering},
};

use common::{
    chain::{SignedTransaction, Transaction, config},
    primitives::Idable as _,
};
use rpc::{rpc_creds::RpcCreds, test_support::RpcModule};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Notify,
    time::timeout,
};

use super::*;
use crate::node_traits::{NodeInterface, NodeInterfaceError};

const DEADLINE: Duration = Duration::from_secs(15);

#[derive(Default)]
struct Calls {
    handshakes: AtomicUsize,
    checked: Notify,
    submissions: AtomicUsize,
    received: Notify,
    respond: Notify,
}

async fn server(
    address: SocketAddr,
    chain: &ChainConfig,
    calls: Arc<Calls>,
    creds: Option<RpcCreds>,
) -> rpc::Rpc {
    let genesis = chain.genesis_block_id();
    let mut methods = RpcModule::new(calls);
    methods
        .register_method("chainstate_block_id_at_height", move |params, calls, _| {
            assert_eq!(params.parse::<(u64,)>()?, (0,));
            calls.handshakes.fetch_add(1, Ordering::SeqCst);
            calls.checked.notify_one();
            Ok::<_, rpc::Error>(Some(genesis))
        })
        .unwrap();
    methods
        .register_method("chainstate_best_block_id", move |_, _, _| {
            Ok::<_, rpc::Error>(genesis)
        })
        .unwrap();
    methods
        .register_async_method("p2p_submit_transaction", |_, calls, _| async move {
            if calls.submissions.fetch_add(1, Ordering::SeqCst) == 0 {
                calls.received.notify_one();
                calls.respond.notified().await;
            }
        })
        .unwrap();
    rpc::Builder::new(address, creds).register(methods).build().await.unwrap()
}

fn ephemeral() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

#[tokio::test]
async fn bad_credentials_and_wrong_chain_are_not_published() {
    let chain = Arc::new(config::create_regtest());
    let calls = Arc::new(Calls::default());
    let creds = RpcCreds::basic("test", "correct").unwrap();
    let node = server(ephemeral(), &chain, Arc::clone(&calls), Some(creds)).await;
    let auth = RpcAuthData::Basic {
        username: "test".into(),
        password: "incorrect".into(),
    };
    let result =
        NodeRpcClient::new(Arc::clone(&chain), node.http_address().to_string(), auth).await;
    assert!(matches!(result, Err(NodeRpcError::ClientCreationError(_))));
    assert_eq!(calls.handshakes.load(Ordering::SeqCst), 0);
    node.shutdown().await;

    let wrong = server(ephemeral(), &config::create_mainnet(), calls, None).await;
    let result =
        NodeRpcClient::new(chain, wrong.http_address().to_string(), RpcAuthData::None).await;
    assert!(matches!(result, Err(NodeRpcError::WrongNetwork)));
    wrong.shutdown().await;
}

#[tokio::test]
async fn one_replacement_for_all_clones_even_after_a_wrong_chain_and_late_errors() {
    let chain = Arc::new(config::create_regtest());
    let calls = Arc::new(Calls::default());
    let node = server(ephemeral(), &chain, Arc::clone(&calls), None).await;
    let address = *node.http_address();
    let mut client = NodeRpcClient::new(Arc::clone(&chain), address.to_string(), RpcAuthData::None)
        .await
        .unwrap();
    let old = client.ws_client();
    let handles = vec![client.clone(); 32];
    // Missing method is an application-level response, not a disconnect.
    assert!(!client.node_version().await.unwrap_err().is_connection_error());
    assert!(Arc::ptr_eq(&old, &client.ws_client()));
    node.shutdown().await;
    let closed = timeout(DEADLINE, old.on_disconnect()).await.unwrap();
    assert!(matches!(closed, ClientError::RestartNeeded(_)));
    assert!(closed.to_string().contains("1000"));

    let other_calls = Arc::new(Calls::default());
    let wrong = server(
        address,
        &config::create_mainnet(),
        Arc::clone(&other_calls),
        None,
    )
    .await;
    timeout(DEADLINE, other_calls.checked.notified()).await.unwrap();
    let results =
        futures::future::join_all(handles.iter().map(NodeInterface::get_best_block_id)).await;
    assert!(results.into_iter().all(|r| r.unwrap_err().is_connection_error()));
    assert_eq!(client.connection_generation(), None);
    wrong.shutdown().await;

    let replacement = server(address, &chain, Arc::clone(&calls), None).await;
    timeout(DEADLINE, client.rpc_client.changed()).await.unwrap().unwrap();
    let healthy = client.ws_client();
    assert!(!Arc::ptr_eq(&old, &healthy));
    // A completion observed after replacement must not invalidate the new socket.
    assert!(ChainstateRpcClient::best_block_id(&*old).await.is_err());
    let results =
        futures::future::join_all(handles.iter().map(NodeInterface::get_best_block_id)).await;
    for result in results {
        assert_eq!(result.unwrap(), chain.genesis_block_id());
    }
    assert!(handles.iter().all(|c| Arc::ptr_eq(&healthy, &c.ws_client())));
    assert_eq!(calls.handshakes.load(Ordering::SeqCst), 2);
    assert_eq!(client.connection_generation(), Some(1));
    replacement.shutdown().await;
}

#[tokio::test]
async fn pinned_session_cannot_continue_reads_or_send_on_replacement() {
    let chain = Arc::new(config::create_regtest());
    let calls = Arc::new(Calls::default());
    let node = server(ephemeral(), &chain, Arc::clone(&calls), None).await;
    let address = *node.http_address();
    let mut live = NodeRpcClient::new(chain.clone(), address.to_string(), RpcAuthData::None)
        .await
        .unwrap();
    let mut operation = live.clone();
    operation.pin_session();
    let tip = operation.get_best_block_id().await.unwrap();
    node.shutdown().await;
    let replacement = server(address, &chain, calls.clone(), None).await;
    timeout(DEADLINE, live.rpc_client.changed()).await.unwrap().unwrap();
    assert_eq!(live.get_best_block_id().await.unwrap(), tip);
    assert_eq!(operation.connection_generation(), None);
    assert!(
        operation
            .get_last_common_ancestor(tip, tip)
            .await
            .unwrap_err()
            .is_connection_error()
    );
    calls.respond.notify_one();
    let tx = SignedTransaction::new(Transaction::new(0, vec![], vec![]).unwrap(), vec![]).unwrap();
    assert!(operation.submit_transaction(tx, Default::default()).await.is_err());
    assert_eq!(calls.submissions.load(Ordering::SeqCst), 0);
    replacement.shutdown().await;
}

#[tokio::test]
async fn expired_cursor_discards_the_entire_interrupted_pass() {
    use serialization::hex_encoded::HexEncoded;
    let chain = Arc::new(config::create_regtest());
    let genesis = chain.genesis_block_id();
    let mut methods = RpcModule::new(AtomicUsize::new(0));
    methods
        .register_method("chainstate_block_id_at_height", move |_, _, _| {
            Some(genesis)
        })
        .unwrap();
    let tx = |flags| {
        SignedTransaction::new(Transaction::new(flags, vec![], vec![]).unwrap(), vec![]).unwrap()
    };
    let retained = tx(1);
    let expected = retained.clone();
    let expired = tx(2);
    methods
        .register_method("mempool_transactions", move |_, count, _| {
            let retained = HexEncoded::from(retained.clone());
            match count.fetch_add(1, Ordering::SeqCst) {
                0 => {
                    let mut page = vec![retained; mempool::rpc::MAX_COUNT - 1];
                    page.push(HexEncoded::from(expired.clone()));
                    Ok(page)
                }
                1 => Err(rpc::Error::owned(
                    -32000,
                    mempool::rpc::CURSOR_EXPIRED_ERROR_MSG,
                    None::<()>,
                )),
                2 => Ok(vec![retained]),
                _ => panic!("unexpected extra scan"),
            }
        })
        .unwrap();
    let node = rpc::Builder::new(ephemeral(), None).register(methods).build().await.unwrap();
    let client = NodeRpcClient::new(chain, node.http_address().to_string(), RpcAuthData::None)
        .await
        .unwrap();
    let result = client.mempool_get_transactions().await.unwrap();
    assert_eq!(result.len(), 1);
    assert_eq!(result[0], expected);
    node.shutdown().await;
}

#[tokio::test]
async fn lost_submission_response_is_not_replayed() {
    let chain = Arc::new(config::create_regtest());
    let calls = Arc::new(Calls::default());
    let node = server(ephemeral(), &chain, Arc::clone(&calls), None).await;
    let address = *node.http_address();
    let proxy = TcpListener::bind(ephemeral()).await.unwrap();
    let local = proxy.local_addr().unwrap();
    let gate = Arc::clone(&calls);
    let forward = utils::tokio_spawn(
        async move {
            let (mut wallet, _) = proxy.accept().await.unwrap();
            let mut upstream = TcpStream::connect(address).await.unwrap();
            tokio::select! {
                _ = gate.received.notified() => (),
                _ = tokio::io::copy_bidirectional(&mut wallet, &mut upstream) => panic!("early disconnect"),
            }
            // The handler has already received the transaction, but the response cannot arrive.
            drop(wallet);
            drop(upstream);
            gate.respond.notify_one();
            let (mut wallet, _) = proxy.accept().await.unwrap();
            let mut upstream = TcpStream::connect(address).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut wallet, &mut upstream).await;
        },
        "Test wallet RPC proxy",
    );
    let mut client = NodeRpcClient::new(Arc::clone(&chain), local.to_string(), RpcAuthData::None)
        .await
        .unwrap();
    let tx = SignedTransaction::new(Transaction::new(0, vec![], vec![]).unwrap(), vec![]).unwrap();
    let id = tx.transaction().get_id();
    let err = timeout(DEADLINE, client.submit_transaction(tx, Default::default()))
        .await
        .unwrap()
        .unwrap_err();
    assert!(err.is_connection_error());
    assert!(!err.is_node_rejection());
    assert!(matches!(err, NodeRpcError::SubmissionOutcomeUnknown { tx_id, .. } if tx_id == id));
    timeout(DEADLINE, client.rpc_client.changed()).await.unwrap().unwrap();
    assert_eq!(
        client.get_best_block_id().await.unwrap(),
        chain.genesis_block_id()
    );
    assert_eq!(calls.submissions.load(Ordering::SeqCst), 1);
    drop(client);
    forward.abort();
    node.shutdown().await;
}

#[tokio::test]
async fn long_outage_and_cancellation_during_a_stalled_handshake() {
    use tokio::io::AsyncReadExt as _;

    let chain = Arc::new(config::create_regtest());
    let node = server(ephemeral(), &chain, Arc::new(Calls::default()), None).await;
    let address = *node.http_address();
    let client = NodeRpcClient::new(chain, address.to_string(), RpcAuthData::None).await.unwrap();
    node.shutdown().await;
    timeout(DEADLINE, client.ws_client().on_disconnect()).await.unwrap();
    let listener = TcpListener::bind(address).await.unwrap();
    // Withhold the handshake for several minutes of virtual time. Each new attempt
    // must retire the old TCP connection before opening another one.
    tokio::time::pause();
    let started = Instant::now();
    for round in 0..12 {
        let (mut socket, _) = timeout(MAX_DELAY + CONNECT_TIMEOUT + DEADLINE, listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(client.connection_generation(), None);
        let mut request = [0u8; 1];
        socket.read_exact(&mut request).await.unwrap();
        if round == 11 {
            assert!(started.elapsed() > Duration::from_secs(120));
            tokio::time::resume();
            drop(client);
            // The in-flight handshake is cancelled, not left to its ten-second timeout.
            timeout(Duration::from_secs(3), socket.read_to_end(&mut Vec::new()))
                .await
                .unwrap()
                .unwrap();
            return;
        }
        tokio::time::advance(CONNECT_TIMEOUT + Duration::from_millis(1)).await;
        timeout(DEADLINE, socket.read_to_end(&mut Vec::new())).await.unwrap().unwrap();
    }
}

#[test]
fn exponential_backoff_is_jittered_and_bounded_even_for_extended_outages() {
    for (attempt, ceiling) in
        [(0, 500), (1, 1000), (2, 2000), (5, 16000), (6, 30000), (u32::MAX, 30000)]
    {
        let ceiling = Duration::from_millis(ceiling);
        assert!((ceiling / 2..=ceiling).contains(&retry_delay(attempt)));
    }
}
