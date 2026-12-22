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

use std::{future::Future, sync::Arc, time::Duration};

use common::{
    chain::{ChainConfig, SignedTransaction, Transaction},
    primitives::{BlockHeight, Id},
};
use mempool::FeeRate;
use node_comm::{
    make_rpc_client,
    node_traits::NodeInterface as _,
    rpc_client::{NodeRpcClient, NodeRpcError},
};
use rpc::RpcAuthData;
use tokio::{
    sync::{Mutex, RwLock},
    time::Instant,
};

use crate::{MempoolQueryClient, TxSubmitClient, error::ApiServerWebServerInitError};

const RECONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RECONNECT_INTERVAL: Duration = Duration::from_secs(1);

/// The Explorer REST client's connection is independent of the SSE event bridge.
pub struct RestNodeClient {
    chain_config: Arc<ChainConfig>,
    address: String,
    auth: RpcAuthData,
    client: RwLock<Arc<NodeRpcClient>>,
    last_reconnect_attempt: Mutex<Option<Instant>>,
}

impl RestNodeClient {
    pub async fn connect(
        chain_config: Arc<ChainConfig>,
        address: String,
        auth: RpcAuthData,
    ) -> Result<Self, ApiServerWebServerInitError> {
        let client =
            connect_to_chain(Arc::clone(&chain_config), address.clone(), auth.clone()).await?;
        Ok(Self {
            chain_config,
            address,
            auth,
            client: RwLock::new(Arc::new(client)),
            last_reconnect_attempt: Mutex::new(None),
        })
    }

    async fn call<T, F: Future<Output = Result<T, NodeRpcError>>>(
        &self,
        operation: impl FnOnce(Arc<NodeRpcClient>) -> F,
    ) -> Result<T, NodeRpcError> {
        let client = Arc::clone(&*self.client.read().await);
        let result = operation(Arc::clone(&client)).await;
        if result.as_ref().is_err_and(|err| err.is_connection_error()) {
            self.refresh(&client).await;
        }
        // A lost response does not prove the node did not execute the request.
        // Return the original result; never replay a request automatically.
        result
    }

    async fn refresh(&self, failed_client: &Arc<NodeRpcClient>) {
        // Limit concurrent connection attempts and do not queue requests behind
        // a reconnect. The interval bounds retries while the node remains down.
        let Ok(mut last_attempt) = self.last_reconnect_attempt.try_lock() else {
            return;
        };
        if !Arc::ptr_eq(&*self.client.read().await, failed_client)
            || last_attempt.is_some_and(|last| last.elapsed() < RECONNECT_INTERVAL)
        {
            return;
        }
        *last_attempt = Some(Instant::now());
        let reconnect = connect_to_chain(
            Arc::clone(&self.chain_config),
            self.address.clone(),
            self.auth.clone(),
        );
        match tokio::time::timeout(RECONNECT_TIMEOUT, reconnect).await {
            Ok(Ok(client)) => {
                *self.client.write().await = Arc::new(client);
                logging::log::info!("Explorer REST connection to the node restored");
            }
            Ok(Err(err @ ApiServerWebServerInitError::NodeChainMismatch { .. })) => {
                logging::log::warn!("Explorer REST reconnect rejected: {err}");
            }
            Ok(Err(_)) | Err(_) => {}
        }
    }
}

async fn connect_to_chain(
    chain_config: Arc<ChainConfig>,
    address: String,
    auth: RpcAuthData,
) -> Result<NodeRpcClient, ApiServerWebServerInitError> {
    let expected = chain_config.genesis_block_id();
    let client = make_rpc_client(chain_config, address, auth).await?;
    let actual = client.get_block_id_at_height(BlockHeight::new(0)).await?;
    if actual != Some(expected) {
        return Err(ApiServerWebServerInitError::NodeChainMismatch { expected, actual });
    }
    Ok(client)
}

#[async_trait::async_trait]
impl TxSubmitClient for RestNodeClient {
    async fn submit_tx(&self, tx: SignedTransaction) -> Result<(), NodeRpcError> {
        self.call(|client| async move { client.submit_tx(tx).await }).await
    }

    async fn get_feerate_points(&self) -> Result<Vec<(usize, FeeRate)>, NodeRpcError> {
        self.call(|client| async move { client.get_feerate_points().await }).await
    }
}

#[async_trait::async_trait]
impl MempoolQueryClient for RestNodeClient {
    async fn mempool_transaction(
        &self,
        tx_id: Id<Transaction>,
    ) -> Result<Option<SignedTransaction>, NodeRpcError> {
        self.call(|client| async move { client.mempool_transaction(tx_id).await }).await
    }

    async fn mempool_transactions(&self) -> Result<Vec<SignedTransaction>, NodeRpcError> {
        self.call(|client| async move { client.mempool_transactions().await }).await
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddr,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use super::*;

    async fn start_rpc(
        address: SocketAddr,
        chain: &ChainConfig,
        submitted: Arc<AtomicUsize>,
    ) -> rpc::Rpc {
        let mut methods = rpc::test_support::RpcModule::new(());
        let genesis = chain.genesis_block_id();
        methods
            .register_method("chainstate_best_block_id", move |_, _, _| {
                Ok::<_, rpc::Error>(genesis)
            })
            .unwrap();
        methods
            .register_method("chainstate_block_id_at_height", move |params, _, _| {
                let (height,) = params.parse::<(u64,)>()?;
                assert_eq!(height, 0);
                Ok::<_, rpc::Error>(Some(genesis))
            })
            .unwrap();
        methods
            .register_method("mempool_get_fee_rate_points", |_, _, _| {
                Vec::<(usize, FeeRate)>::new()
            })
            .unwrap();
        methods
            .register_method("p2p_submit_transaction", move |_, _, _| {
                submitted.fetch_add(1, Ordering::Relaxed);
            })
            .unwrap();
        rpc::Builder::new(address, None).register(methods).build().await.unwrap()
    }

    #[tokio::test]
    async fn refuses_to_connect_to_a_different_chain_at_startup() {
        let chain = Arc::new(common::chain::config::create_regtest());
        let other = common::chain::config::create_mainnet();
        let server = start_rpc(
            "127.0.0.1:0".parse().unwrap(),
            &other,
            Arc::new(AtomicUsize::new(0)),
        )
        .await;
        let expected = chain.genesis_block_id();
        let result =
            RestNodeClient::connect(chain, server.http_address().to_string(), RpcAuthData::None)
                .await;
        assert!(
            matches!(result, Err(ApiServerWebServerInitError::NodeChainMismatch {
            expected: expected_from_error, actual: Some(actual),
        }) if expected_from_error == expected && actual == other.genesis_block_id())
        );
        server.shutdown().await;
    }

    #[tokio::test]
    async fn refuses_a_replacement_on_a_different_chain_and_recovers_on_the_right_chain() {
        let chain = Arc::new(common::chain::config::create_regtest());
        let other = common::chain::config::create_mainnet();
        let submissions = Arc::new(AtomicUsize::new(0));
        let original = start_rpc(
            "127.0.0.1:0".parse().unwrap(),
            &chain,
            Arc::clone(&submissions),
        )
        .await;
        let address = *original.http_address();
        let client =
            RestNodeClient::connect(Arc::clone(&chain), address.to_string(), RpcAuthData::None)
                .await
                .unwrap();
        original.shutdown().await;
        let wrong = start_rpc(address, &other, Arc::clone(&submissions)).await;
        assert!(client.get_feerate_points().await.unwrap_err().is_connection_error());
        assert!(client.get_feerate_points().await.unwrap_err().is_connection_error());
        wrong.shutdown().await;

        let right = start_rpc(address, &chain, Arc::clone(&submissions)).await;
        tokio::time::sleep(RECONNECT_INTERVAL).await;
        // The first call observes the old connection failure and reconnects; it is not replayed.
        assert!(client.get_feerate_points().await.unwrap_err().is_connection_error());
        assert!(client.get_feerate_points().await.unwrap().is_empty());
        right.shutdown().await;
    }

    #[tokio::test]
    async fn restores_rest_calls_after_node_restart_without_replaying_submission() {
        let chain = Arc::new(common::chain::config::create_regtest());
        let submissions = Arc::new(AtomicUsize::new(0));
        let original = start_rpc(
            "127.0.0.1:0".parse().unwrap(),
            &chain,
            Arc::clone(&submissions),
        )
        .await;
        let address = *original.http_address();
        let client =
            RestNodeClient::connect(Arc::clone(&chain), address.to_string(), RpcAuthData::None)
                .await
                .unwrap();
        assert!(client.get_feerate_points().await.unwrap().is_empty());
        original.shutdown().await;
        let restarted = start_rpc(address, &chain, Arc::clone(&submissions)).await;

        let tx =
            SignedTransaction::new(Transaction::new(0, vec![], vec![]).unwrap(), vec![]).unwrap();
        assert!(client.submit_tx(tx.clone()).await.unwrap_err().is_connection_error());
        assert_eq!(submissions.load(Ordering::Relaxed), 0);
        assert!(client.get_feerate_points().await.unwrap().is_empty());
        client.submit_tx(tx).await.unwrap();
        assert_eq!(submissions.load(Ordering::Relaxed), 1);
        restarted.shutdown().await;
    }
}
