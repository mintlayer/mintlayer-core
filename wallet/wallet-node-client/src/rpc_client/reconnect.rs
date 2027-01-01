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

#[cfg(test)]
mod tests;

use std::{sync::Arc, time::Duration};

use chainstate::rpc::ChainstateRpcClient;
use common::{chain::ChainConfig, primitives::BlockHeight};
use logging::log;
use randomness::{RngExt as _, make_pseudo_rng};
use rpc::{ClientError, RpcAuthData, RpcWsClient, new_ws_client};
use tokio::{sync::watch, time::Instant};

use super::{NodeRpcClient, NodeRpcError};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DELAY: Duration = Duration::from_secs(30);

#[derive(Clone, Debug)]
pub(super) struct Session {
    pub(super) client: Arc<RpcWsClient>,
    pub(super) generation: u64,
}

// Keep credentials out of NodeRpcClient, its Debug implementation and recovery logs.
struct Endpoint {
    host: String,
    auth: RpcAuthData,
    chain: Arc<ChainConfig>,
}

impl Endpoint {
    async fn connect(&self) -> Result<Arc<RpcWsClient>, NodeRpcError> {
        // A node restart normally rotates the cookie. Never fall back to an unauthenticated
        // handshake if it is temporarily missing or being replaced.
        let auth = match &self.auth {
            RpcAuthData::Cookie { cookie_file_path } => {
                let (username, password) =
                    utils::cookie::load_cookie(cookie_file_path).map_err(|_| {
                        NodeRpcError::ClientCreationError(ClientError::Custom(
                            "Node RPC cookie unavailable".into(),
                        ))
                    })?;
                RpcAuthData::Basic { username, password }
            }
            auth => auth.clone(),
        };
        let client = new_ws_client(&self.host, auth)
            .await
            .map_err(NodeRpcError::ClientCreationError)?;
        let actual = ChainstateRpcClient::block_id_at_height(&client, BlockHeight::zero())
            .await
            .map_err(NodeRpcError::ResponseError)?;
        if actual != Some(self.chain.genesis_block_id()) {
            return Err(NodeRpcError::WrongNetwork);
        }
        Ok(Arc::new(client))
    }

    async fn supervise(self, sessions: &watch::Sender<Session>) {
        let mut failures = 0u32;
        loop {
            let connected_at = Instant::now();
            let client = Arc::clone(&sessions.borrow().client);
            // jsonrpsee resolves this only when the socket's background task exits, including
            // normal close, transport failure and failed pings. Application errors and individual
            // request timeouts never get here. No request can invalidate a later generation.
            let _ = client.on_disconnect().await;
            if connected_at.elapsed() >= MAX_DELAY {
                failures = 0;
            }
            log::warn!("Wallet node RPC disconnected");
            let started = Instant::now();
            loop {
                let delay = retry_delay(failures);
                failures = failures.saturating_add(1);
                tokio::time::sleep(delay).await;
                let report = failures.is_power_of_two() || failures.is_multiple_of(10);
                if report {
                    log::info!("Reconnecting wallet node RPC (attempt {failures})");
                }
                let reason = match tokio::time::timeout(CONNECT_TIMEOUT, self.connect()).await {
                    Ok(Ok(client)) => {
                        sessions.send_modify(|session| {
                            session.client = client;
                            session.generation += 1;
                        });
                        log::info!("Wallet node RPC reconnected after {:?}", started.elapsed());
                        break;
                    }
                    Ok(Err(NodeRpcError::WrongNetwork)) => "wrong genesis block",
                    Ok(Err(err)) if err.is_connection_error() => "connection failed",
                    Ok(Err(_)) => "authentication or initialization failed",
                    Err(_) => "connection timed out",
                };
                if report {
                    log::warn!("Wallet node RPC still disconnected: {reason}");
                }
            }
        }
    }
}

fn retry_delay(failures: u32) -> Duration {
    let ceiling = (Duration::from_millis(500) * (1 << failures.min(6))).min(MAX_DELAY);
    make_pseudo_rng().random_range(ceiling / 2..=ceiling)
}

impl NodeRpcClient {
    /// Connect a hot wallet. The first handshake still fails fast on misconfiguration.
    /// The wallet service, controller and RPC handlers all follow one supervisor; the
    /// scanner and Explorer use `new_single_connection` to avoid competing reconnect loops.
    pub async fn new(
        chain_config: Arc<ChainConfig>,
        remote_socket_address: String,
        auth: RpcAuthData,
    ) -> Result<Self, NodeRpcError> {
        let endpoint = Endpoint {
            host: format!("ws://{remote_socket_address}"),
            auth,
            chain: Arc::clone(&chain_config),
        };
        let client = tokio::time::timeout(CONNECT_TIMEOUT, endpoint.connect())
            .await
            .map_err(|_| NodeRpcError::ClientCreationError(ClientError::RequestTimeout))??;
        let (sessions, rpc_client) = watch::channel(Session {
            client,
            generation: 0,
        });
        // The task never owns a receiver. Dropping the last handle cancels even a stalled
        // handshake or a backoff sleep, without delaying wallet shutdown.
        utils::tokio_spawn(
            async move {
                tokio::select! {
                    biased;
                    _ = sessions.closed() => (),
                    () = endpoint.supervise(&sessions) => (),
                }
            },
            "Wallet node RPC connection",
        );
        Ok(Self {
            rpc_client,
            chain_config,
        })
    }
}
