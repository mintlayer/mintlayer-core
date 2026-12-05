// Copyright (c) 2021-2023 RBB S.r.l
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

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;

use common::chain::ChainConfig;
use logging::log;
use p2p_types::{peer_address::PeerAddress, socket_address::SocketAddress};
use randomness::{Rng, seq::IteratorRandom};

use crate::config::P2pConfig;

#[async_trait]
pub trait DnsSeed: Send + Sync {
    async fn obtain_addresses(&self, rng: &mut (dyn Rng + Send)) -> Vec<SocketAddress>;
}

pub struct DefaultDnsSeed {
    chain_config: Arc<ChainConfig>,
    p2p_config: Arc<P2pConfig>,
}

impl DefaultDnsSeed {
    pub fn new(chain_config: Arc<ChainConfig>, p2p_config: Arc<P2pConfig>) -> Self {
        Self {
            chain_config,
            p2p_config,
        }
    }
}

/// Maximum number of records accepted in a single DNS server response
const MAX_DNS_RECORDS: usize = 10;

/// Timeout per DNS seed host resolution so an unresponsive resolver cannot stall PeerManager.
const DNS_SEED_QUERY_TIMEOUT: Duration = Duration::from_secs(10);

async fn resolve_with_timeout<F, T>(host: &str, timeout_duration: Duration, fut: F) -> Option<T>
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    match tokio::time::timeout(timeout_duration, fut).await {
        Ok(Ok(list)) => Some(list),
        Ok(Err(err)) => {
            log::error!("Resolving DNS seed {host} failed: {err}");
            None
        }
        Err(_) => {
            log::warn!("Resolving DNS seed {host} timed out after {timeout_duration:?}");
            None
        }
    }
}

#[async_trait]
impl DnsSeed for DefaultDnsSeed {
    async fn obtain_addresses(&self, rng: &mut (dyn Rng + Send)) -> Vec<SocketAddress> {
        let dns_seeds = self.chain_config.dns_seeds();

        if dns_seeds.is_empty() {
            return Vec::new();
        }

        log::debug!("Resolving DNS seeds...");
        let port = self.chain_config.p2p_port();
        let results = futures::future::join_all(dns_seeds.iter().map(|host| {
            resolve_with_timeout(
                host,
                DNS_SEED_QUERY_TIMEOUT,
                tokio::net::lookup_host((*host, port)),
            )
        }))
        .await;

        let mut addresses = Vec::new();
        for list in results.into_iter().flatten() {
            list.filter_map(|addr| {
                let addr: PeerAddress = addr.into();
                addr.as_discoverable_socket_address(*self.p2p_config.allow_discover_private_ips)
            })
            // Randomize selection because records can be sorted by type (A and AAAA)
            .sample(rng, MAX_DNS_RECORDS)
            .into_iter()
            .for_each(|addr| {
                addresses.push(addr);
            });
        }
        log::debug!("DNS seed records found: {}", addresses.len());
        addresses
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolve_with_timeout_aborts_stalled_lookup() {
        let res = resolve_with_timeout::<_, Vec<std::net::SocketAddr>>(
            "stalled.seed.example",
            Duration::from_millis(20),
            futures::future::pending(),
        )
        .await;
        assert!(res.is_none());
    }
}
