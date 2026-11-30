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

//! Tests of the browser request policy of the web server (cross-origin requests).

use crate::DummyRPC;

use super::*;

#[tokio::test]
async fn cross_origin_browser_requests_are_rejected() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let task = tokio::spawn(async move {
        let web_server_state = {
            let chain_config = Arc::new(create_unit_test_config());
            let storage = TransactionalApiServerInMemoryStorage::new(&chain_config);

            ApiServerWebServerState {
                db: Arc::new(storage),
                chain_config: Arc::clone(&chain_config),
                rpc: Arc::new(DummyRPC {}),
                cached_values: Arc::new(CachedValues {
                    feerate_points: RwLock::new((get_time(), vec![])),
                }),
                time_getter: Default::default(),
                stream_events: Default::default(),
            }
        };

        web_server(listener, web_server_state, true)
            .await
            .expect("browser origin web server failed");
    });

    let url = format!("http://{}:{}/api/v2/chain/tip", addr.ip(), addr.port());

    // A request without an Origin header is not a browser request and is served.
    let response = reqwest::get(url.as_str()).await.unwrap();
    assert_eq!(response.status(), 200);

    let client = reqwest::Client::new();

    // A cross-origin browser request (an Origin header naming another site) is rejected.
    let response = client
        .get(url.as_str())
        .header("Origin", "http://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 403);

    // A rebinding-shaped request (a non-loopback Host header on a loopback-bound
    // server) is rejected as well.
    let response = client
        .get(url.as_str())
        .header("Host", format!("evil.example:{}", addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 403);

    // A loopback origin (a local tool on the same machine) is accepted.
    let response = client
        .get(url.as_str())
        .header("Origin", format!("http://localhost:{}", addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);

    shutdown_task(task).await;
}
