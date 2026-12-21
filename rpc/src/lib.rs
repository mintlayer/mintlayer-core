// Copyright (c) 2022-2023 RBB S.r.l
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

mod error;
mod rpc_auth;
pub mod rpc_creds;
mod rpc_rate_limit;
pub mod subscription;

/// Data structures describing an RPC interface
pub use rpc_description as description;
/// A macro to generate RPC interface description for given trait. Has to come before `#[rpc(...)]`
pub use rpc_description_macro::describe;

/// Support types for RPC interfaces
pub use rpc_types as types;

use std::{net::SocketAddr, path::PathBuf, time::Duration};

use base64::Engine;
use http::{HeaderValue, header};
use jsonrpsee::{
    core::middleware::RpcServiceBuilder,
    http_client::{HttpClient, HttpClientBuilder, RpcService, transport::HttpBackend},
    server::{BatchRequestConfig, ServerBuilder, ServerHandle},
};

use logging::log;

pub use error::{
    ClientError, ClientErrorExt, Error, RpcCallResult, RpcClientResult, RpcResult, handle_result,
    invalid_params,
};

pub use jsonrpsee::{core::server::Methods, proc_macros::rpc};
use rpc_auth::RpcAuth;
use rpc_creds::RpcCreds;
use tower_http::{
    set_header::{MakeHeaderValue, SetRequestHeader, SetRequestHeaderLayer},
    validate_request::ValidateRequestHeaderLayer,
};
use utils::cookie::load_cookie;

#[cfg(feature = "test-support")]
pub mod test_support {
    pub use jsonrpsee::RpcModule;
    pub use jsonrpsee::core::RpcResult;
    pub use jsonrpsee::core::client::{ClientT, Subscription, SubscriptionClientT};
    pub use jsonrpsee::server::{Server, ServerHandle, SubscriptionSink};
    pub use jsonrpsee::types::error::{CALL_EXECUTION_FAILED_CODE, INTERNAL_ERROR_CODE};
}

pub use rpc_rate_limit::RateLimitConfig;

/// The RPC subsystem builder. Used to populate the RPC server with method handlers.
pub struct Builder {
    http_bind_address: SocketAddr,
    methods: Methods,
    creds: Option<RpcCreds>,
    method_list_name: Option<&'static str>,
    local_scanner_catch_up: bool,
    http_rate_limit: Option<RateLimitConfig>,
    method_rate_limit: Option<RateLimitConfig>,
}

impl Builder {
    /// New builder pre-populated with RPC info methods.
    ///
    /// If `creds` is set, basic HTTP authentication is required.
    pub fn new(http_bind_address: SocketAddr, creds: Option<RpcCreds>) -> Self {
        Self {
            http_bind_address,
            methods: Methods::new(),
            creds,
            method_list_name: None,
            local_scanner_catch_up: false,
            http_rate_limit: None,
            method_rate_limit: None,
        }
    }

    /// Add methods handlers to the RPC server
    pub fn register(mut self, methods: impl Into<Methods>) -> Self {
        self.methods.merge(methods).expect("Duplicate RPC methods");
        self
    }

    /// Add a method that lists all methods
    pub fn with_method_list(mut self, method_name: &'static str) -> Self {
        self.method_list_name = Some(method_name);
        self
    }

    /// Allow a higher method-call rate on a dedicated, authenticated loopback listener.
    /// Authentication, the HTTP request limit, and the batch size limit are unchanged.
    pub fn with_local_scanner_catch_up(mut self, enabled: bool) -> Self {
        self.local_scanner_catch_up = enabled;
        self
    }

    /// Set explicit rate limits. An explicit method limit takes precedence over the
    /// scanner catch-up preset. Raising either budget requires authenticated loopback.
    pub fn with_rate_limits(
        mut self,
        http: Option<RateLimitConfig>,
        method: Option<RateLimitConfig>,
    ) -> Self {
        self.http_rate_limit = http;
        self.method_rate_limit = method;
        self
    }

    /// Build the RPC server and get the RPC object
    pub async fn build(mut self) -> anyhow::Result<Rpc> {
        if let Some(method_list_name) = self.method_list_name {
            let module = Self::create_method_list_module(&self.methods, method_list_name)?;
            self.methods.merge(module)?;
        }

        Rpc::new(
            &self.http_bind_address,
            self.methods,
            self.creds,
            self.local_scanner_catch_up,
            self.http_rate_limit,
            self.method_rate_limit,
        )
        .await
    }

    /// Create an RPC module that contains a method to query the names of RPC methods
    fn create_method_list_module(
        methods: &Methods,
        method_list_name: &'static str,
    ) -> Result<jsonrpsee::RpcModule<()>, jsonrpsee::server::RegisterMethodError> {
        let method_names = {
            let mut method_names: Vec<_> =
                std::iter::once(method_list_name).chain(methods.method_names()).collect();
            method_names.sort_unstable();
            method_names
        };

        let mut module = jsonrpsee::RpcModule::new(());
        module.register_method(method_list_name, move |_params, &(), _extensions| {
            method_names.clone()
        })?;
        Ok(module)
    }
}

/// The RPC subsystem
pub struct Rpc {
    http: (SocketAddr, ServerHandle),
    // Stored here to remove the cookie file when the node is stopped
    _creds: Option<RpcCreds>,
}

impl Rpc {
    /// Rpc constructor.
    ///
    /// If `creds` is set, basic HTTP authentication is required.
    async fn new(
        http_bind_addr: &SocketAddr,
        methods: Methods,
        creds: Option<RpcCreds>,
        local_scanner_catch_up: bool,
        http_rate_limit: Option<RateLimitConfig>,
        method_rate_limit: Option<RateLimitConfig>,
    ) -> anyhow::Result<Self> {
        let raises_budget = http_rate_limit.is_some_and(RateLimitConfig::is_above_default)
            || method_rate_limit.is_some_and(RateLimitConfig::is_above_default);
        let authenticated_loopback = http_bind_addr.ip().is_loopback() && creds.is_some();
        anyhow::ensure!(
            !local_scanner_catch_up || authenticated_loopback,
            "Local scanner catch-up requires an authenticated loopback RPC listener"
        );
        anyhow::ensure!(
            !raises_budget || authenticated_loopback,
            "Raised rate limits require an authenticated loopback RPC listener"
        );
        let method_rate_limit = if let Some(config) = method_rate_limit {
            rpc_rate_limit::RpcRateLimitLayer::from_config(config)
        } else if local_scanner_catch_up {
            log::info!("Local scanner catch-up RPC rate enabled on authenticated loopback");
            rpc_rate_limit::RpcRateLimitLayer::local_scanner_catch_up()
        } else {
            rpc_rate_limit::RpcRateLimitLayer::default()
        };
        let auth_layer = creds.as_ref().map(|creds| {
            ValidateRequestHeaderLayer::custom(RpcAuth::new(creds.username(), creds.password()))
        });

        // Note: the rate limit runs in front of the authentication, so that the rate at
        // which authentication attempts (and any other request) are driven is bounded
        // whatever their outcome; see rpc_rate_limit for the limits and their rationale.
        let middleware = tower::ServiceBuilder::new()
            .layer(http_rate_limit.map_or_else(
                rpc_rate_limit::RateLimitLayer::default,
                rpc_rate_limit::RateLimitLayer::from_config,
            ))
            .layer(tower::util::option_layer(auth_layer));

        let http = {
            let http_server = ServerBuilder::new()
                .set_config(
                    jsonrpsee::server::ServerConfig::builder()
                        // Note: the batch bound and the JSON-RPC service rate limit complement
                        // the HTTP rate limit below: a batch is capped at MAX_BATCH_REQUESTS
                        // elements, and every method execution (a call, a notification or a
                        // batch element, over either transport) takes a token of its own; see
                        // rpc_rate_limit.
                        .set_batch_request_config(BatchRequestConfig::Limit(
                            rpc_rate_limit::MAX_BATCH_REQUESTS,
                        ))
                        .build(),
                )
                .set_http_middleware(middleware.clone())
                .set_rpc_middleware(RpcServiceBuilder::new().layer(method_rate_limit))
                .build(http_bind_addr)
                .await
                .inspect_err(|_| {
                    logging::log::error!("\n\nError: Failed to bind RPC to address {http_bind_addr}; the port is probably reserved by another application. Assuming the node is not already running, either pick another port (bind address) or disable RPC.\n");
                })?;
            let http_address = http_server.local_addr()?;
            let http_handle = http_server.start(methods.clone());
            (http_address, http_handle)
        };

        Ok(Self {
            http,
            _creds: creds,
        })
    }

    pub fn http_address(&self) -> &SocketAddr {
        &self.http.0
    }

    pub async fn shutdown(self) {
        match self.http.1.stop() {
            Ok(()) => self.http.1.stopped().await,
            Err(e) => log::error!("Http RPC stop handle acquisition failed: {}", e),
        }
    }
}

#[async_trait::async_trait]
impl subsystem::Subsystem for Rpc {
    type Interface = Self;

    fn interface_ref(&self) -> &Self {
        self
    }

    fn interface_mut(&mut self) -> &mut Self {
        self
    }

    async fn shutdown(self) {
        self.shutdown().await
    }
}

#[derive(Clone)]
pub enum RpcAuthData {
    /// No authorization
    None,

    /// Basic authorization
    Basic { username: String, password: String },

    /// Load username and password from cookie file (on every request)
    Cookie { cookie_file_path: PathBuf },
}

impl RpcAuthData {
    pub fn get_header(&self) -> Option<HeaderValue> {
        match &self {
            RpcAuthData::None => None,
            RpcAuthData::Basic { username, password } => {
                Some(make_http_header_value(username, password))
            }
            RpcAuthData::Cookie { cookie_file_path } => {
                let cookie_res = load_cookie(cookie_file_path);
                match cookie_res {
                    Ok((username, password)) => Some(make_http_header_value(&username, &password)),
                    Err(err) => {
                        log::error!("Loading cookie file {cookie_file_path:?} failed: {err}");
                        None
                    }
                }
            }
        }
    }
}

impl<T> MakeHeaderValue<T> for RpcAuthData {
    fn make_header_value(&mut self, _message: &T) -> Option<HeaderValue> {
        self.get_header()
    }
}

pub type RpcHttpClient = HttpClient<RpcService<SetRequestHeader<HttpBackend, RpcAuthData>>>;

pub fn new_http_client(
    host: impl AsRef<str>,
    rpc_auth: RpcAuthData,
) -> RpcClientResult<RpcHttpClient> {
    let middleware = tower::ServiceBuilder::new().layer(SetRequestHeaderLayer::overriding(
        header::AUTHORIZATION,
        rpc_auth,
    ));

    HttpClientBuilder::default()
        // Note: by default (i.e. without calling `set_rpc_middleware`) `HttpClientBuilder` wraps
        // the produced `RpcService` into `RpcLogger`, which we don't need.
        .set_rpc_middleware(RpcServiceBuilder::default())
        .set_http_middleware(middleware)
        .build(host)
}

pub type RpcWsClient = jsonrpsee::ws_client::WsClient;

pub async fn new_ws_client(
    host: impl AsRef<str>,
    rpc_auth: RpcAuthData,
) -> RpcClientResult<RpcWsClient> {
    let headers = rpc_auth
        .get_header()
        .map(|header_val| http::HeaderMap::from_iter([(header::AUTHORIZATION, header_val)]))
        .unwrap_or_default();

    jsonrpsee::ws_client::WsClientBuilder::new()
        .set_headers(headers)
        // Note: WS-level pings are disabled by jsonrpsee by default; enabling them gives the
        // client a way to detect half-dead connections (the peer stopped answering but the TCP
        // connection is still open): failed pings terminate the client's background task, which
        // surfaces to callers as `ClientError::RestartNeeded`, i.e. a connection-level error.
        .enable_ws_ping(jsonrpsee::ws_client::PingConfig::new())
        // Note: pinned explicitly (it matches the jsonrpsee default) so that the "a hung node
        // cannot wedge a caller indefinitely" guarantees of the daemons do not silently depend
        // on a library default.
        .request_timeout(Duration::from_secs(60))
        .build(host)
        .await
}

fn make_http_header_value(username: &str, password: &str) -> http::HeaderValue {
    let creds = base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
    http::HeaderValue::from_str(&format!("Basic {creds}")).expect("Should not fail")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn raised_rpc_rate_requires_authentication_even_on_loopback() {
        let bind = "127.0.0.1:0".parse().unwrap();
        let raised = RateLimitConfig {
            burst: 1024.try_into().unwrap(),
            refill_per_second: 128.try_into().unwrap(),
        };
        for (http, method) in [(Some(raised), None), (None, Some(raised))] {
            let result = Builder::new(bind, None).with_rate_limits(http, method).build().await;
            assert!(result.err().unwrap().to_string().contains("authenticated loopback"));
        }
    }
}
