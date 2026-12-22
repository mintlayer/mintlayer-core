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

pub mod cursor;
pub mod json_helpers;
pub mod rate_limit;
pub mod stream;
pub mod v2;

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::json;
use tokio::net::TcpListener;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::cors::{AllowMethods, AllowOrigin, Any, CorsLayer};

use api_server_common::storage::storage_api::ApiServerStorage;

use crate::{
    ApiServerWebServerState, MempoolQueryClient, TxSubmitClient, api,
    error::{ApiServerWebServerClientError, ApiServerWebServerError},
};

/// The browser request policy: which `Origin` headers a browser client is allowed to
/// present, and which `Host` headers are accepted.
///
/// The API serves no web pages of its own, so a request carrying an `Origin` header
/// is a browser request issued by some other site. Allowing arbitrary origins would
/// let any web page the operator's machine visits read the API responses (and fire
/// POSTs) cross-origin — a drive-by RPC into the localhost-bound API. Therefore only
/// the origins of this server itself and of other loopback addresses (local tools
/// running on the same machine) are accepted, and requests naming any other origin
/// are rejected.
///
/// The `Host` header is validated per binding kind. When the server is bound to a
/// loopback address, the `Host` header must name a loopback host of the listening
/// port: a DNS rebinding attack makes a browser send requests with an attacker-chosen
/// `Host` header, which cannot be a loopback name of the listening port. When the
/// server is bound to a specific non-loopback address, the deployment may be reached
/// through operator-chosen domain names the server cannot know, so those stay
/// accepted — but the server is provably not reachable through a loopback name there,
/// so a `Host` header naming one is a rebinding-shaped (or misrouted) request and is
/// rejected; a wildcard bind (`0.0.0.0`/`::`) is reachable through the loopback names,
/// so its requests carry no `Host` restriction. Operators serving a browser app from
/// a reverse proxy should allowlist the browser-facing origin if the proxy forwards it in `Origin`.
#[derive(Clone)]
struct BrowserRequestPolicy {
    /// The `scheme://host:port` origins of this server, lowercased (e.g.
    /// `http://127.0.0.1:3000`), derived from the listening address.
    own_origins: Arc<[String]>,
    /// If set, replaces the default allowance for other loopback origins.
    allowed_origins: Option<Arc<[String]>>,
    /// Whether the server is bound to a loopback address; only then is the `Host`
    /// header validated against the loopback names of the listening port (see the type
    /// documentation).
    strict_host_validation: bool,
    /// Whether the server is bound to a specific non-loopback address; only then are
    /// loopback-named `Host` headers rejected (see the type documentation).
    reject_loopback_hosts: bool,
    /// The listening port, accepted in the `Host` header in the strict mode.
    listen_port: u16,
}

impl BrowserRequestPolicy {
    fn new(listener_addr: SocketAddr) -> Self {
        // Bracket IPv6 literals: a browser origin always brackets them, and an
        // unbracketed string is not a valid origin authority.
        let ip = listener_addr.ip();
        let address_string = if ip.is_ipv6() {
            format!("[{ip}]")
        } else {
            ip.to_string()
        };
        let mut origins = vec![format!("http://{address_string}:{}", listener_addr.port())];
        // A loopback-bound server is reachable through the well-known loopback names
        // too, so those origins belong to this server as well.
        if listener_addr.ip().is_loopback() {
            origins.push(format!("http://localhost:{}", listener_addr.port()));
            if listener_addr.ip() != IpAddr::from([127, 0, 0, 1]) {
                origins.push(format!("http://127.0.0.1:{}", listener_addr.port()));
            }
        }
        Self {
            own_origins: origins.into(),
            allowed_origins: None,
            strict_host_validation: listener_addr.ip().is_loopback(),
            // Note: a wildcard bind is reachable through the loopback names too, so a
            // loopback-named Host is legitimate there and cannot be rejected.
            reject_loopback_hosts: !listener_addr.ip().is_loopback()
                && !listener_addr.ip().is_unspecified(),
            listen_port: listener_addr.port(),
        }
    }

    fn with_configured_origins(mut self, listener: SocketAddr, origins: &[String]) -> Self {
        // Socket addresses may carry an IPv6 scope ID, which is not part of an HTTP origin.
        let authority = SocketAddr::new(listener.ip(), listener.port());
        let origin = url::Url::parse(&format!("http://{authority}"))
            .expect("an IP address and port form a valid URL authority")
            .origin()
            .ascii_serialization();
        let mut own_origins = vec![origin];
        if listener.ip() == IpAddr::from([127, 0, 0, 1])
            || listener.ip() == IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1])
        {
            let origin = if listener.port() == 80 {
                "http://localhost".to_owned()
            } else {
                format!("http://localhost:{}", listener.port())
            };
            own_origins.push(origin);
        }
        self.own_origins = own_origins.into();
        self.allowed_origins = Some(Arc::from(origins));
        self
    }

    /// Whether the browser request described by the headers (and, for HTTP/2, by the
    /// URI authority) is allowed.
    fn request_allowed(
        &self,
        headers: &HeaderMap,
        uri_host: Option<&str>,
        uri_port: Option<u16>,
    ) -> bool {
        for origin in headers.get_all(header::ORIGIN) {
            let Some(origin) = origin.to_str().ok() else {
                return false;
            };
            if !self.origin_allowed(origin) {
                return false;
            }
        }
        if self.strict_host_validation {
            let mut host_seen = false;
            for host in headers.get_all(header::HOST) {
                let Some(host) = host.to_str().ok() else {
                    return false;
                };
                host_seen = true;
                if !self.host_allowed(host) {
                    return false;
                }
            }
            // In HTTP/2 the authority is carried by the URI instead of a Host header.
            // If neither a Host header nor a URI authority is present the request
            // passes; that path is only reachable for legacy HTTP/1.0 traffic,
            // which relies on hyper requiring Host for HTTP/1.1.
            if !host_seen && let Some(uri_host) = uri_host {
                let authority = match uri_port {
                    Some(port) => format!("{uri_host}:{port}"),
                    None => uri_host.to_owned(),
                };
                if !self.host_allowed(&authority) {
                    return false;
                }
            }
        } else if self.reject_loopback_hosts {
            let mut host_seen = false;
            for host in headers.get_all(header::HOST) {
                let Some(host) = host.to_str().ok() else {
                    return false;
                };
                host_seen = true;
                if !self.host_not_loopback(host) {
                    return false;
                }
            }
            // In HTTP/2 the authority is carried by the URI instead of a Host header.
            // If neither a Host header nor a URI authority is present the request
            // passes; that path is only reachable for legacy HTTP/1.0 traffic,
            // which relies on hyper requiring Host for HTTP/1.1.
            if !host_seen && let Some(uri_host) = uri_host {
                let authority = match uri_port {
                    Some(port) => format!("{uri_host}:{port}"),
                    None => uri_host.to_owned(),
                };
                if !self.host_not_loopback(&authority) {
                    return false;
                }
            }
        }
        true
    }

    /// Whether the given `Origin` header value names an origin a browser request may
    /// come from: this server itself, an explicitly configured origin, or (when
    /// no list is configured) any loopback origin.
    fn origin_allowed(&self, origin: &str) -> bool {
        if self.own_origins.iter().any(|own| own.eq_ignore_ascii_case(origin)) {
            return true;
        }
        if let Some(origins) = &self.allowed_origins {
            return origins.iter().any(|allowed| allowed == origin);
        }
        match parse_authority(origin) {
            Some((host, _port)) => is_loopback_host(&host),
            None => false,
        }
    }

    /// Whether the given `Host` header value (or URI authority) names this server:
    /// a loopback host on the listening port. A portless Host (implying the default
    /// port 80 rather than the listening port) is tolerated on purpose, for clients
    /// that omit the port.
    fn host_allowed(&self, authority: &str) -> bool {
        match parse_authority(authority) {
            Some((host, port)) => {
                is_loopback_host(&host) && port.is_none_or(|port| port == self.listen_port)
            }
            None => false,
        }
    }

    /// Whether the given `Host` header value (or URI authority) is acceptable on a
    /// specific non-loopback binding: not naming a loopback host (the server is
    /// provably not reachable there) and carrying no characters an authority cannot
    /// have (whitespace), which fails closed like the strict mode does. Operator
    /// domain names stay accepted, as does the bind address itself; the port is not
    /// checked, since the public port of a proxied deployment differs from the
    /// listening one.
    fn host_not_loopback(&self, authority: &str) -> bool {
        if authority.split_whitespace().count() != 1 {
            return false;
        }
        match parse_authority(authority) {
            Some((host, _port)) => !is_loopback_host(&host),
            None => false,
        }
    }
}

/// Splits an `Origin` (`scheme://host[:port][/...]`) or `Host` (`host[:port]`) header
/// value into its lowercased host and optional port. Any userinfo, path or query
/// suffix is not part of the authority and is dropped; an unparseable value yields
/// `None`, which the checks treat as "not allowed".
fn parse_authority(value: &str) -> Option<(String, Option<u16>)> {
    let authority = value.split_once("://").map_or(value, |(_scheme, rest)| rest);
    // Any path/query suffix and the userinfo are not part of the host.
    let authority = authority.split(['/', '?']).next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_userinfo, host)| host);
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        // An IPv6 authority carries the host in brackets, followed by an optional port.
        let (host, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(port) => Some(port.parse::<u16>().ok()?),
            None => None,
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port.parse::<u16>().ok()?)),
            None => (authority, None),
        }
    };
    Some((host.to_ascii_lowercase(), port))
}

/// The loopback hosts a browser can use to reach an API bound to the loopback
/// interface, compared without the port: the `localhost` name plus every loopback
/// IP literal (a server bound to `127.5.5.5` must still accept that exact Host).
fn is_loopback_host(host: &str) -> bool {
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => host == "localhost",
    }
}

/// Rejects browser requests from origins the [`BrowserRequestPolicy`] does not allow.
#[allow(clippy::unused_async)]
async fn reject_disallowed_browser_requests(
    State(policy): State<BrowserRequestPolicy>,
    request: Request,
    next: Next,
) -> Response {
    if policy.request_allowed(
        request.headers(),
        request.uri().host(),
        request.uri().port_u16(),
    ) {
        next.run(request).await
    } else {
        StatusCode::FORBIDDEN.into_response()
    }
}

#[allow(clippy::unused_async)]
async fn bad_request() -> Result<(), ApiServerWebServerError> {
    Err(ApiServerWebServerClientError::BadRequest)?
}

#[allow(clippy::unused_async)]
async fn server_status() -> Result<impl IntoResponse, ApiServerWebServerError> {
    Ok(Json(json!({
        "versions": [api::v2::API_VERSION]
        //"network": "testnet",
    })))
}

/// Runs the web server on the given listener until an error occurs.
///
/// Note: the serving type also carries the per-connection address info the stream
/// endpoint needs, hence the inner service type.
#[allow(dead_code)]
pub fn web_server<
    T: ApiServerStorage + Send + Sync + 'static,
    R: TxSubmitClient + MempoolQueryClient + Send + Sync + 'static,
>(
    socket: TcpListener,
    state: ApiServerWebServerState<Arc<T>, Arc<R>>,
    enable_post_endpoints: bool,
) -> WebServer {
    web_server_with_security(socket, state, enable_post_endpoints, &Default::default())
        .expect("the default security configuration is valid for all listeners")
}

pub type WebServer = axum::serve::Serve<
    axum::extract::connect_info::IntoMakeServiceWithConnectInfo<Router, SocketAddr>,
    axum::middleware::AddExtension<Router, axum::extract::ConnectInfo<SocketAddr>>,
>;

/// Start the web server with explicit security settings, leaving the API routes unchanged.
pub fn web_server_with_security<
    T: ApiServerStorage + Send + Sync + 'static,
    R: TxSubmitClient + MempoolQueryClient + Send + Sync + 'static,
>(
    socket: TcpListener,
    state: ApiServerWebServerState<Arc<T>, Arc<R>>,
    enable_post_endpoints: bool,
    security: &crate::config::WebSecurityConfig,
) -> Result<WebServer, String> {
    let listener_addr = socket.local_addr().expect("the web server listener is bound");
    security.validate_listener(listener_addr)?;

    let routes = Router::new()
        .route("/", get(server_status))
        .nest("/api/v2", api::v2::routes(enable_post_endpoints))
        .fallback(bad_request)
        .with_state(state);
    let routes = apply_security(routes, listener_addr, security);

    // The HTTP rate limit and SSE subscriber limits use the connection's address.
    Ok(axum::serve(
        socket,
        routes.into_make_service_with_connect_info::<SocketAddr>(),
    ))
}

fn apply_security(
    routes: Router,
    listener_addr: SocketAddr,
    security: &crate::config::WebSecurityConfig,
) -> Router {
    let mut policy = BrowserRequestPolicy::new(listener_addr);
    if let Some(origins) = &security.allowed_origins {
        policy = policy.with_configured_origins(listener_addr, origins);
    }
    let limiter =
        security
            .rate_limit
            .map_or_else(api::rate_limit::RequestRateLimiter::new, |limit| {
                api::rate_limit::RequestRateLimiter::from_budget(
                    limit.burst.get(),
                    limit.refill_per_second.get(),
                )
            });

    // Note: cross-origin browser requests are rejected by the middleware below; the
    // CORS layer only matters for the allowed (local) origins, where it lets such a
    // client read the responses.
    let cors_layer = CorsLayer::new()
        .allow_methods(AllowMethods::list([Method::GET, Method::POST]))
        .allow_headers(Any)
        .allow_origin(AllowOrigin::predicate({
            let policy = policy.clone();
            move |origin: &HeaderValue, _parts: &axum::http::request::Parts| {
                policy.origin_allowed(origin.to_str().unwrap_or_default())
            }
        }));

    let expose_retry_to_browser =
        security.allowed_origins.is_some() || security.rate_limit.is_some();
    routes
        .layer(cors_layer)
        .layer(axum::middleware::from_fn_with_state(
            (limiter, expose_retry_to_browser),
            api::rate_limit::limit_request_rate,
        ))
        .layer(axum::middleware::from_fn_with_state(
            policy,
            reject_disallowed_browser_requests,
        ))
        // Defense-in-depth: map an unexpected handler panic to a 500 response
        // instead of tearing down the serving task. Note this only takes effect
        // when the process is built with an unwinding panic strategy.
        .layer(CatchPanicLayer::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loopback_policy(port: u16) -> BrowserRequestPolicy {
        BrowserRequestPolicy::new(SocketAddr::from(([127, 0, 0, 1], port)))
    }

    fn public_policy(port: u16) -> BrowserRequestPolicy {
        BrowserRequestPolicy::new(SocketAddr::from(([192, 168, 1, 5], port)))
    }

    fn wildcard_policy(port: u16) -> BrowserRequestPolicy {
        BrowserRequestPolicy::new(SocketAddr::from(([0, 0, 0, 0], port)))
    }

    fn headers(entries: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in entries {
            headers.insert(
                header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    #[tokio::test]
    async fn configured_browser_origins_preserve_host_checks_and_legacy_defaults() {
        use tower::ServiceExt as _;

        let address = "127.0.0.1:3000".parse().unwrap();
        let configured =
            crate::config::WebSecurityConfig::parse("allowed_origins = ['http://localhost:14321']")
                .unwrap();
        let defaults = crate::config::WebSecurityConfig::default();
        for (config, host, origin, status, cors) in [
            (
                &defaults,
                "localhost:3000",
                "http://localhost:5174",
                StatusCode::OK,
                true,
            ),
            (
                &defaults,
                "localhost:3000",
                "https://example.com",
                StatusCode::FORBIDDEN,
                false,
            ),
            (
                &configured,
                "localhost:3000",
                "http://localhost:14321",
                StatusCode::OK,
                true,
            ),
            (
                &configured,
                "localhost:3000",
                "http://localhost:5174",
                StatusCode::FORBIDDEN,
                false,
            ),
            (
                &configured,
                "localhost:3000",
                "http://localhost:3000",
                StatusCode::OK,
                true,
            ),
            (
                &configured,
                "example.com:3000",
                "http://localhost:14321",
                StatusCode::FORBIDDEN,
                false,
            ),
        ] {
            let response = apply_security(
                Router::new().route("/", get(server_status)),
                address,
                config,
            )
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::HOST, host)
                    .header(header::ORIGIN, origin)
                    .extension(axum::extract::ConnectInfo(address))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), status, "{host} {origin}");
            assert_eq!(
                response.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
                cors.then(|| HeaderValue::from_str(origin).unwrap()).as_ref(),
            );
        }
    }

    #[test]
    fn explicit_origin_policy_uses_canonical_reachable_self_origins() {
        let listener = "[::1]:80".parse().unwrap();
        let policy = BrowserRequestPolicy::new(listener).with_configured_origins(listener, &[]);
        assert!(policy.origin_allowed("http://[::1]"));
        assert!(policy.origin_allowed("http://localhost"));
        assert!(!policy.origin_allowed("http://127.0.0.1"));
        let listener = "192.0.2.1:80".parse().unwrap();
        let policy = BrowserRequestPolicy::new(listener).with_configured_origins(listener, &[]);
        assert!(policy.origin_allowed("http://192.0.2.1"));
        assert!(!policy.origin_allowed("http://localhost"));
        let listener = "[::ffff:192.0.2.1]:80".parse().unwrap();
        let policy = BrowserRequestPolicy::new(listener).with_configured_origins(listener, &[]);
        assert!(policy.origin_allowed("http://[::ffff:c000:201]"));
    }

    #[tokio::test]
    async fn preflights_consume_budget_and_rate_limit_responses_carry_cors_headers() {
        use tower::ServiceExt as _;
        let address = "127.0.0.1:3000".parse().unwrap();
        let origin = "http://localhost:14321";
        for origins in [String::new(), format!("allowed_origins = ['{origin}']\n")] {
            let security = crate::config::WebSecurityConfig::parse(&format!(
                "{origins}[rate_limit]\nburst = 1\nrefill_per_second = 1"
            ))
            .unwrap();
            let routes = apply_security(
                Router::new().route("/", get(server_status)),
                address,
                &security,
            );
            let request = |method: Method| {
                let builder = Request::builder()
                    .uri("/")
                    .header(header::HOST, "localhost:3000")
                    .header(header::ORIGIN, origin);
                let builder = if method == Method::OPTIONS {
                    builder.header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                } else {
                    builder
                };
                builder
                    .method(method)
                    .extension(axum::extract::ConnectInfo(address))
                    .body(axum::body::Body::empty())
                    .unwrap()
            };
            let preflight = routes.clone().oneshot(request(Method::OPTIONS)).await.unwrap();
            assert_eq!(preflight.status(), StatusCode::OK);
            assert_eq!(
                preflight.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
                origin
            );
            // Check the GET headers a browser can read, and the OPTIONS wire
            // response separately: Fetch reports a rejected preflight as an error.
            for method in [Method::GET, Method::OPTIONS] {
                let response = routes.clone().oneshot(request(method)).await.unwrap();
                assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
                assert_eq!(
                    response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
                    origin
                );
                assert_eq!(
                    response.headers()[header::ACCESS_CONTROL_EXPOSE_HEADERS],
                    "retry-after"
                );
                assert!(response.headers().contains_key(header::RETRY_AFTER));
            }
        }
    }

    #[test]
    fn authority_parsing() {
        assert_eq!(
            parse_authority("http://127.0.0.1:3000"),
            Some(("127.0.0.1".to_owned(), Some(3000)))
        );
        assert_eq!(
            parse_authority("https://localhost"),
            Some(("localhost".to_owned(), None))
        );
        assert_eq!(
            parse_authority("http://[::1]:1234/x?y"),
            Some(("::1".to_owned(), Some(1234)))
        );
        assert_eq!(
            parse_authority("EVIL.example:80"),
            Some(("evil.example".to_owned(), Some(80)))
        );
        // Userinfo and a trailing path are not part of the host.
        assert_eq!(
            parse_authority("http://user@localhost:3000/path"),
            Some(("localhost".to_owned(), Some(3000)))
        );
        // Unparseable ports and malformed values are rejected.
        assert_eq!(parse_authority("localhost:not-a-port"), None);
        assert_eq!(parse_authority("http://[::1"), None);
    }

    #[test]
    fn loopbound_policy_accepts_local_origins_only() {
        let policy = loopback_policy(3000);
        assert!(policy.origin_allowed("http://localhost:5500"));
        assert!(policy.origin_allowed("http://127.0.0.1:3000"));
        assert!(policy.origin_allowed("http://LOCALHOST:3000"));
        assert!(!policy.origin_allowed("http://evil.example"));
        assert!(!policy.origin_allowed("http://evil.example:3000"));
        assert!(!policy.origin_allowed("null"));
        assert!(!policy.origin_allowed("not an origin"));
    }

    #[test]
    fn loopbound_policy_validates_the_host_header() {
        let policy = loopback_policy(3000);
        assert!(policy.host_allowed("127.0.0.1:3000"));
        assert!(policy.host_allowed("localhost:3000"));
        assert!(policy.host_allowed("LOCALHOST:3000"));
        assert!(policy.host_allowed("[::1]:3000"));
        // A portless loopback Host header is tolerated; anything else is a
        // rebinding-shaped request and is rejected.
        assert!(policy.host_allowed("localhost"));
        assert!(!policy.host_allowed("evil.example:3000"));
        assert!(!policy.host_allowed("localhost:3001"));
        assert!(!policy.host_allowed("192.168.1.5:3000"));
        assert!(!policy.host_allowed("garbage"));
    }

    #[test]
    fn public_policy_skips_the_host_check_but_keeps_the_origin_check() {
        let policy = public_policy(3000);
        // Without an Origin header (non-browser traffic, possibly through the
        // operator's proxy setup) the Host header may name the operator's domain or the
        // bind address: those are not checked in the non-strict mode.
        assert!(policy.request_allowed(
            &headers(&[("host", "api.operator.example")]),
            Some("api.operator.example"),
            None,
        ));
        assert!(policy.request_allowed(
            &headers(&[("host", "192.168.1.5:3000")]),
            Some("192.168.1.5"),
            Some(3000),
        ));
        // A cross-origin browser request naming another site is rejected regardless
        // of the Host header value (an operator serving a browser client from another
        // origin is expected to strip the Origin header at the proxy).
        assert!(!policy.request_allowed(
            &headers(&[("host", "api.operator.example"), ("origin", "http://evil.example")]),
            Some("api.operator.example"),
            None,
        ));
        // The origin of the server itself is accepted.
        assert!(policy.request_allowed(
            &headers(&[("host", "api.operator.example"), ("origin", "http://192.168.1.5:3000")]),
            Some("api.operator.example"),
            None,
        ));
    }

    #[test]
    fn public_policy_rejects_loopback_named_hosts() {
        let policy = public_policy(3000);
        // A specific non-loopback binding is provably not reachable through the loopback
        // names, so a Host header naming one is a rebinding-shaped (or misrouted)
        // request and is rejected, whatever the port.
        for host in
            ["localhost", "localhost:3000", "LOCALHOST:3000", "127.0.0.1:3000", "[::1]:3000"]
        {
            assert!(
                !policy.request_allowed(&headers(&[("host", host)]), None, None),
                "loopback-named host {host} must be rejected"
            );
        }
        // An unparseable Host header fails closed, as in the strict mode.
        assert!(!policy.request_allowed(&headers(&[("host", "not an authority")]), None, None));
    }

    #[test]
    fn wildcard_policy_keeps_accepting_loopback_named_hosts() {
        let policy = wildcard_policy(3000);
        // A wildcard bind is reachable through the loopback names too, so their Host
        // headers are legitimate there and no Host check applies at all.
        assert!(policy.request_allowed(&headers(&[("host", "localhost:3000")]), None, None));
        assert!(policy.request_allowed(&headers(&[("host", "127.0.0.1:3000")]), None, None));
        assert!(policy.request_allowed(&headers(&[("host", "evil.example")]), None, None));
    }

    #[test]
    fn requests_without_an_origin_header_are_not_browser_requests() {
        let policy = loopback_policy(3000);
        assert!(policy.request_allowed(&headers(&[("host", "127.0.0.1:3000")]), None, None));
        let policy = public_policy(3000);
        assert!(policy.request_allowed(&headers(&[]), None, None));
    }
}
