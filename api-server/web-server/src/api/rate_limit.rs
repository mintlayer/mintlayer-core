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

//! A per-client-IP request rate limit for the web server.
//!
//! The API is a public, unauthenticated block explorer: the request handlers themselves are
//! cost-controlled (page caps, body limits, mempool concurrency slots), but nothing bounded
//! the rate at which a single client could drive them. The token bucket below gives every
//! client IP address its own budget: a burst capacity that absorbs the bursts of an
//! explorer (a page load fans out to several listings), refilled at a rate far above what
//! a legitimate client of the public endpoints needs, so normal exploration is unaffected
//! while a flood from one address (e.g. hammering the transaction submission endpoint, or
//! the expensive listings) is rejected with `429` once its budget is spent.
//!
//! The tracked address count is bounded as well: a client cannot grow the limiter's memory
//! by connecting from many addresses at once; addresses that have not been seen for
//! [`ADDRESS_STALE_AFTER`] are evicted when the bound is hit, and while the bound stays
//! exhausted, further new addresses are not served (an address bound exhausted by more
//! distinct active addresses than the limit is treated as a flood and fails closed).
//!
//! Note that clients of a deployment fronted by a reverse proxy share the proxy's address
//! and hence its budget; the limits are sized so that this is not a practical constraint
//! for an explorer (see the constants below).

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};

/// How many requests per second one client IP address may serve in steady state.
///
/// Sized so that a browser explorer walking the listings (each page fans out to several
/// requests) stays comfortably below it, including deployments where a reverse proxy
/// serves many clients from one address.
pub(crate) const REQUEST_RATE_LIMIT_REFILL_PER_SEC: u32 = 100;

/// How many requests one client IP address may serve at once before being rate-limited
/// (the burst size). Absorbs the bursts of an interactive explorer session.
pub(crate) const REQUEST_RATE_LIMIT_BURST: u32 = 600;

/// The maximum number of client addresses tracked at the same time; the bound keeps the
/// limiter's memory fixed whatever the number of addresses requests come from.
const MAX_TRACKED_ADDRESSES: usize = 65_536;

/// How long an address stays tracked without a request; a tracked address idle for longer
/// can be evicted when the address bound is hit (see [`MAX_TRACKED_ADDRESSES`]).
const ADDRESS_STALE_AFTER: Duration = Duration::from_secs(60 * 60);

/// The per-client-IP request rate limiter; see the [module documentation](self).
#[derive(Debug, Clone)]
pub(crate) struct RequestRateLimiter {
    inner: Arc<LimiterInner>,
}

#[derive(Debug)]
struct LimiterInner {
    /// The token bucket of every address seen recently.
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
    /// Fixed-point budgets in milli-tokens (1000 units = one request); the production
    /// lint set rejects floating-point arithmetic, so refill accounting stays integral.
    capacity_milli: u64,
    refill_per_sec_milli: u64,
    max_tracked_addresses: usize,
    stale_after: Duration,
}

#[derive(Debug)]
struct Bucket {
    /// The milli-tokens the bucket can still serve immediately (1000 = one request).
    tokens_milli: u64,
    /// The time of the last request of the address (also when refilling happened last).
    last_seen: Instant,
}

impl Default for RequestRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RequestRateLimiter {
    pub(crate) fn new() -> Self {
        Self::from_budget(REQUEST_RATE_LIMIT_BURST, REQUEST_RATE_LIMIT_REFILL_PER_SEC)
    }

    pub(crate) fn from_budget(burst: u32, refill_per_second: u32) -> Self {
        Self::with_limits(
            burst,
            refill_per_second,
            MAX_TRACKED_ADDRESSES,
            ADDRESS_STALE_AFTER,
        )
    }

    fn with_limits(
        capacity: u32,
        refill_per_sec: u32,
        max_tracked_addresses: usize,
        stale_after: Duration,
    ) -> Self {
        Self {
            inner: Arc::new(LimiterInner {
                buckets: Mutex::new(HashMap::new()),
                capacity_milli: u64::from(capacity) * TOKEN_MILLI,
                refill_per_sec_milli: u64::from(refill_per_sec) * TOKEN_MILLI,
                max_tracked_addresses,
                stale_after,
            }),
        }
    }

    /// Take one token from the bucket of `client_ip`; `false` while the bucket is empty,
    /// i.e. while the address is rate-limited.
    fn try_acquire(&self, client_ip: IpAddr) -> bool {
        let inner = &*self.inner;
        let mut buckets = lock(&inner.buckets);
        let now = Instant::now();

        // An already tracked address is served from its bucket: its accounting exists, so
        // the request does not grow the tracked set.
        if let Some(bucket) = buckets.get_mut(&client_ip) {
            return take(
                bucket,
                now,
                inner.capacity_milli,
                inner.refill_per_sec_milli,
            );
        }

        // A new address is tracked only if the bound allows it: when the bound is hit, the
        // addresses idle for longer than the staleness window are evicted first; a bound
        // still exhausted afterwards means more distinct active addresses than the limit
        // (a flood), and the new address is not served.
        if buckets.len() >= inner.max_tracked_addresses {
            let stale_after = inner.stale_after;
            buckets.retain(|_, bucket| now.duration_since(bucket.last_seen) <= stale_after);
            if buckets.len() >= inner.max_tracked_addresses {
                return false;
            }
        }

        let bucket = buckets.entry(client_ip).or_insert(Bucket {
            tokens_milli: inner.capacity_milli,
            last_seen: now,
        });
        take(
            bucket,
            now,
            inner.capacity_milli,
            inner.refill_per_sec_milli,
        )
    }
}

/// The critical section cannot panic, so a poisoned lock is still usable.
fn lock(
    buckets: &Mutex<HashMap<IpAddr, Bucket>>,
) -> std::sync::MutexGuard<'_, HashMap<IpAddr, Bucket>> {
    buckets.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Refill the bucket by the time elapsed since its last use, then take one token from it.
fn take(bucket: &mut Bucket, now: Instant, capacity_milli: u64, refill_per_sec_milli: u64) -> bool {
    // Note: `Instant::now()` is monotonic, so the elapsed time is never negative and the
    // token count can only grow up to the capacity.
    let elapsed_milli =
        u64::try_from(now.duration_since(bucket.last_seen).as_millis()).unwrap_or(u64::MAX);
    bucket.tokens_milli = bucket
        .tokens_milli
        .saturating_add(elapsed_milli.saturating_mul(refill_per_sec_milli) / 1000)
        .min(capacity_milli);
    // Note: the seen-time is updated on rejected requests too, so that a flooding address
    // keeps its (empty) bucket instead of regaining a fresh burst when its idle-since
    // marker would go stale.
    bucket.last_seen = now;

    if bucket.tokens_milli >= TOKEN_MILLI {
        bucket.tokens_milli -= TOKEN_MILLI;
        true
    } else {
        false
    }
}

/// One request costs one token; the bucket accounting is in milli-tokens.
const TOKEN_MILLI: u64 = 1000;

/// Rejects requests from client addresses that exhausted their rate budget; see the
/// [module documentation](self).
#[allow(clippy::unused_async)]
pub(crate) async fn limit_request_rate(
    State((limiter, expose_retry_to_browser)): State<(RequestRateLimiter, bool)>,
    request: Request,
    next: Next,
) -> Response {
    // The per-client address of the connection, added by the make service of the web
    // server; without it (a caller that did not wire `into_make_service_with_connect_info`)
    // the request cannot be accounted per client and is served unbounded.
    let client_ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(peer_addr)| peer_addr.ip());

    match client_ip {
        Some(client_ip) if limiter.try_acquire(client_ip) => next.run(request).await,
        Some(_) => {
            // Note: no log line per rejection: a hostile client must not be able to flood
            // the log with one line per request.
            let mut response = (
                StatusCode::TOO_MANY_REQUESTS,
                [(header::RETRY_AFTER, "1")],
                "Too many requests",
            )
                .into_response();
            if expose_retry_to_browser {
                // The outer browser policy has already checked Origin and Host.
                // Add headers to this response directly so that OPTIONS still
                // goes through the limiter before reaching the CORS layer.
                let headers = response.headers_mut();
                headers.append(header::VARY, HeaderValue::from_static("origin"));
                if let Some(origin) = request.headers().get(header::ORIGIN) {
                    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
                    headers.insert(
                        header::ACCESS_CONTROL_EXPOSE_HEADERS,
                        HeaderValue::from_static("retry-after"),
                    );
                }
            }
            response
        }
        None => next.run(request).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use tower::ServiceExt as _;

    fn limiter(capacity: u32, refill_per_sec: u32) -> RequestRateLimiter {
        RequestRateLimiter::with_limits(capacity, refill_per_sec, 1024, Duration::from_secs(3600))
    }

    fn ip(last_octet: u8) -> IpAddr {
        IpAddr::from([192, 168, 0, last_octet])
    }

    #[test]
    fn burst_is_absorbed_then_rejected() {
        let limiter = limiter(3, 0);
        for _ in 0..3 {
            assert!(limiter.try_acquire(ip(1)));
        }
        // The bucket is empty and never refills: further requests are rejected.
        for _ in 0..3 {
            assert!(!limiter.try_acquire(ip(1)));
        }
    }

    #[test]
    fn addresses_are_limited_independently() {
        let limiter = limiter(1, 0);
        assert!(limiter.try_acquire(ip(1)));
        // The exhausted budget of one address does not affect another one.
        assert!(limiter.try_acquire(ip(2)));
        assert!(!limiter.try_acquire(ip(1)));
        assert!(!limiter.try_acquire(ip(2)));
    }

    #[test]
    fn refill_restores_the_budget_up_to_the_capacity() {
        let limiter = limiter(2, 1000);
        assert!(limiter.try_acquire(ip(1)));
        assert!(limiter.try_acquire(ip(1)));
        assert!(!limiter.try_acquire(ip(1)));
        // 20 ms at 1000 requests per second refills more than the capacity, which caps it.
        std::thread::sleep(Duration::from_millis(20));
        assert!(limiter.try_acquire(ip(1)));
        assert!(limiter.try_acquire(ip(1)));
        assert!(!limiter.try_acquire(ip(1)));
    }

    #[test]
    fn a_rejected_request_does_not_regain_a_fresh_burst() {
        let limiter = limiter(1, 0);
        assert!(limiter.try_acquire(ip(1)));
        // Many rejections must not reset the address to a fresh bucket.
        for _ in 0..100 {
            assert!(!limiter.try_acquire(ip(1)));
        }
    }

    #[test]
    fn tracked_addresses_are_evicted_when_stale() {
        let limiter = RequestRateLimiter::with_limits(1000, 0, 1, Duration::from_millis(50));
        // The single address slot is taken...
        assert!(limiter.try_acquire(ip(1)));
        // ...and once the address goes stale, the next one evicts it instead of being
        // rejected.
        std::thread::sleep(Duration::from_millis(100));
        assert!(limiter.try_acquire(ip(2)));
        // The freshly tracked (not stale) address keeps the slot.
        assert!(!limiter.try_acquire(ip(3)));
        assert!(limiter.try_acquire(ip(2)), "the fresh address still works");
    }

    #[test]
    fn tracked_addresses_are_bounded() {
        let limiter = RequestRateLimiter::with_limits(1000, 0, 2, Duration::from_secs(3600));
        assert!(limiter.try_acquire(ip(1)));
        assert!(limiter.try_acquire(ip(2)));
        // Neither tracked address is stale, so the third one is not served at all.
        assert!(!limiter.try_acquire(ip(3)));
        assert!(
            limiter.try_acquire(ip(1)),
            "the tracked addresses still work"
        );
    }

    async fn serve_request(
        limiter: RequestRateLimiter,
        client_addr: std::net::SocketAddr,
    ) -> Response {
        let app = axum::Router::new().route("/", get(|| async { "ok" })).layer(
            axum::middleware::from_fn_with_state((limiter, false), limit_request_rate),
        );

        let request = Request::builder()
            .extension(ConnectInfo(client_addr))
            .body(axum::body::Body::empty())
            .unwrap();

        app.oneshot(request).await.unwrap()
    }

    #[tokio::test]
    async fn requests_past_the_budget_are_rejected_with_429() {
        let limiter = limiter(2, 0);
        let client_addr = SocketAddr::from(([192, 168, 0, 9], 44444));

        for _ in 0..2 {
            let response = serve_request(limiter.clone(), client_addr).await;
            assert_eq!(response.status(), StatusCode::OK);
        }
        let response = serve_request(limiter.clone(), client_addr).await;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("1")
        );

        // Another address is served normally.
        let response = serve_request(limiter, SocketAddr::from(([192, 168, 0, 10], 44444))).await;
        assert_eq!(response.status(), StatusCode::OK);
    }
}
