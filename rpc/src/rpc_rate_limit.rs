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

//! A global request rate limit for the RPC server.
//!
//! The RPC server is protected by authentication (the default cookie file or a chosen
//! basic-auth credential), and every request that carries credentials is verified with a
//! deliberately costly Argon2id hash (see the `RPC_KDF_CONFIG` of the auth module). Without
//! a rate limit, any client able to reach the server could drive that verification as fast
//! as the machine allows, spending the server's CPU on hashing (and, for a deployment with
//! operator-chosen credentials, actually guessing the password online). The token bucket
//! below bounds the request rate of the whole server: the burst size absorbs the legitimate
//! usage spikes of the connected clients (the web server, the wallet and the api-server
//! bridges), and the refill rate caps the sustained request rate any client can drive.
//!
//! The HTTP middleware above can only see whole HTTP requests, so two kinds of traffic
//! would slip through it uncounted: the elements of a batch request (one HTTP request
//! carrying many method calls) and every JSON-RPC message of a WebSocket connection
//! upgraded in place (only the upgrade request itself passes the HTTP middleware). The
//! [`RpcRateLimitLayer`] closes both gaps: it runs at the JSON-RPC service layer, which
//! every transport shares, and charges one token per method execution - a call, a
//! notification or a batch element - so the cost of a request grows with the work it
//! actually commands. In addition, a batch is capped at [`MAX_BATCH_REQUESTS`] elements,
//! so a single rate-limited HTTP request cannot carry an unbounded number of calls.
//! Operators can opt a dedicated, authenticated loopback listener into a larger
//! method-call budget during an index rebuild. The HTTP bucket and batch bound remain unchanged.
//!
//! Note the buckets are global rather than per client: the HTTP middleware layer of jsonrpsee
//! has no access to the peer address, so there is nothing to key a per-client bucket on.
//! The server is authenticated by default and expected to serve a small number of trusted
//! local clients, so a global bound is sufficient; a deployment exposing the RPC to
//! untrusted networks must front it with a rate-limiting proxy.

use std::{
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll},
    time::Instant,
};

use http::{Request, Response};
use jsonrpsee::core::server::{BatchResponseBuilder, MethodResponse};
use jsonrpsee::server::HttpBody;
use jsonrpsee::server::middleware::rpc::{
    Batch, BatchEntry, Notification, Request as RpcRequest, RpcServiceT,
};
use jsonrpsee::types::{ErrorObject, ErrorObjectOwned, error::ErrorCode};
use tower::Service;

/// The number of requests the bucket can absorb at once, whatever their arrival rate (its
/// burst size). This is sized to keep the legitimate bursts of the connected clients (a
/// wallet or an api-server querying the node, a test suite running against the node) from
/// ever seeing a rejection, while still bounding the immediate load a single arrival
/// burst can place on the server.
const RATE_LIMIT_BURST: u32 = 512;
/// How many requests per second the bucket is refilled with; this caps the sustained
/// request rate of the server and, with it, the sustained rate of authentication attempts.
const RATE_LIMIT_REFILL_PER_SEC: u32 = 128;

/// Positive token bucket settings for an RPC listener.
#[derive(Clone, Copy, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    pub burst: std::num::NonZeroU32,
    pub refill_per_second: std::num::NonZeroU32,
}

impl RateLimitConfig {
    pub fn is_above_default(self) -> bool {
        self.burst.get() > RATE_LIMIT_BURST
            || self.refill_per_second.get() > RATE_LIMIT_REFILL_PER_SEC
    }
}

/// The maximum number of sub-requests jsonrpsee accepts in one batch request; larger
/// batches are rejected with a typed RPC error before any method runs. Without this cap
/// a single rate-limited HTTP request could carry an unbounded number of method calls.
pub(crate) const MAX_BATCH_REQUESTS: u32 = 16;

/// The response served while the bucket is empty. Note that no log line is written per
/// rejection: a hostile client must not be able to flood the log with one line per
/// rejected request.
fn rate_limit_response() -> Response<HttpBody> {
    Response::builder()
        .status(http::StatusCode::TOO_MANY_REQUESTS)
        .header(http::header::RETRY_AFTER, "1")
        .body("Too many requests".into())
        .expect("constant response must be valid")
}

/// The token bucket shared by all the requests of one RPC server.
///
/// Tokens are tracked in billionths, so each elapsed nanosecond adds exactly
/// `refill_per_sec` units. Frequent requests do not discard fractional refills.
#[derive(Debug)]
struct TokenBucket {
    state: Mutex<BucketState>,
    capacity_units: u64,
    refill_per_sec: u64,
}

#[derive(Debug)]
struct BucketState {
    /// The remaining budget in billionths of a token.
    available_units: u64,
    /// The time of the last refill; refilling happens lazily on every take.
    last_refill: Instant,
}

/// One request costs one token.
const UNITS_PER_TOKEN: u64 = 1_000_000_000;

impl TokenBucket {
    fn new(capacity: u32, refill_per_sec: u32) -> Self {
        Self {
            state: Mutex::new(BucketState {
                available_units: u64::from(capacity) * UNITS_PER_TOKEN,
                last_refill: Instant::now(),
            }),
            capacity_units: u64::from(capacity) * UNITS_PER_TOKEN,
            refill_per_sec: u64::from(refill_per_sec),
        }
    }

    /// Take `count` tokens, refilling the bucket first by the time elapsed since the previous
    /// take. Returns `false` while the bucket cannot cover the whole count, i.e. while the
    /// request rate has exhausted the burst and outpaces the refill.
    fn try_take_n(&self, count: usize) -> bool {
        self.try_take_n_with_clock(count, Instant::now)
    }

    fn try_take_n_with_clock(&self, count: usize, now: impl FnOnce() -> Instant) -> bool {
        let cost = u64::try_from(count).unwrap_or(u64::MAX).saturating_mul(UNITS_PER_TOKEN);
        let mut state = self.lock();
        // Sample the monotonic clock under the lock so concurrent requests cannot reorder it.
        let now = now();
        let elapsed_nanos =
            u64::try_from(now.duration_since(state.last_refill).as_nanos()).unwrap_or(u64::MAX);
        let refill = elapsed_nanos.saturating_mul(self.refill_per_sec);
        state.available_units =
            state.available_units.saturating_add(refill).min(self.capacity_units);
        state.last_refill = now;
        if state.available_units >= cost {
            state.available_units -= cost;
            true
        } else {
            false
        }
    }

    /// Take one token, refilling the bucket first by the time elapsed since the previous
    /// take. Returns `false` while the bucket is empty, i.e. while the request rate has
    /// exhausted the burst and outpaces the refill.
    fn try_take(&self) -> bool {
        self.try_take_n(1)
    }

    /// The critical section cannot panic, so a poisoned lock is still usable.
    fn lock(&self) -> std::sync::MutexGuard<'_, BucketState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The rate-limiting layer of the RPC server; see the [module documentation](self).
#[derive(Clone, Debug)]
pub(crate) struct RateLimitLayer {
    bucket: Arc<TokenBucket>,
}

impl Default for RateLimitLayer {
    fn default() -> Self {
        Self::new(RATE_LIMIT_BURST, RATE_LIMIT_REFILL_PER_SEC)
    }
}

impl RateLimitLayer {
    pub(crate) fn from_config(config: RateLimitConfig) -> Self {
        Self::new(config.burst.get(), config.refill_per_second.get())
    }

    fn new(capacity: u32, refill_per_sec: u32) -> Self {
        Self {
            bucket: Arc::new(TokenBucket::new(capacity, refill_per_sec)),
        }
    }
}

impl<S> tower::Layer<S> for RateLimitLayer {
    type Service = RateLimit<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RateLimit {
            bucket: Arc::clone(&self.bucket),
            inner,
        }
    }
}

/// The rate-limiting service: every request takes one token from the shared bucket, and a
/// request that finds the bucket empty is rejected with `429` without reaching the RPC.
#[derive(Clone, Debug)]
pub(crate) struct RateLimit<S> {
    bucket: Arc<TokenBucket>,
    inner: S,
}

impl<S> Service<Request<HttpBody>> for RateLimit<S>
where
    S: Service<Request<HttpBody>, Response = Response<HttpBody>>,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    // Note: the two outcomes have different future types, so the future is boxed rather
    // than carried in an enum; the cost of one allocation is negligible next to the rest
    // of the request processing.
    type Future = Pin<Box<dyn Future<Output = Result<S::Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<HttpBody>) -> Self::Future {
        if self.bucket.try_take() {
            Box::pin(self.inner.call(request))
        } else {
            Box::pin(std::future::ready(Ok(rate_limit_response())))
        }
    }
}

/// The JSON-RPC middleware counting every method execution - a call, a notification or a
/// batch element - against its own token bucket. The HTTP layer cannot see this traffic:
/// only the upgrade request of a WebSocket connection passes through it, while the messages
/// of the upgraded connection, and the individual elements of a batch request, reach the
/// JSON-RPC service directly. This middleware is the layer both transports share, so a
/// batch element or a WebSocket message costs a token just like a regular HTTP call.
#[derive(Clone, Debug)]
pub(crate) struct RpcRateLimitLayer {
    bucket: Arc<TokenBucket>,
}

impl Default for RpcRateLimitLayer {
    fn default() -> Self {
        // The same bounds as the HTTP bucket: a stream of single calls keeps the full
        // request rate, while batch elements and WebSocket messages are charged exactly
        // like the requests that carry them.
        Self::new(RATE_LIMIT_BURST, RATE_LIMIT_REFILL_PER_SEC)
    }
}

impl RpcRateLimitLayer {
    pub(crate) fn from_config(config: RateLimitConfig) -> Self {
        Self::new(config.burst.get(), config.refill_per_second.get())
    }

    pub(crate) fn local_scanner_catch_up() -> Self {
        Self::new(1024, 512)
    }

    fn new(capacity: u32, refill_per_sec: u32) -> Self {
        Self {
            bucket: Arc::new(TokenBucket::new(capacity, refill_per_sec)),
        }
    }
}

impl<S> tower::Layer<S> for RpcRateLimitLayer {
    type Service = RateLimitedRpc<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RateLimitedRpc {
            bucket: Arc::clone(&self.bucket),
            inner,
        }
    }
}

/// The error answered to a method execution the bucket cannot cover.
fn rate_limit_rpc_error() -> ErrorObjectOwned {
    ErrorObject::from(ErrorCode::ServerIsBusy)
}

/// The rate-limiting JSON-RPC service: every call, notification and batch element takes
/// one token from the shared bucket, and an execution that finds the bucket too empty is
/// rejected with a typed error without reaching the methods. A notification has no
/// response, so a rejected one is silently dropped.
#[derive(Clone, Debug)]
pub(crate) struct RateLimitedRpc<S> {
    bucket: Arc<TokenBucket>,
    inner: S,
}

impl<S> RpcServiceT for RateLimitedRpc<S>
where
    S: RpcServiceT<
            MethodResponse = MethodResponse,
            BatchResponse = MethodResponse,
            NotificationResponse = MethodResponse,
        > + Clone
        + Send
        + Sync
        + 'static,
{
    type MethodResponse = MethodResponse;
    type NotificationResponse = MethodResponse;
    type BatchResponse = MethodResponse;

    fn call<'a>(
        &self,
        request: RpcRequest<'a>,
    ) -> impl Future<Output = MethodResponse> + Send + 'a {
        let bucket = Arc::clone(&self.bucket);
        let inner = self.inner.clone();
        async move {
            if !bucket.try_take() {
                return MethodResponse::error(request.id.clone(), rate_limit_rpc_error());
            }
            inner.call(request).await
        }
    }

    fn batch<'a>(&self, batch: Batch<'a>) -> impl Future<Output = MethodResponse> + Send + 'a {
        let bucket = Arc::clone(&self.bucket);
        let inner = self.inner.clone();
        async move {
            // Every element of a batch is a method execution of its own, so the whole
            // batch must be covered by the bucket at once; a batch the bucket cannot
            // cover is rejected as a whole.
            if !bucket.try_take_n(batch.len()) {
                let mut response = BatchResponseBuilder::new_with_limit(usize::MAX);
                for entry in batch {
                    let (id, error) = match entry {
                        Ok(BatchEntry::Call(request)) => (request.id, rate_limit_rpc_error()),
                        Ok(BatchEntry::Notification(_)) => continue,
                        Err(error) => {
                            let (error, id) = error.into_parts();
                            (id, error)
                        }
                    };
                    if let Err(error) = response.append(MethodResponse::error(id, error)) {
                        return error;
                    }
                }
                return if response.is_empty() {
                    MethodResponse::notification()
                } else {
                    MethodResponse::from_batch(response.finish())
                };
            }
            inner.batch(batch).await
        }
    }

    fn notification<'a>(
        &self,
        n: Notification<'a>,
    ) -> impl Future<Output = MethodResponse> + Send + 'a {
        let bucket = Arc::clone(&self.bucket);
        let inner = self.inner.clone();
        async move {
            if !bucket.try_take() {
                return MethodResponse::notification();
            }
            inner.notification(n).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonrpsee::types::Id;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tower::Layer as _;

    fn inner_service() -> tower::util::BoxCloneService<
        Request<HttpBody>,
        Response<HttpBody>,
        Box<dyn std::error::Error + Send + Sync>,
    > {
        tower::util::BoxCloneService::new(tower::service_fn(|_request: Request<HttpBody>| async {
            Ok(Response::new(HttpBody::empty()))
        }))
    }

    #[test]
    fn burst_is_absorbed_then_rejected() {
        let bucket = TokenBucket::new(10, 0);
        for _ in 0..10 {
            assert!(bucket.try_take());
        }
        // The bucket is empty and never refills: further takes are rejected.
        for _ in 0..3 {
            assert!(!bucket.try_take());
        }
    }

    #[test]
    fn refill_restores_the_tokens_up_to_the_capacity() {
        let bucket = TokenBucket::new(4, 1000);
        for _ in 0..4 {
            assert!(bucket.try_take());
        }
        assert!(!bucket.try_take());
        // 20 ms at 1000 tokens per second refills more than the capacity; the count is
        // capped at it.
        std::thread::sleep(Duration::from_millis(20));
        for _ in 0..4 {
            assert!(bucket.try_take());
        }
        assert!(!bucket.try_take());
    }

    #[test]
    fn frequent_requests_do_not_discard_fractional_refill() {
        let bucket = TokenBucket::new(1, 1200);
        let start = Instant::now();
        assert!(bucket.try_take_n_with_clock(1, || start));

        assert!(!bucket.try_take_n_with_clock(1, || start + Duration::from_micros(300)));
        assert!(!bucket.try_take_n_with_clock(1, || start + Duration::from_micros(600)));
        assert!(!bucket.try_take_n_with_clock(1, || start + Duration::from_nanos(833_333)));
        let first_refill = start + Duration::from_nanos(833_334);
        assert!(bucket.try_take_n_with_clock(1, || first_refill));
        assert!(!bucket.try_take_n_with_clock(1, || first_refill));
    }

    #[test]
    fn scanner_catch_up_raises_only_the_method_budget() {
        for (bucket, burst, refill) in [
            (RateLimitLayer::default().bucket, 512, 128),
            (RpcRateLimitLayer::default().bucket, 512, 128),
            (
                RpcRateLimitLayer::local_scanner_catch_up().bucket,
                1024,
                512,
            ),
        ] {
            let start = Instant::now();
            assert!(bucket.try_take_n_with_clock(burst, || start));
            assert!(!bucket.try_take_n_with_clock(1, || start));
            let next = start + Duration::from_secs(1);
            assert!(bucket.try_take_n_with_clock(refill, || next));
            assert!(!bucket.try_take_n_with_clock(1, || next));
        }
    }

    #[tokio::test]
    async fn exhausted_requests_are_rejected_without_reaching_the_rpc() {
        let layer = RateLimitLayer::new(1, 0);
        let mut service = layer.layer(inner_service());

        let response =
            service.call(Request::builder().body(HttpBody::empty()).unwrap()).await.unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);

        let response =
            service.call(Request::builder().body(HttpBody::empty()).unwrap()).await.unwrap();
        assert_eq!(response.status(), http::StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn rejection_responses_do_not_consume_the_inner_service() {
        let layer = RateLimitLayer::new(1, 0);
        let mut service = layer.layer(inner_service());

        let _ = service.call(Request::builder().body(HttpBody::empty()).unwrap()).await.unwrap();
        // Every rejection carries the retry hint for conforming clients.
        for _ in 0..3 {
            let response =
                service.call(Request::builder().body(HttpBody::empty()).unwrap()).await.unwrap();
            assert_eq!(response.status(), http::StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(
                response
                    .headers()
                    .get(http::header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok()),
                Some("1")
            );
        }
    }

    #[test]
    fn multi_token_takes_are_all_or_nothing() {
        let bucket = TokenBucket::new(10, 0);
        assert!(bucket.try_take_n(10));
        // The bucket is empty and never refills: further takes are rejected.
        assert!(!bucket.try_take_n(1));

        let bucket = TokenBucket::new(5, 0);
        // A take that the bucket cannot cover leaves the remaining tokens untouched.
        assert!(!bucket.try_take_n(6));
        assert!(bucket.try_take_n(5));
        assert!(!bucket.try_take_n(1));
    }

    /// A JSON-RPC service that counts the executions that reach it and answers every
    /// call with a distinct error code, so a test can tell a forwarded execution from
    /// one rejected by the rate limiter.
    #[derive(Clone)]
    struct CountingService {
        calls: Arc<AtomicUsize>,
        batches: Arc<AtomicUsize>,
        notifications: Arc<AtomicUsize>,
    }

    impl CountingService {
        fn new() -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>, Arc<AtomicUsize>) {
            let calls = Arc::new(AtomicUsize::new(0));
            let batches = Arc::new(AtomicUsize::new(0));
            let notifications = Arc::new(AtomicUsize::new(0));
            (
                Self {
                    calls: Arc::clone(&calls),
                    batches: Arc::clone(&batches),
                    notifications: Arc::clone(&notifications),
                },
                calls,
                batches,
                notifications,
            )
        }
    }

    impl RpcServiceT for CountingService {
        type MethodResponse = MethodResponse;
        type NotificationResponse = MethodResponse;
        type BatchResponse = MethodResponse;

        fn call<'a>(
            &self,
            request: RpcRequest<'a>,
        ) -> impl Future<Output = MethodResponse> + Send + 'a {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let id = request.id.clone();
            async move { MethodResponse::error(id, ErrorCode::MethodNotFound) }
        }

        fn batch<'a>(&self, _batch: Batch<'a>) -> impl Future<Output = MethodResponse> + Send + 'a {
            self.batches.fetch_add(1, Ordering::SeqCst);
            async move { MethodResponse::error(Id::Null, ErrorCode::InternalError) }
        }

        fn notification<'a>(
            &self,
            _n: Notification<'a>,
        ) -> impl Future<Output = MethodResponse> + Send + 'a {
            self.notifications.fetch_add(1, Ordering::SeqCst);
            async move { MethodResponse::notification() }
        }
    }

    fn counting_layer(capacity: u32) -> RpcRateLimitLayer {
        RpcRateLimitLayer::new(capacity, 0)
    }

    fn test_call(id: u64) -> RpcRequest<'static> {
        RpcRequest::borrowed("test_method", None, Id::Number(id))
    }

    fn test_batch(len: usize) -> Batch<'static> {
        Batch::from(
            (0..len)
                .map(|i| {
                    Ok(jsonrpsee::server::middleware::rpc::BatchEntry::Call(
                        test_call(i as u64),
                    ))
                })
                .collect(),
        )
    }

    #[tokio::test]
    async fn calls_are_counted_and_rejected_with_a_typed_error() {
        let (inner, calls, _, _) = CountingService::new();
        let service = counting_layer(1).layer(inner);

        let response = service.call(test_call(0)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // The method answered, so the response carries the method's own error code.
        assert_eq!(
            response.as_error_code(),
            Some(ErrorCode::MethodNotFound.code())
        );

        // The bucket is empty: the call is rejected before reaching the method.
        let response = service.call(test_call(1)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            response.as_error_code(),
            Some(ErrorCode::ServerIsBusy.code())
        );
    }

    #[tokio::test]
    async fn batch_elements_are_counted_and_oversized_batches_are_rejected_as_a_whole() {
        let (inner, _, batches, _) = CountingService::new();
        let service = counting_layer(3).layer(inner);

        // A batch costs one token per element.
        let response = service.batch(test_batch(2)).await;
        assert_eq!(batches.load(Ordering::SeqCst), 1);
        assert_eq!(
            response.as_error_code(),
            Some(ErrorCode::InternalError.code())
        );

        // One token left: a two-element batch cannot be covered and is rejected
        // without any of its elements running.
        let response = service.batch(test_batch(2)).await;
        assert_eq!(batches.load(Ordering::SeqCst), 1);
        let errors: Vec<serde_json::Value> =
            serde_json::from_str(response.as_json().get()).unwrap();
        assert_eq!(errors.len(), 2);
        for (id, error) in errors.iter().enumerate() {
            assert_eq!(error["id"], id);
            assert_eq!(error["error"]["code"], ErrorCode::ServerIsBusy.code());
        }

        // The remaining token still serves a one-element batch.
        let response = service.batch(test_batch(1)).await;
        assert_eq!(batches.load(Ordering::SeqCst), 2);
        assert_eq!(
            response.as_error_code(),
            Some(ErrorCode::InternalError.code())
        );
    }

    #[tokio::test]
    async fn notifications_are_counted_and_dropped_when_rejected() {
        let (inner, _, _, notifications) = CountingService::new();
        let service = counting_layer(1).layer(inner);

        let notification = jsonrpsee::server::middleware::rpc::Notification::new(
            std::borrow::Cow::Borrowed("test_notification"),
            None,
        );
        let _ = service.notification(notification).await;
        assert_eq!(notifications.load(Ordering::SeqCst), 1);

        let notification = jsonrpsee::server::middleware::rpc::Notification::new(
            std::borrow::Cow::Borrowed("test_notification"),
            None,
        );
        let _ = service.notification(notification).await;
        assert_eq!(notifications.load(Ordering::SeqCst), 1);
    }
}
