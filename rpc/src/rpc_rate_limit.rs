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
//! Note the bucket is global rather than per client: the HTTP middleware layer of jsonrpsee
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
use jsonrpsee::server::HttpBody;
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
/// Tokens are tracked in fixed-point milli-tokens (1 token = 1000 units) so the refill
/// arithmetic stays in integers: the production lint set rejects floating-point
/// arithmetic, and the refill over sub-second intervals is exact enough at this
/// resolution.
#[derive(Debug)]
struct TokenBucket {
    state: Mutex<BucketState>,
    capacity_milli: u64,
    refill_per_sec_milli: u64,
}

#[derive(Debug)]
struct BucketState {
    /// The milli-tokens the bucket can still serve immediately (1000 = one request).
    tokens_milli: u64,
    /// The time of the last refill; refilling happens lazily on every take.
    last_refill: Instant,
}

/// One request costs one token.
const TOKEN_MILLI: u64 = 1000;

impl TokenBucket {
    fn new(capacity: u32, refill_per_sec: u32) -> Self {
        Self {
            state: Mutex::new(BucketState {
                tokens_milli: u64::from(capacity) * TOKEN_MILLI,
                last_refill: Instant::now(),
            }),
            capacity_milli: u64::from(capacity) * TOKEN_MILLI,
            refill_per_sec_milli: u64::from(refill_per_sec) * TOKEN_MILLI,
        }
    }

    /// Take one token, refilling the bucket first by the time elapsed since the previous
    /// take. Returns `false` while the bucket is empty, i.e. while the request rate has
    /// exhausted the burst and outpaces the refill.
    fn try_take(&self) -> bool {
        let mut state = self.lock();
        // Note: `Instant::now()` is monotonic, so the elapsed time is never negative and
        // the token count can only grow up to the capacity.
        let now = Instant::now();
        let elapsed_milli =
            u64::try_from(now.duration_since(state.last_refill).as_millis()).unwrap_or(u64::MAX);
        let refill_milli = elapsed_milli.saturating_mul(self.refill_per_sec_milli) / 1000;
        state.tokens_milli =
            state.tokens_milli.saturating_add(refill_milli).min(self.capacity_milli);
        state.last_refill = now;
        if state.tokens_milli >= TOKEN_MILLI {
            state.tokens_milli -= TOKEN_MILLI;
            true
        } else {
            false
        }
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

#[cfg(test)]
mod tests {
    use super::*;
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
}
