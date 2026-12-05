// Copyright (c) 2022 RBB S.r.l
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
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

use async_trait::async_trait;
use futures::{
    future::BoxFuture,
    stream::{FuturesUnordered, StreamExt},
};

use logging::log;

use crate::{
    Result,
    transport::{TransportListener, TransportSocket, impls::stream_adapter::traits::StreamAdapter},
    types::ConnectionDirection,
};

// TODO: Move this constant to some configuration + should be used
// to initialize a const member in AdaptedListener
// (a better suggestion is OK based on research)
pub const MAX_CONCURRENT_HANDSHAKES: usize = 100;
pub const MAX_CONCURRENT_HANDSHAKES_PER_IP: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum HandshakeLimitKey {
    V4(Ipv4Addr),
    V6Prefix([u8; 8]),
}

fn handshake_limit_key(ip: IpAddr) -> Option<HandshakeLimitKey> {
    let canonical = match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
    };
    if canonical.is_loopback() || canonical.is_unspecified() {
        return None;
    }
    match canonical {
        IpAddr::V4(v4) => Some(HandshakeLimitKey::V4(v4)),
        IpAddr::V6(v6) => {
            let mut prefix = [0u8; 8];
            prefix.copy_from_slice(&v6.octets()[..8]);
            Some(HandshakeLimitKey::V6Prefix(prefix))
        }
    }
}

/// A listener (acceptor) object that handles new incoming connections, and does any required handshakes
pub struct AdaptedListener<S: StreamAdapter<T::Stream>, T: TransportSocket> {
    stream_adapter: S,
    listener: T::Listener,
    #[allow(clippy::type_complexity)]
    handshakes: FuturesUnordered<BoxFuture<'static, (Result<S::Stream>, SocketAddr)>>,
    handshakes_per_ip: BTreeMap<HandshakeLimitKey, usize>,
    max_concurrent_handshakes_per_ip: usize,
}

impl<S: StreamAdapter<T::Stream>, T: TransportSocket> AdaptedListener<S, T> {
    pub fn new(stream_adapter: S, listener: T::Listener) -> Self {
        Self::new_with_per_ip_limit(stream_adapter, listener, MAX_CONCURRENT_HANDSHAKES_PER_IP)
    }

    fn new_with_per_ip_limit(
        stream_adapter: S,
        listener: T::Listener,
        max_concurrent_handshakes_per_ip: usize,
    ) -> Self {
        Self {
            stream_adapter,
            listener,
            handshakes: FuturesUnordered::new(),
            handshakes_per_ip: BTreeMap::new(),
            max_concurrent_handshakes_per_ip,
        }
    }

    fn record_handshake_finished(&mut self, addr: SocketAddr) {
        let Some(key) = handshake_limit_key(addr.ip()) else {
            return;
        };
        if let Some(count) = self.handshakes_per_ip.get_mut(&key) {
            if *count <= 1 {
                self.handshakes_per_ip.remove(&key);
            } else {
                *count -= 1;
            }
        }
    }
}

#[async_trait]
impl<S: StreamAdapter<T::Stream>, T: TransportSocket> TransportListener for AdaptedListener<S, T> {
    type Stream = S::Stream;

    async fn accept(&mut self) -> Result<(S::Stream, SocketAddr)> {
        loop {
            let accept_new = self.handshakes.len() < MAX_CONCURRENT_HANDSHAKES;
            tokio::select! {
                // FuturesUnordered will panic if polled while empty
                handshake_res = self.handshakes.select_next_some(), if !self.handshakes.is_empty() => {
                    let (res, addr) = handshake_res;
                    self.record_handshake_finished(addr);
                    match res {
                        Ok(handshake) => return Ok((handshake, addr)),
                        Err(err) => {
                            // Note: failed transport handshakes are peer-triggerable. In particular,
                            // a malicious peer can deliberately and repeatedly fail the Noise handshake,
                            // so we keep this at debug level to avoid flooding default logs.
                            log::debug!("Handshake with {addr} failed: {err}");
                            continue;
                        },
                    }
                }
                accept_res = self.listener.accept(), if accept_new => {
                    match accept_res {
                        Ok((base, addr)) => {
                            if let Some(key) = handshake_limit_key(addr.ip()) {
                                let active_for_ip =
                                    self.handshakes_per_ip.get(&key).copied().unwrap_or(0);
                                if active_for_ip >= self.max_concurrent_handshakes_per_ip {
                                    log::debug!(
                                        "Ignoring incoming handshake from {addr}: per-IP concurrent handshake limit reached ({active_for_ip}/{})",
                                        self.max_concurrent_handshakes_per_ip
                                    );
                                    drop(base);
                                    continue;
                                }

                                *self.handshakes_per_ip.entry(key).or_insert(0) += 1;
                            }

                            // Store active handshakes because accept must be cancel safe
                            let handshake = self.stream_adapter.handshake(base, ConnectionDirection::Inbound);
                            // Wrap one more time to store original address
                            let handshake_with_addr = Box::pin(async move {
                                (handshake.await, addr)
                            });
                            self.handshakes.push(handshake_with_addr);
                        },
                        Err(err) => {
                            // Note: this can also be peer-triggered, though less reliably than the
                            // handshake error above. E.g. a malicious peer may open TCP connections
                            // and close them immediately, attempting to flood the node's logs.
                            // But in any case, this error is propagated to the p2p backend, which logs
                            // it again, so there is no point in using a level higher than debug here.
                            log::debug!("Accept failed unexpectedly: {err}");
                            return Err(err);
                        },
                    }
                }
            }
        }
    }

    fn local_addresses(&self) -> Result<Vec<SocketAddr>> {
        self.listener.local_addresses()
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap as StdBTreeMap,
        pin::Pin,
        sync::{Arc, Mutex},
        task::{Context, Poll},
    };

    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream, ReadBuf},
        sync::{mpsc, oneshot},
    };

    use crate::transport::{ConnectedSocketInfo, PeerStream, TransportSocket};

    use super::*;

    struct TestStream {
        inner: DuplexStream,
        remote: SocketAddr,
    }

    impl AsyncRead for TestStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for TestStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    impl PeerStream for TestStream {}

    impl ConnectedSocketInfo for TestStream {
        fn local_address(&self) -> Result<SocketAddr> {
            Ok("127.0.0.1:3031".parse().expect("valid addr"))
        }

        fn remote_address(&self) -> Result<SocketAddr> {
            Ok(self.remote)
        }
    }

    struct TestListener {
        rx: mpsc::UnboundedReceiver<(TestStream, SocketAddr)>,
    }

    #[async_trait]
    impl TransportListener for TestListener {
        type Stream = TestStream;

        async fn accept(&mut self) -> Result<(Self::Stream, SocketAddr)> {
            self.rx.recv().await.ok_or(crate::error::NetworkingError::IoError(
                std::io::ErrorKind::BrokenPipe,
            ))
        }

        fn local_addresses(&self) -> Result<Vec<SocketAddr>> {
            Ok(vec!["127.0.0.1:3031".parse().expect("valid addr")])
        }
    }

    struct TestTransport;

    #[async_trait]
    impl TransportSocket for TestTransport {
        type Listener = TestListener;
        type Stream = TestStream;

        async fn bind(&self, _address: Vec<SocketAddr>) -> Result<Self::Listener> {
            unreachable!()
        }

        fn connect(&self, _address: SocketAddr) -> BoxFuture<'static, Result<Self::Stream>> {
            unreachable!()
        }
    }

    #[derive(Clone)]
    struct GateAdapter {
        gates: Arc<Mutex<StdBTreeMap<SocketAddr, oneshot::Receiver<()>>>>,
    }

    impl StreamAdapter<TestStream> for GateAdapter {
        type Stream = TestStream;

        fn handshake(
            &self,
            base: TestStream,
            _conn_dir: ConnectionDirection,
        ) -> BoxFuture<'static, Result<Self::Stream>> {
            let rx = self
                .gates
                .lock()
                .expect("mutex valid")
                .remove(&base.remote)
                .expect("gate configured for test socket");
            Box::pin(async move {
                let _ = rx.await;
                Ok(base)
            })
        }
    }

    #[tokio::test]
    async fn per_ip_limit_blocks_excess_same_ip_and_mapped_v6_but_allows_other_ips() {
        let (conn_tx, conn_rx) = mpsc::unbounded_channel();
        let gates = Arc::new(Mutex::new(StdBTreeMap::new()));
        let mut listener = AdaptedListener::<GateAdapter, TestTransport>::new_with_per_ip_limit(
            GateAdapter {
                gates: Arc::clone(&gates),
            },
            TestListener { rx: conn_rx },
            2,
        );

        let push_conn = |addr_str: &str| {
            let addr: SocketAddr = addr_str.parse().unwrap();
            let (server_end, client_end) = tokio::io::duplex(64);
            let (gate_tx, gate_rx) = oneshot::channel();
            gates.lock().unwrap().insert(addr, gate_rx);
            conn_tx
                .send((
                    TestStream {
                        inner: server_end,
                        remote: addr,
                    },
                    addr,
                ))
                .unwrap();
            (addr, gate_tx, client_end)
        };

        // Two handshakes from the same IP (v4 + v4-mapped v6) occupy both per-IP slots.
        let (_addr1, gate1, _client1) = push_conn("203.0.113.10:1001");
        let (_addr2, _gate2, _client2) = push_conn("[::ffff:203.0.113.10]:1002");
        // Third handshake from the same IP is dropped at the per-IP limit.
        let (addr3, _gate3, mut client3) = push_conn("203.0.113.10:1003");
        // Another IP completes promptly.
        let (addr4, gate4, _client4) = push_conn("198.51.100.20:2001");
        gate4.send(()).unwrap();

        let (_accepted, accepted_addr) = listener.accept().await.unwrap();
        assert_eq!(accepted_addr, addr4);
        // The dropped excess socket was not forwarded to StreamAdapter and closed cleanly.
        assert!(gates.lock().unwrap().contains_key(&addr3));
        let mut buf = [0u8; 8];
        assert_eq!(client3.read(&mut buf).await.unwrap(), 0);

        // Once one handshake from 203.0.113.10 finishes, a new handshake from it is accepted again.
        gate1.send(()).unwrap();
        let (_accepted1, accepted1_addr) = listener.accept().await.unwrap();
        assert_eq!(
            accepted1_addr.ip(),
            "203.0.113.10".parse::<IpAddr>().unwrap()
        );

        let (addr5, gate5, _client5) = push_conn("203.0.113.10:1005");
        gate5.send(()).unwrap();
        let (_accepted5, accepted5_addr) = listener.accept().await.unwrap();
        assert_eq!(accepted5_addr, addr5);

        // Two distinct /128 addresses in the same global /64 share the per-prefix cap, while
        // a distinct /64 is still admitted.
        let (_v6_1, _v6_gate1, _v6_client1) = push_conn("[2001:db8:0:1::1]:1001");
        let (_v6_2, _v6_gate2, _v6_client2) = push_conn("[2001:db8:0:1::2]:1002");
        let (v6_3, _v6_gate3, mut v6_client3) = push_conn("[2001:db8:0:1::3]:1003");
        let (v6_other, v6_other_gate, _v6_other_client) = push_conn("[2001:db8:0:2::1]:1004");
        v6_other_gate.send(()).unwrap();

        let (_accepted_v6, accepted_v6_addr) = listener.accept().await.unwrap();
        assert_eq!(accepted_v6_addr, v6_other);
        assert!(gates.lock().unwrap().contains_key(&v6_3));
        assert_eq!(v6_client3.read(&mut buf).await.unwrap(), 0);
    }
}
