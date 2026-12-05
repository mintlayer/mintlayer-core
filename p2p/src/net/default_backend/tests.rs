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

use std::{
    fmt::Debug,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use async_trait::async_trait;
use enum_iterator::all;
use futures::future::BoxFuture;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, oneshot},
};

use chainstate::ban_score::BanScore;
use common::time_getter::TimeGetter;
use logging::log;
use networking::{
    error::NetworkingError,
    test_helpers::{
        TestTransportChannel, TestTransportMaker, TestTransportNoise, TestTransportTcp,
    },
    transport::{
        ChannelListener, ChannelStream, ConnectedSocketInfo, MessageReader, MessageWriter,
        MpscChannelTransport, NoiseTcpTransport, PeerStream, TcpTransportSocket, TransportListener,
        TransportSocket, new_message_stream,
    },
};
use p2p_test_utils::run_with_timeout;
use randomness::make_pseudo_rng;
use test_utils::{assert_matches, assert_matches_return_val};
use utils::{atomics::SeqCstAtomicBool, tokio_spawn_in_current_tracing_span};

use common::primitives::Id;

use crate::{
    config::{NodeType, P2pConfig, SoketWriteTimeout},
    error::{DialError, P2pError, ProtocolError},
    message::{BlockListRequest, BlockSyncMessage},
    net::{
        ConnectivityService, MessagingService, NetworkingService,
        default_backend::{
            default_networking_service::get_preferred_protocol_version_for_tests,
            peer::WRITER_MSG_QUEUE_CAPACITY,
            types::{HandshakeMessage, Message, P2pTimestamp},
        },
        types::ConnectivityEvent,
    },
    peer_manager::config::{
        MaxInboundConnections, OutboundBlockRelayCount, OutboundBlockRelayExtraCount,
        OutboundFullRelayCount, OutboundFullRelayExtraCount, PeerManagerConfig,
    },
    protocol::{NodeEgressByteBudget, ProtocolConfig, ProtocolVersion, SupportedProtocolVersion},
    test_helpers::{
        test_p2p_config, test_p2p_config_with_peer_mgr_config, test_p2p_config_with_protocol_config,
    },
    types::peer_id::PeerId,
};

use super::{ConnectivityHandle, DefaultNetworkingService};

// The current "preferred" version.
const CURRENT_PROTOCOL_VERSION: ProtocolVersion =
    get_preferred_protocol_version_for_tests().into_raw_version();
// The next version after the current one.
const NEXT_PROTOCOL_VERSION: ProtocolVersion =
    ProtocolVersion::new(CURRENT_PROTOCOL_VERSION.inner() + 1);

async fn connect_to_remote_impl<A, T>(
    remote_protocol_version: ProtocolVersion,
    expected_common_protocol_version: ProtocolVersion,
) where
    A: TestTransportMaker<Transport = T>,
    T: TransportSocket + Debug,
{
    let config = Arc::new(common::chain::config::create_unit_test_config());
    let p2p_config = Arc::new(test_p2p_config());
    let shutdown = Arc::new(SeqCstAtomicBool::new(false));
    let time_getter = TimeGetter::default();

    let (_shutdown_sender, shutdown_receiver) = oneshot::channel();
    let (_subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();
    let (mut local_srv, _, _, _) = DefaultNetworkingService::<T>::start(
        true,
        A::make_transport(),
        vec![A::make_address().into()],
        Arc::clone(&config),
        Arc::clone(&p2p_config),
        time_getter.clone(),
        Arc::clone(&shutdown),
        shutdown_receiver,
        subscribers_receiver,
    )
    .await
    .unwrap();

    let (_shutdown_sender, shutdown_receiver) = oneshot::channel();
    let (_subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();
    let (remote_srv, _, _, _) = DefaultNetworkingService::<T>::start_with_version(
        true,
        A::make_transport(),
        vec![A::make_address().into()],
        Arc::clone(&config),
        Arc::clone(&p2p_config),
        time_getter,
        shutdown,
        shutdown_receiver,
        subscribers_receiver,
        remote_protocol_version,
    )
    .await
    .unwrap();

    let addr = remote_srv.local_addresses();
    local_srv.connect(addr[0], None).unwrap();

    if let Ok(ConnectivityEvent::OutboundAccepted {
        peer_address,
        bind_address: _,
        peer_info,
        node_address_as_seen_by_peer: _,
    }) = local_srv.poll_next().await
    {
        assert_eq!(peer_address, remote_srv.local_addresses()[0]);
        let protocol_version: ProtocolVersion = peer_info.protocol_version.into();
        assert_eq!(protocol_version, expected_common_protocol_version);
        assert_eq!(peer_info.network, *config.magic_bytes());
        assert_eq!(peer_info.software_version, *config.software_version());
        assert_eq!(peer_info.user_agent, p2p_config.user_agent);
        assert_eq!(peer_info.common_services, NodeType::Full.into());
    } else {
        panic!("invalid event received");
    }
}

async fn connect_to_remote<A, T>()
where
    A: TestTransportMaker<Transport = T>,
    T: TransportSocket + Debug,
{
    connect_to_remote_impl::<A, T>(CURRENT_PROTOCOL_VERSION, CURRENT_PROTOCOL_VERSION).await;

    connect_to_remote_impl::<A, T>(NEXT_PROTOCOL_VERSION, CURRENT_PROTOCOL_VERSION).await;
}

#[tracing::instrument]
#[tokio::test]
async fn connect_to_remote_tcp() {
    run_with_timeout(connect_to_remote::<TestTransportTcp, TcpTransportSocket>()).await;
}

#[tracing::instrument]
#[tokio::test]
async fn connect_to_remote_channels() {
    run_with_timeout(connect_to_remote::<
        TestTransportChannel,
        MpscChannelTransport,
    >())
    .await;
}

#[tracing::instrument]
#[tokio::test]
async fn connect_to_remote_noise() {
    run_with_timeout(connect_to_remote::<TestTransportNoise, NoiseTcpTransport>()).await;
}

async fn accept_incoming_impl<A, T>(
    remote_protocol_version: ProtocolVersion,
    expected_common_protocol_version: ProtocolVersion,
) where
    A: TestTransportMaker<Transport = T>,
    T: TransportSocket,
{
    let config = Arc::new(common::chain::config::create_unit_test_config());
    let p2p_config = Arc::new(test_p2p_config());
    let shutdown = Arc::new(SeqCstAtomicBool::new(false));
    let time_getter = TimeGetter::default();

    let (_shutdown_sender, shutdown_receiver) = oneshot::channel();
    let (_subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();
    let (mut local_srv, _, _, _) = DefaultNetworkingService::<T>::start(
        true,
        A::make_transport(),
        vec![A::make_address().into()],
        Arc::clone(&config),
        Arc::clone(&p2p_config),
        time_getter.clone(),
        Arc::clone(&shutdown),
        shutdown_receiver,
        subscribers_receiver,
    )
    .await
    .unwrap();

    let (_shutdown_sender, shutdown_receiver) = oneshot::channel();
    let (_subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();
    let (mut remote_srv, _, _, _) = DefaultNetworkingService::<T>::start_with_version(
        true,
        A::make_transport(),
        vec![A::make_address().into()],
        Arc::clone(&config),
        Arc::clone(&p2p_config),
        time_getter,
        shutdown,
        shutdown_receiver,
        subscribers_receiver,
        remote_protocol_version,
    )
    .await
    .unwrap();

    let bind_address = local_srv.local_addresses();
    remote_srv.connect(bind_address[0], None).unwrap();
    let res = local_srv.poll_next().await;
    match res.unwrap() {
        ConnectivityEvent::InboundAccepted {
            peer_address: _,
            bind_address: _,
            peer_info,
            node_address_as_seen_by_peer: _,
        } => {
            let protocol_version: ProtocolVersion = peer_info.protocol_version.into();
            assert_eq!(protocol_version, expected_common_protocol_version);
            assert_eq!(peer_info.network, *config.magic_bytes());
            assert_eq!(peer_info.software_version, *config.software_version());
            assert_eq!(peer_info.user_agent, p2p_config.user_agent);
        }
        _ => panic!("invalid event received, expected incoming connection"),
    }
}

async fn accept_incoming<A, T>()
where
    A: TestTransportMaker<Transport = T>,
    T: TransportSocket,
{
    accept_incoming_impl::<A, T>(CURRENT_PROTOCOL_VERSION, CURRENT_PROTOCOL_VERSION).await;

    accept_incoming_impl::<A, T>(NEXT_PROTOCOL_VERSION, CURRENT_PROTOCOL_VERSION).await;
}

#[tracing::instrument]
#[tokio::test]
async fn accept_incoming_tcp() {
    run_with_timeout(accept_incoming::<TestTransportTcp, TcpTransportSocket>()).await;
}

#[tracing::instrument]
#[tokio::test]
async fn accept_incoming_channels() {
    run_with_timeout(accept_incoming::<TestTransportChannel, MpscChannelTransport>()).await;
}

#[tracing::instrument]
#[tokio::test]
async fn accept_incoming_noise() {
    run_with_timeout(accept_incoming::<TestTransportNoise, NoiseTcpTransport>()).await;
}

async fn disconnect<A, T>()
where
    A: TestTransportMaker<Transport = T>,
    T: TransportSocket,
{
    let config = Arc::new(common::chain::config::create_unit_test_config());
    let p2p_config = Arc::new(test_p2p_config());
    let shutdown = Arc::new(SeqCstAtomicBool::new(false));
    let time_getter = TimeGetter::default();

    let (_shutdown_sender, shutdown_receiver) = oneshot::channel();
    let (_subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();
    let (mut conn1, _, _, _) = DefaultNetworkingService::<T>::start(
        true,
        A::make_transport(),
        vec![A::make_address().into()],
        Arc::clone(&config),
        Arc::clone(&p2p_config),
        time_getter.clone(),
        Arc::clone(&shutdown),
        shutdown_receiver,
        subscribers_receiver,
    )
    .await
    .unwrap();

    let (_shutdown_sender, shutdown_receiver) = oneshot::channel();
    let (_subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();
    let (mut conn2, _, _, _) = DefaultNetworkingService::<T>::start(
        true,
        A::make_transport(),
        vec![A::make_address().into()],
        config,
        p2p_config,
        time_getter,
        shutdown,
        shutdown_receiver,
        subscribers_receiver,
    )
    .await
    .unwrap();

    conn1.connect(conn2.local_addresses()[0], None).unwrap();
    let res2 = conn2.poll_next().await;

    match res2.unwrap() {
        ConnectivityEvent::InboundAccepted {
            peer_address: _,
            bind_address: _,
            peer_info,
            node_address_as_seen_by_peer: _,
        } => {
            conn2.disconnect(peer_info.peer_id, None).unwrap();
        }
        _ => panic!("invalid event received, expected incoming connection"),
    }
}

#[tracing::instrument]
#[tokio::test]
async fn disconnect_tcp() {
    run_with_timeout(disconnect::<TestTransportTcp, TcpTransportSocket>()).await;
}

#[tracing::instrument]
#[tokio::test]
async fn disconnect_channels() {
    run_with_timeout(disconnect::<TestTransportChannel, MpscChannelTransport>()).await;
}

#[tracing::instrument]
#[tokio::test]
async fn disconnect_noise() {
    run_with_timeout(disconnect::<TestTransportNoise, NoiseTcpTransport>()).await;
}

async fn self_connect<A, T>()
where
    A: TestTransportMaker<Transport = T>,
    T: TransportSocket + Debug,
{
    let config = Arc::new(common::chain::config::create_unit_test_config());
    let p2p_config = Arc::new(test_p2p_config());
    let shutdown = Arc::new(SeqCstAtomicBool::new(false));
    let time_getter = TimeGetter::default();

    let (_shutdown_sender, shutdown_receiver) = oneshot::channel();
    let (_subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();
    let (mut conn1, _, _, _) = DefaultNetworkingService::<T>::start(
        true,
        A::make_transport(),
        vec![A::make_address().into()],
        Arc::clone(&config),
        Arc::clone(&p2p_config),
        time_getter.clone(),
        Arc::clone(&shutdown),
        shutdown_receiver,
        subscribers_receiver,
    )
    .await
    .unwrap();

    let (_shutdown_sender, shutdown_receiver) = oneshot::channel();
    let (_subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();
    let (conn2, _, _, _) = DefaultNetworkingService::<T>::start(
        true,
        A::make_transport(),
        vec![A::make_address().into()],
        Arc::clone(&config),
        Arc::clone(&p2p_config),
        time_getter,
        shutdown,
        shutdown_receiver,
        subscribers_receiver,
    )
    .await
    .unwrap();

    // Try connect to self
    let addr = conn1.local_addresses()[0];
    // Repeat this several times (5 seems to be enough to reproduce the race condition described
    // below *almost* on every test run).
    for _ in 0..5 {
        conn1.connect(addr, None).unwrap();

        // ConnectionError should be reported
        let poll_result = conn1.poll_next().await;
        if let Ok(ConnectivityEvent::ConnectionError {
            peer_address,
            error,
        }) = poll_result
        {
            assert_eq!(peer_address, addr);
            assert_eq!(error, P2pError::DialError(DialError::AttemptToDialSelf));
        } else {
            panic!("Invalid event received: {poll_result:?}");
        }
    }

    // Check that we can still connect normally after
    let addr = conn2.local_addresses()[0];
    conn1.connect(addr, None).unwrap();
    let poll_result = conn1.poll_next().await;
    if let Ok(ConnectivityEvent::OutboundAccepted {
        peer_address,
        bind_address: _,
        peer_info,
        node_address_as_seen_by_peer: _,
    }) = poll_result
    {
        assert_eq!(peer_address, addr);
        assert_eq!(
            peer_info.protocol_version,
            get_preferred_protocol_version_for_tests()
        );
        assert_eq!(peer_info.network, *config.magic_bytes());
        assert_eq!(peer_info.software_version, *config.software_version());
        assert_eq!(peer_info.user_agent, p2p_config.user_agent);
        assert_eq!(peer_info.common_services, NodeType::Full.into());
    } else {
        panic!("Invalid event received: {poll_result:?}");
    }
}

// Note: it's important for the "self_connect" tests to be multi-threaded to be able to detect
// all possible problems of the implementation (specifically, we had a race condition between
// sending a `PeerEvent` to backend and sending `HelloAck` to the peer, which could break
// self-connection detection but which couldn't be caught by the single-threaded version of
// these tests).
#[tracing::instrument]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn self_connect_tcp() {
    run_with_timeout(self_connect::<TestTransportTcp, TcpTransportSocket>()).await;
}

#[tracing::instrument]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn self_connect_channels() {
    run_with_timeout(self_connect::<TestTransportChannel, MpscChannelTransport>()).await;
}

#[tracing::instrument]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn self_connect_noise() {
    run_with_timeout(self_connect::<TestTransportNoise, NoiseTcpTransport>()).await;
}

async fn invalid_outbound_peer_connect<A, T>()
where
    A: TestTransportMaker<Transport = T>,
    T: TransportSocket + Debug,
{
    let time_getter = TimeGetter::default();
    let transport = A::make_transport();
    let mut listener = transport.bind(vec![A::make_address()]).await.unwrap();
    let addr = listener.local_addresses().unwrap();
    let _peer_socket_join_handle = tokio_spawn_in_current_tracing_span(
        async move {
            let (mut peer_socket, _address) = listener.accept().await.unwrap();
            let _ = peer_socket.write_all(b"invalid message").await;
            // Return the socket to make sure it lives to the end of the test.
            // This is mainly needed in the case of MpscChannelTransport, where a connection
            // is just a pair of tokio::io::DuplexStream's, one of which is held inside
            // the socket. Once the socket is dropped, any attempts to write to the stream
            // on the other side will fail immediately. I.e. the handshake will likely fail
            // when the node tries to send Hello, so it won't even see the "invalid message",
            // which it's supposed to receive instead of HelloAck.
            peer_socket
        },
        "",
    );

    let config = Arc::new(common::chain::config::create_unit_test_config());
    let p2p_config = Arc::new(test_p2p_config());
    let shutdown = Arc::new(SeqCstAtomicBool::new(false));
    let (_shutdown_sender, shutdown_receiver) = oneshot::channel();
    let (_subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();
    let (mut conn, _, _, _) = DefaultNetworkingService::<T>::start(
        true,
        A::make_transport(),
        vec![],
        Arc::clone(&config),
        Arc::clone(&p2p_config),
        time_getter,
        shutdown,
        shutdown_receiver,
        subscribers_receiver,
    )
    .await
    .unwrap();

    // Try to connect to some broken peer
    conn.connect(addr[0].into(), None).unwrap();

    let event = conn.poll_next().await.unwrap();
    let (peer_address, error) = assert_matches_return_val!(
        event,
        ConnectivityEvent::MisbehavedOnHandshake {
            peer_address,
            error,
        },
        (peer_address, error)
    );
    assert_eq!(peer_address, addr[0].into());
    assert_eq!(error.ban_score(), 100);

    let event = conn.poll_next().await.unwrap();
    let peer_address = assert_matches_return_val!(
        event,
        ConnectivityEvent::ConnectionError {
            peer_address,
            error: _,
        },
        peer_address
    );
    assert_eq!(peer_address, addr[0].into());
}

#[tracing::instrument]
#[tokio::test]
async fn invalid_outbound_peer_connect_tcp() {
    run_with_timeout(invalid_outbound_peer_connect::<
        TestTransportTcp,
        TcpTransportSocket,
    >())
    .await;
}

#[tracing::instrument]
#[tokio::test]
async fn invalid_outbound_peer_connect_channels() {
    run_with_timeout(invalid_outbound_peer_connect::<
        TestTransportChannel,
        MpscChannelTransport,
    >())
    .await;
}

#[tracing::instrument]
#[tokio::test]
async fn invalid_outbound_peer_connect_noise() {
    run_with_timeout(invalid_outbound_peer_connect::<
        TestTransportNoise,
        NoiseTcpTransport,
    >())
    .await;
}

// This test checks common protocol version selection when the nodes are explicitly told
// which version numbers to announce to each other. It doest't use PREFERRED_PROTOCOL_VERSION
// in any way and therefore doesn't check which version will be selected in a real-world
// scenario (this is checked by connect_to_remote/accept_incoming tests above).
async fn general_protocol_version_selection_impl<A, T>(
    protocol_version1: ProtocolVersion,
    protocol_version2: ProtocolVersion,
    expected_common_protocol_version: ProtocolVersion,
) where
    A: TestTransportMaker<Transport = T>,
    T: TransportSocket + Debug,
{
    let config = Arc::new(common::chain::config::create_unit_test_config());
    let p2p_config = Arc::new(test_p2p_config());
    let shutdown = Arc::new(SeqCstAtomicBool::new(false));
    let time_getter = TimeGetter::default();

    let (_shutdown_sender, shutdown_receiver) = oneshot::channel();
    let (_subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();
    let (mut srv1, _, _, _) = DefaultNetworkingService::<T>::start_with_version(
        true,
        A::make_transport(),
        vec![A::make_address().into()],
        Arc::clone(&config),
        Arc::clone(&p2p_config),
        time_getter.clone(),
        Arc::clone(&shutdown),
        shutdown_receiver,
        subscribers_receiver,
        protocol_version1,
    )
    .await
    .unwrap();

    let (_shutdown_sender, shutdown_receiver) = oneshot::channel();
    let (_subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();
    let (mut srv2, _, _, _) = DefaultNetworkingService::<T>::start_with_version(
        true,
        A::make_transport(),
        vec![A::make_address().into()],
        Arc::clone(&config),
        Arc::clone(&p2p_config),
        time_getter,
        shutdown,
        shutdown_receiver,
        subscribers_receiver,
        protocol_version2,
    )
    .await
    .unwrap();

    let addr = srv2.local_addresses();
    srv1.connect(addr[0], None).unwrap();

    let res1 = srv1.poll_next().await;
    match res1.unwrap() {
        ConnectivityEvent::OutboundAccepted {
            peer_address,
            bind_address: _,
            peer_info,
            node_address_as_seen_by_peer: _,
        } => {
            assert_eq!(peer_address, srv2.local_addresses()[0]);
            let protocol_version: ProtocolVersion = peer_info.protocol_version.into();
            assert_eq!(protocol_version, expected_common_protocol_version);
            assert_eq!(peer_info.network, *config.magic_bytes());
            assert_eq!(peer_info.software_version, *config.software_version());
            assert_eq!(peer_info.user_agent, p2p_config.user_agent);
            assert_eq!(peer_info.common_services, NodeType::Full.into());
        }
        _ => panic!("invalid event received, expected outgoing connection"),
    }

    let res2 = srv2.poll_next().await;
    match res2.unwrap() {
        ConnectivityEvent::InboundAccepted {
            peer_address: _,
            bind_address: _,
            peer_info,
            node_address_as_seen_by_peer: _,
        } => {
            let protocol_version: ProtocolVersion = peer_info.protocol_version.into();
            assert_eq!(protocol_version, expected_common_protocol_version);
            assert_eq!(peer_info.network, *config.magic_bytes());
            assert_eq!(peer_info.software_version, *config.software_version());
            assert_eq!(peer_info.user_agent, p2p_config.user_agent);
        }
        _ => panic!("invalid event received, expected incoming connection"),
    }
}

async fn general_protocol_version_selection<A, T>()
where
    A: TestTransportMaker<Transport = T>,
    T: TransportSocket + Debug,
{
    general_protocol_version_selection_impl::<A, T>(
        CURRENT_PROTOCOL_VERSION,
        NEXT_PROTOCOL_VERSION,
        CURRENT_PROTOCOL_VERSION,
    )
    .await;
    general_protocol_version_selection_impl::<A, T>(
        NEXT_PROTOCOL_VERSION,
        CURRENT_PROTOCOL_VERSION,
        CURRENT_PROTOCOL_VERSION,
    )
    .await;

    let next_version_supported = all::<SupportedProtocolVersion>()
        .any(|ver| ver.into_raw_version() == NEXT_PROTOCOL_VERSION);
    // This part won't work if NEXT_PROTOCOL_VERSION is not inside SupportedProtocolVersion.
    if next_version_supported {
        log::debug!("NEXT_PROTOCOL_VERSION is supported; performing an additional check");
        general_protocol_version_selection_impl::<A, T>(
            NEXT_PROTOCOL_VERSION,
            NEXT_PROTOCOL_VERSION,
            NEXT_PROTOCOL_VERSION,
        )
        .await;
    }
}

#[tracing::instrument]
#[tokio::test]
async fn general_protocol_version_selection_tcp() {
    run_with_timeout(general_protocol_version_selection::<
        TestTransportTcp,
        TcpTransportSocket,
    >())
    .await;
}

#[tracing::instrument]
#[tokio::test]
async fn general_protocol_version_selection_channels() {
    run_with_timeout(general_protocol_version_selection::<
        TestTransportChannel,
        MpscChannelTransport,
    >())
    .await;
}

#[tracing::instrument]
#[tokio::test]
async fn general_protocol_version_selection_noise() {
    run_with_timeout(general_protocol_version_selection::<
        TestTransportNoise,
        NoiseTcpTransport,
    >())
    .await;
}

// Check that a peer that doesn't read from its socket is punished and disconnected
// (via the socket write timeout) instead of being buffered indefinitely.
// This test only uses the channels transport, because it's the only one that allows
// controlling the socket buffer size, which is needed to make the node's writes to the
// peer's socket block deterministically.
#[tracing::instrument]
#[tokio::test]
async fn slow_reader_is_penalized_and_disconnected() {
    // This size is less than the encoded size of a single message sent by the test, so
    // that the node's write of such a message blocks until the remote reads it or the
    // write times out.
    let channel_max_buf_size = 1000;
    // Enough messages to fill the peer's egress pipeline (see `WRITER_MSG_QUEUE_CAPACITY`)
    // with a margin, so that the peer task is parked waiting for the capacity of the
    // socket writer queue when the socket write times out.
    let message_count = WRITER_MSG_QUEUE_CAPACITY * 2;

    let config = Arc::new(common::chain::config::create_unit_test_config());
    let mut p2p_config = test_p2p_config();
    // A short write timeout makes a peer that doesn't read from its socket get punished
    // and disconnected quickly.
    p2p_config.backend_config.socket_write_timeout = SoketWriteTimeout::new(Duration::from_secs(1));
    let p2p_config = Arc::new(p2p_config);
    let shutdown = Arc::new(SeqCstAtomicBool::new(false));
    let time_getter = TimeGetter::default();

    let local_transport =
        TestTransportChannel::make_transport_with_max_buf_size(channel_max_buf_size);
    let (_shutdown_sender, shutdown_receiver) = oneshot::channel();
    let (_subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();
    let (mut local_srv, mut messaging_handle, _, _) =
        DefaultNetworkingService::<MpscChannelTransport>::start_with_version(
            true,
            local_transport,
            vec![TestTransportChannel::make_address().into()],
            Arc::clone(&config),
            Arc::clone(&p2p_config),
            time_getter.clone(),
            Arc::clone(&shutdown),
            shutdown_receiver,
            subscribers_receiver,
            CURRENT_PROTOCOL_VERSION,
        )
        .await
        .unwrap();

    // A remote peer that completes the handshake and then stops reading from its socket.
    let remote_transport = MpscChannelTransport::new();
    let local_addresses = local_srv.local_addresses().to_vec();
    let remote_socket = remote_transport.connect(local_addresses[0].socket_addr()).await.unwrap();
    let (mut remote_reader, mut remote_writer) = new_message_stream(
        remote_socket,
        Some(*p2p_config.protocol_config.max_message_size),
    );
    remote_writer
        .send(Message::Handshake(HandshakeMessage::Hello {
            protocol_version: CURRENT_PROTOCOL_VERSION,
            network: *config.magic_bytes(),
            services: NodeType::Full.into(),
            user_agent: p2p_config.user_agent.clone(),
            software_version: *config.software_version(),
            receiver_address: None,
            current_time: P2pTimestamp::from_int_seconds(
                time_getter.get_time().as_secs_since_epoch(),
            ),
            handshake_nonce: 123,
        }))
        .await
        .unwrap();

    let peer_id = match local_srv.poll_next().await.unwrap() {
        ConnectivityEvent::InboundAccepted {
            peer_address: _,
            bind_address: _,
            peer_info,
            node_address_as_seen_by_peer: _,
        } => {
            let hello_ack = remote_reader.recv().await.unwrap();
            assert_matches!(
                hello_ack,
                Message::Handshake(HandshakeMessage::HelloAck { .. })
            );
            peer_info.peer_id
        }
        event => panic!("invalid event received, expected InboundAccepted: {event:?}"),
    };

    // Send enough large messages to the slow reader to fill up its egress pipeline. The
    // content of the messages is irrelevant for the egress path; they just have to be
    // bigger than the socket buffer, so that the socket writer task blocks on the first
    // one while the rest of them accumulate in the queue.
    let mut rng = make_pseudo_rng();
    for _ in 0..message_count {
        let block_ids: Vec<_> = (0..500).map(|_| Id::random_using(&mut rng)).collect();
        messaging_handle
            .send_block_sync_message(
                peer_id,
                BlockSyncMessage::BlockListRequest(BlockListRequest::new(block_ids)),
            )
            .unwrap();
    }

    // The peer not reading from its socket makes the socket write time out, which leads
    // to the peer's penalization and disconnection.
    match local_srv.poll_next().await.unwrap() {
        ConnectivityEvent::Misbehaved {
            peer_id: misbehaved_peer_id,
            error,
        } => {
            assert_eq!(misbehaved_peer_id, peer_id);
            assert_eq!(
                error,
                P2pError::NetworkingError(NetworkingError::SocketWriteTimedOut)
            );
        }
        event => panic!("invalid event received, expected Misbehaved: {event:?}"),
    }
    match local_srv.poll_next().await.unwrap() {
        ConnectivityEvent::ConnectionClosed {
            peer_id: closed_peer_id,
        } => {
            assert_eq!(closed_peer_id, peer_id);
        }
        event => panic!("invalid event received, expected ConnectionClosed: {event:?}"),
    }
}

// Check that a peer that reads from its socket, however slowly, is not punished and not
// disconnected: the peer task awaits the capacity of the socket writer queue, so the
// resulting backpressure throttles the node's message production to the peer's reading
// rate instead of treating a full egress pipeline as an offense.
// Like the test above, it only uses the channels transport, because it's the only one
// that allows controlling the socket buffer size, which is needed to make the node's
// writes to the peer's socket block until the peer reads the data.
#[tracing::instrument]
#[tokio::test]
async fn slow_reader_with_backpressure_is_not_penalized() {
    // This size is less than the encoded size of a single message sent by the test, so
    // that the node's write of such a message blocks until the remote reads (part of) it.
    let channel_max_buf_size = 1000;
    // More messages than fit into the peer's egress pipeline (see
    // `WRITER_MSG_QUEUE_CAPACITY` and the backend event channel buffer size), so that
    // the test would fail if the egress were not backpressured.
    let message_count = WRITER_MSG_QUEUE_CAPACITY * 2;

    let config = Arc::new(common::chain::config::create_unit_test_config());
    let p2p_config = Arc::new(test_p2p_config());
    let shutdown = Arc::new(SeqCstAtomicBool::new(false));
    let time_getter = TimeGetter::default();

    let local_transport =
        TestTransportChannel::make_transport_with_max_buf_size(channel_max_buf_size);
    let (_shutdown_sender, shutdown_receiver) = oneshot::channel();
    let (_subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();
    let (mut local_srv, mut messaging_handle, _, _) =
        DefaultNetworkingService::<MpscChannelTransport>::start_with_version(
            true,
            local_transport,
            vec![TestTransportChannel::make_address().into()],
            Arc::clone(&config),
            Arc::clone(&p2p_config),
            time_getter.clone(),
            Arc::clone(&shutdown),
            shutdown_receiver,
            subscribers_receiver,
            CURRENT_PROTOCOL_VERSION,
        )
        .await
        .unwrap();

    // A remote peer that completes the handshake and then reads everything the node
    // sends to it.
    let remote_transport = MpscChannelTransport::new();
    let local_addresses = local_srv.local_addresses().to_vec();
    let remote_socket = remote_transport.connect(local_addresses[0].socket_addr()).await.unwrap();
    let (mut remote_reader, mut remote_writer) = new_message_stream(
        remote_socket,
        Some(*p2p_config.protocol_config.max_message_size),
    );
    remote_writer
        .send(Message::Handshake(HandshakeMessage::Hello {
            protocol_version: CURRENT_PROTOCOL_VERSION,
            network: *config.magic_bytes(),
            services: NodeType::Full.into(),
            user_agent: p2p_config.user_agent.clone(),
            software_version: *config.software_version(),
            receiver_address: None,
            current_time: P2pTimestamp::from_int_seconds(
                time_getter.get_time().as_secs_since_epoch(),
            ),
            handshake_nonce: 123,
        }))
        .await
        .unwrap();

    let peer_id = match local_srv.poll_next().await.unwrap() {
        ConnectivityEvent::InboundAccepted {
            peer_address: _,
            bind_address: _,
            peer_info,
            node_address_as_seen_by_peer: _,
        } => {
            let hello_ack = remote_reader.recv().await.unwrap();
            assert_matches!(
                hello_ack,
                Message::Handshake(HandshakeMessage::HelloAck { .. })
            );
            peer_info.peer_id
        }
        event => panic!("invalid event received, expected InboundAccepted: {event:?}"),
    };

    // Send enough large messages to the peer to exceed the capacity of its egress
    // pipeline. The content of the messages is irrelevant for the egress path; they just
    // have to be bigger than the socket buffer, so that the socket writer task blocks on
    // each one until the peer reads (part of) it.
    let mut rng = make_pseudo_rng();
    for _ in 0..message_count {
        let block_ids: Vec<_> = (0..500).map(|_| Id::random_using(&mut rng)).collect();
        messaging_handle
            .send_block_sync_message(
                peer_id,
                BlockSyncMessage::BlockListRequest(BlockListRequest::new(block_ids)),
            )
            .unwrap();
    }

    // The peer reads all the messages as the node writes them, with the egress pipeline
    // applying backpressure to the node instead of overflowing.
    for _ in 0..message_count {
        remote_reader
            .recv()
            .await
            .expect("the remote peer must receive all the messages");
    }

    // No punishment or disconnection is reported for a peer that reads from its socket.
    let no_misbehavior = async {
        loop {
            match local_srv.poll_next().await.unwrap() {
                ConnectivityEvent::Misbehaved { peer_id, error } => {
                    panic!("peer {peer_id} must not be punished for reading slowly: {error:?}")
                }
                ConnectivityEvent::ConnectionClosed { peer_id } => {
                    panic!("peer {peer_id} must not be disconnected for reading slowly")
                }
                _ => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(1), no_misbehavior).await.unwrap_err();
}

// Check that a peer whose backend event queue overflows is disconnected with a ban
// score: the misbehavior event reaches the peer manager before the disconnection event,
// so the score is recorded while the peer is still connected and then remembered when
// the connection is closed (see `PeerManager::connection_closed`), which makes a peer
// that keeps sending requests without reading the responses accumulate the score into a
// discouragement.
// Like the tests above, it only uses the channels transport, because it's the only one
// that allows controlling the socket buffer size, which is needed to park the peer task
// on the capacity of the socket writer queue.
#[tracing::instrument]
#[tokio::test]
async fn full_event_queue_disconnects_peer_with_ban_score() {
    // This size is less than the encoded size of a single message sent by the test, so
    // that the node's write of such a message blocks until the remote reads it.
    let channel_max_buf_size = 1000;
    // Enough messages to fill the peer's whole egress pipeline (the socket writer queue
    // plus the backend event queue, see `WRITER_MSG_QUEUE_CAPACITY` and
    // `BACKEND_PEER_EVENT_CHAN_BUF_SIZE`) with a margin, so that the peer task is parked
    // waiting for the capacity of the socket writer queue when the backend event queue
    // overflows. The messages must also fit into the node-wide egress byte budget, so
    // that only the queue overflow disconnects the peer.
    let message_count =
        WRITER_MSG_QUEUE_CAPACITY + super::backend::BACKEND_PEER_EVENT_CHAN_BUF_SIZE + 20;

    let config = Arc::new(common::chain::config::create_unit_test_config());
    let mut p2p_config = test_p2p_config();
    // A long write timeout, so that the socket write of the first (unread) message
    // doesn't time out before the backend event queue overflows; this makes the queue
    // overflow the sole reason for the disconnection.
    p2p_config.backend_config.socket_write_timeout =
        SoketWriteTimeout::new(Duration::from_secs(60));
    let p2p_config = Arc::new(p2p_config);
    let shutdown = Arc::new(SeqCstAtomicBool::new(false));
    let time_getter = TimeGetter::default();

    let local_transport =
        TestTransportChannel::make_transport_with_max_buf_size(channel_max_buf_size);
    let (_shutdown_sender, shutdown_receiver) = oneshot::channel();
    let (_subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();
    let (mut local_srv, mut messaging_handle, _, _) =
        DefaultNetworkingService::<MpscChannelTransport>::start_with_version(
            true,
            local_transport,
            vec![TestTransportChannel::make_address().into()],
            Arc::clone(&config),
            Arc::clone(&p2p_config),
            time_getter.clone(),
            Arc::clone(&shutdown),
            shutdown_receiver,
            subscribers_receiver,
            CURRENT_PROTOCOL_VERSION,
        )
        .await
        .unwrap();

    // A remote peer that completes the handshake and then stops reading from its socket.
    let remote_transport = MpscChannelTransport::new();
    let local_addresses = local_srv.local_addresses().to_vec();
    let remote_socket = remote_transport.connect(local_addresses[0].socket_addr()).await.unwrap();
    let (mut remote_reader, mut remote_writer) = new_message_stream(
        remote_socket,
        Some(*p2p_config.protocol_config.max_message_size),
    );
    remote_writer
        .send(Message::Handshake(HandshakeMessage::Hello {
            protocol_version: CURRENT_PROTOCOL_VERSION,
            network: *config.magic_bytes(),
            services: NodeType::Full.into(),
            user_agent: p2p_config.user_agent.clone(),
            software_version: *config.software_version(),
            receiver_address: None,
            current_time: P2pTimestamp::from_int_seconds(
                time_getter.get_time().as_secs_since_epoch(),
            ),
            handshake_nonce: 123,
        }))
        .await
        .unwrap();

    let peer_id = match local_srv.poll_next().await.unwrap() {
        ConnectivityEvent::InboundAccepted {
            peer_address: _,
            bind_address: _,
            peer_info,
            node_address_as_seen_by_peer: _,
        } => {
            let hello_ack = remote_reader.recv().await.unwrap();
            assert_matches!(
                hello_ack,
                Message::Handshake(HandshakeMessage::HelloAck { .. })
            );
            peer_info.peer_id
        }
        event => panic!("invalid event received, expected InboundAccepted: {event:?}"),
    };

    // Send more large messages to the peer than fit into its egress pipeline. The content
    // of the messages is irrelevant for the egress path; they just have to be bigger than
    // the socket buffer, so that the socket writer task blocks on the first one and the
    // rest of them accumulate in the queues.
    let mut rng = make_pseudo_rng();
    for _ in 0..message_count {
        let block_ids: Vec<_> = (0..500).map(|_| Id::random_using(&mut rng)).collect();
        messaging_handle
            .send_block_sync_message(
                peer_id,
                BlockSyncMessage::BlockListRequest(BlockListRequest::new(block_ids)),
            )
            .unwrap();
    }

    // The overflowing event queue is reported as a misbehavior of the peer, and the
    // disconnection follows.
    match local_srv.poll_next().await.unwrap() {
        ConnectivityEvent::Misbehaved {
            peer_id: misbehaved_peer_id,
            error,
        } => {
            assert_eq!(misbehaved_peer_id, peer_id);
            // Check the exact error variant, because many protocol errors share the ban
            // score (and so a wrong error could pass the score check below).
            assert_matches!(
                &error,
                P2pError::ProtocolError(ProtocolError::EgressQueueFull)
            );
            assert_eq!(
                error.ban_score(),
                P2pError::ProtocolError(ProtocolError::EgressQueueFull).ban_score()
            );
        }
        event => panic!("invalid event received, expected Misbehaved: {event:?}"),
    }
    match local_srv.poll_next().await.unwrap() {
        ConnectivityEvent::ConnectionClosed {
            peer_id: closed_peer_id,
        } => {
            assert_eq!(closed_peer_id, peer_id);
        }
        event => panic!("invalid event received, expected ConnectionClosed: {event:?}"),
    }
}

// Check that the node-wide egress byte budget exhaustion disconnects a peer whose own
// queued data holds a significant share of the budget (i.e. more than its fair share,
// which only a peer that doesn't read what it asked for can hold, see
// `Backend::egress_budget_significant_share`), and that the disconnection is reported as
// a misbehavior, just like the overflow of the peer's event queue is (see
// `full_event_queue_disconnects_peer_with_ban_score`).
#[tracing::instrument]
#[tokio::test]
async fn egress_byte_budget_exhaustion_disconnects_budget_hogging_peer_with_ban_score() {
    // This size is less than the encoded size of a single message sent by the test, so
    // that the node's write of such a message blocks until the remote reads it. This
    // keeps the bytes of every sent message accounted (none of them can be written out),
    // so that the budget is exhausted by a few messages.
    let channel_max_buf_size = 1000;
    // Each message of the test is about 16 KiB in size, so six of them fit into the
    // budget and the seventh one doesn't.
    let messages_that_fit = 6;
    let message_count = messages_that_fit + 2;

    let config = Arc::new(common::chain::config::create_unit_test_config());
    let mut p2p_config = test_p2p_config_with_protocol_config(ProtocolConfig {
        node_egress_byte_budget: NodeEgressByteBudget::new(100 * 1024),
        ..Default::default()
    });
    // A long write timeout, so that the socket write of the first (unread) message
    // doesn't time out before the budget is exhausted; this makes the budget exhaustion
    // the sole reason for the disconnection.
    p2p_config.backend_config.socket_write_timeout =
        SoketWriteTimeout::new(Duration::from_secs(60));
    let p2p_config = Arc::new(p2p_config);
    let shutdown = Arc::new(SeqCstAtomicBool::new(false));
    let time_getter = TimeGetter::default();

    let local_transport =
        TestTransportChannel::make_transport_with_max_buf_size(channel_max_buf_size);
    let (_shutdown_sender, shutdown_receiver) = oneshot::channel();
    let (_subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();
    let (mut local_srv, mut messaging_handle, _, _) =
        DefaultNetworkingService::<MpscChannelTransport>::start_with_version(
            true,
            local_transport,
            vec![TestTransportChannel::make_address().into()],
            Arc::clone(&config),
            Arc::clone(&p2p_config),
            time_getter.clone(),
            Arc::clone(&shutdown),
            shutdown_receiver,
            subscribers_receiver,
            CURRENT_PROTOCOL_VERSION,
        )
        .await
        .unwrap();

    // A remote peer that completes the handshake and then stops reading from its socket.
    let remote_transport = MpscChannelTransport::new();
    let local_addresses = local_srv.local_addresses().to_vec();
    let remote_socket = remote_transport.connect(local_addresses[0].socket_addr()).await.unwrap();
    let (mut remote_reader, mut remote_writer) = new_message_stream(
        remote_socket,
        Some(*p2p_config.protocol_config.max_message_size),
    );
    remote_writer
        .send(Message::Handshake(HandshakeMessage::Hello {
            protocol_version: CURRENT_PROTOCOL_VERSION,
            network: *config.magic_bytes(),
            services: NodeType::Full.into(),
            user_agent: p2p_config.user_agent.clone(),
            software_version: *config.software_version(),
            receiver_address: None,
            current_time: P2pTimestamp::from_int_seconds(
                time_getter.get_time().as_secs_since_epoch(),
            ),
            handshake_nonce: 123,
        }))
        .await
        .unwrap();

    let peer_id = match local_srv.poll_next().await.unwrap() {
        ConnectivityEvent::InboundAccepted {
            peer_address: _,
            bind_address: _,
            peer_info,
            node_address_as_seen_by_peer: _,
        } => {
            let hello_ack = remote_reader.recv().await.unwrap();
            assert_matches!(
                hello_ack,
                Message::Handshake(HandshakeMessage::HelloAck { .. })
            );
            peer_info.peer_id
        }
        event => panic!("invalid event received, expected InboundAccepted: {event:?}"),
    };

    // Send more large messages to the peer than fit into the egress byte budget while
    // their writes are stuck on the socket buffer. The content of the messages is
    // irrelevant for the egress path.
    let mut rng = make_pseudo_rng();
    for _ in 0..message_count {
        let block_ids: Vec<_> = (0..500).map(|_| Id::random_using(&mut rng)).collect();
        messaging_handle
            .send_block_sync_message(
                peer_id,
                BlockSyncMessage::BlockListRequest(BlockListRequest::new(block_ids)),
            )
            .unwrap();
    }

    // The peer's backlog is over its fair share of the budget, so the budget exhaustion
    // is reported as its misbehavior, and the disconnection follows.
    match local_srv.poll_next().await.unwrap() {
        ConnectivityEvent::Misbehaved {
            peer_id: misbehaved_peer_id,
            error,
        } => {
            assert_eq!(misbehaved_peer_id, peer_id);
            // Check the exact error variant, because many protocol errors share the ban
            // score (and so a wrong error could pass the score check below).
            assert_matches!(
                &error,
                P2pError::ProtocolError(ProtocolError::EgressQueueFull)
            );
            assert_eq!(
                error.ban_score(),
                P2pError::ProtocolError(ProtocolError::EgressQueueFull).ban_score()
            );
        }
        event => panic!("invalid event received, expected Misbehaved: {event:?}"),
    }
    match local_srv.poll_next().await.unwrap() {
        ConnectivityEvent::ConnectionClosed {
            peer_id: closed_peer_id,
        } => {
            assert_eq!(closed_peer_id, peer_id);
        }
        event => panic!("invalid event received, expected ConnectionClosed: {event:?}"),
    }
}

// The remote side of the egress byte budget tests below: a peer that completes the
// handshake with the local node and then stops reading from its socket. Returns the peer
// id assigned by the node, the reader of the remote socket (used by the tests that read
// what the node has sent), and the writer, which must be kept alive for the connection
// to stay open.
async fn connect_non_reading_remote(
    local_srv: &mut ConnectivityHandle<DefaultNetworkingService<MpscChannelTransport>>,
    config: &Arc<common::chain::ChainConfig>,
    p2p_config: &Arc<P2pConfig>,
    time_getter: &TimeGetter,
) -> (
    PeerId,
    MessageReader<ChannelStream, Message>,
    MessageWriter<ChannelStream, Message>,
) {
    let remote_transport = MpscChannelTransport::new();
    let local_addresses = local_srv.local_addresses().to_vec();
    let remote_socket = remote_transport.connect(local_addresses[0].socket_addr()).await.unwrap();
    let (mut remote_reader, mut remote_writer) = new_message_stream(
        remote_socket,
        Some(*p2p_config.protocol_config.max_message_size),
    );
    remote_writer
        .send(Message::Handshake(HandshakeMessage::Hello {
            protocol_version: CURRENT_PROTOCOL_VERSION,
            network: *config.magic_bytes(),
            services: NodeType::Full.into(),
            user_agent: p2p_config.user_agent.clone(),
            software_version: *config.software_version(),
            receiver_address: None,
            current_time: P2pTimestamp::from_int_seconds(
                time_getter.get_time().as_secs_since_epoch(),
            ),
            handshake_nonce: 123,
        }))
        .await
        .unwrap();

    let peer_id = match local_srv.poll_next().await.unwrap() {
        ConnectivityEvent::InboundAccepted {
            peer_address: _,
            bind_address: _,
            peer_info,
            node_address_as_seen_by_peer: _,
        } => {
            let hello_ack = remote_reader.recv().await.unwrap();
            assert_matches!(
                hello_ack,
                Message::Handshake(HandshakeMessage::HelloAck { .. })
            );
            peer_info.peer_id
        }
        event => panic!("invalid event received, expected InboundAccepted: {event:?}"),
    };

    (peer_id, remote_reader, remote_writer)
}

// The message sent by the egress byte budget tests below: a request of `block_id_count`
// random block ids. The content of the messages is irrelevant for the egress path; they
// just have to be big enough for their writes to block on the socket buffer of a
// non-reading peer, keeping their bytes accounted for in the budget.
fn make_test_block_request(
    rng: &mut impl randomness::Rng,
    block_id_count: usize,
) -> BlockSyncMessage {
    let block_ids: Vec<_> = (0..block_id_count).map(|_| Id::random_using(rng)).collect();
    BlockSyncMessage::BlockListRequest(BlockListRequest::new(block_ids))
}

// Check that when the node-wide egress byte budget is exhausted by a peer holding a
// significant share of it (i.e. more than its fair share), the budget exhaustion doesn't
// punish a bystander: a peer whose own account is negligible (it holds no more queued
// data than any peer may hold) keeps its connection and gets its message delivered once
// the budget has been freed by the disconnection of the hoarding peer, which is reported
// as misbehaving (see `Backend::handle_egress_budget_exhaustion`).
#[tracing::instrument]
#[tokio::test]
async fn egress_budget_exhaustion_disconnects_the_hoarder_instead_of_the_bystander() {
    // This size is less than the encoded size of a single message sent by the test, so
    // that the node's write of such a message blocks until the remote reads it. This
    // keeps the bytes of every sent message accounted (none of them can be written out),
    // so that the budget is exhausted by a few messages.
    let channel_max_buf_size = 1000;
    // Each message of the test is about 16 KiB in size, so six of them fit into the
    // budget; the hoarding peer ends up holding all of them, which is way over its fair
    // share of the budget.
    let messages_sent_to_the_hoarder = 6;

    let config = Arc::new(common::chain::config::create_unit_test_config());
    let mut p2p_config = test_p2p_config_with_protocol_config(ProtocolConfig {
        node_egress_byte_budget: NodeEgressByteBudget::new(100 * 1024),
        ..Default::default()
    });
    // A long write timeout, so that the writes of the unread messages don't time out
    // before the budget is exhausted; this makes the budget exhaustion the sole reason
    // for the disconnection.
    p2p_config.backend_config.socket_write_timeout =
        SoketWriteTimeout::new(Duration::from_secs(60));
    let p2p_config = Arc::new(p2p_config);
    let shutdown = Arc::new(SeqCstAtomicBool::new(false));
    let time_getter = TimeGetter::default();

    let local_transport =
        TestTransportChannel::make_transport_with_max_buf_size(channel_max_buf_size);
    let (_shutdown_sender, shutdown_receiver) = oneshot::channel();
    let (_subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();
    let (mut local_srv, mut messaging_handle, _, _) =
        DefaultNetworkingService::<MpscChannelTransport>::start_with_version(
            true,
            local_transport,
            vec![TestTransportChannel::make_address().into()],
            Arc::clone(&config),
            Arc::clone(&p2p_config),
            time_getter.clone(),
            Arc::clone(&shutdown),
            shutdown_receiver,
            subscribers_receiver,
            CURRENT_PROTOCOL_VERSION,
        )
        .await
        .unwrap();

    // A remote peer that requests the node to buffer a large batch of data for it and
    // then stops reading, exhausting the budget with its backlog.
    let (hoarder_peer_id, _hoarder_reader, _hoarder_writer) =
        connect_non_reading_remote(&mut local_srv, &config, &p2p_config, &time_getter).await;
    // A remote peer with no queued data, whose message won't fit into the budget
    // exhausted by the hoarder.
    let (bystander_peer_id, mut bystander_reader, _bystander_writer) =
        connect_non_reading_remote(&mut local_srv, &config, &p2p_config, &time_getter).await;

    // Exhaust the budget with the messages to the hoarding peer, which doesn't read
    // them, so their writes stay blocked on the socket buffer.
    let mut rng = make_pseudo_rng();
    for _ in 0..messages_sent_to_the_hoarder {
        messaging_handle
            .send_block_sync_message(hoarder_peer_id, make_test_block_request(&mut rng, 500))
            .unwrap();
    }

    // The message to the bystander peer doesn't fit into the remaining budget, which
    // makes the node disconnect the hoarding peer instead of the bystander and deliver
    // the message once the budget has been freed.
    messaging_handle
        .send_block_sync_message(bystander_peer_id, make_test_block_request(&mut rng, 500))
        .unwrap();

    // The hoarding peer is reported as misbehaving, and the disconnection follows.
    match local_srv.poll_next().await.unwrap() {
        ConnectivityEvent::Misbehaved {
            peer_id: misbehaved_peer_id,
            error,
        } => {
            assert_eq!(misbehaved_peer_id, hoarder_peer_id);
            // Check the exact error variant, because many protocol errors share the ban
            // score (and so a wrong error could pass the score check below).
            assert_matches!(
                &error,
                P2pError::ProtocolError(ProtocolError::EgressQueueFull)
            );
            assert_eq!(
                error.ban_score(),
                P2pError::ProtocolError(ProtocolError::EgressQueueFull).ban_score()
            );
        }
        event => panic!("invalid event received, expected Misbehaved: {event:?}"),
    }
    match local_srv.poll_next().await.unwrap() {
        ConnectivityEvent::ConnectionClosed {
            peer_id: closed_peer_id,
        } => {
            assert_eq!(closed_peer_id, hoarder_peer_id);
        }
        event => panic!("invalid event received, expected ConnectionClosed: {event:?}"),
    }

    // The bystander peer keeps its connection and receives the message that didn't fit
    // into the budget before the hoarding peer has been disconnected.
    let delivered_message = bystander_reader.recv().await.expect(
        "the bystander peer must stay connected and receive the message sent after the hoarder's disconnection",
    );
    assert_matches!(delivered_message, Message::BlockListRequest(_));

    // No further disconnections or misbehavior reports are expected: the bystander peer
    // must not be punished for the hoarder's data.
    let no_punishments = async {
        loop {
            match local_srv.poll_next().await.unwrap() {
                ConnectivityEvent::Misbehaved { peer_id, error } => panic!(
                    "peer {peer_id} must not be reported as misbehaved on the budget exhaustion: {error:?}"
                ),
                ConnectivityEvent::ConnectionClosed { peer_id } => {
                    panic!("peer {peer_id} must not be disconnected on the budget exhaustion")
                }
                _ => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(1), no_punishments).await.unwrap_err();
}

// Check that the budget exhaustion disconnects a peer without a ban score when neither
// it nor any other peer holds a significant share of the budget, i.e. when nobody can be
// blamed for the exhaustion (here the remaining budget is too small for a single large
// message, while all the peers stay within their fair shares; see
// `Backend::handle_egress_budget_exhaustion` for the rationale of the unscored
// disconnection).
#[tracing::instrument]
#[tokio::test]
async fn egress_budget_exhaustion_disconnects_peer_with_negligible_share_without_ban_score() {
    // This size is less than the encoded size of a single message sent by the test, so
    // that the node's write of such a message blocks until the remote reads it. This
    // keeps the bytes of every sent message accounted (none of them can be written out).
    let channel_max_buf_size = 1000;
    // The peers connected by the test are all inbound, so the maximum peer count used
    // for the significant share of the budget (see
    // `Backend::egress_budget_significant_share`) is set to 10 by the peer manager
    // config below, making the share of the 1 MiB budget 100 KiB. The "holder" peers
    // are sent one message of about 10 KiB each, so each of them holds well under the
    // share, while the peer that is sent a single message of about 1.2 MiB doesn't fit
    // into the remaining budget, with nobody to blame for it.
    let holder_count = 8;
    let small_message_block_id_count = 312;
    let large_message_block_id_count = 40000;

    let config = Arc::new(common::chain::config::create_unit_test_config());
    let mut p2p_config = test_p2p_config_with_peer_mgr_config(PeerManagerConfig {
        max_inbound_connections: MaxInboundConnections::new(9),
        outbound_full_relay_count: OutboundFullRelayCount::new(1),
        outbound_full_relay_extra_count: OutboundFullRelayExtraCount::new(0),
        outbound_block_relay_count: OutboundBlockRelayCount::new(0),
        outbound_block_relay_extra_count: OutboundBlockRelayExtraCount::new(0),
        ..Default::default()
    });
    p2p_config.protocol_config.node_egress_byte_budget = NodeEgressByteBudget::new(1024 * 1024);
    // A long write timeout, so that the writes of the unread messages don't time out
    // before the budget is exhausted; this makes the budget exhaustion the sole reason
    // for the disconnection.
    p2p_config.backend_config.socket_write_timeout =
        SoketWriteTimeout::new(Duration::from_secs(60));
    let p2p_config = Arc::new(p2p_config);
    let shutdown = Arc::new(SeqCstAtomicBool::new(false));
    let time_getter = TimeGetter::default();

    let local_transport =
        TestTransportChannel::make_transport_with_max_buf_size(channel_max_buf_size);
    let (_shutdown_sender, shutdown_receiver) = oneshot::channel();
    let (_subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();
    let (mut local_srv, mut messaging_handle, _, _) =
        DefaultNetworkingService::<MpscChannelTransport>::start_with_version(
            true,
            local_transport,
            vec![TestTransportChannel::make_address().into()],
            Arc::clone(&config),
            Arc::clone(&p2p_config),
            time_getter.clone(),
            Arc::clone(&shutdown),
            shutdown_receiver,
            subscribers_receiver,
            CURRENT_PROTOCOL_VERSION,
        )
        .await
        .unwrap();

    // The peers that fill the budget while each of them holds no more than its fair
    // share of it, plus the peer whose large message won't fit into the remaining
    // budget. All of them stop reading from their sockets after the handshake.
    let mut holder_peer_ids = Vec::new();
    let mut holder_readers = Vec::new();
    let mut holder_writers = Vec::new();
    for _ in 0..holder_count {
        let (peer_id, remote_reader, remote_writer) =
            connect_non_reading_remote(&mut local_srv, &config, &p2p_config, &time_getter).await;
        holder_peer_ids.push(peer_id);
        holder_readers.push(remote_reader);
        holder_writers.push(remote_writer);
    }
    let (victim_peer_id, _victim_reader, _victim_writer) =
        connect_non_reading_remote(&mut local_srv, &config, &p2p_config, &time_getter).await;

    // Give each holder peer one small message; all of them fit into the budget.
    let mut rng = make_pseudo_rng();
    for peer_id in &holder_peer_ids {
        messaging_handle
            .send_block_sync_message(
                *peer_id,
                make_test_block_request(&mut rng, small_message_block_id_count),
            )
            .unwrap();
    }

    // The victim peer's message doesn't fit into the remaining budget, although nobody
    // holds a significant share of the budget, so the victim is disconnected without a
    // ban score.
    messaging_handle
        .send_block_sync_message(
            victim_peer_id,
            make_test_block_request(&mut rng, large_message_block_id_count),
        )
        .unwrap();

    // The victim peer is disconnected without a misbehavior report, and nobody else is
    // disconnected, since the holders' accounts are within their fair shares.
    match local_srv.poll_next().await.unwrap() {
        ConnectivityEvent::ConnectionClosed {
            peer_id: closed_peer_id,
        } => {
            assert_eq!(closed_peer_id, victim_peer_id);
        }
        ConnectivityEvent::Misbehaved { peer_id, error } => panic!(
            "peer {peer_id} must not be reported as misbehaved on the budget exhaustion: {error:?}"
        ),
        event => panic!("invalid event received, expected ConnectionClosed: {event:?}"),
    }

    // The holder peers keep their connections and can still be sent messages, which
    // proves that neither their accounts nor the budget have been affected.
    messaging_handle
        .send_block_sync_message(
            holder_peer_ids[0],
            make_test_block_request(&mut rng, small_message_block_id_count),
        )
        .unwrap();
    let delivered_message = holder_readers[0].recv().await.expect(
        "the holder peer must stay connected and receive the message sent after the victim's disconnection",
    );
    assert_matches!(delivered_message, Message::BlockListRequest(_));

    // No further disconnections or misbehavior reports are expected: nobody else can be
    // blamed for the budget exhaustion and punished for it.
    let no_punishments = async {
        loop {
            match local_srv.poll_next().await.unwrap() {
                ConnectivityEvent::Misbehaved { peer_id, error } => panic!(
                    "peer {peer_id} must not be reported as misbehaved on the budget exhaustion: {error:?}"
                ),
                ConnectivityEvent::ConnectionClosed { peer_id } => {
                    panic!("peer {peer_id} must not be disconnected on the budget exhaustion")
                }
                _ => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(1), no_punishments).await.unwrap_err();
}

// Check that the bytes of the messages that have been written out to a reading peer are
// released from the node-wide egress byte budget, so that the budget stays available to
// the follow-up messages: a regression that stops releasing them would leak the budget
// until even a peer that reads everything gets budget-disconnected, which this test
// detects (the peer is sent two batches of messages, and the second batch only fits into
// the budget freed by the writes of the first batch; see `Backend::send_message` and
// `EgressByteBudget::release`).
#[tracing::instrument]
#[tokio::test]
async fn egress_byte_budget_is_freed_by_the_successful_writes() {
    // This size is less than the encoded size of a single message sent by the test, so
    // that the node's write of such a message blocks until the remote reads it.
    let channel_max_buf_size = 1000;
    // Each message of the test is about 16 KiB in size, so six of them fit into the
    // budget and the seventh one doesn't, i.e. the second batch of messages only fits
    // into the budget if the writes of the first batch have released their bytes.
    let batch_message_count = 6;

    let config = Arc::new(common::chain::config::create_unit_test_config());
    let mut p2p_config = test_p2p_config_with_protocol_config(ProtocolConfig {
        node_egress_byte_budget: NodeEgressByteBudget::new(100 * 1024),
        ..Default::default()
    });
    // A long write timeout, so that the writes are only throttled by the remote's
    // reading rate, never timing out.
    p2p_config.backend_config.socket_write_timeout =
        SoketWriteTimeout::new(Duration::from_secs(60));
    let p2p_config = Arc::new(p2p_config);
    let shutdown = Arc::new(SeqCstAtomicBool::new(false));
    let time_getter = TimeGetter::default();

    let local_transport =
        TestTransportChannel::make_transport_with_max_buf_size(channel_max_buf_size);
    let (_shutdown_sender, shutdown_receiver) = oneshot::channel();
    let (_subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();
    let (mut local_srv, mut messaging_handle, _, _) =
        DefaultNetworkingService::<MpscChannelTransport>::start_with_version(
            true,
            local_transport,
            vec![TestTransportChannel::make_address().into()],
            Arc::clone(&config),
            Arc::clone(&p2p_config),
            time_getter.clone(),
            Arc::clone(&shutdown),
            shutdown_receiver,
            subscribers_receiver,
            CURRENT_PROTOCOL_VERSION,
        )
        .await
        .unwrap();

    // A remote peer that initially doesn't read from its socket, so that the writes of
    // the whole first batch are pending (and their bytes accounted) at the same time.
    let (peer_id, mut remote_reader, _remote_writer) =
        connect_non_reading_remote(&mut local_srv, &config, &p2p_config, &time_getter).await;

    // Send the first batch of messages, which fills the budget (their writes are stuck
    // on the socket buffer as long as the peer doesn't read).
    let mut rng = make_pseudo_rng();
    for _ in 0..batch_message_count {
        messaging_handle
            .send_block_sync_message(peer_id, make_test_block_request(&mut rng, 500))
            .unwrap();
    }

    // The peer reads the whole first batch, which completes the writes of all of its
    // messages, releasing their bytes from the budget.
    for _ in 0..batch_message_count {
        let received_message = remote_reader
            .recv()
            .await
            .expect("the peer must receive all the messages of the first batch");
        assert_matches!(received_message, Message::BlockListRequest(_));
    }

    // Send the second batch of the same size, which only fits into the budget freed by
    // the writes of the first batch, and read it as well.
    for _ in 0..batch_message_count {
        messaging_handle
            .send_block_sync_message(peer_id, make_test_block_request(&mut rng, 500))
            .unwrap();
    }
    for _ in 0..batch_message_count {
        let received_message = remote_reader
            .recv()
            .await
            .expect("the peer must receive all the messages of the second batch");
        assert_matches!(received_message, Message::BlockListRequest(_));
    }

    // No punishment or disconnection is reported for the peer, i.e. the follow-up
    // messages have fit into the budget freed by the successful writes.
    let no_punishments = async {
        loop {
            match local_srv.poll_next().await.unwrap() {
                ConnectivityEvent::Misbehaved { peer_id, error } => panic!(
                    "peer {peer_id} must not be reported as misbehaved for reading its messages: {error:?}"
                ),
                ConnectivityEvent::ConnectionClosed { peer_id } => {
                    panic!("peer {peer_id} must not be disconnected while it reads its messages")
                }
                _ => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(1), no_punishments).await.unwrap_err();
}

/// A channel-based transport whose connections report sockets that hide their
/// local address (as happens when getsockname fails after a connection reset).
struct TestTransportWithHiddenLocalAddress {
    inner: MpscChannelTransport,
}

impl TestTransportWithHiddenLocalAddress {
    fn new() -> Self {
        Self {
            inner: MpscChannelTransport::new(),
        }
    }
}

#[async_trait]
impl TransportSocket for TestTransportWithHiddenLocalAddress {
    type Listener = TestListenerWithHiddenLocalAddress;
    type Stream = TestStreamWithHiddenLocalAddress;

    async fn bind(&self, addresses: Vec<SocketAddr>) -> networking::Result<Self::Listener> {
        Ok(Self::Listener {
            inner: self.inner.bind(addresses).await?,
        })
    }

    fn connect(&self, address: SocketAddr) -> BoxFuture<'static, networking::Result<Self::Stream>> {
        let connection_fut = self.inner.connect(address);
        Box::pin(async move { connection_fut.await.map(TestStreamWithHiddenLocalAddress::new) })
    }
}

struct TestListenerWithHiddenLocalAddress {
    inner: ChannelListener,
}

#[async_trait]
impl TransportListener for TestListenerWithHiddenLocalAddress {
    type Stream = TestStreamWithHiddenLocalAddress;

    async fn accept(&mut self) -> networking::Result<(Self::Stream, SocketAddr)> {
        let (stream, address) = self.inner.accept().await?;
        Ok((TestStreamWithHiddenLocalAddress::new(stream), address))
    }

    fn local_addresses(&self) -> networking::Result<Vec<SocketAddr>> {
        self.inner.local_addresses()
    }
}

/// A functional `ChannelStream` wrapper whose local address is not retrievable.
struct TestStreamWithHiddenLocalAddress {
    inner: ChannelStream,
}

impl TestStreamWithHiddenLocalAddress {
    fn new(inner: ChannelStream) -> Self {
        Self { inner }
    }
}

impl AsyncRead for TestStreamWithHiddenLocalAddress {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TestStreamWithHiddenLocalAddress {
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

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl PeerStream for TestStreamWithHiddenLocalAddress {}

impl ConnectedSocketInfo for TestStreamWithHiddenLocalAddress {
    fn local_address(&self) -> networking::Result<SocketAddr> {
        Err(NetworkingError::IoError(
            std::io::ErrorKind::AddrNotAvailable,
        ))
    }

    fn remote_address(&self) -> networking::Result<SocketAddr> {
        self.inner.remote_address()
    }
}

/// A connection whose socket hides its local address (as with a getsockname
/// failure after a connection reset) must not take the backend loop down: the
/// connection is accepted with the peer address standing in for the bind
/// address, and the loop keeps serving subsequent connections.
#[tracing::instrument]
#[tokio::test]
async fn hidden_local_address_does_not_stop_backend_loop() {
    run_with_timeout(async {
        let config = Arc::new(common::chain::config::create_unit_test_config());
        let p2p_config = Arc::new(test_p2p_config());
        let shutdown = Arc::new(SeqCstAtomicBool::new(false));
        let time_getter = TimeGetter::default();

        let (_shutdown_sender, shutdown_receiver) = oneshot::channel();
        let (_subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();
        let (mut local_srv, _, _, _) =
            DefaultNetworkingService::<TestTransportWithHiddenLocalAddress>::start(
                true,
                TestTransportWithHiddenLocalAddress::new(),
                vec![TestTransportChannel::make_address().into()],
                Arc::clone(&config),
                Arc::clone(&p2p_config),
                time_getter.clone(),
                Arc::clone(&shutdown),
                shutdown_receiver,
                subscribers_receiver,
            )
            .await
            .unwrap();

        let bind_address = local_srv.local_addresses();
        let local_bind_address = bind_address[0];

        for _ in 0..2 {
            let (_shutdown_sender, shutdown_receiver) = oneshot::channel();
            let (_subscribers_sender, subscribers_receiver) = mpsc::unbounded_channel();
            let (mut remote_srv, _, _, _) =
                DefaultNetworkingService::<MpscChannelTransport>::start(
                    true,
                    MpscChannelTransport::new(),
                    vec![TestTransportChannel::make_address().into()],
                    Arc::clone(&config),
                    Arc::clone(&p2p_config),
                    time_getter.clone(),
                    Arc::clone(&shutdown),
                    shutdown_receiver,
                    subscribers_receiver,
                )
                .await
                .unwrap();

            remote_srv.connect(local_bind_address, None).unwrap();

            match local_srv.poll_next().await.unwrap() {
                ConnectivityEvent::InboundAccepted {
                    peer_address,
                    bind_address,
                    ..
                } => {
                    // The local address of the connection is not retrievable, so
                    // the peer address must stand in for the bind address.
                    assert_eq!(bind_address, peer_address);
                }
                _ => panic!("invalid event received, expected incoming connection"),
            }
        }
    })
    .await;
}
