// Copyright (c) 2022-2026 RBB S.r.l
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
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};

use futures::FutureExt;

use chainstate::Locator;
use common::chain::config::MagicBytes;
use networking::{
    test_helpers::{
        TestTransportChannel, TestTransportMaker, TestTransportNoise, TestTransportTcp,
        get_two_connected_sockets,
    },
    transport::{MpscChannelTransport, NoiseTcpTransport, TcpTransportSocket},
};
use test_utils::{
    BasicTestTimeGetter, assert_matches,
    mock_time_getter::{mocked_time_getter_milliseconds, mocked_time_getter_seconds},
};
use utils::{atomics::SeqCstAtomicU64, tokio_spawn_in_current_tracing_span};

use crate::{
    error::ConnectionValidationError,
    message::HeaderListRequest,
    net::{
        default_backend::types::{HandshakeMessage, P2pTimestamp, peer_event},
        types::services::Service,
    },
    test_helpers::{TEST_PROTOCOL_VERSION, test_p2p_config},
};

use super::*;

const TEST_CHAN_BUF_SIZE: usize = 100;

async fn expect_peer_info_received_event(
    peer_event_receiver: &mut mpsc::Receiver<PeerEvent>,
    expected_info: &peer_event::PeerInfo,
) {
    let peer_event = peer_event_receiver.recv().await.unwrap();
    match peer_event {
        PeerEvent::PeerInfoReceived(info) => {
            assert_eq!(&info, expected_info);
        }
        _ => {
            panic!("Unexpected peer event: {peer_event:?}")
        }
    }
}

async fn expect_sync_event(peer_event_receiver: &mut mpsc::Receiver<PeerEvent>) {
    let peer_event = peer_event_receiver.recv().await.unwrap();
    match peer_event {
        PeerEvent::Sync {
            event_received_confirmation_sender,
        } => {
            let _ = event_received_confirmation_sender.send(());
        }
        _ => {
            panic!("Unexpected peer event: {peer_event:?}")
        }
    }
}

async fn handshake_inbound<A, T>()
where
    A: TestTransportMaker<Transport = T>,
    T: TransportSocket,
{
    let (socket1, socket2) = get_two_connected_sockets::<A, T>().await;
    let chain_config = Arc::new(common::chain::config::create_unit_test_config());
    let p2p_config = Arc::new(test_p2p_config());
    let (peer_event_sender, mut peer_event_receiver) = mpsc::channel(TEST_CHAN_BUF_SIZE);
    let cur_time = Arc::new(SeqCstAtomicU64::new(123456));
    let time_getter = mocked_time_getter_seconds(cur_time);

    let (mut socket1_reader, mut socket1_writer) =
        new_message_stream(socket1, Some(*p2p_config.protocol_config.max_message_size));
    let handshake_handler = HandshakeHandler::new(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).into(),
        ConnectionInfo::Inbound,
        Arc::clone(&chain_config),
        Arc::clone(&p2p_config),
        TEST_PROTOCOL_VERSION.into(),
        time_getter,
    );

    let handle = tokio_spawn_in_current_tracing_span(
        async move {
            handshake_handler
                .run_handshake(&peer_event_sender, &mut socket1_reader, &mut socket1_writer)
                .await
        },
        "",
    );

    let (mut socket2_reader, mut socket2_writer) =
        new_message_stream(socket2, Some(*p2p_config.protocol_config.max_message_size));
    assert!(socket2_reader.recv().now_or_never().is_none());
    assert!(
        socket2_writer
            .send(Message::Handshake(HandshakeMessage::Hello {
                protocol_version: TEST_PROTOCOL_VERSION.into(),
                software_version: *chain_config.software_version(),
                network: *chain_config.magic_bytes(),
                user_agent: p2p_config.user_agent.clone(),
                services: [Service::Blocks, Service::Transactions].as_slice().into(),
                receiver_address: None,
                current_time: P2pTimestamp::from_int_seconds(123456),
                handshake_nonce: 123,
            }))
            .await
            .is_ok()
    );

    expect_peer_info_received_event(
        &mut peer_event_receiver,
        &peer_event::PeerInfo {
            protocol_version: TEST_PROTOCOL_VERSION,
            network: *chain_config.magic_bytes(),
            common_services: [Service::Blocks, Service::Transactions].as_slice().into(),
            user_agent: p2p_config.user_agent.clone(),
            software_version: *chain_config.software_version(),
            node_address_as_seen_by_peer: None,
            handshake_nonce: 123,
        },
    )
    .await;
    expect_sync_event(&mut peer_event_receiver).await;

    let common_protocol_version = handle.await.unwrap().unwrap();
    assert_eq!(common_protocol_version.0, TEST_PROTOCOL_VERSION);
}

#[tracing::instrument]
#[tokio::test]
async fn handshake_inbound_tcp() {
    handshake_inbound::<TestTransportTcp, TcpTransportSocket>().await;
}

#[tracing::instrument]
#[tokio::test]
async fn handshake_inbound_channels() {
    handshake_inbound::<TestTransportChannel, MpscChannelTransport>().await;
}

#[tracing::instrument]
#[tokio::test]
async fn handshake_inbound_noise() {
    handshake_inbound::<TestTransportNoise, NoiseTcpTransport>().await;
}

async fn handshake_outbound<A, T>()
where
    A: TestTransportMaker<Transport = T>,
    T: TransportSocket,
{
    let (socket1, socket2) = get_two_connected_sockets::<A, T>().await;
    let chain_config = Arc::new(common::chain::config::create_unit_test_config());
    let p2p_config = Arc::new(test_p2p_config());
    let (peer_event_sender, mut peer_event_receiver) = mpsc::channel(TEST_CHAN_BUF_SIZE);
    let cur_time = Arc::new(SeqCstAtomicU64::new(123456));
    let time_getter = mocked_time_getter_seconds(cur_time);

    let (mut socket1_reader, mut socket1_writer) =
        new_message_stream(socket1, Some(*p2p_config.protocol_config.max_message_size));
    let handshake_handler = HandshakeHandler::new(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).into(),
        ConnectionInfo::Outbound {
            handshake_nonce: 1,
            local_services_override: None,
        },
        Arc::clone(&chain_config),
        Arc::clone(&p2p_config),
        TEST_PROTOCOL_VERSION.into(),
        time_getter,
    );

    let handle = tokio_spawn_in_current_tracing_span(
        async move {
            handshake_handler
                .run_handshake(&peer_event_sender, &mut socket1_reader, &mut socket1_writer)
                .await
        },
        "",
    );

    let (mut socket2_reader, mut socket2_writer) =
        new_message_stream(socket2, Some(*p2p_config.protocol_config.max_message_size));
    socket2_reader.recv().await.unwrap();
    assert!(
        socket2_writer
            .send(Message::Handshake(HandshakeMessage::HelloAck {
                protocol_version: TEST_PROTOCOL_VERSION.into(),
                software_version: *chain_config.software_version(),
                network: *chain_config.magic_bytes(),
                user_agent: p2p_config.user_agent.clone(),
                services: [Service::Blocks, Service::Transactions].as_slice().into(),
                receiver_address: None,
                current_time: P2pTimestamp::from_int_seconds(123456),
            }))
            .await
            .is_ok()
    );

    expect_peer_info_received_event(
        &mut peer_event_receiver,
        &peer_event::PeerInfo {
            protocol_version: TEST_PROTOCOL_VERSION,
            network: *chain_config.magic_bytes(),
            common_services: [Service::Blocks, Service::Transactions].as_slice().into(),
            user_agent: p2p_config.user_agent.clone(),
            software_version: *chain_config.software_version(),
            node_address_as_seen_by_peer: None,
            handshake_nonce: 1,
        },
    )
    .await;

    let common_protocol_version = handle.await.unwrap().unwrap();
    assert_eq!(common_protocol_version.0, TEST_PROTOCOL_VERSION);
}

#[tracing::instrument]
#[tokio::test]
async fn handshake_outbound_tcp() {
    handshake_outbound::<TestTransportTcp, TcpTransportSocket>().await;
}

#[tracing::instrument]
#[tokio::test]
async fn handshake_outbound_channels() {
    handshake_outbound::<TestTransportChannel, MpscChannelTransport>().await;
}

#[tracing::instrument]
#[tokio::test]
async fn handshake_outbound_noise() {
    handshake_outbound::<TestTransportNoise, NoiseTcpTransport>().await;
}

// The remote peer can end the outbound handshake with a WillDisconnect message instead
// of HelloAck. Its reason string is peer-supplied and only bounded by the message size
// limit, so it is truncated for logging and a reason longer than the protocol bound (see
// `WillDisconnectMessage::REASON_MAX_CHARS`) is additionally reported as misbehavior,
// while a reason within the bound carries no ban score.
async fn outbound_handshake_will_disconnect<A, T>(oversized_reason: bool)
where
    A: TestTransportMaker<Transport = T>,
    T: TransportSocket,
{
    let (socket1, socket2) = get_two_connected_sockets::<A, T>().await;
    let chain_config = Arc::new(common::chain::config::create_unit_test_config());
    let p2p_config = Arc::new(test_p2p_config());
    let (peer_event_sender, mut peer_event_receiver) = mpsc::channel(TEST_CHAN_BUF_SIZE);
    let cur_time = Arc::new(SeqCstAtomicU64::new(123456));
    let time_getter = mocked_time_getter_seconds(Arc::clone(&cur_time));

    let (mut socket1_reader, mut socket1_writer) =
        new_message_stream(socket1, Some(*p2p_config.protocol_config.max_message_size));
    let handshake_handler = HandshakeHandler::new(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).into(),
        ConnectionInfo::Outbound {
            handshake_nonce: 1,
            local_services_override: None,
        },
        Arc::clone(&chain_config),
        Arc::clone(&p2p_config),
        TEST_PROTOCOL_VERSION.into(),
        time_getter,
    );

    let handle = tokio_spawn_in_current_tracing_span(
        async move {
            handshake_handler
                .run_handshake(&peer_event_sender, &mut socket1_reader, &mut socket1_writer)
                .await
        },
        "",
    );

    let (mut socket2_reader, mut socket2_writer) =
        new_message_stream(socket2, Some(*p2p_config.protocol_config.max_message_size));
    socket2_reader.recv().await.unwrap();
    assert!(
        socket2_writer
            .send(Message::WillDisconnect(WillDisconnectMessage {
                reason: "a".repeat(if oversized_reason {
                    WillDisconnectMessage::REASON_MAX_CHARS + 1
                } else {
                    WillDisconnectMessage::REASON_MAX_CHARS
                }),
            }))
            .await
            .is_ok()
    );

    // The handshake fails with the peer's disconnection notification.
    let handshake_result = handle.await.unwrap();
    assert!(matches!(
        handshake_result,
        Err(P2pError::PeerError(PeerError::PeerWillDisconnect))
    ));

    // Only the oversized reason is reported as misbehavior, with the standard soft-limit
    // score; no other events are sent.
    if oversized_reason {
        let error = match peer_event_receiver.recv().await.unwrap() {
            PeerEvent::MisbehavedOnHandshake { error } => error,
            event => panic!("Unexpected peer event: {event:?}"),
        };
        assert_eq!(error.ban_score(), 20);
    }
    assert!(peer_event_receiver.try_recv().is_err());
}

#[tracing::instrument]
#[tokio::test]
async fn outbound_handshake_will_disconnect_oversized_reason_tcp() {
    outbound_handshake_will_disconnect::<TestTransportTcp, TcpTransportSocket>(true).await;
}

#[tracing::instrument]
#[tokio::test]
async fn outbound_handshake_will_disconnect_bounded_reason_tcp() {
    outbound_handshake_will_disconnect::<TestTransportTcp, TcpTransportSocket>(false).await;
}

#[tracing::instrument]
#[tokio::test]
async fn outbound_handshake_will_disconnect_oversized_reason_noise() {
    outbound_handshake_will_disconnect::<TestTransportNoise, NoiseTcpTransport>(true).await;
}

async fn handshake_different_network<A, T>()
where
    A: TestTransportMaker<Transport = T>,
    T: TransportSocket,
{
    let (socket1, socket2) = get_two_connected_sockets::<A, T>().await;
    let chain_config = Arc::new(common::chain::config::create_unit_test_config());
    let p2p_config = Arc::new(test_p2p_config());
    let (peer_event_sender, mut peer_event_receiver) = mpsc::channel(TEST_CHAN_BUF_SIZE);
    let cur_time = Arc::new(SeqCstAtomicU64::new(123456));
    let time_getter = mocked_time_getter_seconds(Arc::clone(&cur_time));

    let (mut socket1_reader, mut socket1_writer) =
        new_message_stream(socket1, Some(*p2p_config.protocol_config.max_message_size));
    let handshake_handler = HandshakeHandler::new(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).into(),
        ConnectionInfo::Inbound,
        Arc::clone(&chain_config),
        Arc::clone(&p2p_config),
        TEST_PROTOCOL_VERSION.into(),
        time_getter,
    );

    let handle = tokio_spawn_in_current_tracing_span(
        async move {
            handshake_handler
                .run_handshake(&peer_event_sender, &mut socket1_reader, &mut socket1_writer)
                .await
        },
        "",
    );
    let (mut socket2_reader, mut socket2_writer) =
        new_message_stream(socket2, Some(*p2p_config.protocol_config.max_message_size));
    assert!(socket2_reader.recv().now_or_never().is_none());
    assert!(
        socket2_writer
            .send(Message::Handshake(HandshakeMessage::Hello {
                protocol_version: TEST_PROTOCOL_VERSION.into(),
                software_version: *chain_config.software_version(),
                network: MagicBytes::new([1, 2, 3, 4]),
                user_agent: p2p_config.user_agent.clone(),
                services: [Service::Blocks, Service::Transactions].as_slice().into(),
                receiver_address: None,
                current_time: P2pTimestamp::from_int_seconds(cur_time.load()),
                handshake_nonce: 123,
            }))
            .await
            .is_ok()
    );

    // A peer from a different network must be rejected as soon as the magic bytes are
    // known, so its connection fails, the offense is reported, and neither
    // `PeerInfoReceived` nor a handshake response (`HelloAck`) is sent.
    let handshake_result = handle.await.unwrap();
    assert!(matches!(
        handshake_result,
        Err(P2pError::ConnectionValidationFailed(
            ConnectionValidationError::DifferentNetwork { .. }
        ))
    ));
    assert_matches!(
        peer_event_receiver.recv().await.unwrap(),
        PeerEvent::MisbehavedOnHandshake { error: _ }
    );
    // No `PeerInfoReceived` (nor any other event) must have been sent before the rejection.
    assert!(peer_event_receiver.try_recv().is_err());
}

#[tracing::instrument]
#[tokio::test]
async fn handshake_different_network_tcp() {
    handshake_different_network::<TestTransportTcp, TcpTransportSocket>().await;
}

#[tracing::instrument]
#[tokio::test]
async fn handshake_different_network_channels() {
    handshake_different_network::<TestTransportChannel, MpscChannelTransport>().await;
}

#[tracing::instrument]
#[tokio::test]
async fn handshake_different_network_noise() {
    handshake_different_network::<TestTransportNoise, NoiseTcpTransport>().await;
}

async fn invalid_handshake_message<A, T>()
where
    A: TestTransportMaker<Transport = T>,
    T: TransportSocket,
{
    let (socket1, socket2) = get_two_connected_sockets::<A, T>().await;
    let chain_config = Arc::new(common::chain::config::create_unit_test_config());
    let p2p_config = Arc::new(test_p2p_config());
    let (peer_event_sender, _peer_event_receiver) = mpsc::channel(TEST_CHAN_BUF_SIZE);
    let cur_time = Arc::new(SeqCstAtomicU64::new(123456));
    let time_getter = mocked_time_getter_seconds(cur_time);

    let (mut socket1_reader, mut socket1_writer) =
        new_message_stream(socket1, Some(*p2p_config.protocol_config.max_message_size));
    let handshake_handler = HandshakeHandler::new(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).into(),
        ConnectionInfo::Inbound,
        chain_config,
        Arc::clone(&p2p_config),
        TEST_PROTOCOL_VERSION.into(),
        time_getter,
    );

    let handle = tokio_spawn_in_current_tracing_span(
        async move {
            handshake_handler
                .run_handshake(&peer_event_sender, &mut socket1_reader, &mut socket1_writer)
                .await
        },
        "",
    );

    let (mut socket2_reader, mut socket2_writer) =
        new_message_stream(socket2, Some(*p2p_config.protocol_config.max_message_size));
    assert!(socket2_reader.recv().now_or_never().is_none());
    socket2_writer
        .send(Message::HeaderListRequest(HeaderListRequest::new(
            Locator::new(vec![]),
        )))
        .await
        .unwrap();

    assert!(matches!(
        handle.await.unwrap(),
        Err(P2pError::ProtocolError(ProtocolError::HandshakeExpected))
    ),);
}

#[tracing::instrument]
#[tokio::test]
async fn invalid_handshake_message_tcp() {
    invalid_handshake_message::<TestTransportTcp, TcpTransportSocket>().await;
}

#[tracing::instrument]
#[tokio::test]
async fn invalid_handshake_message_channels() {
    invalid_handshake_message::<TestTransportChannel, MpscChannelTransport>().await;
}

#[tracing::instrument]
#[tokio::test]
async fn invalid_handshake_message_noise() {
    invalid_handshake_message::<TestTransportNoise, NoiseTcpTransport>().await;
}

#[rstest::rstest]
#[case::all_in_sync(
        123456,
        123456,
        Duration::from_secs(2),
        |res| assert_eq!(res, Ok(())),
    )]
#[case::peer_ahead_within_tolerance(
        100000,
        100009,
        Duration::from_secs(2),
        |res| assert_eq!(res, Ok(())),
    )]
#[case::peer_ahead_within_tolerance_and_delay(
        100000,
        100011,
        Duration::from_secs(2),
        |res| assert_eq!(res, Ok(())),
    )]
#[case::peer_ahead_too_much(
        100000,
        100014,
        Duration::from_secs(2),
        |res| assert!(matches!(res, Err(P2pError::ConnectionValidationFailed(ConnectionValidationError::TimeDiff {
            remote_time: _,
            accepted_peer_time: _
        })))),
    )]
#[case::peer_behind_within_tolerance(
        100009,
        100000,
        Duration::from_secs(2),
        |res| assert_eq!(res, Ok(())),
    )]
#[case::peer_behind_too_much(
        100014,
        100000,
        Duration::from_secs(2),
        |res| assert!(matches!(res, Err(P2pError::ConnectionValidationFailed(ConnectionValidationError::TimeDiff {
            remote_time: _,
            accepted_peer_time: _
        })))),
    )]
#[case::peer_in_sync_but_times_out(
        100000,
        100000,
        Duration::from_secs(11),
        |res| assert_eq!(res, Err(P2pError::ProtocolError(ProtocolError::Unresponsive))),
    )]
#[tokio::test]
async fn handshake_timestamp_verification(
    #[case] local_init_time: u64,
    #[case] peer_init_time: u64,
    #[case] response_delay: Duration,
    #[case] result_check: impl FnOnce(crate::Result<()>),
) {
    tokio::time::pause();
    let local_time = Arc::new(SeqCstAtomicU64::new(1000 * local_init_time));
    let local_time_getter = mocked_time_getter_milliseconds(Arc::clone(&local_time));
    let peer_time = Arc::new(SeqCstAtomicU64::new(1000 * peer_init_time));
    let peer_time_getter = mocked_time_getter_milliseconds(Arc::clone(&peer_time));

    let (socket1, socket2) =
        get_two_connected_sockets::<TestTransportChannel, MpscChannelTransport>().await;
    let chain_config = Arc::new(common::chain::config::create_unit_test_config());
    let p2p_config = Arc::new(test_p2p_config());
    let (peer_event_sender, _peer_event_receiver) = mpsc::channel(TEST_CHAN_BUF_SIZE);

    let (mut socket1_reader, mut socket1_writer) =
        new_message_stream(socket1, Some(*p2p_config.protocol_config.max_message_size));
    let handshake_handler = HandshakeHandler::new(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).into(),
        ConnectionInfo::Outbound {
            handshake_nonce: 1,
            local_services_override: None,
        },
        Arc::clone(&chain_config),
        Arc::clone(&p2p_config),
        TEST_PROTOCOL_VERSION.into(),
        peer_time_getter,
    );

    let handle = tokio_spawn_in_current_tracing_span(
        async move {
            handshake_handler
                .run_handshake(&peer_event_sender, &mut socket1_reader, &mut socket1_writer)
                .await
        },
        "",
    );

    // Advance both peer clocks and tokio time by given delay in 200ms increments to simulate
    // the flow of time. Doing this in one step makes the test result sensitive to the runtime
    // scheduler behavior.
    let increment = 200;
    for _ in 0..(response_delay.as_millis() as u64 / increment) {
        local_time.fetch_add(increment);
        peer_time.fetch_add(increment);
        tokio::time::advance(Duration::from_millis(increment)).await;
    }

    let (mut socket2_reader, mut socket2_writer) =
        new_message_stream(socket2, Some(*p2p_config.protocol_config.max_message_size));
    socket2_reader.recv().await.unwrap();
    let _ = socket2_writer
        .send(Message::Handshake(HandshakeMessage::HelloAck {
            protocol_version: TEST_PROTOCOL_VERSION.into(),
            software_version: *chain_config.software_version(),
            network: *chain_config.magic_bytes(),
            user_agent: p2p_config.user_agent.clone(),
            services: [Service::Blocks, Service::Transactions].as_slice().into(),
            receiver_address: None,
            current_time: P2pTimestamp::from_time(local_time_getter.get_time()),
        }))
        .await;

    let result = handle.await.unwrap().map(|_| ());
    result_check(result);
}

#[tracing::instrument]
#[tokio::test]
async fn inbound_handshake_timeout_reports_misbehavior() {
    tokio::time::pause();
    let time_getter = BasicTestTimeGetter::new();
    let (socket1, _socket2) =
        get_two_connected_sockets::<TestTransportChannel, MpscChannelTransport>().await;
    let chain_config = Arc::new(common::chain::config::create_unit_test_config());
    let p2p_config = Arc::new(test_p2p_config());
    let (peer_event_sender, mut peer_event_receiver) = mpsc::channel(TEST_CHAN_BUF_SIZE);

    let (mut socket1_reader, mut socket1_writer) =
        new_message_stream(socket1, Some(*p2p_config.protocol_config.max_message_size));
    let handshake_handler = HandshakeHandler::new(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).into(),
        ConnectionInfo::Inbound,
        Arc::clone(&chain_config),
        Arc::clone(&p2p_config),
        TEST_PROTOCOL_VERSION.into(),
        time_getter.get_time_getter(),
    );

    let handle = tokio_spawn_in_current_tracing_span(
        async move {
            handshake_handler
                .run_handshake(&peer_event_sender, &mut socket1_reader, &mut socket1_writer)
                .await
        },
        "",
    );

    tokio::time::advance(
        *p2p_config.backend_config.peer_handshake_timeout + Duration::from_secs(1),
    )
    .await;

    let handshake_res = handle.await.unwrap();
    assert!(matches!(
        handshake_res,
        Err(P2pError::ProtocolError(ProtocolError::Unresponsive))
    ));
    match peer_event_receiver.recv().await {
        Some(PeerEvent::MisbehavedOnHandshake {
            error: P2pError::ProtocolError(ProtocolError::Unresponsive),
        }) => {}
        other => panic!("Expected MisbehavedOnHandshake(Unresponsive), got {other:?}"),
    }
}

#[tokio::test]
async fn aborting_peer_task_aborts_writer_and_closes_socket_immediately() {
    use std::{
        io,
        pin::Pin,
        sync::atomic::{AtomicBool, Ordering},
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

    use networking::transport::{
        ConnectedSocketInfo, PeerStream, TransportListener, TransportSocket,
    };

    use crate::{
        config::SoketWriteTimeout, message::WillDisconnectMessage,
        net::default_backend::egress_byte_budget::EgressByteBudget,
    };

    struct DropTrackedStream {
        duplex: DuplexStream,
        dropped: Arc<AtomicBool>,
    }

    impl Drop for DropTrackedStream {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    impl AsyncRead for DropTrackedStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.duplex).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for DropTrackedStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.duplex).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.duplex).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.duplex).poll_shutdown(cx)
        }
    }

    #[async_trait::async_trait]
    impl PeerStream for DropTrackedStream {}

    impl ConnectedSocketInfo for DropTrackedStream {
        fn local_address(&self) -> networking::Result<SocketAddr> {
            Ok("127.0.0.1:3031".parse().unwrap())
        }

        fn remote_address(&self) -> networking::Result<SocketAddr> {
            Ok("198.51.100.55:40000".parse().unwrap())
        }
    }

    struct DummyListener;

    #[async_trait::async_trait]
    impl TransportListener for DummyListener {
        type Stream = DropTrackedStream;
        async fn accept(&mut self) -> networking::Result<(Self::Stream, SocketAddr)> {
            futures::future::pending().await
        }
        fn local_addresses(&self) -> networking::Result<Vec<SocketAddr>> {
            Ok(Vec::new())
        }
    }

    #[derive(Clone)]
    struct DummyTransport;

    #[async_trait::async_trait]
    impl TransportSocket for DummyTransport {
        type Listener = DummyListener;
        type Stream = DropTrackedStream;
        async fn bind(&self, _addr: Vec<SocketAddr>) -> networking::Result<Self::Listener> {
            Ok(DummyListener)
        }
        fn connect(
            &self,
            _addr: SocketAddr,
        ) -> futures::future::BoxFuture<'static, networking::Result<Self::Stream>> {
            futures::future::pending().boxed()
        }
    }

    let chain_config = Arc::new(common::chain::config::create_unit_test_config());
    let mut p2p_config = test_p2p_config();
    p2p_config.backend_config.socket_write_timeout =
        SoketWriteTimeout::new(Duration::from_secs(60));
    let p2p_config = Arc::new(p2p_config);
    let cur_time = Arc::new(SeqCstAtomicU64::new(123456));
    let time_getter = mocked_time_getter_seconds(cur_time);

    // Tiny duplex capacity (16 bytes) forces a normal message write to block in `writer_loop`.
    let (local_duplex, remote_duplex) = tokio::io::duplex(16);
    let dropped = Arc::new(AtomicBool::new(false));
    let local_stream = DropTrackedStream {
        duplex: local_duplex,
        dropped: Arc::clone(&dropped),
    };

    let (peer_event_sender, mut peer_event_receiver) = mpsc::channel(TEST_CHAN_BUF_SIZE);
    let (backend_event_sender, backend_event_receiver) = mpsc::channel(TEST_CHAN_BUF_SIZE);
    let peer = Peer::<DummyTransport>::new(
        PeerId::new(),
        local_stream.remote_address().unwrap().into(),
        ConnectionInfo::Inbound,
        Arc::new(EgressByteBudget::new(1024 * 1024)),
        Arc::clone(&chain_config),
        Arc::clone(&p2p_config),
        local_stream,
        peer_event_sender,
        backend_event_receiver,
        TEST_PROTOCOL_VERSION.into(),
        time_getter.clone(),
        None,
    );

    let peer_handle = tokio_spawn_in_current_tracing_span(async move { peer.run().await }, "");

    let (mut remote_reader, mut remote_writer) = new_message_stream::<_, Message>(
        remote_duplex,
        Some(*p2p_config.protocol_config.max_message_size),
    );
    remote_writer
        .send(Message::Handshake(HandshakeMessage::Hello {
            protocol_version: TEST_PROTOCOL_VERSION.into(),
            software_version: *chain_config.software_version(),
            network: *chain_config.magic_bytes(),
            user_agent: p2p_config.user_agent.clone(),
            services: [Service::Blocks, Service::Transactions].as_slice().into(),
            receiver_address: None,
            current_time: P2pTimestamp::from_time(time_getter.get_time()),
            handshake_nonce: 99,
        }))
        .await
        .unwrap();

    assert_matches!(
        peer_event_receiver.recv().await.unwrap(),
        PeerEvent::PeerInfoReceived(_)
    );
    match peer_event_receiver.recv().await.unwrap() {
        PeerEvent::Sync {
            event_received_confirmation_sender,
        } => {
            let _ = event_received_confirmation_sender.send(());
        }
        other => panic!("Unexpected peer event: {other:?}"),
    }

    // Drain handshake HelloAck, then stop reading from `remote_reader`.
    assert_matches!(
        remote_reader.recv().await.unwrap(),
        Message::Handshake(HandshakeMessage::HelloAck { .. })
    );

    // Trigger spawn_writer and enqueue a message larger than the 16-byte duplex buffer so
    // `writer_loop` blocks inside `socket_writer.send`.
    let (block_tx, _block_rx) = mpsc::channel(4);
    let (tx_tx, _tx_rx) = mpsc::channel(4);
    backend_event_sender
        .send(BackendEvent::Accepted {
            block_sync_msg_sender: block_tx,
            transaction_sync_msg_sender: tx_tx,
        })
        .await
        .unwrap();

    backend_event_sender
        .send(BackendEvent::SendMessage(Box::new(
            Message::WillDisconnect(WillDisconnectMessage {
                reason: "x".repeat(128),
            }),
        )))
        .await
        .unwrap();

    // Give `Peer` and `PeerSocketWriter` a moment to start the blocked write.
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!dropped.load(Ordering::SeqCst));

    // Aborting the peer handle (as `Backend::destroy_peer` does) must immediately abort
    // `PeerSocketWriter` and drop the underlying socket stream, instead of leaking it for
    // `socket_write_timeout` (60s).
    peer_handle.abort();
    let _ = peer_handle.await;

    tokio::time::timeout(Duration::from_secs(2), async {
        while !dropped.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("writer task and socket must drop immediately when peer task is aborted");
}
