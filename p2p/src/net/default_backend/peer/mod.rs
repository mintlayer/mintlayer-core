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

mod handshake_handler;
#[cfg(test)]
mod tests;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::{
    sync::mpsc::{self, unbounded_channel},
    task::JoinHandle,
};

use chainstate::ban_score::BanScore as _;
use common::{chain::ChainConfig, time_getter::TimeGetter};
use logging::log;
use networking::{
    error::NetworkingError,
    transport::{MessageReader, MessageWriter, PeerStream, TransportSocket, new_message_stream},
    types::ConnectionDirection,
};
use p2p_types::{peer_address::PeerAddress, services::Services, socket_address::SocketAddress};
use serialization::Encode as _;
use utils::tokio_spawn_in_current_tracing_span;

use crate::{
    config::P2pConfig,
    disconnection_reason::DisconnectionReason,
    error::{P2pError, PeerError, ProtocolError},
    message::{BlockSyncMessage, TransactionSyncMessage, WillDisconnectMessage},
    net::{
        default_backend::{
            egress_byte_budget::EgressByteBudget,
            peer::handshake_handler::HandshakeHandler,
            types::{BackendEvent, BackendObserver, MessageDebugLogSummary, MessageTag, PeerEvent},
        },
        types::PeerManagerMessageExt,
    },
    protocol::{ProtocolVersion, SupportedProtocolVersion},
    types::peer_id::PeerId,
};

use super::types::{CategorizedMessage, HandshakeNonce, Message, can_send_will_disconnect};

/// The capacity of the queue of messages waiting to be written to the peer's socket.
///
/// This bounds the amount of data the node buffers for a peer (every queued message can
/// be as large as the maximum message size; in practice such messages are mostly block
/// responses). When the queue is full, the peer task awaits its capacity, so the
/// resulting backpressure throttles the message producers (e.g. block serving) to the
/// rate at which the peer reads from its socket, instead of buffering messages
/// indefinitely or punishing a peer that is merely slow. A peer that stops reading from
/// its socket altogether is punished by the socket write timeout instead (see
/// `writer_loop`).
pub(crate) const WRITER_MSG_QUEUE_CAPACITY: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionInfo {
    Inbound,
    Outbound {
        handshake_nonce: HandshakeNonce,
        local_services_override: Option<Services>,
    },
}

impl ConnectionInfo {
    pub fn as_direction(&self) -> ConnectionDirection {
        match self {
            ConnectionInfo::Inbound => ConnectionDirection::Inbound,
            ConnectionInfo::Outbound { .. } => ConnectionDirection::Outbound,
        }
    }

    pub fn is_inbound(&self) -> bool {
        match self {
            ConnectionInfo::Inbound => true,
            ConnectionInfo::Outbound { .. } => false,
        }
    }
}

pub struct Peer<T: TransportSocket> {
    /// Peer ID of the remote node
    peer_id: PeerId,

    /// Peer's remote address
    peer_address: PeerAddress,

    /// The node-wide budget of the egress bytes queued for the peers, shared with the
    /// backend that accounts the bytes when enqueuing a message; the socket writer task
    /// releases the bytes once the message is written out.
    egress_byte_budget: Arc<EgressByteBudget>,

    /// Chain config
    chain_config: Arc<ChainConfig>,

    p2p_config: Arc<P2pConfig>,

    connection_info: ConnectionInfo,

    /// Peer socket, split into reader and writer parts.
    socket_reader: MessageReader<T::Stream, Message>,
    socket_writer: MessageWriter<T::Stream, Message>,

    /// Channel sender for sending events to Backend
    peer_event_sender: mpsc::Sender<PeerEvent>,

    /// Channel receiver for receiving events from Backend.
    backend_event_receiver: mpsc::Receiver<BackendEvent>,

    /// The protocol version that this node is running. Normally this will be
    /// equal to default_networking_service::PREFERRED_PROTOCOL_VERSION, but it can be
    /// overridden for testing purposes.
    node_protocol_version: ProtocolVersion,

    /// Time getter
    time_getter: TimeGetter,

    /// Observer object, used by tests.
    observer: Option<Arc<dyn BackendObserver + Send + Sync>>,
}

impl<T> Peer<T>
where
    T: TransportSocket,
{
    #![allow(clippy::too_many_arguments)]
    pub fn new(
        peer_id: PeerId,
        peer_address: SocketAddress,
        connection_info: ConnectionInfo,
        egress_byte_budget: Arc<EgressByteBudget>,
        chain_config: Arc<ChainConfig>,
        p2p_config: Arc<P2pConfig>,
        socket: T::Stream,
        peer_event_sender: mpsc::Sender<PeerEvent>,
        backend_event_receiver: mpsc::Receiver<BackendEvent>,
        node_protocol_version: ProtocolVersion,
        time_getter: TimeGetter,
        observer: Option<Arc<dyn BackendObserver + Send + Sync>>,
    ) -> Self {
        // The peer address is the one captured when the connection was established;
        // the socket is not queried here, as a peer-triggerable failure (e.g. a
        // connection reset right after the handshake) must not fail the peer's
        // creation.
        let peer_address = peer_address.as_peer_address();

        let (socket_reader, socket_writer) =
            new_message_stream(socket, Some(*p2p_config.protocol_config.max_message_size));

        Self {
            peer_id,
            peer_address,
            egress_byte_budget,
            connection_info,
            chain_config,
            p2p_config,
            socket_reader,
            socket_writer,
            peer_event_sender,
            backend_event_receiver,
            node_protocol_version,
            time_getter,
            observer,
        }
    }

    // Note: the channels used by this function to propagate messages to other parts of p2p
    // must be bounded; this is important to prevent DoS attacks.
    async fn handle_socket_msg(
        msg: Message,
        peer_event_sender: &mpsc::Sender<PeerEvent>,
        block_sync_msg_sender: &mpsc::Sender<BlockSyncMessage>,
        transaction_sync_msg_sender: &mpsc::Sender<TransactionSyncMessage>,
        sync_message_received: &mut bool,
    ) -> crate::Result<()> {
        log::debug!("Message received: {}", MessageDebugLogSummary(&msg));

        match msg.categorize() {
            CategorizedMessage::Handshake(_) => {
                // Note: this log is at debug level, because a peer can trigger it at
                // message rate; the per-message ban score sent below (leading to the
                // peer's discouragement and disconnection) is the actual response.
                log::debug!("Peer sent unexpected handshake message");

                peer_event_sender
                    .send(PeerEvent::Misbehaved {
                        error: P2pError::ProtocolError(ProtocolError::UnexpectedMessage(
                            "Unexpected handshake message".to_owned(),
                        )),
                    })
                    .await?;
            }
            CategorizedMessage::PeerManagerMessage(msg) => {
                peer_event_sender
                    .send(PeerEvent::MessageReceived(
                        PeerManagerMessageExt::PeerManagerMessage(msg),
                    ))
                    .await?
            }
            CategorizedMessage::BlockSyncMessage(msg) => {
                if !*sync_message_received {
                    peer_event_sender
                        .send(PeerEvent::MessageReceived(
                            PeerManagerMessageExt::FirstSyncMessageReceived,
                        ))
                        .await?;
                    *sync_message_received = true;
                }

                block_sync_msg_sender.send(msg).await?;
            }
            CategorizedMessage::TransactionSyncMessage(msg) => {
                if !*sync_message_received {
                    peer_event_sender
                        .send(PeerEvent::MessageReceived(
                            PeerManagerMessageExt::FirstSyncMessageReceived,
                        ))
                        .await?;
                    *sync_message_received = true;
                }

                transaction_sync_msg_sender.send(msg).await?;
            }
        }

        Ok(())
    }

    async fn run_impl(self) -> crate::Result<()> {
        let Self {
            peer_id,
            peer_address,
            egress_byte_budget,
            chain_config,
            p2p_config,
            connection_info,
            mut socket_reader,
            mut socket_writer,
            peer_event_sender,
            mut backend_event_receiver,
            node_protocol_version,
            time_getter,
            observer,
        } = self;

        let handshake_handler = HandshakeHandler::new(
            peer_address.clone(),
            connection_info,
            chain_config,
            Arc::clone(&p2p_config),
            node_protocol_version,
            time_getter,
        );

        // Run the handshake sequence first
        let common_protocol_version = handshake_handler
            .run_handshake(&peer_event_sender, &mut socket_reader, &mut socket_writer)
            .await?;

        let connected_at = Instant::now();
        let acceptance_timeout =
            tokio::time::sleep(*p2p_config.backend_config.peer_handshake_timeout);
        tokio::pin!(acceptance_timeout);

        // The channel to the sync manager peer task (set when the peer is accepted)
        let mut sync_msg_senders_opt = None;

        // Will be set to true once at least one BlockSyncMessage or TransactionSyncMessage has been
        // received from the peer.
        let mut sync_message_received = false;

        let (writer_cmd_sender, mut writer_event_receiver, writer_join_handle) = spawn_writer(
            Arc::clone(&p2p_config),
            peer_id,
            common_protocol_version.0,
            egress_byte_budget,
            socket_writer,
            observer.clone(),
        );

        // Note: if the outer Option is set, an explicit disconnection should be initiated via
        // the writer task. Otherwise the writer task is supposed to be already closed.
        //
        // How the connection ended is recorded alongside, to report it once the writer task
        // has confirmed the closure; it is set right before every exit of the loop.
        let connection_end: Option<ConnectionEnd>;
        let reason_for_explicit_disconnect: Option<Option<DisconnectionReason>> = loop {
            tokio::select! {
                // Sending messages should have higher priority
                biased;

                event = backend_event_receiver.recv() => match event.ok_or(P2pError::ChannelClosed)? {
                    BackendEvent::Accepted { block_sync_msg_sender, transaction_sync_msg_sender } => {
                        sync_msg_senders_opt = Some((block_sync_msg_sender, transaction_sync_msg_sender));
                    },
                    BackendEvent::SendMessage(message) => {
                        let message_tag: MessageTag = (&*message).into();
                        // Note: await the queue capacity instead of failing on a full queue,
                        // so that the backpressure throttles the message producers (e.g.
                        // block serving) to the rate at which the peer reads from its socket.
                        // Punishing the peer here would penalize honest peers with slow
                        // links, because the queue bounds the number of buffered messages,
                        // not the time it takes to drain it. A peer that doesn't read from
                        // its socket at all is punished by the socket write timeout instead
                        // (see `writer_loop`).
                        if writer_cmd_sender
                            .send(WriterCommand::SendMessage(message))
                            .await
                            .is_err()
                        {
                            // The writer task drops its command receiver before sending
                            // its final event, so the event is not buffered yet; awaiting
                            // it below blocks until it arrives (or yields `None` if the
                            // writer panicked), just like the `writer_event_receiver`
                            // branch below does.
                            log::debug!(
                                "Socket writer task already closed when trying to send a message with tag {message_tag:?}"
                            );
                            let event = writer_event_receiver.recv().await;
                            connection_end =
                                Some(handle_writer_event(event, &peer_event_sender).await);
                            break None;
                        }
                    },
                    BackendEvent::Disconnect { reason } => {
                        connection_end = Some(ConnectionEnd::disconnected_by_peer_manager(
                            reason.as_ref(),
                        ));
                        break Some(reason);
                    },
                },
                event = writer_event_receiver.recv() => {
                    connection_end = Some(handle_writer_event(event, &peer_event_sender).await);
                    break None;
                }
                () = &mut acceptance_timeout, if sync_msg_senders_opt.is_none() => {
                    connection_end = Some(ConnectionEnd::local("timed out waiting for peer admission"));
                    break Some(None);
                }
                event = socket_reader.recv(), if sync_msg_senders_opt.is_some() => match event {
                    Ok(message) => {
                        if let Some(observer) = &observer {
                            observer.on_message_read(peer_id, &message);
                        }

                        let sync_msg_senders = sync_msg_senders_opt.as_mut().expect("sync_msg_senders_opt is some");
                        Self::handle_socket_msg(
                            message,
                            &peer_event_sender,
                            &sync_msg_senders.0,
                            &sync_msg_senders.1,
                            &mut sync_message_received,
                        ).await?;
                    }
                    Err(err) => {
                        let err = P2pError::NetworkingError(err);

                        let ban_score = err.ban_score();
                        if ban_score > 0 {
                            let send_result = peer_event_sender
                                .send(PeerEvent::Misbehaved { error: err.clone() })
                                .await;
                            if send_result.is_err() {
                                log::warn!("Cannot send PeerEvent::Misbehaved");
                            }
                        }

                        // Either return Some(Some(reason)) or None. I.e. if there is a disconnection reason associated
                        // with the obtained error, it's probably not just a connection issue, so it's better to
                        // do a proper disconnect, attempting to send the reason to the peer. Otherwise we're done.
                        let disconnection_reason = DisconnectionReason::from_error(&err, &p2p_config);
                        if let Some(disconnection_reason) =  disconnection_reason {
                            // The error is ours to act on: close the connection and tell the
                            // peer why.
                            connection_end = Some(ConnectionEnd::local(format!(
                                "{err}; disconnecting the peer with the reason: {disconnection_reason}"
                            )));
                             break Some(Some(disconnection_reason));
                        }
                        else {
                            connection_end = Some(ConnectionEnd::from_p2p_error(&err));
                            break None;
                        }
                    }
                }
            }
        };

        if let Some(disconnection_reason) = reason_for_explicit_disconnect {
            let send_result = writer_cmd_sender.try_send(WriterCommand::Disconnect {
                reason: disconnection_reason,
            });
            match send_result {
                Ok(()) => {
                    let disconnect_result = tokio::time::timeout(
                        *p2p_config.backend_config.disconnection_timeout,
                        async {
                            match writer_event_receiver.recv().await {
                                Some(WriterEvent::WriterClosed(result)) => {
                                    log::debug!("Socket writer closing confirmed with result: {result:?}");
                                },
                                None => {
                                    log::debug!("Socket writer task already closed when waiting for disconnection");
                                },
                            }
                        }
                    ).await;

                    match disconnect_result {
                        Ok(()) => {}
                        Err(_) => {
                            log::warn!("Disconnection request timed out");
                        }
                    }
                }
                Err(_) => {
                    // Note: this can happen both because the writer task has already closed and
                    // because its queue is full (in which case sending the disconnection request
                    // would only add to the backlog of unread messages), so just skip the polite
                    // disconnection; the writer task is aborted below either way.
                    log::debug!("Cannot send the disconnection request to the socket writer task");
                }
            }
        }

        drop(writer_join_handle);

        if let Some(connection_end) = connection_end {
            // The peer has completed the handshake, so its closing the connection is an
            // operator-worthy event; but an inbound connection end is adversary-triggerable
            // at connection rate, so it is reported at debug (see the logging TODO comment
            // in the backend's connection accept loop), while the outbound one stays at
            // info.
            let level = match connection_info.as_direction() {
                ConnectionDirection::Inbound => log::Level::Debug,
                ConnectionDirection::Outbound => log::Level::Info,
            };
            log_connection_closed(
                peer_id,
                &peer_address,
                connection_info.as_direction(),
                &connection_end,
                level,
                Some(connected_at.elapsed()),
            );
        }

        Ok(())
    }

    #[tracing::instrument(skip_all, name = "", fields(peer_id = %self.peer_id, peer_address = %self.peer_address), level = tracing::Level::ERROR)]
    pub async fn run(self) -> crate::Result<()> {
        let peer_event_sender = self.peer_event_sender.clone();
        let (peer_id, peer_address, direction) = (
            self.peer_id,
            self.peer_address.clone(),
            self.connection_info.as_direction(),
        );
        let run_result = self.run_impl().await;

        if let Err(err) = &run_result {
            // The connection ended before or outside of the message loop, e.g. because the
            // handshake failed; `run_impl` reports the endings that go through the loop.
            // An inbound peer that never completed its handshake is unauthenticated, so
            // anyone can make the node produce this line; it stays at debug for them.
            let level = match direction {
                ConnectionDirection::Inbound => log::Level::Debug,
                ConnectionDirection::Outbound => log::Level::Info,
            };
            log_connection_closed(
                peer_id,
                &peer_address,
                direction,
                &ConnectionEnd::from_p2p_error(err),
                level,
                None,
            );
        }

        let send_result = peer_event_sender.send(PeerEvent::ConnectionClosed).await;

        if send_result.is_err() {
            // Note: this situation is likely to happen if the connection is already closed,
            // so it's not really an error.
            log::debug!("Unable to send PeerEvent::ConnectionClosed to Backend");
        }

        run_result
    }
}

/// How and why a peer connection ended, reported once when the peer task ends.
struct ConnectionEnd {
    /// Whether this node (`local`) or the remote node (`remote`) ended the connection.
    initiated_by: &'static str,
    reason: String,
}

impl ConnectionEnd {
    fn local(reason: impl Into<String>) -> Self {
        Self {
            initiated_by: "local",
            reason: reason.into(),
        }
    }

    fn disconnected_by_peer_manager(reason: Option<&DisconnectionReason>) -> Self {
        let reason = reason.map_or_else(|| "no reason given".to_owned(), ToString::to_string);
        Self::local(format!(
            "disconnection requested by the peer manager: {reason}"
        ))
    }

    /// Judge by a socket error which side ended the connection: the io error kinds below are
    /// what a socket reports when the peer has closed or reset it; anything else, including
    /// our own write timeout and a malformed message, ends with this node closing it.
    fn from_networking_error(err: &NetworkingError) -> Self {
        let closed_by_remote = matches!(
            err,
            NetworkingError::IoError(
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::NotConnected
            )
        );

        let mut res = Self::local(err.to_string());
        if closed_by_remote {
            res.initiated_by = "remote";
        }
        res
    }

    /// The connection ended with the given error before the message loop could report it.
    fn from_p2p_error(err: &P2pError) -> Self {
        match err {
            P2pError::PeerError(PeerError::PeerWillDisconnect) => Self {
                initiated_by: "remote",
                reason: "the peer announced that it is going to disconnect us".to_owned(),
            },
            P2pError::NetworkingError(err) => Self::from_networking_error(err),
            _ => Self::local(err.to_string()),
        }
    }
}

/// Report the end of a peer connection with everything needed to tell who dropped whom.
///
/// The peer manager only learns the peer id of a closed connection from the
/// `ConnectionClosed` event, and the lines inside the message loop are at debug, so this is
/// the line that carries the reason at the default verbosity (for outbound connections; the
/// inbound ones are reported at debug to keep the adversary-triggerable volume out of the
/// default logs).
fn log_connection_closed(
    peer_id: PeerId,
    peer_address: &PeerAddress,
    direction: ConnectionDirection,
    connection_end: &ConnectionEnd,
    level: log::Level,
    uptime: Option<Duration>,
) {
    // The uptime is unknown if the connection ended before the handshake completed.
    let uptime = uptime.map_or_else(|| "unknown".to_owned(), |uptime| format!("{uptime:?}"));

    log::log!(
        level,
        "Connection closed, peer_id: {}, address: {}, direction: {:?}, initiated_by: {}, uptime: {}, reason: {}",
        peer_id,
        peer_address,
        direction,
        connection_end.initiated_by,
        uptime,
        connection_end.reason,
    );
}

/// Handle the final (and only) event of the socket writer task.
///
/// A writer failure can be the peer's fault (e.g. it may have stopped reading from its
/// socket, making the write time out), so the peer's misbehavior is reported if the
/// error carries a ban score. The returned value describes how the connection ended.
async fn handle_writer_event(
    event: Option<WriterEvent>,
    peer_event_sender: &mpsc::Sender<PeerEvent>,
) -> ConnectionEnd {
    match event {
        Some(WriterEvent::WriterClosed(Err(err))) => {
            let ban_score = err.ban_score();
            if ban_score > 0 {
                log::debug!("Socket writer task failed: {err} (ban score: {ban_score})");
                if peer_event_sender
                    .send(PeerEvent::Misbehaved { error: err.clone() })
                    .await
                    .is_err()
                {
                    log::warn!("Cannot send PeerEvent::Misbehaved");
                }
            }
            ConnectionEnd::from_p2p_error(&err)
        }
        Some(WriterEvent::WriterClosed(Ok(()))) => {
            // Note: this shouldn't really happen.
            log::warn!("Socket writer task closed without disconnection request");
            ConnectionEnd::local("socket writer task closed without disconnection request")
        }
        None => {
            // Note: this can happen if the writer task has panicked.
            log::warn!("Socket writer task closed unexpectedly");
            ConnectionEnd::local("socket writer task closed unexpectedly")
        }
    }
}

async fn maybe_send_will_disconnect<S: PeerStream>(
    reason: Option<DisconnectionReason>,
    peer_protocol_version: ProtocolVersion,
    socket_writer: &mut MessageWriter<S, Message>,
) -> crate::Result<()> {
    if can_send_will_disconnect(peer_protocol_version)
        && let Some(reason) = reason
    {
        log::debug!("Sending WillDisconnect, reason: {:?}", reason);
        socket_writer
            .send(Message::WillDisconnect(WillDisconnectMessage {
                reason: reason.to_string(),
            }))
            .await?;
    }

    Ok(())
}

enum WriterCommand {
    SendMessage(Box<Message>),
    Disconnect { reason: Option<DisconnectionReason> },
}

enum WriterEvent {
    WriterClosed(crate::Result<()>),
}

/// Aborts the spawned writer task when `Peer::run_impl` is dropped or aborted.
struct AbortWriterOnDrop(JoinHandle<()>);

impl Drop for AbortWriterOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn spawn_writer<S: PeerStream + 'static>(
    p2p_config: Arc<P2pConfig>,
    peer_id: PeerId,
    common_protocol_version: SupportedProtocolVersion,
    egress_byte_budget: Arc<EgressByteBudget>,
    socket_writer: MessageWriter<S, Message>,
    observer: Option<Arc<dyn BackendObserver + Send + Sync>>,
) -> (
    mpsc::Sender<WriterCommand>,
    mpsc::UnboundedReceiver<WriterEvent>,
    AbortWriterOnDrop,
) {
    let (cmd_sender, cmd_receiver) = mpsc::channel(WRITER_MSG_QUEUE_CAPACITY);
    let (event_sender, event_receiver) = unbounded_channel();
    let handle = tokio_spawn_in_current_tracing_span(
        async move {
            let writer_result = writer_loop(
                &p2p_config,
                peer_id,
                common_protocol_version,
                &egress_byte_budget,
                socket_writer,
                cmd_receiver,
                observer,
            )
            .await;

            let send_result = event_sender.send(WriterEvent::WriterClosed(writer_result));
            if send_result.is_err() {
                log::debug!("Peer task already closed");
            }
        },
        &format!("PeerSocketWriter[id={peer_id}]"),
    );

    (cmd_sender, event_receiver, AbortWriterOnDrop(handle))
}

async fn writer_loop<S: PeerStream>(
    p2p_config: &P2pConfig,
    peer_id: PeerId,
    common_protocol_version: SupportedProtocolVersion,
    egress_byte_budget: &EgressByteBudget,
    mut socket_writer: MessageWriter<S, Message>,
    mut cmd_receiver: mpsc::Receiver<WriterCommand>,
    observer: Option<Arc<dyn BackendObserver + Send + Sync>>,
) -> crate::Result<()> {
    while let Some(cmd) = cmd_receiver.recv().await {
        match cmd {
            WriterCommand::SendMessage(message) => {
                log::debug!(
                    "Sending message {} with encoded size {}",
                    MessageDebugLogSummary(&message),
                    message.encoded_size()
                );

                if let Some(observer) = &observer {
                    observer.on_message_write(peer_id, &message);
                }

                let message_bytes = u64::try_from(message.encoded_size()).unwrap_or(u64::MAX);
                let write_result = tokio::time::timeout(
                    *p2p_config.backend_config.socket_write_timeout,
                    socket_writer.send(*message),
                )
                .await;

                // The message has left the node's egress queues, so its bytes are released
                // from the node-wide egress budget (the backend accounted them when
                // enqueuing the message; see `egress_byte_budget`). The bytes of a message
                // that could not be written out are dropped along with the connection and
                // released by the teardown accounting in `Backend::destroy_peer`.
                if matches!(&write_result, Ok(Ok(()))) {
                    egress_byte_budget.release(peer_id, message_bytes);
                }

                write_result.map_err(|_| {
                    P2pError::NetworkingError(NetworkingError::SocketWriteTimedOut)
                })??;
            }
            WriterCommand::Disconnect { reason } => {
                log::debug!("Disconnection requested, the reason is {:?}", reason);
                maybe_send_will_disconnect(
                    reason,
                    common_protocol_version.into(),
                    &mut socket_writer,
                )
                .await?;
                break;
            }
        }
    }

    Ok(())
}
