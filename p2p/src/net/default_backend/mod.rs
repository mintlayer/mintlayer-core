// Copyright (c) 2021-2022 RBB S.r.l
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

pub mod backend;
mod default_networking_service;
mod egress_byte_budget;
mod peer;
pub mod types;

use std::{marker::PhantomData, sync::Arc};

use async_trait::async_trait;
use serialization::Encode;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use logging::log;
use p2p_types::{services::Services, socket_address::SocketAddress};

use crate::{
    disconnection_reason::DisconnectionReason,
    error::{P2pError, PeerError},
    message::{BlockSyncMessage, PeerManagerMessage, TransactionSyncMessage},
    net::{
        self, ConnectivityService, MessagingService, NetworkingService,
        types::{ConnectivityEvent, SyncingEvent},
    },
    types::peer_id::PeerId,
};

pub use default_networking_service::DefaultNetworkingService;

#[derive(Debug)]
struct QueuedCommand {
    command: types::Command,
    _bytes: Option<OwnedSemaphorePermit>,
}

fn queue_command(
    sender: &mpsc::Sender<QueuedCommand>,
    byte_slots: &Arc<Semaphore>,
    command: types::Command,
) -> crate::Result<()> {
    let bytes = match &command {
        types::Command::SendMessage { message, .. } => {
            let size = u32::try_from(message.encoded_size())
                .map_err(|_| P2pError::PeerError(PeerError::LocalEgressQueueFull))?;
            Some(
                Arc::clone(byte_slots)
                    .try_acquire_many_owned(size)
                    .map_err(|_| P2pError::PeerError(PeerError::LocalEgressQueueFull))?,
            )
        }
        _ => None,
    };
    let is_message = bytes.is_some();
    sender
        .try_send(QueuedCommand {
            command,
            _bytes: bytes,
        })
        .map_err(|err| {
            if is_message && matches!(err, mpsc::error::TrySendError::Full(_)) {
                P2pError::PeerError(PeerError::LocalEgressQueueFull)
            } else {
                log::error!("Failed to send a command to the backend: {err}");
                P2pError::ChannelClosed
            }
        })
}

#[derive(Debug)]
enum ConnectivityCommandSender {
    Budgeted {
        sender: mpsc::Sender<QueuedCommand>,
        byte_slots: Arc<Semaphore>,
    },
    #[cfg(test)]
    Test(mpsc::Sender<types::Command>),
}

#[derive(Debug)]
pub struct ConnectivityHandle<S: NetworkingService> {
    /// The local addresses of a network service provider.
    local_addresses: Vec<SocketAddress>,

    /// Channel sender for sending commands to Backend.
    ///
    /// The channel is bounded (see `BACKEND_CMD_CHAN_BUF_SIZE`) as part of bounding the
    /// whole egress path; see `send_command` for the error handling.
    cmd_sender: ConnectivityCommandSender,

    /// Channel receiver for receiving connectivity events from Backend
    conn_event_receiver: mpsc::UnboundedReceiver<ConnectivityEvent>,
    peer_message_slots: Option<Arc<Semaphore>>,

    _marker: PhantomData<fn() -> S>,
}

impl<S: NetworkingService> ConnectivityHandle<S> {
    fn new_with_limits(
        local_addresses: Vec<SocketAddress>,
        cmd_sender: mpsc::Sender<QueuedCommand>,
        conn_event_receiver: mpsc::UnboundedReceiver<ConnectivityEvent>,
        peer_message_slots: Arc<Semaphore>,
        byte_slots: Arc<Semaphore>,
    ) -> Self {
        Self {
            local_addresses,
            cmd_sender: ConnectivityCommandSender::Budgeted {
                sender: cmd_sender,
                byte_slots,
            },
            conn_event_receiver,
            peer_message_slots: Some(peer_message_slots),
            _marker: PhantomData,
        }
    }

    #[cfg(test)]
    pub(crate) fn new(
        local_addresses: Vec<SocketAddress>,
        cmd_sender: mpsc::Sender<types::Command>,
        conn_event_receiver: mpsc::UnboundedReceiver<ConnectivityEvent>,
    ) -> Self {
        Self {
            local_addresses,
            cmd_sender: ConnectivityCommandSender::Test(cmd_sender),
            conn_event_receiver,
            peer_message_slots: None,
            _marker: PhantomData,
        }
    }

    /// Send a command to the backend.
    ///
    /// The backend consumes commands continuously, so the bounded command channel should
    /// never fill up in practice; if it does (or if the backend is gone), an error is
    /// reported rather than the command being silently buffered or dropped.
    fn send_command(&mut self, command: types::Command) -> crate::Result<()> {
        match &self.cmd_sender {
            ConnectivityCommandSender::Budgeted { sender, byte_slots } => {
                queue_command(sender, byte_slots, command)
            }
            #[cfg(test)]
            ConnectivityCommandSender::Test(sender) => {
                sender.try_send(command).map_err(|_| P2pError::ChannelClosed)
            }
        }
    }
}

#[derive(Debug)]
pub struct MessagingHandle {
    command_sender: mpsc::Sender<QueuedCommand>,
    byte_slots: Arc<Semaphore>,
}

impl MessagingHandle {
    fn new(command_sender: mpsc::Sender<QueuedCommand>, byte_slots: Arc<Semaphore>) -> Self {
        Self {
            command_sender,
            byte_slots,
        }
    }

    /// Send a command to the backend; see `ConnectivityHandle::send_command` for details.
    fn send_command(&mut self, command: types::Command) -> crate::Result<()> {
        queue_command(&self.command_sender, &self.byte_slots, command)
    }
}

impl Clone for MessagingHandle {
    fn clone(&self) -> Self {
        Self {
            command_sender: self.command_sender.clone(),
            byte_slots: Arc::clone(&self.byte_slots),
        }
    }
}

#[derive(Debug)]
pub struct SyncingEventReceiver {
    syncing_event_receiver: mpsc::UnboundedReceiver<SyncingEvent>,
}

#[async_trait]
impl<S> ConnectivityService<S> for ConnectivityHandle<S>
where
    S: NetworkingService + Send,
{
    fn enable_networking(&mut self, enable: bool) -> crate::Result<()> {
        log::debug!("enable_networking called, enable = {enable}");

        self.send_command(types::Command::EnableNetworking { enable })
    }

    fn connect(
        &mut self,
        address: SocketAddress,
        local_services_override: Option<Services>,
    ) -> crate::Result<()> {
        log::debug!(
            "try to establish outbound connection, address {:?}",
            address
        );

        self.send_command(types::Command::Connect {
            address,
            local_services_override,
        })
    }

    fn accept(&mut self, peer_id: PeerId) -> crate::Result<()> {
        log::debug!("accept new peer, peer_id: {peer_id}");

        self.send_command(types::Command::Accept { peer_id })
    }

    fn disconnect(
        &mut self,
        peer_id: PeerId,
        reason: Option<DisconnectionReason>,
    ) -> crate::Result<()> {
        log::debug!("close connection with remote, peer_id: {peer_id}");

        self.send_command(types::Command::Disconnect { peer_id, reason })
    }

    fn send_peer_manager_message(
        &mut self,
        peer_id: PeerId,
        message: PeerManagerMessage,
    ) -> crate::Result<()> {
        self.send_command(types::Command::SendMessage {
            peer_id,
            message: message.into(),
        })
    }

    fn local_addresses(&self) -> &[SocketAddress] {
        &self.local_addresses
    }

    async fn poll_next(&mut self) -> crate::Result<ConnectivityEvent> {
        let event = self.conn_event_receiver.recv().await.ok_or(P2pError::ChannelClosed)?;
        if matches!(event, ConnectivityEvent::Message { .. })
            && let Some(slots) = &self.peer_message_slots
        {
            slots.add_permits(1);
        }
        Ok(event)
    }
}

impl MessagingService for MessagingHandle {
    fn send_block_sync_message(
        &mut self,
        peer_id: PeerId,
        message: BlockSyncMessage,
    ) -> crate::Result<()> {
        self.send_command(types::Command::SendMessage {
            peer_id,
            message: message.into(),
        })
    }

    fn send_transaction_sync_message(
        &mut self,
        peer_id: PeerId,
        message: TransactionSyncMessage,
    ) -> crate::Result<()> {
        self.send_command(types::Command::SendMessage {
            peer_id,
            message: message.into(),
        })
    }
}

#[async_trait]
impl net::SyncingEventReceiver for SyncingEventReceiver {
    async fn poll_next(&mut self) -> crate::Result<SyncingEvent> {
        self.syncing_event_receiver.recv().await.ok_or(P2pError::ChannelClosed)
    }
}

#[cfg(test)]
mod queue_tests {
    use super::*;
    use crate::message::PingRequest;

    #[test]
    fn queued_messages_hold_byte_permits_until_dropped() {
        let (sender, mut receiver) = mpsc::channel(2);
        let message = types::Message::PingRequest(PingRequest { nonce: 1 });
        let capacity = message.encoded_size();
        let slots = Arc::new(Semaphore::new(capacity));
        let peer_id = PeerId::new();
        let send = || {
            queue_command(
                &sender,
                &slots,
                types::Command::SendMessage {
                    peer_id,
                    message: message.clone(),
                },
            )
        };
        send().unwrap();
        assert_eq!(slots.available_permits(), 0);
        assert_eq!(
            send().unwrap_err(),
            P2pError::PeerError(PeerError::LocalEgressQueueFull)
        );
        drop(receiver.try_recv().unwrap());
        assert_eq!(slots.available_permits(), capacity);
        send().unwrap();
    }
}

#[cfg(test)]
mod tests;
