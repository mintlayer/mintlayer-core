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

use std::marker::PhantomData;

use async_trait::async_trait;
use tokio::sync::mpsc;

use logging::log;
use p2p_types::{services::Services, socket_address::SocketAddress};

use crate::{
    disconnection_reason::DisconnectionReason,
    error::P2pError,
    message::{BlockSyncMessage, PeerManagerMessage, TransactionSyncMessage},
    net::{
        self, ConnectivityService, MessagingService, NetworkingService,
        types::{ConnectivityEvent, SyncingEvent},
    },
    types::peer_id::PeerId,
};

pub use default_networking_service::DefaultNetworkingService;

#[derive(Debug)]
pub struct ConnectivityHandle<S: NetworkingService> {
    /// The local addresses of a network service provider.
    local_addresses: Vec<SocketAddress>,

    /// Channel sender for sending commands to Backend.
    ///
    /// The channel is bounded (see `BACKEND_CMD_CHAN_BUF_SIZE`) as part of bounding the
    /// whole egress path; see `send_command` for the error handling.
    cmd_sender: mpsc::Sender<types::Command>,

    /// Channel receiver for receiving connectivity events from Backend
    conn_event_receiver: mpsc::UnboundedReceiver<ConnectivityEvent>,

    _marker: PhantomData<fn() -> S>,
}

impl<S: NetworkingService> ConnectivityHandle<S> {
    pub fn new(
        local_addresses: Vec<SocketAddress>,
        cmd_sender: mpsc::Sender<types::Command>,
        conn_event_receiver: mpsc::UnboundedReceiver<ConnectivityEvent>,
    ) -> Self {
        Self {
            local_addresses,
            cmd_sender,
            conn_event_receiver,
            _marker: PhantomData,
        }
    }

    /// Send a command to the backend.
    ///
    /// The backend consumes commands continuously, so the bounded command channel should
    /// never fill up in practice; if it does (or if the backend is gone), an error is
    /// reported rather than the command being silently buffered or dropped.
    fn send_command(&mut self, command: types::Command) -> crate::Result<()> {
        self.cmd_sender.try_send(command).map_err(|err| {
            log::error!("Failed to send a command to the backend: {err}");
            P2pError::ChannelClosed
        })
    }
}

#[derive(Debug)]
pub struct MessagingHandle {
    command_sender: mpsc::Sender<types::Command>,
}

impl MessagingHandle {
    pub fn new(command_sender: mpsc::Sender<types::Command>) -> Self {
        Self { command_sender }
    }

    /// Send a command to the backend; see `ConnectivityHandle::send_command` for details.
    fn send_command(&mut self, command: types::Command) -> crate::Result<()> {
        self.command_sender.try_send(command).map_err(|err| {
            log::error!("Failed to send a command to the backend: {err}");
            P2pError::ChannelClosed
        })
    }
}

impl Clone for MessagingHandle {
    fn clone(&self) -> Self {
        Self {
            command_sender: self.command_sender.clone(),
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
        self.conn_event_receiver.recv().await.ok_or(P2pError::ChannelClosed)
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
mod tests;
