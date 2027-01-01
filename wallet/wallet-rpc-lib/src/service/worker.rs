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

use std::{collections::VecDeque, ops::ControlFlow, path::PathBuf, sync::Arc};

use futures::future::BoxFuture;
use tokio::{
    sync::{Notify, mpsc},
    task::JoinHandle,
};

use common::chain::ChainConfig;
use logging::log;
use utils::tokio_spawn;
use utils_networking::broadcaster::Broadcaster;
use wallet_controller::types::{
    CreatedWallet, OpenedWallet, WalletCreationOptions, WalletTypeArgs,
};
use wallet_controller::{ControllerError, NodeInterface};
use wallet_types::{scan_blockchain::ScanBlockchain, wallet_type::WalletType};

use crate::{Event, types::RpcError};

use super::{WalletServiceEvents, get_mempool_config};

pub type WalletController<N> = wallet_controller::RpcController<N, super::WalletServiceEvents>;
pub type WalletControllerError<N> = wallet_controller::ControllerError<N>;
pub type CommandReceiver<N> = mpsc::UnboundedReceiver<WalletCommand<N>>;
pub type CommandSender<N> = mpsc::UnboundedSender<WalletCommand<N>>;
pub type EventStream = utils_networking::broadcaster::Receiver<Event>;

type CommandFn<N> = dyn Send + FnOnce(&mut Option<WalletController<N>>) -> BoxFuture<()>;
type ManageFn<N> = dyn Send + FnOnce(&mut WalletWorker<N>) -> BoxFuture<()>;

/// Commands to control the wallet task
pub enum WalletCommand<N> {
    /// Make the controller perform an action
    Call(Box<CommandFn<N>>),

    /// Manage the Wallet itself, i.e. Create/Open/Close
    Manage(Box<ManageFn<N>>),

    /// Shutdown the wallet service task
    Stop,
}

/// Represents the wallet worker task. It handles external commands and keeps the wallet in sync.
pub struct WalletWorker<N> {
    controller: Option<WalletController<N>>,
    command_rx: CommandReceiver<N>,
    chain_config: Arc<ChainConfig>,
    node_rpc: N,
    events_bcast: Broadcaster<Event>,
    events_rx: mpsc::UnboundedReceiver<Event>,
    wallet_events: WalletServiceEvents,
}

impl<N> WalletWorker<N>
where
    N: NodeInterface + Clone + Send + Sync + 'static,
{
    fn new(
        controller: Option<WalletController<N>>,
        chain_config: Arc<ChainConfig>,
        node_rpc: N,
        command_rx: CommandReceiver<N>,
        events_rx: mpsc::UnboundedReceiver<Event>,
        wallet_events: WalletServiceEvents,
    ) -> Self {
        let events_bcast = Broadcaster::new();
        Self {
            controller,
            command_rx,
            chain_config,
            node_rpc,
            events_bcast,
            events_rx,
            wallet_events,
        }
    }

    async fn event_loop(mut self) {
        // Commands that arrive while a unit of background work owns the wallet are
        // buffered here and executed at the next work boundary.
        let mut deferred_commands = VecDeque::<WalletCommand<N>>::new();
        // Set when the command channel closes while a unit of background work owns
        // the wallet; honored at the next work boundary so the in-flight unit is not
        // cancelled mid-operation.
        let mut command_channel_closed = false;
        // A new command may interrupt a pending recovery read, but never a wallet
        // write or a submission. The worker always joins the task to reclaim the wallet.
        let mut background_work: Option<(JoinHandle<WalletController<N>>, Arc<Notify>)> = None;
        let mut yield_at = None;

        loop {
            // Buffered commands are processed before new ones to preserve their order,
            // but only once any in-flight unit of background work has released the
            // wallet; a shutdown request is likewise honored only between units.
            if background_work.is_none() {
                while let Some(command) = deferred_commands.pop_front() {
                    match self.process_command(Some(command)).await {
                        ControlFlow::Continue(()) => (),
                        ControlFlow::Break(()) => return,
                    }
                }

                if command_channel_closed {
                    log::warn!("Wallet service channel closed; stopping");
                    return;
                }
            }

            tokio::select! {
                biased;

                // A unit of background work completed; take the wallet back. This arm
                // precedes the user request processing, because buffered commands can
                // only run once the wallet has been reclaimed.
                join_result = async {
                    if let Some((handle, _)) = background_work.as_mut() {
                        Some(handle.await)
                    } else {
                        // With no in-flight unit of work, this arm must never resolve.
                        std::future::pending().await
                    }
                } => {
                    background_work = None;
                    yield_at = None;
                    match join_result {
                        Some(Ok(controller)) => self.controller = Some(controller),
                        Some(Err(join_error)) => {
                            // A failed unit of background work leaves the open wallet in
                            // an unrecoverable state; stop the service instead of
                            // silently running on without the wallet, so the failure
                            // terminates the daemon (which also ends the RPC server) and
                            // is observed, rather than just closing the wallet unnoticed.
                            log::error!(
                                "Wallet background work task failed; stopping the wallet service: {join_error}"
                            );
                            return;
                        }
                        // The arm future above never resolves without an in-flight unit.
                        None => unreachable!("background work join resolved with no work"),
                    }
                }

                // Let a normal read finish even under frequent status polling.
                // New arrivals never extend the first waiting command's deadline.
                _ = async {
                    if let Some(at) = yield_at {
                        tokio::time::sleep_until(at).await;
                    } else {
                        std::future::pending().await
                    }
                } => {
                    yield_at = None;
                    if let Some((_, interrupt)) = &background_work {
                        interrupt.notify_one();
                    }
                }

                // Give priority to user request processing
                command = self.command_rx.recv(), if !command_channel_closed => {
                    if let Some((_, interrupt)) = &background_work {
                        if matches!(command, Some(WalletCommand::Stop) | None) {
                            interrupt.notify_one();
                        } else if yield_at.is_none() {
                            yield_at = Some(tokio::time::Instant::now() + std::time::Duration::from_secs(1));
                        }
                    }
                    match command {
                        // While background work owns the wallet, commands are buffered
                        // and executed at the next work boundary.
                        Some(command) => deferred_commands.push_back(command),
                        None => command_channel_closed = true,
                    }
                }

                // Forward events to subscribers
                event = self.events_rx.recv() => {
                    match event {
                        Some(event) => self.events_bcast.broadcast(&event),
                        None => log::warn!("Events channel closed unexpectedly"),
                    }
                }

                // With nothing else to process, run one iteration of the background
                // wallet sync.
                _ = std::future::ready(()), if background_work.is_none() && self.controller.is_some() => {
                    let mut controller = self
                        .controller
                        .take()
                        .expect("Wallet presence checked in the arm condition");
                    let interrupt = Arc::new(Notify::new());
                    let signal = Arc::clone(&interrupt);
                    let task = utils::tokio_spawn(
                        async move {
                            controller.do_periodic_work_until(&signal).await;
                            controller
                        },
                        "Wallet background sync iteration",
                    );
                    background_work = Some((task, interrupt));
                }
            }
        }
    }

    pub async fn process_command(&mut self, command: Option<WalletCommand<N>>) -> ControlFlow<()> {
        match command {
            Some(WalletCommand::Call(call)) => {
                call(&mut self.controller).await;
                ControlFlow::Continue(())
            }
            Some(WalletCommand::Manage(call)) => {
                call(self).await;
                ControlFlow::Continue(())
            }
            Some(WalletCommand::Stop) => {
                log::info!("Wallet service terminating upon user request");
                ControlFlow::Break(())
            }
            None => {
                log::warn!("Wallet service channel closed; stopping");
                ControlFlow::Break(())
            }
        }
    }

    pub fn close_wallet(&mut self) -> Result<(), ControllerError<N>> {
        utils::ensure!(self.controller.is_some(), ControllerError::NoWallet);
        self.controller = None;
        Ok(())
    }

    pub async fn open_wallet(
        &mut self,
        wallet_path: PathBuf,
        password: Option<String>,
        force_migrate_wallet_type: bool,
        scan_blockchain: ScanBlockchain,
        open_as_wallet_type: WalletType,
        device_id: Option<String>,
    ) -> Result<OpenedWallet, ControllerError<N>> {
        utils::ensure!(
            self.controller.is_none(),
            ControllerError::WalletFileAlreadyOpen
        );

        let mempool_config = get_mempool_config(&self.node_rpc)
            .await
            .map_err(ControllerError::NodeCallError)?;

        let wallet = WalletController::open_wallet(
            self.chain_config.clone(),
            Arc::new(mempool_config),
            wallet_path,
            password,
            self.node_rpc.is_cold_wallet_node().await,
            force_migrate_wallet_type,
            open_as_wallet_type,
            device_id,
        )
        .await?;

        let wallet = match wallet {
            wallet::wallet::WalletCreation::Wallet(w) => w,
            #[cfg(feature = "trezor")]
            wallet::wallet::WalletCreation::MultipleAvailableTrezorDevices(devices) => {
                return Ok(OpenedWallet::TrezorDeviceSelection(devices));
            }
        };

        let controller = if scan_blockchain.should_wait_for_blockchain_scanning() {
            WalletController::new(
                self.chain_config.clone(),
                self.node_rpc.clone(),
                wallet,
                self.wallet_events.clone(),
            )
            .await?
        } else {
            WalletController::new_unsynced(
                self.chain_config.clone(),
                self.node_rpc.clone(),
                wallet,
                self.wallet_events.clone(),
            )
            .await?
        };
        self.controller.replace(controller);

        Ok(OpenedWallet::Opened)
    }

    pub async fn create_wallet(
        &mut self,
        wallet_path: PathBuf,
        args: WalletTypeArgs,
        options: WalletCreationOptions,
    ) -> Result<CreatedWallet, RpcError<N>> {
        utils::ensure!(
            self.controller.is_none(),
            ControllerError::WalletFileAlreadyOpen
        );
        let wallet_type = args.wallet_type(self.node_rpc.is_cold_wallet_node().await);
        let (computed_args, wallet_created) =
            args.parse_or_generate_mnemonic_if_needed().map_err(RpcError::InvalidMnemonic)?;

        let mempool_config = get_mempool_config(&self.node_rpc)
            .await
            .map_err(ControllerError::NodeCallError)?;

        let wallet = if options.scan_blockchain.skip_scanning_the_blockchain() {
            let info = self.node_rpc.chainstate_info().await.map_err(RpcError::RpcError)?;
            WalletController::create_wallet(
                self.chain_config.clone(),
                Arc::new(mempool_config),
                wallet_path,
                computed_args,
                (info.best_block_height, info.best_block_id),
                wallet_type,
                options.overwrite_wallet_file,
            )
            .await
        } else {
            WalletController::recover_wallet(
                self.chain_config.clone(),
                Arc::new(mempool_config),
                wallet_path,
                computed_args,
                wallet_type,
            )
            .await
        }
        .map_err(RpcError::Controller)?;

        let wallet = match wallet {
            wallet::wallet::WalletCreation::Wallet(w) => w,
            #[cfg(feature = "trezor")]
            wallet::wallet::WalletCreation::MultipleAvailableTrezorDevices(devices) => {
                return Ok(CreatedWallet::TrezorDeviceSelection(devices));
            }
        };

        let controller = if options.scan_blockchain.should_wait_for_blockchain_scanning() {
            WalletController::new(
                self.chain_config.clone(),
                self.node_rpc.clone(),
                wallet,
                self.wallet_events.clone(),
            )
            .await
            .map_err(RpcError::Controller)?
        } else {
            WalletController::new_unsynced(
                self.chain_config.clone(),
                self.node_rpc.clone(),
                wallet,
                self.wallet_events.clone(),
            )
            .await
            .map_err(RpcError::Controller)?
        };

        self.controller.replace(controller);

        Ok(wallet_created)
    }

    pub fn subscribe(&mut self) -> EventStream {
        self.events_bcast.subscribe()
    }
}

impl<N> WalletWorker<N>
where
    N: NodeInterface + Clone + Send + Sync + 'static,
{
    pub fn spawn(
        controller: Option<WalletController<N>>,
        chain_config: Arc<ChainConfig>,
        node_rpc: N,
        command_rx: CommandReceiver<N>,
        events_rx: mpsc::UnboundedReceiver<Event>,
        wallet_events: WalletServiceEvents,
    ) -> JoinHandle<()> {
        let worker = WalletWorker::new(
            controller,
            chain_config,
            node_rpc,
            command_rx,
            events_rx,
            wallet_events,
        );

        tokio_spawn(worker.event_loop(), "Wallet worker event loop")
    }
}
