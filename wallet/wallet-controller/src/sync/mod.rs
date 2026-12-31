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

use std::{cmp::Reverse, collections::BTreeMap, iter};

use async_trait::async_trait;

use common::{
    chain::{Block, ChainConfig, GenBlock, block::timestamp::BlockTimestamp},
    primitives::{BlockHeight, Id},
};
use crypto::key::hdkd::u31::U31;
use logging::log;
use node_comm::node_traits::{NodeInterface, NodeInterfaceError as _};
use utils::{once_destructor::OnceDestructor, set_flag::SetFlag};
use wallet::{
    Wallet, WalletResult, signer::SignerProvider, wallet::WalletSyncingState,
    wallet_events::WalletEvents,
};

use crate::ControllerError;

const MAX_FETCH_BLOCK_COUNT: usize = 100;

#[async_trait]
pub trait SyncingWallet {
    fn syncing_state(&self) -> WalletSyncingState;

    fn scan_blocks(
        &mut self,
        account: U31,
        common_block_height: BlockHeight,
        blocks: Vec<Block>,
        wallet_events: &impl WalletEvents,
    ) -> WalletResult<()>;

    async fn scan_blocks_for_unused_account(
        &mut self,
        common_block_height: BlockHeight,
        blocks: Vec<Block>,
        wallet_events: &impl WalletEvents,
    ) -> WalletResult<()>;

    fn update_median_time(&mut self, median_time: BlockTimestamp) -> WalletResult<()>;
}

#[async_trait]
impl<B, P> SyncingWallet for Wallet<B, P>
where
    B: storage::BackendWithSendableTransactions + 'static,
    P: SignerProvider,
{
    fn syncing_state(&self) -> WalletSyncingState {
        self.get_syncing_state()
    }

    fn scan_blocks(
        &mut self,
        account: U31,
        common_block_height: BlockHeight,
        blocks: Vec<Block>,
        wallet_events: &impl WalletEvents,
    ) -> WalletResult<()> {
        self.scan_new_blocks(account, common_block_height, blocks, wallet_events)
    }

    async fn scan_blocks_for_unused_account(
        &mut self,
        common_block_height: BlockHeight,
        blocks: Vec<Block>,
        wallet_events: &impl WalletEvents,
    ) -> WalletResult<()> {
        self.scan_new_blocks_unused_account(common_block_height, blocks, wallet_events)
            .await
    }

    fn update_median_time(&mut self, median_time: BlockTimestamp) -> WalletResult<()> {
        self.set_median_time(median_time)
    }
}

#[derive(Debug)]
struct NextBlockInfo {
    common_block_id: Id<GenBlock>,
    common_block_height: BlockHeight,
}

struct FetchedBlocks {
    blocks: Vec<Block>,
    common_block_height: BlockHeight,
}

#[derive(thiserror::Error, Debug)]
enum FetchBlockError<T: NodeInterface> {
    #[error("Unexpected RPC error: {0}")]
    UnexpectedRpcError(T::Error),
    #[error("No new blocks found")]
    NoNewBlocksFound,
    #[error("Invalid prev block id: {0}, expected: {1}")]
    InvalidPrevBlockId(Id<GenBlock>, Id<GenBlock>),
    #[error(
        "Node best block height {node_block_height} is lower than the wallet block height {wallet_block_height}"
    )]
    NodeBlockBehindWallet {
        node_block_height: BlockHeight,
        wallet_block_height: BlockHeight,
    },
    #[error(
        "Node returned an invalid common ancestor block (height {common_block_height}, id {common_block_id:x}) for the wallet best block (height {wallet_block_height}, id {wallet_block_id:x})"
    )]
    InvalidCommonAncestor {
        common_block_id: Id<GenBlock>,
        common_block_height: BlockHeight,
        wallet_block_id: Id<GenBlock>,
        wallet_block_height: BlockHeight,
    },
    #[error("Block height overflow at {0}")]
    BlockHeightOverflow(BlockHeight),
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum AccountType {
    Account(U31),
    UnusedAccount,
}

pub enum InSync {
    Synced,
    NodeOutOfSync,
}

/// A sync pass and any send it prepares must stay on the same transport. Only
/// network reads may yield the wallet to a waiting service command.
pub(super) struct Session<'a, T> {
    pub node: T,
    generation: Option<u64>,
    interrupt: Option<&'a tokio::sync::Notify>,
}

impl<'a, T: NodeInterface> Session<'a, T> {
    pub fn new(mut node: T, interrupt: Option<&'a tokio::sync::Notify>) -> Self {
        node.pin_session();
        let generation = node.connection_generation();
        Self {
            node,
            generation,
            interrupt,
        }
    }

    pub async fn read<R>(
        &self,
        read: impl std::future::Future<Output = R>,
    ) -> Result<R, ControllerError<T>> {
        let interrupt = async {
            match self.interrupt {
                Some(notify) => notify.notified().await,
                None => std::future::pending().await,
            }
        };
        // Bound the whole read (including all pages), not only each underlying RPC.
        let result = tokio::select! {
            biased;
            _ = interrupt => return Err(ControllerError::SyncInterrupted),
            result = tokio::time::timeout(std::time::Duration::from_secs(60), read) => {
                result.map_err(|_| ControllerError::SyncError("Node sync read timed out".into()))?
            }
        };
        if self.generation.is_none() || self.node.connection_generation() != self.generation {
            return Err(ControllerError::SyncError(
                "Node disconnected during sync".into(),
            ));
        }
        Ok(result)
    }
}

pub(super) async fn sync_once<T: NodeInterface>(
    chain_config: &ChainConfig,
    session: &Session<'_, T>,
    wallet: &mut impl SyncingWallet,
    wallet_events: &impl WalletEvents,
) -> Result<InSync, ControllerError<T>> {
    let mut print_flag = SetFlag::new();
    let mut _log_on_exit = None;

    loop {
        let chain_info = session
            .read(session.node.chainstate_info())
            .await?
            .map_err(ControllerError::NodeCallError)?;

        let WalletSyncingState {
            account_best_blocks,
            unused_account_best_block,
        } = wallet.syncing_state();
        if account_best_blocks
            .values()
            .chain(iter::once(&unused_account_best_block))
            .all(|wallet_best_block| chain_info.best_block_id == wallet_best_block.0)
        {
            // if all accounts are on the latest tip nothing to sync
            return Ok(InSync::Synced);
        }

        if account_best_blocks
            .values()
            .chain(iter::once(&unused_account_best_block))
            .any(|wallet_best_block| chain_info.best_block_height < wallet_best_block.1)
        {
            // If the wallet's block height is > node block height wait for the node to sync first
            log::info!("Wallet syncing paused until the node syncs up to the height of the wallet");
            return Ok(InSync::NodeOutOfSync);
        }

        wallet
            .update_median_time(chain_info.median_time)
            .map_err(ControllerError::WalletError)?;

        // Group accounts in the same state
        let mut accounts_grouped = session
            .read(group_accounts_by_mainchain_blocks(
                chain_config,
                &session.node,
                chain_info.best_block_id,
                chain_info.best_block_height,
                account_best_blocks,
                unused_account_best_block,
            ))
            .await??;

        // Print the log message informing about the syncing process only once
        if !print_flag.test_and_set() {
            _log_on_exit = Some(OnceDestructor::new(move || {
                log::info!(
                    "Wallet syncing done to height {}",
                    chain_info.best_block_height
                )
            }));

            let lowest_acc_height =
                accounts_grouped.first().expect("empty accounts").0.common_block_height;
            log::info!(
                "Syncing wallet from height {} to {}",
                lowest_acc_height,
                chain_info.best_block_height
            );
        }

        // Sync all account groups together from last to first,
        // where the last has the lowest block height.
        // Once a group is synced with the next one, merge them,
        // and continue with the other groups until there's only one group left containing all the accounts
        let mut current = accounts_grouped.pop().expect("empty accounts");
        while let Some(next) = accounts_grouped.pop() {
            // fetch blocks up to the next account group and merge the two groups
            current = fetch_and_sync_to_next_group(
                &mut current,
                next.0,
                next.1,
                session,
                wallet,
                wallet_events,
            )
            .await?;
        }

        // At this point, all accounts have the same best block,
        // and we sync them all together to the global best block
        fetch_and_sync(
            &current,
            MAX_FETCH_BLOCK_COUNT,
            session,
            wallet,
            wallet_events,
        )
        .await?;
    }
}

async fn fetch_and_sync_to_next_group<T: NodeInterface>(
    current: &mut (NextBlockInfo, Vec<AccountType>),
    next_group_block_info: NextBlockInfo,
    mut next_group_accounts: Vec<AccountType>,
    session: &Session<'_, T>,
    wallet: &mut impl SyncingWallet,
    wallet_events: &impl WalletEvents,
) -> Result<(NextBlockInfo, Vec<AccountType>), ControllerError<T>> {
    // The node caps the number of blocks returned by a single fetch, so the
    // distance to the next group can require several fetches. Advance the
    // current group iteratively from the last fetched block, and merge only once
    // the fetch actually reached the next group's common block, otherwise the
    // merge would claim a height the group's accounts were never scanned to.
    while current.0.common_block_height < next_group_block_info.common_block_height {
        let blocks_to_fetch_distance = (next_group_block_info.common_block_height
            - current.0.common_block_height)
            .ok_or_else(|| {
                ControllerError::SyncError(
                    "next group block height is lower than the current group block height"
                        .to_owned(),
                )
            })?;
        let block_to_fetch = usize::try_from(blocks_to_fetch_distance.to_int()).map_err(|_| {
            ControllerError::SyncError("block distance does not fit into usize".to_owned())
        })?;
        current.0 =
            fetch_and_sync(&*current, block_to_fetch, session, wallet, wallet_events).await?;
    }

    utils::ensure!(
        current.0.common_block_id == next_group_block_info.common_block_id,
        ControllerError::SyncError(format!(
            "the block fetched at height {} ({:x}) is not the next group's common block ({:x})",
            next_group_block_info.common_block_height,
            current.0.common_block_id,
            next_group_block_info.common_block_id
        ))
    );

    // once the current group accounts are synced up to the next group join them
    next_group_accounts.append(&mut current.1);
    Ok((next_group_block_info, next_group_accounts))
}

async fn fetch_and_sync<T: NodeInterface>(
    accounts: &(NextBlockInfo, Vec<AccountType>),
    block_to_fetch: usize,
    session: &Session<'_, T>,
    wallet: &mut impl SyncingWallet,
    wallet_events: &impl WalletEvents,
) -> Result<NextBlockInfo, ControllerError<T>> {
    let FetchedBlocks {
        blocks,
        common_block_height,
    } = session
        .read(fetch_next_blocks(
            &accounts.0,
            block_to_fetch,
            &session.node,
        ))
        .await?
        .map_err(|e| ControllerError::SyncError(e.to_string()))?;
    let block_id = blocks.last().expect("blocks must not be empty").header().block_id();
    let new_height = common_block_height
        .into_int()
        .checked_add(blocks.len() as u64)
        .ok_or_else(|| ControllerError::SyncError("block height overflow".to_owned()))?;
    for account in accounts.1.iter() {
        scan_new_blocks(
            account,
            new_height,
            block_id,
            wallet,
            common_block_height,
            blocks.clone(),
            wallet_events,
        )
        .await?;
    }

    // a fetch can return fewer blocks than requested (the node caps the fetch
    // size), so the reached block is the last returned one, not the requested one
    Ok(NextBlockInfo {
        common_block_id: block_id.into(),
        common_block_height: BlockHeight::new(new_height),
    })
}

async fn scan_new_blocks<T: NodeInterface>(
    acc: &AccountType,
    new_height: u64,
    block_id: Id<Block>,
    wallet: &mut impl SyncingWallet,
    common_block_height: BlockHeight,
    blocks: Vec<Block>,
    wallet_events: &impl WalletEvents,
) -> Result<(), ControllerError<T>> {
    match acc {
        AccountType::Account(account) => {
            log::debug!(
                "Node chainstate updated, account: {}, block height: {}, tip block id: {:x}",
                account,
                new_height,
                block_id
            );
            wallet
                .scan_blocks(*account, common_block_height, blocks, wallet_events)
                .map_err(ControllerError::WalletError)?;
        }
        AccountType::UnusedAccount => {
            log::debug!(
                "Node chainstate updated, unused account, block height: {}, tip block id: {:x}",
                new_height,
                block_id
            );

            wallet
                .scan_blocks_for_unused_account(common_block_height, blocks, wallet_events)
                .await
                .map_err(ControllerError::WalletError)?;
        }
    }

    Ok(())
}

async fn fetch_next_blocks<T: NodeInterface>(
    current: &NextBlockInfo,
    block_to_fetch: usize,
    rpc_client: &T,
) -> Result<FetchedBlocks, FetchBlockError<T>> {
    let next_height =
        current
            .common_block_height
            .checked_add(1)
            .ok_or(FetchBlockError::BlockHeightOverflow(
                current.common_block_height,
            ))?;
    let blocks = with_busy_retry(|| async {
        rpc_client
            .get_mainchain_blocks(next_height, block_to_fetch)
            .await
            .map_err(FetchBlockError::UnexpectedRpcError)
    })
    .await?;

    match blocks.first() {
        Some(block) => utils::ensure!(
            *block.header().prev_block_id() == current.common_block_id,
            FetchBlockError::InvalidPrevBlockId(
                *block.header().prev_block_id(),
                current.common_block_id
            )
        ),
        None => return Err(FetchBlockError::NoNewBlocksFound),
    }

    Ok(FetchedBlocks {
        blocks,
        common_block_height: current.common_block_height,
    })
}

/// Group the accounts by the latest fork block from the mainchain.
/// Meaning: If the account's best block is now not in the mainchain,
/// this function will return the latest ancestor that's in the mainchain.
/// and sort them in descending order from highest to lowest
async fn group_accounts_by_mainchain_blocks<T: NodeInterface>(
    chain_config: &ChainConfig,
    rpc_client: &T,
    node_block_id: Id<GenBlock>,
    node_block_height: BlockHeight,
    account_best_blocks: BTreeMap<U31, (Id<GenBlock>, BlockHeight)>,
    unused_account_best_block: (Id<GenBlock>, BlockHeight),
) -> Result<Vec<(NextBlockInfo, Vec<AccountType>)>, ControllerError<T>> {
    let mut accounts_grouped: BTreeMap<(Id<GenBlock>, BlockHeight), Vec<AccountType>> =
        BTreeMap::new();
    for (account, best_block) in account_best_blocks.iter() {
        accounts_grouped
            .entry(*best_block)
            .or_default()
            .push(AccountType::Account(*account));
    }
    accounts_grouped
        .entry(unused_account_best_block)
        .or_default()
        .push(AccountType::UnusedAccount);

    let mut accounts_by_common_block = Vec::new();
    for ((acc_block_id, acc_block_height), acc) in accounts_grouped {
        let common_block = get_common_block_info(
            chain_config,
            rpc_client,
            node_block_id,
            node_block_height,
            acc_block_id,
            acc_block_height,
        )
        .await
        .map_err(|e| ControllerError::SyncError(e.to_string()))?;

        accounts_by_common_block.push((common_block, acc));
    }

    // sort by height
    accounts_by_common_block.sort_by_key(|(info, _acc)| Reverse(info.common_block_height));

    Ok(accounts_by_common_block)
}

// TODO: For security reasons, the wallet should probably keep track of latest blocks
// and not allow very large reorgs (for example, the Monero wallet allows reorgs of up to 100 blocks).
async fn get_common_block_info<T: NodeInterface>(
    chain_config: &ChainConfig,
    rpc_client: &T,
    node_block_id: Id<GenBlock>,
    node_block_height: BlockHeight,
    wallet_block_id: Id<GenBlock>,
    wallet_block_height: BlockHeight,
) -> Result<NextBlockInfo, FetchBlockError<T>> {
    // The node-supplied values come from a potentially misbehaving remote node
    // (WalletType::Remote), so validate them instead of asserting.
    utils::ensure!(
        node_block_height >= wallet_block_height,
        FetchBlockError::NodeBlockBehindWallet {
            node_block_height,
            wallet_block_height,
        }
    );

    if node_block_id == wallet_block_id {
        // The wallet account is already synced to the node's best block, so the common
        // block is the wallet's own best block.
        return Ok(NextBlockInfo {
            common_block_id: wallet_block_id,
            common_block_height: wallet_block_height,
        });
    }

    let common_block_opt = with_busy_retry(|| async {
        rpc_client
            .get_last_common_ancestor(wallet_block_id, node_block_id)
            .await
            .map_err(FetchBlockError::UnexpectedRpcError)
    })
    .await?;

    let (common_block_id, common_block_height) = match common_block_opt {
        // Common branch is found. The node-supplied ancestor must not be higher than the
        // wallet's best block, and at the wallet's best height it must be the wallet's
        // best block itself.
        Some(common_block) => {
            let (common_block_id, common_block_height) = common_block;
            utils::ensure!(
                common_block_height <= wallet_block_height
                    && (common_block_height < wallet_block_height
                        || common_block_id == wallet_block_id),
                FetchBlockError::InvalidCommonAncestor {
                    common_block_id,
                    common_block_height,
                    wallet_block_id,
                    wallet_block_height,
                }
            );
            (common_block_id, common_block_height)
        }
        // Common branch not found, restart from genesis block.
        // This happens when:
        // 1. The node is downloading blocks.
        // 2. Blocks in the blockchain were pruned, so the block the wallet knows about is now unrecognized in the block tree.
        None => (chain_config.genesis_block_id(), BlockHeight::zero()),
    };

    Ok(NextBlockInfo {
        common_block_id,
        common_block_height,
    })
}

#[cfg(test)]
mod tests;

/// The node's RPC rate limiter rejects requests with the JSON-RPC "server is busy"
/// error (-32009) *before* executing them, so a retry cannot double-apply anything.
/// The reads here are idempotent; retry with a growing delay instead of failing the
/// whole sync round on a transient bucket exhaustion (e.g. a slow runner bursting
/// wallet-sync and test traffic through the same node).
async fn with_busy_retry<T: NodeInterface, R, Fut, F>(mut fetch: F) -> Result<R, FetchBlockError<T>>
where
    Fut: std::future::Future<Output = Result<R, FetchBlockError<T>>>,
    F: FnMut() -> Fut,
{
    const MAX_ATTEMPTS: u32 = 5;
    let mut delay = std::time::Duration::from_millis(300);
    for attempt in 1..=MAX_ATTEMPTS {
        match fetch().await {
            Err(FetchBlockError::UnexpectedRpcError(err)) if err.is_server_busy() => {
                if attempt == MAX_ATTEMPTS {
                    return Err(FetchBlockError::UnexpectedRpcError(err));
                }
                tokio::time::sleep(delay).await;
                delay *= 2;
            }
            other => return other,
        }
    }
    unreachable!("the final attempt returns in the loop")
}
