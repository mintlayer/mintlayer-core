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

use common::{
    chain::{Block, ChainConfig, GenBlock},
    primitives::{BlockHeight, Id},
};
pub mod local_state;
mod remote_node;

pub use self::{local_state::LocalBlockchainState, remote_node::RemoteNode};

const MAX_FETCH_BLOCK_COUNT: usize = 100;

#[derive(thiserror::Error, Debug)]
pub enum SyncError {
    #[error("Unexpected remote node error: {message}")]
    RemoteNode {
        message: String,
        /// The original error, kept for diagnosis (e.g. to distinguish a definitive
        /// application-level answer from a timeout through `e.source()`).
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
        /// Whether the underlying failure is a connection-level one (a broken or unusable
        /// connection between the scanner and the node), recoverable by re-connecting.
        is_connection_error: bool,
    },
    #[error("Unexpected local node error: {0}")]
    LocalNode(String),
    #[error("No new blocks found")]
    NoNewBlocksFound,
    #[error("Invalid prev block id: {0}, expected: {1}")]
    InvalidPrevBlockId(Id<GenBlock>, Id<GenBlock>),
    #[error("Attempted to sync the API server to a height that doesn't exist")]
    NotEnoughBlockHeight,
    #[error("Best block retrieval error {0}")]
    BestBlockRetrievalError(String),
}

impl SyncError {
    /// Returns `true` if the error indicates a connection-level failure between the scanner and
    /// the node; such errors are recoverable by dropping the RPC client and reconnecting.
    pub fn is_connection_error(&self) -> bool {
        matches!(
            self,
            SyncError::RemoteNode {
                is_connection_error: true,
                ..
            }
        )
    }
}

struct NextBlockInfo {
    common_block_id: Id<GenBlock>,
    common_block_height: BlockHeight,
    ancestor_confirmed: bool,
}

struct FetchedBlocks {
    blocks: Vec<Block>,
    common_block_height: BlockHeight,
}

/// Sync the local node to the current block height of the remote node.
/// This should be run periodically.
pub async fn sync_once<R, L>(
    chain_config: &ChainConfig,
    rpc_client: &R,
    local_state: &mut L,
) -> Result<(), SyncError>
where
    R: RemoteNode,
    L: LocalBlockchainState + Send,
{
    loop {
        let chain_info = rpc_client.chainstate().await.map_err(|e| remote_node_error::<R>(e))?;

        let (best_block_height, best_block_id) = local_state
            .best_block()
            .await
            .map_err(|e| SyncError::BestBlockRetrievalError(e.to_string()))?;

        if chain_info.best_block_id == best_block_id {
            return Ok(());
        }

        logging::log::info!(
            "Found a new best block in node: ({}, {})",
            chain_info.best_block_height,
            chain_info.best_block_id
        );

        fetch_and_sync::<R, L>(
            chain_info.clone(),
            best_block_id,
            best_block_height,
            chain_config,
            rpc_client,
            local_state,
        )
        .await?;
    }
}

/// Map a remote node error into a [`SyncError`], preserving the connection-level
/// classification provided by [`RemoteNode::is_connection_error`] and the original error (as
/// the [`std::error::Error::source`] of the returned error) for diagnosis.
fn remote_node_error<R: RemoteNode>(error: R::Error) -> SyncError {
    SyncError::RemoteNode {
        message: error.to_string(),
        is_connection_error: R::is_connection_error(&error),
        source: Box::new(error),
    }
}

async fn fetch_and_sync<R: RemoteNode, L: LocalBlockchainState + Send>(
    chain_info: chainstate::ChainInfo,
    best_block_id: Id<GenBlock>,
    best_block_height: BlockHeight,
    chain_config: &ChainConfig,
    rpc_client: &R,
    local_node: &mut L,
) -> Result<(), SyncError> {
    let FetchedBlocks {
        blocks,
        common_block_height,
    } = fetch_new_blocks(
        chain_config,
        rpc_client,
        chain_info,
        best_block_id,
        best_block_height,
    )
    .await?;

    // (experimental step 9) Fetch trusted per-block fees from the node; a
    // missing record (block predates fee persistence) falls back to the
    // scanner's local fee recomputation.
    let mut block_fees = Vec::with_capacity(blocks.len());
    for block in &blocks {
        let fees = rpc_client
            .block_tx_fees(common::primitives::Idable::get_id(block))
            .await
            .map_err(|e| remote_node_error::<R>(e))?
            .map(|block_tx_fees| block_tx_fees.0.into_iter().map(|(_, fee)| fee).collect());
        block_fees.push(fees);
    }

    local_node
        .scan_blocks_with_fees(common_block_height, blocks, block_fees)
        .await
        .map_err(|e| SyncError::LocalNode(e.to_string()))
}

async fn fetch_new_blocks<R: RemoteNode>(
    chain_config: &ChainConfig,
    rpc_client: &R,
    chain_info: chainstate::ChainInfo,
    best_block_id: Id<GenBlock>,
    best_block_height: BlockHeight,
) -> Result<FetchedBlocks, SyncError> {
    let NextBlockInfo {
        common_block_id,
        common_block_height,
        ancestor_confirmed,
    } = get_common_block_info(
        chain_config,
        rpc_client,
        best_block_id,
        chain_info.best_block_id,
    )
    .await?;

    // A synchronized node can roll back to a known ancestor without replacing
    // any blocks. Do not treat an empty fetch as evidence of such a rollback.
    if chain_info.best_block_height < best_block_height {
        utils::ensure!(
            !chain_info.is_initial_block_download
                && ancestor_confirmed
                && common_block_id == chain_info.best_block_id
                && common_block_height == chain_info.best_block_height,
            SyncError::NotEnoughBlockHeight
        );
        return Ok(FetchedBlocks {
            blocks: Vec::new(),
            common_block_height,
        });
    }

    let next_height = common_block_height.checked_add(1).ok_or(SyncError::NotEnoughBlockHeight)?;
    let blocks = rpc_client
        .mainchain_blocks(next_height, MAX_FETCH_BLOCK_COUNT)
        .await
        .map_err(|e| remote_node_error::<R>(e))?;
    match blocks.first() {
        Some(block) => utils::ensure!(
            *block.header().prev_block_id() == common_block_id,
            SyncError::InvalidPrevBlockId(*block.header().prev_block_id(), common_block_id)
        ),
        None => return Err(SyncError::NoNewBlocksFound),
    }

    // (experimental) hardening: the scanner derives every row's block height
    // from the position in this batch, so a gap or an internal fork in the
    // returned list would silently index blocks under wrong heights and
    // corrupt the versioned tables. Verify the whole batch is a contiguous
    // chain before trusting it.
    for pair in blocks.windows(2) {
        utils::ensure!(
            *pair[1].header().prev_block_id() == Id::<GenBlock>::from(pair[0].header().block_id()),
            SyncError::InvalidPrevBlockId(
                *pair[1].header().prev_block_id(),
                pair[0].header().block_id().into(),
            )
        );
    }

    Ok(FetchedBlocks {
        blocks,
        common_block_height,
    })
}

async fn get_common_block_info<R: RemoteNode>(
    chain_config: &ChainConfig,
    rpc_client: &R,
    best_block_id: Id<GenBlock>,
    remote_best_block_id: Id<GenBlock>,
) -> Result<NextBlockInfo, SyncError> {
    let common_block_opt = rpc_client
        .last_common_ancestor(best_block_id, remote_best_block_id)
        .await
        .map_err(|e| remote_node_error::<R>(e))?;

    let (common_block_id, common_block_height) = match common_block_opt {
        // Common branch is found
        Some(common_block) => common_block,
        // Common branch not found, restart from genesis block.
        // This happens when:
        // 1. The node is downloading blocks.
        // 2. Blocks in the blockchain were pruned, so the block the API server knows about is now unrecognized in the block tree.
        None => (chain_config.genesis_block_id(), BlockHeight::zero()),
    };

    Ok(NextBlockInfo {
        common_block_id,
        common_block_height,
        ancestor_confirmed: common_block_opt.is_some(),
    })
}

#[cfg(test)]
mod tests;
