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

mod block_info;
mod consistency_checker;
mod epoch_seal;
mod in_memory_reorg;
pub(crate) mod seal_index;
mod tx_verifier_storage;

use itertools::Itertools;
use serialization::{Decode, Encode};
use std::{
    cmp::max,
    collections::{BTreeMap, BTreeSet},
};
use thiserror::Error;

use chainstate_storage::{BlockchainStorageRead, BlockchainStorageWrite, TransactionRw};
use chainstate_types::{
    BlockIndex, BlockIndexHandle, BlockSeal, BlockStatus, BlockValidationStage, DexTradeInfo,
    EpochData, EpochDataCache, GenBlockIndex, GetAncestorError, PropertyQueryError, TipStorageTag,
    block_index_ancestor_getter, get_skip_height,
};
use common::{
    Uint256,
    chain::{
        AccountNonce, AccountType, Block, BlockTxFees, ChainConfig, GenBlock, GenBlockId,
        OrderAccountCommand, PoolId, Transaction, TxInput, TxOutput, UtxoOutPoint,
        block::{
            BlockReward, ConsensusData, signed_block_header::SignedBlockHeader,
            timestamp::BlockTimestamp,
        },
        config::EpochIndex,
        tokens::{TokenAuxiliaryData, TokenId},
    },
    primitives::{
        Amount, BlockCount, BlockDistance, BlockHeight, Id, Idable, id::WithId, time::Time,
    },
    time_getter::TimeGetter,
};
use logging::log;
use pos_accounting::{
    PoSAccountingDB, PoSAccountingDelta, PoSAccountingStorageRead, PoSAccountingView,
};
use tx_verifier::transaction_verifier::TransactionVerifier;
use utils::{debug_assert_or_log, ensure, log_error, tap_log::TapLog};
use utxo::{UtxosCache, UtxosDB, UtxosStorageRead, UtxosView};

use crate::{BlockError, ChainstateConfig};

use self::{
    block_info::BlockInfo, consistency_checker::ConsistencyChecker,
    tx_verifier_storage::gen_block_index_getter,
};

use super::{
    BlockSizeError, CheckBlockError, CheckBlockTransactionsError,
    median_time::calculate_median_time_past, transaction_verifier::flush::flush_to_storage,
    tx_verification_strategy::TransactionVerificationStrategy,
};

pub use epoch_seal::EpochSealError;
pub use in_memory_reorg::InMemoryReorgError;

pub struct ChainstateRef<'a, S, V> {
    chain_config: &'a ChainConfig,
    chainstate_config: &'a ChainstateConfig,
    tx_verification_strategy: &'a V,
    db_tx: S,
    time_getter: &'a TimeGetter,
}

impl<S: BlockchainStorageRead, V: TransactionVerificationStrategy> BlockIndexHandle
    for ChainstateRef<'_, S, V>
{
    #[log_error]
    fn get_block_index(
        &self,
        block_id: &Id<Block>,
    ) -> Result<Option<BlockIndex>, PropertyQueryError> {
        self.get_block_index(block_id)
    }

    #[log_error]
    fn get_gen_block_index(
        &self,
        block_id: &Id<GenBlock>,
    ) -> Result<Option<GenBlockIndex>, PropertyQueryError> {
        self.get_gen_block_index(block_id)
    }

    #[log_error]
    fn get_ancestor(
        &self,
        block_index: &BlockIndex,
        ancestor_height: BlockHeight,
    ) -> Result<GenBlockIndex, PropertyQueryError> {
        self.get_ancestor(&GenBlockIndex::Block(block_index.clone()), ancestor_height)
            .map_err(PropertyQueryError::from)
    }

    #[log_error]
    fn get_block_reward(
        &self,
        block_index: &BlockIndex,
    ) -> Result<Option<BlockReward>, PropertyQueryError> {
        self.get_block_reward(block_index)
    }
}

impl<S: TransactionRw, V> ChainstateRef<'_, S, V> {
    #[log_error]
    pub fn commit_db_tx(self) -> chainstate_storage::Result<()> {
        self.db_tx.commit()
    }

    pub fn check_storage_error(&self) -> chainstate_storage::Result<()> {
        self.db_tx.check_error()
    }
}

impl<'a, S: BlockchainStorageRead, V: TransactionVerificationStrategy> ChainstateRef<'a, S, V> {
    pub fn new_rw(
        chain_config: &'a ChainConfig,
        chainstate_config: &'a ChainstateConfig,
        tx_verification_strategy: &'a V,
        db_tx: S,
        time_getter: &'a TimeGetter,
    ) -> Self {
        ChainstateRef {
            chain_config,
            chainstate_config,
            db_tx,
            tx_verification_strategy,
            time_getter,
        }
    }

    pub fn new_ro(
        chain_config: &'a ChainConfig,
        chainstate_config: &'a ChainstateConfig,
        tx_verification_strategy: &'a V,
        db_tx: S,
        time_getter: &'a TimeGetter,
    ) -> Self {
        ChainstateRef {
            chain_config,
            chainstate_config,
            db_tx,
            tx_verification_strategy,
            time_getter,
        }
    }

    pub fn make_utxo_view(&self) -> impl UtxosView<Error = <S as UtxosStorageRead>::Error> + '_ {
        UtxosDB::new(&self.db_tx)
    }

    pub fn make_pos_accounting_view(
        &self,
    ) -> impl PoSAccountingView<Error = <S as PoSAccountingStorageRead<TipStorageTag>>::Error> + '_
    {
        PoSAccountingDB::<_, TipStorageTag>::new(&self.db_tx)
    }

    pub fn chain_config(&self) -> &ChainConfig {
        self.chain_config
    }

    pub fn current_time(&self) -> Time {
        self.time_getter.get_time()
    }

    #[log_error]
    pub fn get_best_block_id(&self) -> Result<Id<GenBlock>, PropertyQueryError> {
        self.db_tx
            .get_best_block_id()
            .map_err(PropertyQueryError::from)?
            .ok_or(PropertyQueryError::BestBlockIdNotFound)
    }

    #[log_error]
    pub fn get_block_index(
        &self,
        block_id: &Id<Block>,
    ) -> Result<Option<BlockIndex>, PropertyQueryError> {
        log::trace!("Loading block index of id: {}", block_id);
        self.db_tx.get_block_index(block_id).map_err(PropertyQueryError::from)
    }

    #[log_error]
    pub fn get_existing_block_index(
        &self,
        block_id: &Id<Block>,
    ) -> Result<BlockIndex, PropertyQueryError> {
        self.get_block_index(block_id)?
            .ok_or_else(|| PropertyQueryError::BlockIndexNotFound((*block_id).into()))
    }

    #[log_error]
    pub fn get_gen_block_index(
        &self,
        block_id: &Id<GenBlock>,
    ) -> Result<Option<GenBlockIndex>, PropertyQueryError> {
        gen_block_index_getter(&self.db_tx, self.chain_config, block_id)
            .map_err(PropertyQueryError::from)
    }

    #[log_error]
    pub fn get_existing_gen_block_index(
        &self,
        block_id: &Id<GenBlock>,
    ) -> Result<GenBlockIndex, PropertyQueryError> {
        self.get_gen_block_index(block_id)?
            .ok_or(PropertyQueryError::BlockIndexNotFound(*block_id))
    }

    #[log_error]
    pub fn get_best_block_index(&self) -> Result<GenBlockIndex, PropertyQueryError> {
        self.get_gen_block_index(&self.get_best_block_id()?)?
            .ok_or(PropertyQueryError::BestBlockIndexNotFound)
    }

    /// Return BlockIndex of the previous block.
    #[log_error]
    fn get_previous_block_index(
        &self,
        block_info: &impl BlockInfo,
    ) -> Result<GenBlockIndex, PropertyQueryError> {
        let prev_block_id = block_info.get_header().prev_block_id();

        self.get_gen_block_index(prev_block_id)?
            .ok_or(PropertyQueryError::PrevBlockIndexNotFound {
                block_id: block_info.get_or_calc_id(),
                prev_block_id: *prev_block_id,
            })
    }

    #[log_error]
    pub fn get_block_id_by_height(
        &self,
        height: BlockHeight,
    ) -> Result<Option<Id<GenBlock>>, PropertyQueryError> {
        self.db_tx.get_block_id_by_height(height).map_err(PropertyQueryError::from)
    }

    #[log_error]
    pub fn get_existing_block_id_by_height(
        &self,
        height: BlockHeight,
    ) -> Result<Id<GenBlock>, PropertyQueryError> {
        self.get_block_id_by_height(height)?
            .ok_or(PropertyQueryError::BlockForHeightNotFound(height))
    }

    #[log_error]
    pub fn get_block(&self, block_id: &Id<Block>) -> Result<Option<Block>, PropertyQueryError> {
        self.db_tx.get_block(block_id).map_err(PropertyQueryError::from)
    }

    /// (experimental) Per-transaction fees of a mainchain block, as persisted
    /// at connect time. None if the block predates fee persistence.
    pub fn get_block_tx_fees(
        &self,
        block_id: &Id<Block>,
    ) -> Result<Option<BlockTxFees>, PropertyQueryError> {
        self.db_tx.get_block_tx_fees(block_id).map_err(PropertyQueryError::from)
    }

    #[log_error]
    pub fn get_encoded_block(
        &self,
        block_id: &Id<Block>,
    ) -> Result<Option<Vec<u8>>, PropertyQueryError> {
        self.db_tx.get_encoded_block(block_id).map_err(PropertyQueryError::from)
    }

    #[log_error]
    pub fn block_exists(&self, block_id: &Id<Block>) -> Result<bool, PropertyQueryError> {
        self.db_tx.block_exists(block_id).map_err(PropertyQueryError::from)
    }

    #[log_error]
    pub fn get_block_header(
        &self,
        block_id: &Id<Block>,
    ) -> Result<Option<SignedBlockHeader>, PropertyQueryError> {
        Ok(self.db_tx.get_block_header(block_id)?)
    }

    #[log_error]
    pub fn is_block_in_main_chain(
        &self,
        block_id: &Id<GenBlock>,
    ) -> Result<bool, PropertyQueryError> {
        self.get_block_height_in_main_chain(block_id).map(|ht| ht.is_some())
    }

    #[log_error]
    pub fn get_min_height_with_allowed_reorg(&self) -> Result<BlockHeight, PropertyQueryError> {
        Ok(self.db_tx.get_min_height_with_allowed_reorg()?.unwrap_or(0.into()))
    }

    #[log_error]
    pub fn get_ancestor(
        &self,
        block_index: &GenBlockIndex,
        target_height: BlockHeight,
    ) -> Result<GenBlockIndex, GetAncestorError> {
        block_index_ancestor_getter(
            gen_block_index_getter,
            &self.db_tx,
            self.chain_config,
            block_index.into(),
            target_height,
        )
    }

    /// Obtain the last common ancestor between the specified blocks.
    #[log_error]
    pub fn last_common_ancestor(
        &self,
        first_block_index: &GenBlockIndex,
        second_block_index: &GenBlockIndex,
    ) -> Result<GenBlockIndex, PropertyQueryError> {
        let mut first_block_index = first_block_index.clone();
        let mut second_block_index = second_block_index.clone();
        match first_block_index.block_height().cmp(&second_block_index.block_height()) {
            std::cmp::Ordering::Greater => {
                first_block_index =
                    self.get_ancestor(&first_block_index, second_block_index.block_height())?;
            }
            std::cmp::Ordering::Less => {
                second_block_index =
                    self.get_ancestor(&second_block_index, first_block_index.block_height())?;
            }
            std::cmp::Ordering::Equal => {}
        }

        loop {
            match (&first_block_index, &second_block_index) {
                _ if first_block_index.block_id() == second_block_index.block_id() => {
                    break Ok(first_block_index);
                }
                (GenBlockIndex::Block(first_blkidx), GenBlockIndex::Block(second_blkidx)) => {
                    first_block_index = self.get_previous_block_index(first_blkidx)?;
                    second_block_index = self.get_previous_block_index(second_blkidx)?;
                }
                _ => panic!("Chain iteration not in lockstep"),
            }
        }
    }

    /// Obtain the last common ancestor between the specified block and the tip of the main chain.
    ///
    /// Note: if the block is itself on the main chain, its own index will be returned, not parent's.
    // TODO: unlike its generic counterpart above, this function may be optimized by taking jumps
    // via get_ancestor instead of the block-by-block iteration (because here the other chain is
    // the main chain and we can always check whether we've reached it).
    #[log_error]
    pub fn last_common_ancestor_in_main_chain(
        &self,
        block_index: &GenBlockIndex,
    ) -> Result<GenBlockIndex, PropertyQueryError> {
        let best_block_index = self.get_best_block_index()?;
        self.last_common_ancestor(block_index, &best_block_index)
    }

    // Note: this function will return Some for NFTs only, because the data is only written
    // for NFTs. This is decided by `token_issuance_cache::has_tokens_issuance_to_cache`.
    #[log_error]
    pub fn get_token_aux_data(
        &self,
        token_id: &TokenId,
    ) -> Result<Option<TokenAuxiliaryData>, PropertyQueryError> {
        self.db_tx.get_token_aux_data(token_id).map_err(PropertyQueryError::from)
    }

    // Note: same as get_token_aux_data, this only works for NFTs, for the same reason.
    #[log_error]
    pub fn get_token_id_from_issuance_tx(
        &self,
        tx_id: &Id<Transaction>,
    ) -> Result<Option<TokenId>, PropertyQueryError> {
        self.db_tx.get_token_id(tx_id).map_err(PropertyQueryError::from)
    }

    #[log_error]
    pub fn get_header_from_height(
        &self,
        height: BlockHeight,
    ) -> Result<Option<SignedBlockHeader>, PropertyQueryError> {
        let id = self.get_existing_block_id_by_height(height)?;
        let id = id
            .classify(self.chain_config)
            .chain_block_id()
            .ok_or(PropertyQueryError::GenesisHeaderRequested)
            .log_err()?;
        Ok(self.get_block_index(&id)?.map(|block_index| block_index.into_block_header()))
    }

    #[log_error]
    pub fn get_block_reward(
        &self,
        block_index: &BlockIndex,
    ) -> Result<Option<BlockReward>, PropertyQueryError> {
        Ok(self.db_tx.get_block_reward(block_index)?)
    }

    #[log_error]
    pub fn get_epoch_data(
        &self,
        epoch_index: EpochIndex,
    ) -> Result<Option<EpochData>, PropertyQueryError> {
        self.db_tx.get_epoch_data(epoch_index).map_err(PropertyQueryError::from)
    }

    #[log_error]
    pub fn get_account_nonce_count(
        &self,
        account: &AccountType,
    ) -> Result<Option<AccountNonce>, PropertyQueryError> {
        self.db_tx.get_account_nonce_count(account).map_err(PropertyQueryError::from)
    }

    #[log_error]
    pub fn get_block_height_in_main_chain(
        &self,
        id: &Id<GenBlock>,
    ) -> Result<Option<BlockHeight>, PropertyQueryError> {
        let gen_id = id;
        let id = match gen_id.classify(self.chain_config) {
            GenBlockId::Block(id) => id,
            GenBlockId::Genesis(_) => return Ok(Some(BlockHeight::zero())),
        };

        if let Some(block_index) = self.get_block_index(&id)? {
            let mainchain_block_id = self.get_block_id_by_height(block_index.block_height())?;

            // Note: this function may be called when the chain is still empty, so we don't unwrap
            // mainchain_block_id and wrap gen_id instead.
            if mainchain_block_id.as_ref() == Some(gen_id) {
                return Ok(Some(block_index.block_height()));
            }
        }
        Ok(None)
    }

    // Get indexes for a new longest chain
    #[log_error]
    fn get_new_chain(
        &self,
        new_tip_block_index: &BlockIndex,
    ) -> Result<Vec<BlockIndex>, PropertyQueryError> {
        let mut result = Vec::new();
        let mut block_index = new_tip_block_index.clone();
        while !self.is_block_in_main_chain(&(*block_index.block_id()).into())? {
            result.push(block_index.clone());
            block_index = match self.get_previous_block_index(&block_index)? {
                GenBlockIndex::Genesis(_) => break,
                GenBlockIndex::Block(blkidx) => blkidx,
            }
        }
        result.reverse();
        Ok(result)
    }

    fn enforce_checkpoint_impl(
        &self,
        height: BlockHeight,
        expected: &Id<GenBlock>,
        given: &Id<GenBlock>,
    ) -> Result<(), CheckBlockError> {
        if given != expected {
            // Note: we only log the mismatch if we're going to ignore it (because if it's
            // not ignored, we'll log the error anyway).
            if self.chainstate_config.checkpoints_mismatch_allowed() {
                log::warn!(
                    "Checkpoint mismatch at height {}, expected: {:x}, actual: {:x}",
                    height,
                    expected,
                    given,
                );
            } else {
                return Err(CheckBlockError::CheckpointMismatch {
                    height,
                    expected: *expected,
                    given: *given,
                });
            }
        }

        Ok(())
    }

    // If the header height is at an exact checkpoint height, check that the block id matches the checkpoint id.
    // Return true if the header height is at an exact checkpoint height.
    fn enforce_exact_checkpoint_assuming_height(
        &self,
        header: &SignedBlockHeader,
        header_height: BlockHeight,
    ) -> Result<bool, CheckBlockError> {
        if let Some(expected_id) =
            self.chain_config.height_checkpoints().checkpoint_at_height(&header_height)
        {
            self.enforce_checkpoint_impl(header_height, expected_id, &header.get_id().into())?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Enforce checkpoints for the passed header.
    /// The header's parent block must be known.
    #[log_error(level = "trace")]
    fn enforce_checkpoints(&self, header: &SignedBlockHeader) -> Result<(), CheckBlockError> {
        let prev_block_index = self.get_previous_block_index(header)?;
        let current_height = prev_block_index.block_height().next_height();

        if self.enforce_exact_checkpoint_assuming_height(header, current_height)? {
            return Ok(());
        }

        // The block height does not match a checkpoint height; we need to check that
        // an ancestor block id matches the checkpoint id.
        let (expected_checkpoint_height, expected_checkpoint_id) = self
            .chain_config
            .height_checkpoints()
            .parent_checkpoint_to_height(current_height);

        let parent_checkpoint_block_index =
            self.get_ancestor(&prev_block_index, expected_checkpoint_height)?;
        let parent_checkpoint_id = parent_checkpoint_block_index.block_id();

        self.enforce_checkpoint_impl(
            expected_checkpoint_height,
            &expected_checkpoint_id,
            &parent_checkpoint_id,
        )?;
        Ok(())
    }

    /// Enforce checkpoints for `headers_to_check`.
    /// The parent block of `checked_header` must be known.
    /// Headers in `headers_to_check` must be connected to each other and to `checked_header`.
    #[log_error]
    pub fn enforce_checkpoints_for_header_chain(
        &self,
        checked_header: &SignedBlockHeader,
        headers_to_check: &[SignedBlockHeader],
    ) -> Result<(), BlockError> {
        let checked_header_height = {
            let prev_block_index = self
                .get_previous_block_index(checked_header)
                .map_err(BlockError::PropertyQueryError)?;
            prev_block_index.block_height().next_height()
        };

        for (cur_header_idx, (prev_header, cur_header)) in std::iter::once(checked_header)
            .chain(headers_to_check.iter())
            .tuple_windows()
            .enumerate()
        {
            let prev_header_id: Id<GenBlock> = prev_header.get_id().into();
            if cur_header.prev_block_id() != &prev_header_id {
                // The caller should enforce this.
                debug_assert!(false);
                return Err(BlockError::InvariantErrorDisconnectedHeaders);
            }

            let cur_header_height = (checked_header_height
                + BlockDistance::new(cur_header_idx as i64 + 1))
            .expect("BlockHeight limit reached");

            self.enforce_exact_checkpoint_assuming_height(cur_header, cur_header_height)?;
        }

        Ok(())
    }

    #[log_error(level = "trace")]
    fn check_block_height_vs_max_reorg_depth(
        &self,
        header: &SignedBlockHeader,
    ) -> Result<(), CheckBlockError> {
        let prev_block_index = self.get_previous_block_index(header)?;
        let common_ancestor_height =
            self.last_common_ancestor_in_main_chain(&prev_block_index)?.block_height();
        let min_allowed_height = self.get_min_height_with_allowed_reorg()?;

        if common_ancestor_height < min_allowed_height {
            let tip_block_height = self.get_best_block_index()?.block_height();

            return Err(CheckBlockError::AttemptedToAddBlockBeforeReorgLimit {
                common_ancestor_height,
                tip_block_height,
                min_allowed_height,
            });
        }

        Ok(())
    }

    /// Return Ok(parent_block_index) if the specified block has a valid parent and an error otherwise.
    #[log_error(level = "trace")]
    pub fn check_block_parent(
        &self,
        block_header: &SignedBlockHeader,
    ) -> Result<GenBlockIndex, CheckBlockError> {
        let parent_block_id = block_header.prev_block_id();
        let parent_block_index = self.get_gen_block_index(parent_block_id)?.ok_or_else(|| {
            CheckBlockError::ParentBlockMissing {
                block_id: block_header.block_id(),
                parent_block_id: *parent_block_id,
            }
        })?;

        ensure!(
            parent_block_index.status().is_ok(),
            CheckBlockError::InvalidParent {
                block_id: block_header.block_id(),
                parent_block_id: *parent_block_id,
            }
        );

        Ok(parent_block_index)
    }

    /// This function is intended to be used in check_block and check_block_header.
    ///
    /// Return true if the block already exists in the chainstate and has an "ok" status
    /// with the validation stage CheckBlockOk or later.
    /// If it has a non-"ok" status, return an error.
    /// If the block is new, or if its validation stage is below CheckBlockOk (i.e. it's Unchecked),
    /// return false.
    fn skip_check_block_because_block_exists_and_is_checked(
        &self,
        block_id: &Id<Block>,
    ) -> Result<bool, CheckBlockError> {
        if let Some(block_index) = self.get_block_index(block_id)? {
            let status = block_index.status();

            if status.is_ok() {
                let checked = status.last_valid_stage() >= BlockValidationStage::CheckBlockOk;
                Ok(checked)
            } else {
                Err(CheckBlockError::InvalidBlockAlreadyProcessed(*block_id))
            }
        } else {
            Ok(false)
        }
    }

    #[log_error]
    pub fn check_block_header(&self, header: &SignedBlockHeader) -> Result<(), CheckBlockError> {
        let header = WithId::new(header);
        if self.skip_check_block_because_block_exists_and_is_checked(WithId::id(&header))? {
            return Ok(());
        }

        self.check_block_header_impl(&header)
    }

    fn check_block_header_impl(
        &self,
        header: &WithId<&SignedBlockHeader>,
    ) -> Result<(), CheckBlockError> {
        let parent_block_index = self.check_block_parent(header)?;
        self.check_header_size(header)?;
        self.enforce_checkpoints(header)?;
        self.check_block_height_vs_max_reorg_depth(header)?;

        let utxos_db = UtxosDB::new(&self.db_tx);
        let pos_db = PoSAccountingDB::<_, TipStorageTag>::new(&self.db_tx);

        let is_pos = match header.consensus_data() {
            ConsensusData::None | ConsensusData::PoW(_) => false,
            ConsensusData::PoS(_) => true,
        };
        let (utxos_cache, pos_delta, epoch_data_cache) = if is_pos {
            // Validating PoS blocks in branches requires utxo set, accounting info and epoch data
            // that should be updated by doing a reorg beforehand.
            // It will be a no-op for attaching a block to the tip.
            let (verifier_delta, consumed_epoch_data) =
                self.reorganize_in_memory(header.header().prev_block_id())?;
            let (consumed_utxos, consumed_deltas) = verifier_delta.consume();

            let utxos_cache =
                UtxosCache::from_data(&utxos_db, consumed_utxos).expect("should not fail");
            let pos_delta = PoSAccountingDelta::from_data(&pos_db, consumed_deltas);
            let epoch_data_cache = EpochDataCache::from_data(&self.db_tx, consumed_epoch_data);
            (utxos_cache, pos_delta, epoch_data_cache)
        } else {
            let utxos_cache = UtxosCache::new(&utxos_db).map_err(CheckBlockError::StorageError)?;
            let pos_delta = PoSAccountingDelta::new(&pos_db);
            let epoch_data_cache = EpochDataCache::new(&self.db_tx);
            (utxos_cache, pos_delta, epoch_data_cache)
        };

        consensus::validate_consensus(
            self.chain_config,
            header,
            self,
            &epoch_data_cache,
            &utxos_cache,
            &pos_delta,
        )
        .map_err(CheckBlockError::ConsensusVerificationFailed)
        .log_lvl(log::Level::Trace)?;

        // This enforces the minimum accepted timestamp for the block. Depending on the consensus algorithm,
        // there might be extra checks. For example, PoS requires the timestamp to be greater the previous
        // block's timestamp.
        let median_time_past = calculate_median_time_past(self, header.prev_block_id())?;
        ensure!(
            header.timestamp() >= median_time_past,
            CheckBlockError::BlockTimeOrderInvalid {
                block_id: *WithId::id(header),
                block_timestamp: header.timestamp(),
                median_time_past,
            },
        );

        let max_future_offset = self
            .chain_config
            .max_future_block_time_offset(parent_block_index.block_height().next_height());
        let current_time = self.current_time();
        let current_time_as_secs = current_time.as_duration_since_epoch();
        let block_timestamp = header.timestamp();
        ensure!(
            block_timestamp.as_duration_since_epoch() <= current_time_as_secs + max_future_offset,
            CheckBlockError::BlockFromTheFuture {
                block_id: *WithId::id(header),
                block_timestamp,
                current_time
            },
        );
        Ok(())
    }

    #[log_error(level = "trace")]
    fn check_block_reward_maturity_settings(&self, block: &Block) -> Result<(), CheckBlockError> {
        block
            .block_reward()
            .outputs()
            .iter()
            .enumerate()
            .try_for_each(|(index, output)| {
                let required = match block.consensus_data() {
                    ConsensusData::None => {
                        self.chain_config.empty_consensus_reward_maturity_block_count()
                    }
                    ConsensusData::PoW(_) => {
                        self.chain_config.get_proof_of_work_config().reward_maturity_distance()
                    }
                    ConsensusData::PoS(_) => BlockCount::new(0),
                };

                match block.consensus_data() {
                    ConsensusData::None | ConsensusData::PoW(_) => match output {
                        TxOutput::LockThenTransfer(_, _, tl) => {
                            let outpoint = UtxoOutPoint::new(block.get_id().into(), index as u32);
                            tx_verifier::timelock_check::check_output_maturity_setting(
                                tl, required, outpoint,
                            )
                            .map_err(|source| {
                                CheckBlockError::BlockRewardMaturityError {
                                    block_id: block.get_id(),
                                    source,
                                }
                            })
                        }
                        TxOutput::Transfer(_, _)
                        | TxOutput::CreateStakePool(_, _)
                        | TxOutput::ProduceBlockFromStake(_, _)
                        | TxOutput::Burn(_)
                        | TxOutput::CreateDelegationId(_, _)
                        | TxOutput::DelegateStaking(_, _)
                        | TxOutput::IssueFungibleToken(_)
                        | TxOutput::IssueNft(_, _, _)
                        | TxOutput::DataDeposit(_)
                        | TxOutput::Htlc(_, _)
                        | TxOutput::CreateOrder(_) => Err(
                            CheckBlockError::InvalidBlockRewardOutputType(block.get_id()),
                        ),
                    },
                    ConsensusData::PoS(_) => {
                        match output {
                            // The output can be reused in block reward right away
                            TxOutput::ProduceBlockFromStake(_, _) => Ok(()),
                            TxOutput::Transfer(_, _)
                            | TxOutput::LockThenTransfer(_, _, _)
                            | TxOutput::CreateStakePool(_, _)
                            | TxOutput::Burn(_)
                            | TxOutput::CreateDelegationId(_, _)
                            | TxOutput::DelegateStaking(_, _)
                            | TxOutput::IssueFungibleToken(_)
                            | TxOutput::IssueNft(_, _, _)
                            | TxOutput::DataDeposit(_)
                            | TxOutput::Htlc(_, _)
                            | TxOutput::CreateOrder(_) => Err(
                                CheckBlockError::InvalidBlockRewardOutputType(block.get_id()),
                            ),
                        }
                    }
                }
            })
    }

    #[log_error(level = "trace")]
    fn check_header_size(&self, header: &SignedBlockHeader) -> Result<(), BlockSizeError> {
        let size = header.header_size();
        ensure!(
            size <= self.chain_config.max_block_header_size(),
            BlockSizeError::Header(size, self.chain_config.max_block_header_size())
        );

        Ok(())
    }

    #[log_error(level = "trace")]
    fn check_block_size(&self, block: &Block) -> Result<(), BlockSizeError> {
        let block_size = block.block_size();

        ensure!(
            block_size.size_from_header() <= self.chain_config.max_block_header_size(),
            BlockSizeError::Header(
                block_size.size_from_header(),
                self.chain_config.max_block_header_size()
            )
        );

        ensure!(
            block_size.size_from_txs() <= self.chain_config.max_block_size_from_std_scripts(),
            BlockSizeError::SizeOfTxs(
                block_size.size_from_txs(),
                self.chain_config.max_block_size_from_std_scripts()
            )
        );

        ensure!(
            block_size.size_from_smart_contracts()
                <= self.chain_config.max_block_size_from_smart_contracts(),
            BlockSizeError::SizeOfSmartContracts(
                block_size.size_from_smart_contracts(),
                self.chain_config.max_block_size_from_smart_contracts()
            )
        );

        Ok(())
    }

    #[log_error(level = "trace")]
    fn check_duplicate_inputs(&self, block: &Block) -> Result<(), CheckBlockTransactionsError> {
        // Reject the block if it has duplicate inputs, with the exception of v1 FillOrder inputs,
        // which can't be unique (because they only contain the order id and the amount).
        // Note that this is a precaution "inspired" by the Bitcoin vulnerability CVE-2018-17144.
        // I.e. even if this check is removed, the corresponding erroneous conditions (like spending
        // the same UTXO twice or concluding an already concluded order) should be captured elsewhere.
        let mut block_unique_inputs = BTreeSet::new();
        for tx in block.transactions() {
            for input in tx.inputs() {
                let must_be_unique = match input {
                    TxInput::Utxo(_) | TxInput::Account(_) | TxInput::AccountCommand(_, _) => true,
                    TxInput::OrderAccountCommand(cmd) => match cmd {
                        OrderAccountCommand::FillOrder(_, _) => false,
                        | OrderAccountCommand::FreezeOrder(_)
                        | OrderAccountCommand::ConcludeOrder(_) => true,
                    },
                };

                if must_be_unique {
                    ensure!(
                        block_unique_inputs.insert(input),
                        CheckBlockTransactionsError::DuplicateInputInBlock(block.get_id())
                    );
                }
            }
        }
        Ok(())
    }

    #[log_error(level = "trace")]
    fn check_transactions(
        &self,
        block: &Block,
        block_height: BlockHeight,
    ) -> Result<(), CheckBlockTransactionsError> {
        for tx in block.transactions() {
            tx_verifier::check_transaction(self.chain_config, block_height, tx)?;
        }

        // Note: duplicate txs are detected through duplicate inputs
        self.check_duplicate_inputs(block)?;

        Ok(())
    }

    #[log_error]
    fn get_block_from_index(
        &self,
        block_index: &BlockIndex,
    ) -> Result<Option<Block>, chainstate_storage::Error> {
        self.db_tx.get_block(block_index.block_id())
    }

    #[log_error(level = "trace")]
    pub fn check_block(&self, block: &WithId<Block>) -> Result<(), CheckBlockError> {
        let header_with_id = WithId::as_sub_obj(block);
        if self.skip_check_block_because_block_exists_and_is_checked(WithId::id(&header_with_id))? {
            return Ok(());
        }

        self.check_block_header_impl(&header_with_id)?;

        // Check that the body matches the header before any other check that depends on the
        // body, so that a block with a valid header and a tampered body is always reported as
        // a merkle root mismatch (which doesn't invalidate the block id) rather than as some
        // other body-dependent error (which would).
        let merkle_proxy = block
            .body()
            .merkle_tree_proxy()
            .map_err(|e| CheckBlockError::MerkleRootCalculationFailed(block.get_id(), e))
            .log_err()?;

        {
            // Merkle root
            let merkle_tree_root = block.merkle_root();
            ensure!(
                merkle_tree_root == merkle_proxy.merkle_tree().root(),
                CheckBlockError::MerkleRootMismatch {
                    block_id: block.get_id()
                }
            );
        }
        {
            // Witness merkle root
            let witness_merkle_root = block.witness_merkle_root();
            ensure!(
                witness_merkle_root == merkle_proxy.witness_merkle_tree().root(),
                CheckBlockError::MerkleRootMismatch {
                    block_id: block.get_id()
                }
            );
        }

        self.check_block_size(block).map_err(CheckBlockError::BlockSizeError)?;

        self.check_block_reward_maturity_settings(block)?;

        let prev_block_height = self
            .get_gen_block_index(&block.prev_block_id())?
            .ok_or_else(|| PropertyQueryError::PrevBlockIndexNotFound {
                block_id: block.get_id(),
                prev_block_id: block.prev_block_id(),
            })?
            .block_height();

        self.check_transactions(block, prev_block_height.next_height())
            .map_err(CheckBlockError::CheckTransactionFailed)?;

        Ok(())
    }

    #[log_error(level = "trace")]
    fn get_block_proof(
        &self,
        prev_block_timestamp: BlockTimestamp,
        block: &Block,
    ) -> Result<Uint256, BlockError> {
        block
            .header()
            .consensus_data()
            .get_block_proof(prev_block_timestamp, block.timestamp())
            .ok_or_else(|| BlockError::BlockProofCalculationError(block.get_id()))
    }

    #[log_error]
    pub fn get_mainchain_blocks_list(&self) -> Result<Vec<Id<Block>>, PropertyQueryError> {
        let id_from_height = |block_height: u64| -> Result<Id<Block>, PropertyQueryError> {
            let block_height: BlockHeight = block_height.into();
            let block_id = self
                .get_block_id_by_height(block_height)?
                .ok_or(PropertyQueryError::BlockForHeightNotFound(block_height))?;
            let block_id = block_id.classify(self.chain_config).chain_block_id().ok_or(
                PropertyQueryError::InvariantErrorGenesisAtNonZeroHeight(block_height),
            )?;
            Ok(block_id)
        };

        let best_block_index = self.get_best_block_index()?;
        let best_height = best_block_index.block_height();
        let best_height_int: u64 = best_height.into();
        let mut result = Vec::with_capacity(best_height_int as usize);
        for block_height in 1..=best_height_int {
            result.push(id_from_height(block_height).log_err()?);
        }
        Ok(result)
    }

    #[log_error]
    pub fn get_block_id_tree_as_list(&self) -> Result<Vec<Id<Block>>, PropertyQueryError> {
        self.get_higher_block_ids_sorted_by_height(0.into())
    }

    /// Return ids of all blocks with height bigger or equal to the specified one,
    /// sorted by height (lower first).
    // TODO: this function iterates over all block indices in the DB, which is too expensive
    // for places where it's currently used (such as block invalidation or best chain selection).
    // We need either to optimize it or replace it with some other solution.
    // See https://github.com/mintlayer/mintlayer-core/issues/1033, item #5.
    #[log_error]
    pub fn get_higher_block_ids_sorted_by_height(
        &self,
        start_from: BlockHeight,
    ) -> Result<Vec<Id<Block>>, PropertyQueryError> {
        let block_tree_map = self.db_tx.get_block_tree_by_height(start_from)?;
        let result = block_tree_map.into_values().flatten().collect();
        Ok(result)
    }

    /// Collect block indices corresponding to the branch starting at root_block_id.
    /// The first block index in the result will correspond to root_block_id.
    #[log_error]
    pub fn collect_block_indices_in_branch(
        &self,
        root_block_id: &Id<Block>,
    ) -> Result<Vec<BlockIndex>, PropertyQueryError> {
        let root_block_index = self.get_existing_block_index(root_block_id)?;

        let next_block_height = root_block_index.block_height().next_height();
        let maybe_descendant_block_ids =
            self.get_higher_block_ids_sorted_by_height(next_block_height)?;

        let mut result = Vec::new();
        let mut seen_block_ids = BTreeSet::new();
        seen_block_ids.insert(*root_block_index.block_id());
        result.push(root_block_index);

        for cur_block_id in maybe_descendant_block_ids {
            let cur_block_index = self.get_existing_block_index(&cur_block_id)?;

            let prev_block_id = cur_block_index
                .prev_block_id()
                .classify(self.chain_config)
                .chain_block_id()
                .expect("Genesis at non-zero height");

            if seen_block_ids.contains(&prev_block_id) {
                result.push(cur_block_index);
                seen_block_ids.insert(cur_block_id);
            }
        }

        Ok(result)
    }

    #[log_error(level = "trace")]
    pub fn create_block_index_for_new_block(
        &self,
        block: &WithId<Block>,
        block_status: BlockStatus,
    ) -> Result<BlockIndex, BlockError> {
        let prev_block_id = block.header().prev_block_id();
        let prev_block_index = self
            .get_gen_block_index(prev_block_id)
            .map_err(|err| BlockError::BlockIndexQueryError(*prev_block_id, err))?
            .ok_or(BlockError::PrevBlockNotFoundForNewBlock(block.get_id()))?;

        // Set the block height
        let height = prev_block_index.block_height().next_height();

        let some_ancestor = {
            let skip_ht = get_skip_height(height);
            let err = |_| panic!("Ancestor retrieval failed for block: {}", block.get_id());
            self.get_ancestor(&prev_block_index, skip_ht).unwrap_or_else(err).block_id()
        };

        let chain_transaction_count =
            prev_block_index.chain_transaction_count() + block.transactions().len() as u128;

        // Set Time Max
        let chain_time_max =
            std::cmp::max(prev_block_index.chain_timestamps_max(), block.timestamp());

        let current_block_proof =
            self.get_block_proof(prev_block_index.block_timestamp(), block)?;

        // Set Chain Trust
        let prev_block_chaintrust: Uint256 = prev_block_index.chain_trust();
        let chain_trust = (prev_block_chaintrust + current_block_proof)
            .expect("Chain trust growth is locally controlled. This can't happen.");
        let block_index = BlockIndex::new(
            block,
            chain_trust,
            some_ancestor,
            height,
            chain_time_max,
            chain_transaction_count,
            block_status,
        );
        Ok(block_index)
    }

    #[log_error]
    pub fn get_stake_pool_balances_at_heights(
        &self,
        pool_ids: &[PoolId],
        min_height: BlockHeight,
        max_height: BlockHeight,
    ) -> Result<BTreeMap<BlockHeight, BTreeMap<PoolId, NonZeroPoolBalances>>, BlockError> {
        let best_block_index =
            self.get_best_block_index().map_err(BlockError::PropertyQueryError)?;
        let best_block_height = best_block_index.block_height();

        ensure!(
            min_height <= max_height && max_height <= best_block_height,
            BlockError::UnexpectedHeightRange(min_height, max_height)
        );

        // This will track ids of pools that have non-zero balance above the current height.
        let mut pool_ids_that_had_balance = BTreeSet::new();
        // If a pool has no balance at a certain height but it's known to have one
        // at a bigger height, it means that it is created above that height,
        // so there is no point in checking its balance below it.
        // Such pool ids will be removed from the set; if the set becomes empty, we'll stop
        // iterating, to avoid performing useless reorgs.
        let mut pool_ids = pool_ids.iter().copied().collect::<BTreeSet<_>>();

        let mut height_map = BTreeMap::new();

        let max_height = if max_height == best_block_height {
            let pos_db = PoSAccountingDB::new(&self);
            let balances_at_tip =
                Self::collect_pool_balances(pool_ids.iter(), &pos_db, best_block_height)?;
            if !balances_at_tip.is_empty() {
                height_map.insert(best_block_height, balances_at_tip);
            }

            if max_height == min_height {
                return Ok(height_map);
            }

            max_height.prev_height().expect("max_height can't be zero at this point")
        } else {
            max_height
        };

        let lowest_block_id = self
            .get_existing_block_id_by_height(min_height)
            .map_err(BlockError::PropertyQueryError)?;

        self.disconnect_tip_in_memory_until(
            &lowest_block_id,
            |disconnected_block_index, tx_verifier, _| -> Result<_, BlockError> {
                let cur_height = disconnected_block_index
                    .block_height()
                    .prev_height()
                    .expect("Genesis can't be disconnected");
                assert!(cur_height >= min_height);

                let pos_db = PoSAccountingDB::new(&tx_verifier);
                let balances = Self::collect_pool_balances(pool_ids.iter(), &pos_db, cur_height)?;

                pool_ids.retain(|pool_id| {
                    // We didn't see this pool having balance yet.
                    !pool_ids_that_had_balance.contains(pool_id) ||
                    // We did see this pool having balance and it still does.
                    balances.contains_key(pool_id)
                });

                pool_ids_that_had_balance.extend(balances.keys().copied());

                if cur_height <= max_height && !balances.is_empty() {
                    height_map.insert(cur_height, balances);
                }

                if pool_ids.is_empty() {
                    log::debug!("Stopping iteration early at height {cur_height}");
                    Ok(false)
                } else {
                    Ok(true)
                }
            },
        )?;

        Ok(height_map)
    }

    #[log_error]
    fn collect_pool_balances<'b>(
        pool_ids: impl Iterator<Item = &'b PoolId>,
        pos_accounting_view: &impl PoSAccountingView,
        assumed_bb_height: BlockHeight,
    ) -> Result<BTreeMap<PoolId, NonZeroPoolBalances>, BlockError> {
        let mut balances = BTreeMap::new();

        for pool_id in pool_ids {
            if let Some(pool_balance) =
                NonZeroPoolBalances::obtain(pool_id, pos_accounting_view, assumed_bb_height)?
            {
                balances.insert(*pool_id, pool_balance);
            }
        }

        Ok(balances)
    }

    /// Panic if block index consistency is violated.
    /// An error is only returned if the checks couldn't be performed for some reason.
    #[log_error]
    pub fn check_consistency(&self) -> Result<(), chainstate_storage::Error> {
        ConsistencyChecker::new(&self.db_tx, self.chain_config)?.check()
    }
}

impl<S: BlockchainStorageWrite, V: TransactionVerificationStrategy> ChainstateRef<'_, S, V> {
    /// Disconnect the blocks of the main chain from the given tip down to, but excluding,
    /// the given block; return the number of blocks disconnected.
    #[log_error]
    pub fn disconnect_until(
        &mut self,
        cur_tip_block_id: &Id<Block>,
        last_to_remain_connected: &Id<GenBlock>,
    ) -> Result<usize, BlockError> {
        let mut block_id_to_disconnect: Id<GenBlock> = (*cur_tip_block_id).into();
        let mut disconnected_count = 0;

        while block_id_to_disconnect != *last_to_remain_connected {
            let cur_block_id = match block_id_to_disconnect.classify(self.chain_config) {
                GenBlockId::Genesis(_) => panic!("Attempt to disconnect genesis"),
                GenBlockId::Block(id) => id,
            };

            let previous_block_index = self.disconnect_tip(Some(&cur_block_id))?;
            block_id_to_disconnect = previous_block_index.block_id();
            disconnected_count += 1;
        }
        Ok(disconnected_count)
    }

    #[log_error(level = "trace")]
    fn reorganize(
        &mut self,
        best_block_id: &Id<GenBlock>,
        new_block_index: &BlockIndex,
        in_memory_block: Option<&WithId<Block>>,
    ) -> Result<Vec<DexTradeInfo>, ReorgError> {
        let new_chain = self
            .get_new_chain(new_block_index)
            .map_err(|e| {
                BlockError::InvariantErrorFailedToFindNewChainPath(
                    (*new_block_index.block_id()).into(),
                    *best_block_id,
                    e,
                )
            })
            .log_lvl(log::Level::Trace)?;
        debug_assert!(!new_chain.is_empty()); // there has to always be at least one new block

        let common_ancestor_id = {
            let err = "This vector cannot be empty since there is at least one block to connect";
            let first_block = new_chain.first().expect(err);
            first_block.prev_block_id()
        };

        // Disconnect the current chain if it is not a genesis
        let disconnected_count =
            if let GenBlockId::Block(best_block_id) = best_block_id.classify(self.chain_config) {
                // Disconnect blocks
                self.disconnect_until(&best_block_id, common_ancestor_id)?
            } else {
                0
            };
        let connected_count = new_chain.len();
        let fork_point_id = *common_ancestor_id;

        // Connect the new chain, keeping the DEX trades of its blocks in connect order
        let mut dex_trades = Vec::new();
        for block_index in new_chain {
            let block_dex_trades = self
                .connect_tip(&block_index, in_memory_block)
                .map_err(|err| ReorgError::ConnectTipFailed(*block_index.block_id(), err))
                .log_lvl(log::Level::Trace)?;
            dex_trades.extend(block_dex_trades);
        }

        // A chain switch is a primary operator signal (wallets, exchanges and indexers follow
        // it), so report it once with the points needed to locate it. The common case of a
        // block extending the tip disconnects nothing and is reported by the new tip line.
        if disconnected_count > 0 {
            log::info!(
                "Chain reorg: disconnected {disconnected_count} block(s) from the main chain starting at tip {} \
                 down to the fork point {}; connected {connected_count} block(s) up to the new tip {} at height {}",
                best_block_id,
                fork_point_id,
                new_block_index.block_id(),
                new_block_index.block_height(),
            );
        }

        Ok(dex_trades)
    }

    #[log_error(level = "trace")]
    fn connect_transactions(
        &mut self,
        block_index: &BlockIndex,
        block: &WithId<Block>,
    ) -> Result<Vec<DexTradeInfo>, BlockError> {
        // The comparison for timelock is done with median_time_past based on BIP-113, i.e., the median time instead of the block timestamp
        let median_time_past = calculate_median_time_past(self, &block.prev_block_id())
            .map_err(BlockError::PropertyQueryError)?;

        let (connected_txs, block_tx_fees, dex_trades) = self
            .tx_verification_strategy
            .connect_block(
                TransactionVerifier::new,
                &*self,
                self.chain_config,
                block_index,
                block,
                median_time_past,
            )
            .log_lvl(log::Level::Trace)?;

        let consumed = connected_txs.consume()?;
        flush_to_storage(self, consumed)?;

        // (experimental) step 9: persist the per-transaction fees computed
        // during connect, for serving to API consumers.
        self.db_tx.set_block_tx_fees(block_index.block_id(), &block_tx_fees)?;

        Ok(dex_trades)
    }

    #[log_error]
    fn disconnect_transactions(&mut self, block: &WithId<Block>) -> Result<(), BlockError> {
        let cached_inputs = self.tx_verification_strategy.disconnect_block(
            TransactionVerifier::new,
            &*self,
            self.chain_config,
            block,
        )?;
        let cached_inputs = cached_inputs.consume()?;
        flush_to_storage(self, cached_inputs)?;

        // (experimental) step 9: the block is no longer on the mainchain; its
        // persisted per-transaction fees are removed with it.
        self.db_tx.del_block_tx_fees(&block.get_id())?;

        Ok(())
    }

    // Connect new block
    #[log_error(level = "trace")]
    fn connect_tip(
        &mut self,
        block_index: &BlockIndex,
        in_memory_block: Option<&WithId<Block>>,
    ) -> Result<Vec<DexTradeInfo>, BlockError> {
        let (block, block_status) = {
            let mut block_status = block_index.status();
            ensure!(
                block_status.is_ok(),
                BlockError::InvariantErrorAttemptToConnectInvalidBlock(
                    (*block_index.block_id()).into()
                )
            );

            // (experimental) step 11: when the block to connect is the one
            // just persisted by the caller, reuse the in-memory copy instead
            // of reading it back from the storage and decoding it.
            let preloaded =
                in_memory_block.filter(|b| b.get_id() == *block_index.block_id()).cloned();

            let block: WithId<Block> = match preloaded {
                Some(block) => block,
                None => self
                    .get_block_from_index(block_index)
                    .map_err(BlockError::StorageError)?
                    .ok_or_else(|| {
                        let id = *block_index.block_id();
                        log::warn!(
                            "Missing block data for block {id} with a valid status {block_status}"
                        );
                        BlockError::BlockDataMissingForValidBlockIndex(id)
                    })
                    .log_lvl(log::Level::Trace)?
                    .into(),
            };

            if block_status.last_valid_stage() < BlockValidationStage::CheckBlockOk {
                self.check_block(&block)?;
                block_status.advance_validation_stage_to(BlockValidationStage::CheckBlockOk);
            }

            (block, block_status)
        };

        let best_block_id = self.get_best_block_id().map_err(BlockError::BestBlockIdQueryError)?;
        utils::ensure!(
            &best_block_id == block_index.prev_block_id(),
            BlockError::InvariantErrorInvalidTip(block.get_id().into()),
        );

        let dex_trades = self.connect_transactions(block_index, &block)?;

        self.db_tx.set_block_id_at_height(
            block_index.block_height(),
            &(*block_index.block_id()).into(),
        )?;
        self.db_tx.set_best_block_id(&(*block_index.block_id()).into())?;

        if block_index.status().last_valid_stage() != BlockValidationStage::FullyChecked {
            let mut block_status = block_status;
            block_status.advance_validation_stage_to(BlockValidationStage::FullyChecked);
            let new_block_index = block_index.clone().with_status(block_status);
            self.set_block_index(&new_block_index)?;
        }

        self.post_connect_tip(block_index, block.as_ref())?;

        Ok(dex_trades)
    }

    /// Does a read-modify-write operation on the database and disconnects a block
    /// by unsetting the `next` pointer.
    /// Returns the previous block (the last block in the main-chain)
    #[log_error]
    fn disconnect_tip(
        &mut self,
        expected_tip_block_id: Option<&Id<Block>>,
    ) -> Result<GenBlockIndex, BlockError> {
        let best_block_id = self
            .get_best_block_id()
            .map_err(BlockError::PropertyQueryError)?
            .classify(self.chain_config)
            .chain_block_id()
            .expect("Cannot disconnect genesis");

        // Optionally, we can double-check that the tip is what we're disconnecting
        if let Some(expected_tip_block_id) = expected_tip_block_id {
            debug_assert_eq!(expected_tip_block_id, &best_block_id);
        }

        let block_index = self
            .get_block_index(&best_block_id)
            .map_err(BlockError::PropertyQueryError)?
            .ok_or(PropertyQueryError::BlockIndexNotFound(best_block_id.into()))
            .map_err(BlockError::PropertyQueryError)?;
        let block = self
            .get_block_from_index(&block_index)?
            .ok_or(PropertyQueryError::BlockNotFound(*block_index.block_id()))
            .map_err(BlockError::PropertyQueryError)?;
        // Disconnect transactions
        self.disconnect_transactions(&block.into())?;
        self.db_tx.set_best_block_id(block_index.prev_block_id())?;
        // Disconnect block
        self.db_tx.del_block_id_at_height(block_index.block_height())?;

        let prev_block_index = self
            .get_previous_block_index(&block_index)
            .map_err(BlockError::PropertyQueryError)?;

        self.post_disconnect_tip(prev_block_index.block_height())?;
        Ok(prev_block_index)
    }

    /// Perform a reorg to the specified block if needed.
    /// Return true if the reorg has been performed, and false otherwise.
    /// The returned DEX trades are those of the blocks connected by the reorg, in connect order.
    #[log_error(level = "trace")]
    pub fn activate_best_chain(
        &mut self,
        new_block_index: &BlockIndex,
        in_memory_block: Option<&WithId<Block>>,
        activation_context: ChainActivationContext,
    ) -> Result<(bool, Vec<DexTradeInfo>), ReorgError> {
        let current_best_block_index =
            self.get_best_block_index().map_err(BlockError::BestBlockIndexQueryError)?;

        if new_block_index.chain_trust() > current_best_block_index.chain_trust() {
            if self.reorg_segment_activation_refused(
                new_block_index,
                &current_best_block_index.block_id(),
                activation_context,
            )? {
                return Ok((false, Vec::new()));
            }
            // Chain trust is higher than the best block
            let dex_trades = self.reorganize(
                &current_best_block_index.block_id(),
                new_block_index,
                in_memory_block,
            )?;
            return Ok((true, dex_trades));
        }

        Ok((false, Vec::new()))
    }

    /// Classifies whether the activation of the candidate chain must be refused
    /// because its new segment consists entirely of duplicate-seal blocks (PoS
    /// consensus proofs that were already seen on other known blocks).
    ///
    /// This is the PoS seal activation gate
    /// (`ChainstateConfig::pos_seal_activation_gate`): it is enabled by default
    /// only on testnet chains and disabled by default elsewhere, it never fires
    /// on the reorgs of the user-initiated block invalidation path, and it is
    /// fail-open: a block that does not yield a well-formed seal (PoW, genesis,
    /// malformed PoS data) is never classified as a duplicate, and a segment that
    /// contains at least one non-duplicate block proceeds under the ordinary
    /// trust comparison.
    ///
    /// A refusal is a no-op: the candidate chain stays stored, valid and
    /// relayable, and every later activation attempt re-runs this classification,
    /// so a refused branch that gains a block with a fresh seal becomes
    /// activatable.
    fn reorg_segment_activation_refused(
        &mut self,
        new_block_index: &BlockIndex,
        best_block_id: &Id<GenBlock>,
        activation_context: ChainActivationContext,
    ) -> Result<bool, ReorgError> {
        if !self.chainstate_config.pos_seal_activation_gate_enabled(self.chain_config) {
            return Ok(false);
        }
        if activation_context.seal_activation_gate_bypassed() {
            log::debug!(
                "Skipping the PoS seal activation gate for the candidate block {} at height {}: the \
                 activation is part of the recovery after a block invalidation",
                new_block_index.block_id(),
                new_block_index.block_height(),
            );
            return Ok(false);
        }

        let new_chain = self
            .get_new_chain(new_block_index)
            .map_err(|e| {
                BlockError::InvariantErrorFailedToFindNewChainPath(
                    (*new_block_index.block_id()).into(),
                    *best_block_id,
                    e,
                )
            })
            .log_err()?;

        if new_chain.is_empty() {
            // Unreachable through the current callers: a candidate with strictly
            // higher trust is never part of the main chain, so the walk to it is
            // non-empty. The gate declines to refuse here; the ordinary path
            // below then enforces its own empty-chain invariant.
            return Ok(false);
        }

        if let Some(sightings) = segment_seals_all_duplicated(&self.db_tx, &new_chain)? {
            // Both a reused-proof attack and an honest same-pool re-seal of an
            // orphaned slot land here; either way the chain stays stored and
            // becomes activatable with its next fresh-seal block. The sightings
            // tell the two apart: a re-seal has one partner block per seal, while
            // a reused proof accumulates partners.
            let mut evidence = sightings
                .iter()
                .take(MAX_REPORTED_SEAL_SIGHTINGS)
                .map(|sighting| sighting.to_string())
                .collect::<Vec<_>>()
                .join("; ");
            // A segment reports one sighting per block, so the evidence is capped to keep
            // the line bounded; the rest are counted.
            let unreported_count = sightings.len().saturating_sub(MAX_REPORTED_SEAL_SIGHTINGS);
            if unreported_count > 0 {
                evidence.push_str(&format!("; ... and {unreported_count} more"));
            }
            log::warn!(
                "Not activating the chain of candidate block {} at height {} (current best \
                 block {}): every block of its new segment ({} blocks) reuses an \
                 already-known PoS consensus proof; the chain stays stored and becomes \
                 activatable with its next fresh-seal block. Evidence ({} duplicate seals): {}",
                new_block_index.block_id(),
                new_block_index.block_height(),
                best_block_id,
                new_chain.len(),
                sightings.len(),
                evidence,
            );
            return Ok(true);
        }

        Ok(false)
    }

    #[log_error]
    pub fn persist_block(&mut self, block: &WithId<Block>) -> Result<(), BlockError> {
        if self.db_tx.block_exists(&block.get_id()).map_err(BlockError::from)? {
            return Err(BlockError::BlockAlreadyExists(block.get_id()));
        }

        self.db_tx.add_block(block).map_err(BlockError::from)
    }

    /// Index the seal of the given block, recording evidence if the seal was already
    /// seen on another block. A no-op if seal duplication tracking is disabled.
    pub fn index_block_seal_if_enabled(
        &mut self,
        block: &WithId<Block>,
        block_height: BlockHeight,
    ) -> Result<(), BlockError> {
        seal_index::index_block_seal_if_enabled(
            self.chainstate_config,
            &mut self.db_tx,
            block,
            block_height,
        )
    }

    #[log_error]
    pub fn set_block_index(&mut self, block_index: &BlockIndex) -> Result<(), BlockError> {
        self.db_tx.set_block_index(block_index).map_err(BlockError::from)
    }

    #[log_error]
    pub fn set_new_block_index(&mut self, block_index: &BlockIndex) -> Result<(), BlockError> {
        if self.db_tx.get_block_index(block_index.block_id())?.is_some() {
            return Err(BlockError::BlockIndexAlreadyExists(*block_index.block_id()));
        }
        self.set_block_index(block_index)
    }

    /// Delete the block index for the specified block id.
    /// Panic if the block is marked as persisted.
    #[log_error]
    pub fn del_block_index_of_non_persisted_block(
        &mut self,
        block_id: &Id<Block>,
    ) -> Result<(), BlockError> {
        if let Some(existing_block_index) = self.db_tx.get_block_index(block_id)? {
            // Note: here we're being extra-cautious about someone mis-using this function, so we only panic in
            // debug mode.
            debug_assert_or_log!(
                !existing_block_index.is_persisted(),
                "Trying to delete a block index for a persisted block {block_id}"
            );

            self.db_tx.del_block_index(block_id)?;
        }
        Ok(())
    }

    /// Update the status of the passed `block_index`.
    /// If a BlockIndex already exists for this block, it must be equal to `block_index`.
    #[log_error]
    pub fn update_block_status(
        &mut self,
        block_index: BlockIndex,
        block_status: BlockStatus,
    ) -> Result<(), BlockError> {
        #[cfg(debug_assertions)]
        if let Some(existing_block_index) = self.db_tx.get_block_index(block_index.block_id())? {
            assert!(existing_block_index.is_identical_to(&block_index));
        }

        self.set_block_index(&block_index.with_status(block_status))
    }

    #[log_error]
    pub fn update_min_height_with_allowed_reorg(&mut self) -> Result<(), BlockError> {
        let stored_min_height = self
            .get_min_height_with_allowed_reorg()
            .map_err(BlockError::MinHeightForReorgQueryError)?;
        let current_tip_height = self
            .get_best_block_index()
            .map_err(BlockError::BestBlockIndexQueryError)?
            .block_height();
        let calculated_min_height =
            calc_min_height_with_allowed_reorg(self.chain_config, current_tip_height);
        self.db_tx
            .set_min_height_with_allowed_reorg(max(stored_min_height, calculated_min_height))?;
        Ok(())
    }

    #[log_error(level = "trace")]
    fn post_connect_tip(&mut self, tip_index: &BlockIndex, tip: &Block) -> Result<(), BlockError> {
        let tip_height = tip_index.block_height();
        epoch_seal::update_epoch_seal(
            &mut self.db_tx,
            self.chain_config,
            epoch_seal::BlockStateEvent::Connect(tip_height),
        )?;
        let mut epoch_data_cache = EpochDataCache::new(&self.db_tx);
        let pos_db = PoSAccountingDB::<_, TipStorageTag>::new(&self.db_tx);
        epoch_seal::update_epoch_data(
            &mut epoch_data_cache,
            &pos_db,
            self.chain_config,
            epoch_seal::BlockStateEventWithIndex::Connect(tip_height, tip),
        )?;

        let consumed_epoch_data = epoch_data_cache.consume();
        consumed_epoch_data.flush(&mut self.db_tx)?;
        Ok(())
    }

    #[log_error]
    fn post_disconnect_tip(&mut self, tip_height: BlockHeight) -> Result<(), BlockError> {
        epoch_seal::update_epoch_seal(
            &mut self.db_tx,
            self.chain_config,
            epoch_seal::BlockStateEvent::Disconnect(tip_height),
        )?;

        if self.chain_config.is_last_block_in_epoch(&tip_height) {
            // If current tip is the last block of the epoch
            // it means that the first block of next epoch was just disconnected
            // and the epoch delta for the next epoch should be deleted.
            // Otherwise its traces can mess up with connection of future blocks.
            let epoch_index = self.chain_config.epoch_index_from_height(&tip_height.next_height());
            self.db_tx.del_accounting_epoch_delta(epoch_index).log_err()?;
        }

        let mut epoch_data_cache = EpochDataCache::new(&self.db_tx);
        let pos_db = PoSAccountingDB::<_, TipStorageTag>::new(&self.db_tx);
        epoch_seal::update_epoch_data(
            &mut epoch_data_cache,
            &pos_db,
            self.chain_config,
            epoch_seal::BlockStateEventWithIndex::Disconnect(tip_height),
        )?;

        let consumed_epoch_data = epoch_data_cache.consume();
        consumed_epoch_data.flush(&mut self.db_tx)?;
        Ok(())
    }
}

fn calc_min_height_with_allowed_reorg(
    chain_config: &ChainConfig,
    current_tip_height: BlockHeight,
) -> BlockHeight {
    let result = current_tip_height - chain_config.max_depth_for_reorg();
    result.unwrap_or(0.into())
}

#[derive(Error, Debug, PartialEq, Eq, Clone)]
pub enum ReorgError {
    #[error("Error connecting block {0}: {1}")]
    ConnectTipFailed(Id<Block>, BlockError),
    #[error("Generic error during reorg: {0}")]
    OtherError(#[from] BlockError),
}

/// The context of a best-chain activation attempt.
///
/// The PoS seal activation gate (see
/// `ChainstateConfig::pos_seal_activation_gate`) never influences chain
/// re-activations driven by the user-initiated block invalidation path: the
/// recovery must be able to re-activate any remaining chain. Block processing
/// is always gated, including during the initial block download, so a syncing
/// node refuses the same all-duplicate segments that its peers refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainActivationContext {
    /// A newly processed block is being connected.
    BlockProcessing,
    /// The best chain is being re-activated after user-initiated block invalidation.
    InvalidationRecovery,
}

impl ChainActivationContext {
    /// Whether the PoS seal activation gate must be bypassed for this activation.
    fn seal_activation_gate_bypassed(&self) -> bool {
        match self {
            ChainActivationContext::BlockProcessing => false,
            ChainActivationContext::InvalidationRecovery => true,
        }
    }
}

/// Classifies whether every block of the given activation segment carries a
/// duplicate-seal PoS consensus proof (a proof already seen on another known
/// block, per the seal duplication index). A block that does not yield a
/// well-formed seal is never classified as a duplicate, and an empty segment is
/// never refused.
///
/// Sightings are permanent: the index is a historical record, so entries are
/// not pruned when a block is invalidated, and the classification does not
/// skip invalidated partner blocks. This is deliberate fail-closed behavior:
/// counting only valid partners would let an attacker make a reused seal look
/// unique again by having one of its twins invalidated, re-opening exactly the
/// trust-inflation construction the gate exists to refuse.
///
/// The gate can refuse an honest chain once, when the segment contains a
/// same-pool same-timestamp re-seal: a pool whose block was orphaned by an
/// earlier-timestamp winner starts its next job at the tip's timestamp plus
/// one and lands on the orphan's slot again, because the VRF output binds the
/// epoch randomness and the timestamp but not the parent. The refused block
/// is stored, and the chain always recovers with its next fresh-seal block.
///
/// Returns one sighting per block of the segment when every block carries a
/// duplicate-seal proof, and `None` otherwise; the sightings are the evidence
/// that the gate reports with its refusal.
fn segment_seals_all_duplicated<S: BlockchainStorageRead>(
    db_tx: &S,
    new_chain: &[BlockIndex],
) -> Result<Option<Vec<DuplicateSealSighting>>, BlockError> {
    if new_chain.is_empty() {
        return Ok(None);
    }

    let mut sightings = Vec::with_capacity(new_chain.len());

    for block_index in new_chain {
        let Some(seal) =
            BlockSeal::from_consensus_data(block_index.block_header().consensus_data())
        else {
            // The block does not yield a well-formed seal, so it cannot be
            // classified as a duplicate and the segment is not fully duplicated.
            return Ok(None);
        };
        let seen_on = match db_tx.get_seal_index_entry(&seal).map_err(BlockError::from)? {
            Some(entry) if entry.is_seen_on_block_other_than(*block_index.block_id()) => entry
                .blocks()
                .iter()
                .copied()
                .filter(|(known_block_id, _)| *known_block_id != *block_index.block_id())
                .collect(),
            _ => return Ok(None),
        };
        sightings.push(DuplicateSealSighting {
            block_id: *block_index.block_id(),
            block_height: block_index.block_height(),
            pool_id: *seal.pool_id(),
            seen_on,
        });
    }
    Ok(Some(sightings))
}

/// The number of duplicate-seal sightings listed in the evidence of a refused activation.
const MAX_REPORTED_SEAL_SIGHTINGS: usize = 5;

/// A block whose PoS consensus proof is already known from the other blocks listed in
/// the seal index; reported with the refusal of the PoS seal activation gate.
struct DuplicateSealSighting {
    block_id: Id<Block>,
    block_height: BlockHeight,
    pool_id: PoolId,
    /// The other blocks that carry the same proof, as recorded in the seal index.
    seen_on: Vec<(Id<Block>, BlockHeight)>,
}

impl std::fmt::Display for DuplicateSealSighting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "block {} at height {} of pool {} (seal also seen on ",
            self.block_id, self.block_height, self.pool_id
        )?;
        // Note: the list is never empty, because the sighting is only collected when the
        // seal is known from a block other than the one being classified.
        let seen_on = self
            .seen_on
            .iter()
            .map(|(block_id, block_height)| format!("block {block_id} at height {block_height}"))
            .collect::<Vec<_>>()
            .join(", ");
        write!(f, "{seen_on})")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct NonZeroPoolBalances {
    total_balance: Amount,
    staker_balance: Amount,
}

impl NonZeroPoolBalances {
    pub fn new(total_balance: Amount, staker_balance: Amount) -> Option<Self> {
        assert!(total_balance >= staker_balance);

        if staker_balance != Amount::ZERO {
            Some(Self {
                total_balance,
                staker_balance,
            })
        } else {
            None
        }
    }

    #[log_error]
    pub fn obtain(
        pool_id: &PoolId,
        pos_accounting_view: &impl PoSAccountingView,
        assumed_bb_height: BlockHeight,
    ) -> Result<Option<Self>, BlockError> {
        let total_balance = pos_accounting_view
            .get_pool_balance(*pool_id)
            .map_err(|_| pos_accounting::Error::ViewFail)?;
        let total_balance = (total_balance > Amount::ZERO).then_some(total_balance);
        let pool_data = pos_accounting_view
            .get_pool_data(*pool_id)
            .map_err(|_| pos_accounting::Error::ViewFail)?;

        match (total_balance, pool_data) {
            (Some(total_balance), Some(pool_data)) => {
                let staker_balance = pool_data.staker_balance()?;

                ensure!(
                    total_balance >= staker_balance,
                    BlockError::InvariantErrorTotalPoolBalanceLessThanStakers {
                        total_balance,
                        staker_balance,
                        pool_id: *pool_id,
                        best_block_height: assumed_bb_height,
                    }
                );

                Ok(NonZeroPoolBalances::new(total_balance, staker_balance))
            }
            (None, None) => Ok(None),
            (Some(_), None) => Err(BlockError::InvariantErrorPoolBalancePresentDataMissing(
                *pool_id,
                assumed_bb_height,
            )),
            (None, Some(_)) => Err(BlockError::InvariantErrorPoolDataPresentBalanceMissing(
                *pool_id,
                assumed_bb_height,
            )),
        }
    }

    pub fn total_balance(&self) -> Amount {
        self.total_balance
    }

    pub fn staker_balance(&self) -> Amount {
        self.staker_balance
    }
}
