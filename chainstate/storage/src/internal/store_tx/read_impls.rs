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

use std::collections::{BTreeMap, BTreeSet};

use super::db;
use chainstate_types::{
    BlockIndex, EpochData, EpochStorageRead, SealedStorageTag, TipStorageTag,
    seal::{BlockSeal, DuplicateSealEvidence, SealIndexEntry},
};
use common::{
    chain::{
        AccountNonce, AccountType, Block, BlockTxFees, DelegationId, GenBlock, OrderId, PoolId,
        Transaction, UtxoOutPoint,
        block::{BlockReward, signed_block_header::SignedBlockHeader},
        config::{EpochIndex, MagicBytes},
        tokens::{TokenAuxiliaryData, TokenId},
    },
    primitives::{Amount, BlockHeight, H256, Id},
};
use orders_accounting::{OrderData, OrdersAccountingStorageRead, OrdersAccountingUndo};
use pos_accounting::{
    DelegationData, DeltaMergeUndo, PoSAccountingDeltaData, PoSAccountingStorageRead,
    PoSAccountingUndo, PoolData,
};
use serialization::{Decode, Encode};
use storage::MakeMapRef;
use tokens_accounting::{TokenAccountingUndo, TokensAccountingStorageRead};
use utils::log_error;
use utxo::{Utxo, UtxosBlockUndo, UtxosStorageRead};

use crate::{BlockchainStorageRead, ChainstateStorageVersion};

use super::well_known;

mod private {
    use super::*;
    use serialization::encoded::Encoded;
    use std::borrow::Cow;

    pub fn block_index_to_block_reward(
        block_index: &BlockIndex,
        block_read_result: storage::Result<Option<Encoded<Cow<'_, [u8]>, Block>>>,
    ) -> crate::Result<Option<BlockReward>> {
        match block_read_result {
            Err(e) => Err(e.into()),
            Ok(None) => Ok(None),
            Ok(Some(block)) => {
                let block = block.bytes();
                let begin = block_index.block_header().encoded_size();
                let encoded_block_reward_begin =
                    block.get(begin..).expect("Block reward outside of block range");
                let block_reward = BlockReward::decode(&mut &*encoded_block_reward_begin)
                    .expect("Invalid block reward encoding in DB");
                Ok(Some(block_reward))
            }
        }
    }

    pub fn filter_delegation_shares_for_poolid(
        pool_id: PoolId,
        iter: impl Iterator<Item = storage::Result<((PoolId, DelegationId), Amount)>>,
    ) -> crate::Result<Option<BTreeMap<DelegationId, Amount>>> {
        let range_start = (pool_id, DelegationId::new(H256::zero()));
        let range_end = (pool_id, DelegationId::new(H256::repeat_byte(0xFF)));
        let range = range_start..=range_end;

        let mut result = BTreeMap::new();
        for item in iter {
            let ((item_pool_id, del_id), v) = item?;
            let key = (item_pool_id, del_id);
            if range.contains(&key) {
                result.insert(del_id, v);
            }
        }
        if result.is_empty() {
            Ok(None)
        } else {
            Ok(Some(result))
        }
    }

    pub fn collect_block_tree_by_height(
        iter: impl Iterator<Item = storage::Result<(Id<Block>, BlockIndex)>>,
        start_from: BlockHeight,
    ) -> crate::Result<BTreeMap<BlockHeight, Vec<Id<Block>>>> {
        let mut result = BTreeMap::<BlockHeight, Vec<Id<Block>>>::new();
        for item in iter {
            let (_, bi) = item?;
            if bi.block_height() >= start_from {
                result.entry(bi.block_height()).or_default().push(*bi.block_id());
            }
        }
        Ok(result)
    }
}

/// Blockchain data storage transaction
impl<B: storage::SharedBackend> BlockchainStorageRead for super::StoreTxRo<'_, B> {
    #[log_error]
    fn get_storage_version(&self) -> crate::Result<Option<ChainstateStorageVersion>> {
        self.read_value::<well_known::StoreVersion>()
    }

    #[log_error]
    fn get_magic_bytes(&self) -> crate::Result<Option<MagicBytes>> {
        self.read_value::<well_known::MagicBytes>()
    }

    #[log_error]
    fn get_chain_type(&self) -> crate::Result<Option<String>> {
        self.read_value::<well_known::ChainType>()
    }

    #[log_error]
    fn get_block_index(&self, id: &Id<Block>) -> crate::Result<Option<BlockIndex>> {
        self.read::<db::DBBlockIndex, _, _>(id)
    }

    /// Get the hash of the best block
    #[log_error]
    fn get_best_block_id(&self) -> crate::Result<Option<Id<GenBlock>>> {
        self.read_value::<well_known::BestBlockId>()
    }

    #[log_error]
    fn get_block(&self, id: &Id<Block>) -> crate::Result<Option<Block>> {
        self.read::<db::DBBlock, _, _>(id)
    }

    #[log_error]
    fn get_encoded_block(&self, id: &Id<Block>) -> crate::Result<Option<Vec<u8>>> {
        self.read_raw::<db::DBBlock, _, _>(id)
    }

    #[log_error]
    fn block_exists(&self, id: &Id<Block>) -> crate::Result<bool> {
        self.entry_exists::<db::DBBlock, _, _>(id)
    }

    #[log_error]
    fn get_block_header(&self, id: &Id<Block>) -> crate::Result<Option<SignedBlockHeader>> {
        let block_index = self.read::<db::DBBlockIndex, _, _>(id)?;
        Ok(block_index.map(|block_index| block_index.into_block_header()))
    }

    #[log_error]
    fn get_block_reward(&self, block_index: &BlockIndex) -> crate::Result<Option<BlockReward>> {
        let store = self.0.get::<db::DBBlock, _>();
        let encoded_block = store.get(block_index.block_id());
        private::block_index_to_block_reward(block_index, encoded_block)
    }

    #[log_error]
    fn get_min_height_with_allowed_reorg(&self) -> crate::Result<Option<BlockHeight>> {
        self.read_value::<well_known::MinHeightForReorg>()
    }

    #[log_error]
    fn get_block_id_by_height(&self, height: BlockHeight) -> crate::Result<Option<Id<GenBlock>>> {
        self.read::<db::DBBlockByHeight, _, _>(height)
    }

    #[log_error]
    fn get_undo_data(&self, id: &Id<Block>) -> crate::Result<Option<UtxosBlockUndo>> {
        self.read::<db::DBUtxosBlockUndo, _, _>(id)
    }

    #[log_error]
    fn get_block_tx_fees(&self, id: &Id<Block>) -> crate::Result<Option<BlockTxFees>> {
        self.read::<db::DBBlockTxFees, _, _>(id)
    }

    #[log_error]
    fn get_token_aux_data(&self, token_id: &TokenId) -> crate::Result<Option<TokenAuxiliaryData>> {
        self.read::<db::DBTokensAuxData, _, _>(&token_id)
    }

    #[log_error]
    fn get_token_id(&self, issuance_tx_id: &Id<Transaction>) -> crate::Result<Option<TokenId>> {
        self.read::<db::DBIssuanceTxVsTokenId, _, _>(&issuance_tx_id)
    }

    #[log_error]
    fn get_tokens_accounting_undo(
        &self,
        id: &Id<Block>,
    ) -> crate::Result<Option<accounting::BlockUndo<TokenAccountingUndo>>> {
        self.read::<db::DBTokensAccountingBlockUndo, _, _>(&id)
    }

    #[log_error]
    fn get_orders_accounting_undo(
        &self,
        id: &Id<Block>,
    ) -> crate::Result<Option<accounting::BlockUndo<OrdersAccountingUndo>>> {
        self.read::<db::DBOrdersAccountingBlockUndo, _, _>(id)
    }

    #[log_error]
    fn get_block_tree_by_height(
        &self,
        start_from: BlockHeight,
    ) -> crate::Result<BTreeMap<BlockHeight, Vec<Id<Block>>>> {
        let map = self.0.get::<db::DBBlockIndex, _>();
        let items = map.try_prefix_iter_decoded(&())?;
        private::collect_block_tree_by_height(items, start_from)
    }

    #[log_error]
    fn get_pos_accounting_undo(
        &self,
        id: &Id<Block>,
    ) -> crate::Result<Option<accounting::BlockUndo<PoSAccountingUndo>>> {
        self.read::<db::DBAccountingBlockUndo, _, _>(id)
    }

    #[log_error]
    fn get_accounting_epoch_delta(
        &self,
        epoch_index: EpochIndex,
    ) -> crate::Result<Option<PoSAccountingDeltaData>> {
        self.read::<db::DBAccountingEpochDelta, _, _>(epoch_index)
    }

    #[log_error]
    fn get_accounting_epoch_undo_delta(
        &self,
        epoch_index: EpochIndex,
    ) -> crate::Result<Option<DeltaMergeUndo>> {
        self.read::<db::DBAccountingEpochDeltaUndo, _, _>(epoch_index)
    }

    #[log_error]
    fn get_account_nonce_count(
        &self,
        account: &AccountType,
    ) -> crate::Result<Option<AccountNonce>> {
        self.read::<db::DBAccountNonceCount, _, _>(account)
    }

    #[log_error]
    fn get_block_map_keys(&self) -> crate::Result<BTreeSet<Id<Block>>> {
        let map = self.0.get::<db::DBBlock, _>();
        let items = map.try_prefix_iter_keys(&())?.collect::<storage::Result<BTreeSet<_>>>()?;
        Ok(items)
    }

    #[log_error]
    fn get_block_index_map(&self) -> crate::Result<BTreeMap<Id<Block>, BlockIndex>> {
        let map = self.0.get::<db::DBBlockIndex, _>();
        let items =
            map.try_prefix_iter_decoded(&())?.collect::<storage::Result<BTreeMap<_, _>>>()?;
        Ok(items)
    }

    #[log_error]
    fn get_block_by_height_map(&self) -> crate::Result<BTreeMap<BlockHeight, Id<GenBlock>>> {
        let map = self.0.get::<db::DBBlockByHeight, _>();
        let items =
            map.try_prefix_iter_decoded(&())?.collect::<storage::Result<BTreeMap<_, _>>>()?;
        Ok(items)
    }

    #[log_error]
    fn get_seal_index_entry(&self, seal: &BlockSeal) -> crate::Result<Option<SealIndexEntry>> {
        self.read::<db::DBSealIndex, _, _>(seal)
    }

    #[log_error]
    fn get_duplicate_seal_evidence(
        &self,
        seal: &BlockSeal,
    ) -> crate::Result<Option<DuplicateSealEvidence>> {
        self.read::<db::DBDuplicateSealEvidence, _, _>(seal)
    }
}

impl<B: storage::SharedBackend> EpochStorageRead for super::StoreTxRo<'_, B> {
    #[log_error]
    fn get_epoch_data(&self, epoch_index: u64) -> crate::Result<Option<EpochData>> {
        self.read::<db::DBEpochData, _, _>(epoch_index)
    }
}

impl<B: storage::SharedBackend> UtxosStorageRead for super::StoreTxRo<'_, B> {
    type Error = crate::Error;

    #[log_error]
    fn get_utxo(&self, outpoint: &UtxoOutPoint) -> crate::Result<Option<Utxo>> {
        self.read::<db::DBUtxo, _, _>(outpoint)
    }

    #[log_error]
    fn get_best_block_for_utxos(&self) -> crate::Result<Id<GenBlock>> {
        self.read_value::<well_known::UtxosBestBlockId>()
            .map(|id| id.expect("Best block for UTXOs to be present"))
    }
}

impl<B: storage::SharedBackend> PoSAccountingStorageRead<TipStorageTag>
    for super::StoreTxRo<'_, B>
{
    type Error = crate::Error;

    #[log_error]
    fn get_pool_balance(&self, pool_id: PoolId) -> crate::Result<Option<Amount>> {
        self.read::<db::DBAccountingPoolBalancesTip, _, _>(pool_id)
    }

    #[log_error]
    fn get_pool_data(&self, pool_id: PoolId) -> crate::Result<Option<PoolData>> {
        self.read::<db::DBAccountingPoolDataTip, _, _>(pool_id)
    }

    #[log_error]
    fn get_delegation_balance(&self, delegation_id: DelegationId) -> crate::Result<Option<Amount>> {
        self.read::<db::DBAccountingDelegationBalancesTip, _, _>(delegation_id)
    }

    #[log_error]
    fn get_delegation_data(
        &self,
        delegation_id: DelegationId,
    ) -> crate::Result<Option<DelegationData>> {
        self.read::<db::DBAccountingDelegationDataTip, _, _>(delegation_id)
    }

    #[log_error]
    fn get_pool_delegations_shares(
        &self,
        pool_id: PoolId,
    ) -> crate::Result<Option<BTreeMap<DelegationId, Amount>>> {
        let db_map = self.0.get::<db::DBAccountingPoolDelegationSharesTip, _>();
        let shares_iter = db_map.try_prefix_iter_decoded(&())?;
        private::filter_delegation_shares_for_poolid(pool_id, shares_iter)
    }

    #[log_error]
    fn get_pool_delegation_share(
        &self,
        pool_id: PoolId,
        delegation_id: DelegationId,
    ) -> crate::Result<Option<Amount>> {
        self.read::<db::DBAccountingPoolDelegationSharesTip, _, _>((pool_id, delegation_id))
    }
}

impl<B: storage::SharedBackend> PoSAccountingStorageRead<SealedStorageTag>
    for super::StoreTxRo<'_, B>
{
    type Error = crate::Error;

    #[log_error]
    fn get_pool_balance(&self, pool_id: PoolId) -> crate::Result<Option<Amount>> {
        self.read::<db::DBAccountingPoolBalancesSealed, _, _>(pool_id)
    }

    #[log_error]
    fn get_pool_data(&self, pool_id: PoolId) -> crate::Result<Option<PoolData>> {
        self.read::<db::DBAccountingPoolDataSealed, _, _>(pool_id)
    }

    #[log_error]
    fn get_delegation_balance(&self, delegation_id: DelegationId) -> crate::Result<Option<Amount>> {
        self.read::<db::DBAccountingDelegationBalancesSealed, _, _>(delegation_id)
    }

    #[log_error]
    fn get_delegation_data(
        &self,
        delegation_id: DelegationId,
    ) -> crate::Result<Option<DelegationData>> {
        self.read::<db::DBAccountingDelegationDataSealed, _, _>(delegation_id)
    }

    #[log_error]
    fn get_pool_delegations_shares(
        &self,
        pool_id: PoolId,
    ) -> crate::Result<Option<BTreeMap<DelegationId, Amount>>> {
        let db_map = self.0.get::<db::DBAccountingPoolDelegationSharesSealed, _>();
        let shares_iter = db_map.try_prefix_iter_decoded(&())?;
        private::filter_delegation_shares_for_poolid(pool_id, shares_iter)
    }

    #[log_error]
    fn get_pool_delegation_share(
        &self,
        pool_id: PoolId,
        delegation_id: DelegationId,
    ) -> crate::Result<Option<Amount>> {
        self.read::<db::DBAccountingPoolDelegationSharesSealed, _, _>((pool_id, delegation_id))
    }
}

impl<B: storage::SharedBackend> TokensAccountingStorageRead for super::StoreTxRo<'_, B> {
    type Error = crate::Error;

    #[log_error]
    fn get_token_data(&self, id: &TokenId) -> crate::Result<Option<tokens_accounting::TokenData>> {
        self.read::<db::DBTokensData, _, _>(id)
    }

    #[log_error]
    fn get_circulating_supply(&self, id: &TokenId) -> crate::Result<Option<Amount>> {
        self.read::<db::DBTokensCirculatingSupply, _, _>(id)
    }
}

impl<B: storage::SharedBackend> OrdersAccountingStorageRead for super::StoreTxRo<'_, B> {
    type Error = crate::Error;

    #[log_error]
    fn get_order_data(&self, id: &OrderId) -> Result<Option<OrderData>, Self::Error> {
        self.read::<db::DBOrdersData, _, _>(id)
    }

    #[log_error]
    fn get_ask_balance(&self, id: &OrderId) -> Result<Option<Amount>, Self::Error> {
        self.read::<db::DBOrdersAskBalances, _, _>(id)
    }

    #[log_error]
    fn get_give_balance(&self, id: &OrderId) -> Result<Option<Amount>, Self::Error> {
        self.read::<db::DBOrdersGiveBalances, _, _>(id)
    }

    #[log_error]
    fn get_all_order_ids(&self) -> crate::Result<BTreeSet<OrderId>> {
        let map = self.0.get::<db::DBOrdersData, _>();
        let iter = map.try_prefix_iter_keys(&())?.collect::<storage::Result<BTreeSet<_>>>()?;
        Ok(iter)
    }
}

/// Blockchain data storage transaction
impl<B: storage::SharedBackend> BlockchainStorageRead for super::StoreTxRw<'_, B> {
    #[log_error]
    fn get_storage_version(&self) -> crate::Result<Option<ChainstateStorageVersion>> {
        self.read_value::<well_known::StoreVersion>()
    }

    #[log_error]
    fn get_magic_bytes(&self) -> crate::Result<Option<MagicBytes>> {
        self.read_value::<well_known::MagicBytes>()
    }

    #[log_error]
    fn get_chain_type(&self) -> crate::Result<Option<String>> {
        self.read_value::<well_known::ChainType>()
    }

    #[log_error]
    fn get_block_index(&self, id: &Id<Block>) -> crate::Result<Option<BlockIndex>> {
        self.read::<db::DBBlockIndex, _, _>(id)
    }

    /// Get the hash of the best block
    #[log_error]
    fn get_best_block_id(&self) -> crate::Result<Option<Id<GenBlock>>> {
        self.read_value::<well_known::BestBlockId>()
    }

    #[log_error]
    fn get_block(&self, id: &Id<Block>) -> crate::Result<Option<Block>> {
        self.read::<db::DBBlock, _, _>(id)
    }

    #[log_error]
    fn get_encoded_block(&self, id: &Id<Block>) -> crate::Result<Option<Vec<u8>>> {
        self.read_raw::<db::DBBlock, _, _>(id)
    }

    #[log_error]
    fn block_exists(&self, id: &Id<Block>) -> crate::Result<bool> {
        self.entry_exists::<db::DBBlock, _, _>(id)
    }

    #[log_error]
    fn get_block_header(&self, id: &Id<Block>) -> crate::Result<Option<SignedBlockHeader>> {
        let block_index = self.read::<db::DBBlockIndex, _, _>(id)?;
        Ok(block_index.map(|block_index| block_index.into_block_header()))
    }

    #[log_error]
    fn get_block_reward(&self, block_index: &BlockIndex) -> crate::Result<Option<BlockReward>> {
        let store = self.get_map::<db::DBBlock, _>()?;
        let encoded_block = store.get(block_index.block_id());
        private::block_index_to_block_reward(block_index, encoded_block)
    }

    #[log_error]
    fn get_min_height_with_allowed_reorg(&self) -> crate::Result<Option<BlockHeight>> {
        self.read_value::<well_known::MinHeightForReorg>()
    }

    #[log_error]
    fn get_block_id_by_height(&self, height: BlockHeight) -> crate::Result<Option<Id<GenBlock>>> {
        self.read::<db::DBBlockByHeight, _, _>(height)
    }

    #[log_error]
    fn get_undo_data(&self, id: &Id<Block>) -> crate::Result<Option<UtxosBlockUndo>> {
        self.read::<db::DBUtxosBlockUndo, _, _>(id)
    }

    #[log_error]
    fn get_block_tx_fees(&self, id: &Id<Block>) -> crate::Result<Option<BlockTxFees>> {
        self.read::<db::DBBlockTxFees, _, _>(id)
    }

    #[log_error]
    fn get_token_aux_data(&self, token_id: &TokenId) -> crate::Result<Option<TokenAuxiliaryData>> {
        self.read::<db::DBTokensAuxData, _, _>(&token_id)
    }

    #[log_error]
    fn get_token_id(&self, issuance_tx_id: &Id<Transaction>) -> crate::Result<Option<TokenId>> {
        self.read::<db::DBIssuanceTxVsTokenId, _, _>(&issuance_tx_id)
    }

    #[log_error]
    fn get_tokens_accounting_undo(
        &self,
        id: &Id<Block>,
    ) -> crate::Result<Option<accounting::BlockUndo<TokenAccountingUndo>>> {
        self.read::<db::DBTokensAccountingBlockUndo, _, _>(&id)
    }

    #[log_error]
    fn get_orders_accounting_undo(
        &self,
        id: &Id<Block>,
    ) -> crate::Result<Option<accounting::BlockUndo<OrdersAccountingUndo>>> {
        self.read::<db::DBOrdersAccountingBlockUndo, _, _>(id)
    }

    #[log_error]
    fn get_block_tree_by_height(
        &self,
        start_from: BlockHeight,
    ) -> crate::Result<BTreeMap<BlockHeight, Vec<Id<Block>>>> {
        let map = self.get_map::<db::DBBlockIndex, _>()?;
        let items = map.try_prefix_iter_decoded(&())?;
        private::collect_block_tree_by_height(items, start_from)
    }

    #[log_error]
    fn get_pos_accounting_undo(
        &self,
        id: &Id<Block>,
    ) -> crate::Result<Option<accounting::BlockUndo<PoSAccountingUndo>>> {
        self.read::<db::DBAccountingBlockUndo, _, _>(id)
    }

    #[log_error]
    fn get_accounting_epoch_delta(
        &self,
        epoch_index: EpochIndex,
    ) -> crate::Result<Option<PoSAccountingDeltaData>> {
        self.read::<db::DBAccountingEpochDelta, _, _>(epoch_index)
    }

    #[log_error]
    fn get_accounting_epoch_undo_delta(
        &self,
        epoch_index: EpochIndex,
    ) -> crate::Result<Option<DeltaMergeUndo>> {
        self.read::<db::DBAccountingEpochDeltaUndo, _, _>(epoch_index)
    }

    #[log_error]
    fn get_account_nonce_count(
        &self,
        account: &AccountType,
    ) -> crate::Result<Option<AccountNonce>> {
        self.read::<db::DBAccountNonceCount, _, _>(account)
    }

    // TODO: we had to duplicate this function from "impl BlockchainStorageRead for StoreTxRo" even
    // though it's never called on StoreTxRw. This is ugly and dangerous; need to get rid of all
    // the logic duplication between StoreTxRo and StoreTxRw.
    #[log_error]
    fn get_block_map_keys(&self) -> crate::Result<BTreeSet<Id<Block>>> {
        let map = self.get_map::<db::DBBlock, _>()?;
        let items = map.try_prefix_iter_keys(&())?.collect::<storage::Result<BTreeSet<_>>>()?;
        Ok(items)
    }

    // TODO: same as above.
    #[log_error]
    fn get_block_index_map(&self) -> crate::Result<BTreeMap<Id<Block>, BlockIndex>> {
        let map = self.get_map::<db::DBBlockIndex, _>()?;
        let items =
            map.try_prefix_iter_decoded(&())?.collect::<storage::Result<BTreeMap<_, _>>>()?;
        Ok(items)
    }

    // TODO: same as above.
    #[log_error]
    fn get_block_by_height_map(&self) -> crate::Result<BTreeMap<BlockHeight, Id<GenBlock>>> {
        let map = self.get_map::<db::DBBlockByHeight, _>()?;
        let items =
            map.try_prefix_iter_decoded(&())?.collect::<storage::Result<BTreeMap<_, _>>>()?;
        Ok(items)
    }

    #[log_error]
    fn get_seal_index_entry(&self, seal: &BlockSeal) -> crate::Result<Option<SealIndexEntry>> {
        self.read::<db::DBSealIndex, _, _>(seal)
    }

    #[log_error]
    fn get_duplicate_seal_evidence(
        &self,
        seal: &BlockSeal,
    ) -> crate::Result<Option<DuplicateSealEvidence>> {
        self.read::<db::DBDuplicateSealEvidence, _, _>(seal)
    }
}

impl<B: storage::SharedBackend> EpochStorageRead for super::StoreTxRw<'_, B> {
    #[log_error]
    fn get_epoch_data(&self, epoch_index: u64) -> crate::Result<Option<EpochData>> {
        self.read::<db::DBEpochData, _, _>(epoch_index)
    }
}

impl<B: storage::SharedBackend> UtxosStorageRead for super::StoreTxRw<'_, B> {
    type Error = crate::Error;

    #[log_error]
    fn get_utxo(&self, outpoint: &UtxoOutPoint) -> crate::Result<Option<Utxo>> {
        self.read::<db::DBUtxo, _, _>(outpoint)
    }

    #[log_error]
    fn get_best_block_for_utxos(&self) -> crate::Result<Id<GenBlock>> {
        self.read_value::<well_known::UtxosBestBlockId>()
            .map(|id| id.expect("Best block for UTXOs to be present"))
    }
}

impl<B: storage::SharedBackend> PoSAccountingStorageRead<TipStorageTag>
    for super::StoreTxRw<'_, B>
{
    type Error = crate::Error;

    #[log_error]
    fn get_pool_balance(&self, pool_id: PoolId) -> crate::Result<Option<Amount>> {
        self.read::<db::DBAccountingPoolBalancesTip, _, _>(pool_id)
    }

    #[log_error]
    fn get_pool_data(&self, pool_id: PoolId) -> crate::Result<Option<PoolData>> {
        self.read::<db::DBAccountingPoolDataTip, _, _>(pool_id)
    }

    #[log_error]
    fn get_delegation_balance(&self, delegation_id: DelegationId) -> crate::Result<Option<Amount>> {
        self.read::<db::DBAccountingDelegationBalancesTip, _, _>(delegation_id)
    }

    #[log_error]
    fn get_delegation_data(
        &self,
        delegation_id: DelegationId,
    ) -> crate::Result<Option<DelegationData>> {
        self.read::<db::DBAccountingDelegationDataTip, _, _>(delegation_id)
    }

    #[log_error]
    fn get_pool_delegations_shares(
        &self,
        pool_id: PoolId,
    ) -> crate::Result<Option<BTreeMap<DelegationId, Amount>>> {
        let db_map = self.get_map::<db::DBAccountingPoolDelegationSharesTip, _>()?;
        let shares_iter = db_map.try_prefix_iter_decoded(&())?;
        private::filter_delegation_shares_for_poolid(pool_id, shares_iter)
    }

    #[log_error]
    fn get_pool_delegation_share(
        &self,
        pool_id: PoolId,
        delegation_id: DelegationId,
    ) -> crate::Result<Option<Amount>> {
        self.read::<db::DBAccountingPoolDelegationSharesTip, _, _>((pool_id, delegation_id))
    }
}

impl<B: storage::SharedBackend> PoSAccountingStorageRead<SealedStorageTag>
    for super::StoreTxRw<'_, B>
{
    type Error = crate::Error;

    #[log_error]
    fn get_pool_balance(&self, pool_id: PoolId) -> crate::Result<Option<Amount>> {
        self.read::<db::DBAccountingPoolBalancesSealed, _, _>(pool_id)
    }

    #[log_error]
    fn get_pool_data(&self, pool_id: PoolId) -> crate::Result<Option<PoolData>> {
        self.read::<db::DBAccountingPoolDataSealed, _, _>(pool_id)
    }

    #[log_error]
    fn get_delegation_balance(&self, delegation_id: DelegationId) -> crate::Result<Option<Amount>> {
        self.read::<db::DBAccountingDelegationBalancesSealed, _, _>(delegation_id)
    }

    #[log_error]
    fn get_delegation_data(
        &self,
        delegation_id: DelegationId,
    ) -> crate::Result<Option<DelegationData>> {
        self.read::<db::DBAccountingDelegationDataSealed, _, _>(delegation_id)
    }

    #[log_error]
    fn get_pool_delegations_shares(
        &self,
        pool_id: PoolId,
    ) -> crate::Result<Option<BTreeMap<DelegationId, Amount>>> {
        let db_map = self.get_map::<db::DBAccountingPoolDelegationSharesSealed, _>()?;
        let shares_iter = db_map.try_prefix_iter_decoded(&())?;
        private::filter_delegation_shares_for_poolid(pool_id, shares_iter)
    }

    #[log_error]
    fn get_pool_delegation_share(
        &self,
        pool_id: PoolId,
        delegation_id: DelegationId,
    ) -> crate::Result<Option<Amount>> {
        self.read::<db::DBAccountingPoolDelegationSharesSealed, _, _>((pool_id, delegation_id))
    }
}

impl<B: storage::SharedBackend> TokensAccountingStorageRead for super::StoreTxRw<'_, B> {
    type Error = crate::Error;

    #[log_error]
    fn get_token_data(&self, id: &TokenId) -> crate::Result<Option<tokens_accounting::TokenData>> {
        self.read::<db::DBTokensData, _, _>(id)
    }

    #[log_error]
    fn get_circulating_supply(&self, id: &TokenId) -> crate::Result<Option<Amount>> {
        self.read::<db::DBTokensCirculatingSupply, _, _>(id)
    }
}

impl<B: storage::SharedBackend> OrdersAccountingStorageRead for super::StoreTxRw<'_, B> {
    type Error = crate::Error;

    #[log_error]
    fn get_order_data(&self, id: &OrderId) -> Result<Option<OrderData>, Self::Error> {
        self.read::<db::DBOrdersData, _, _>(id)
    }

    #[log_error]
    fn get_ask_balance(&self, id: &OrderId) -> Result<Option<Amount>, Self::Error> {
        self.read::<db::DBOrdersAskBalances, _, _>(id)
    }

    #[log_error]
    fn get_give_balance(&self, id: &OrderId) -> Result<Option<Amount>, Self::Error> {
        self.read::<db::DBOrdersGiveBalances, _, _>(id)
    }

    #[log_error]
    fn get_all_order_ids(&self) -> crate::Result<BTreeSet<OrderId>> {
        let map = self.get_map::<db::DBOrdersData, _>()?;
        let iter = map.try_prefix_iter_keys(&())?.collect::<storage::Result<BTreeSet<_>>>()?;
        Ok(iter)
    }
}
