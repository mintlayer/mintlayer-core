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

use crate::storage::storage_api::{
    AmountWithDecimals, ApiServerStorageError, ApiServerStorageRead, ApiServerStorageWrite,
    BlockInfo, CoinOrTokenStatistic, Delegation, FungibleTokenData, LockedUtxo, NftWithOwner,
    Order, PoolBlockStats, PoolDataWithExtraInfo, TokenTransaction, TransactionInfo,
    TransactionWithBlockInfo, Utxo, UtxoWithExtraInfo,
    block_aux_data::{BlockAuxData, BlockWithExtraData},
};
use common::{
    address::Address,
    chain::{
        Block, ChainConfig, DelegationId, Destination, OrderId, PoolId, Transaction, UtxoOutPoint,
        block::timestamp::BlockTimestamp,
        tokens::{NftIssuance, TokenId},
    },
    primitives::{Amount, BlockHeight, CoinOrTokenId, Id},
};

use super::ApiServerInMemoryStorageTransactionalRw;

#[async_trait::async_trait]
impl ApiServerStorageWrite for ApiServerInMemoryStorageTransactionalRw<'_> {
    async fn set_secondary_indexed_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.set_secondary_indexed_height(block_height)
    }

    async fn reinitialize_storage(
        &mut self,
        chain_config: &ChainConfig,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.reinitialize_storage(chain_config)
    }

    async fn del_address_balance_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.del_address_balance_above_height(block_height)
    }

    async fn del_address_locked_balance_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.del_address_locked_balance_above_height(block_height)
    }

    async fn del_address_transactions_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.del_address_transactions_above_height(block_height)
    }

    async fn del_token_transactions_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.del_token_transactions_above_height(block_height)
    }

    async fn set_address_balance_at_height(
        &mut self,
        address: &Address<Destination>,
        amount: Amount,
        coin_or_token_id: CoinOrTokenId,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.set_address_balance_at_height(
            address,
            amount,
            coin_or_token_id,
            block_height,
        )
    }

    async fn set_address_locked_balance_at_height(
        &mut self,
        address: &Address<Destination>,
        amount: Amount,
        coin_or_token_id: CoinOrTokenId,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.set_address_locked_balance_at_height(
            address,
            amount,
            coin_or_token_id,
            block_height,
        )
    }

    async fn set_address_transactions_at_height(
        &mut self,
        address: &str,
        transactions: BTreeSet<Id<Transaction>>,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction
            .set_address_transactions_at_height(address, transactions, block_height)
    }

    async fn set_token_transaction_at_height(
        &mut self,
        token_id: TokenId,
        tx_id: Id<Transaction>,
        block_height: BlockHeight,
        tx_global_index: u64,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.set_token_transaction_at_height(
            token_id,
            tx_id,
            block_height,
            tx_global_index,
        )
    }

    async fn set_mainchain_block(
        &mut self,
        block_id: Id<Block>,
        block_height: BlockHeight,
        block: &BlockWithExtraData,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.set_mainchain_block(block_id, block_height, block)
    }

    async fn set_delegation_at_height(
        &mut self,
        delegation_id: DelegationId,
        delegation: &Delegation,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction
            .set_delegation_at_height(delegation_id, delegation, block_height)
    }

    async fn set_transaction(
        &mut self,
        transaction_id: Id<Transaction>,
        order_number: u64,
        owning_block: Id<Block>,
        transaction: &TransactionInfo,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction
            .set_transaction(transaction_id, order_number, owning_block, transaction)
    }

    async fn set_block_aux_data(
        &mut self,
        block_id: Id<Block>,
        block_aux_data: &BlockAuxData,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.set_block_aux_data(block_id, block_aux_data)
    }

    async fn del_transactions_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.del_transactions_above_height(block_height)
    }

    async fn del_block_aux_data_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.del_block_aux_data_above_height(block_height)
    }

    async fn del_main_chain_blocks_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.del_main_chain_blocks_above_height(block_height)
    }

    async fn set_pool_data_at_height(
        &mut self,
        pool_id: PoolId,
        pool_data: &PoolDataWithExtraInfo,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.set_pool_data_at_height(pool_id, pool_data, block_height)
    }

    async fn del_delegations_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.del_delegations_above_height(block_height)
    }

    async fn del_pools_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.del_pools_above_height(block_height)
    }

    async fn set_utxo_at_height(
        &mut self,
        outpoint: UtxoOutPoint,
        utxo: Utxo,
        addresses: &[&str],
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.set_utxo_at_height(outpoint, utxo, addresses, block_height)
    }

    async fn set_locked_utxo_at_height(
        &mut self,
        outpoint: UtxoOutPoint,
        utxo: LockedUtxo,
        addresses: &[&str],
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction
            .set_locked_utxo_at_height(outpoint, utxo, addresses, block_height)
    }

    async fn del_utxo_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.del_utxo_above_height(block_height)
    }

    async fn del_locked_utxo_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.del_locked_utxo_above_height(block_height)
    }

    async fn set_fungible_token_issuance(
        &mut self,
        token_id: TokenId,
        block_height: BlockHeight,
        issuance: FungibleTokenData,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.set_fungible_token_data(token_id, block_height, issuance)
    }

    async fn set_fungible_token_data(
        &mut self,
        token_id: TokenId,
        block_height: BlockHeight,
        data: FungibleTokenData,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.set_fungible_token_data(token_id, block_height, data)
    }

    async fn set_nft_token_issuance(
        &mut self,
        token_id: TokenId,
        block_height: BlockHeight,
        issuance: NftIssuance,
        owner: &Destination,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.set_nft_token_issuance(token_id, block_height, issuance, owner)
    }

    async fn set_nft_token_owner(
        &mut self,
        token_id: TokenId,
        block_height: BlockHeight,
        owner: Option<&Destination>,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.set_nft_token_owner(token_id, block_height, owner)
    }

    async fn del_token_issuance_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.del_token_issuance_above_height(block_height)
    }

    async fn del_nft_issuance_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.del_nft_issuance_above_height(block_height)
    }

    async fn del_coin_or_token_decimals_above_height(
        &mut self,
        _block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        Ok(())
    }

    async fn set_statistic(
        &mut self,
        statistic: CoinOrTokenStatistic,
        coin_or_token_id: CoinOrTokenId,
        block_height: BlockHeight,
        amount: Amount,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction
            .set_statistic(statistic, coin_or_token_id, block_height, amount)
    }

    async fn del_statistics_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.del_statistics_above_height(block_height)
    }

    async fn set_order_at_height(
        &mut self,
        order_id: OrderId,
        order: &Order,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.set_order_at_height(order_id, order.clone(), block_height)
    }

    async fn del_orders_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.transaction.del_orders_above_height(block_height)
    }
}

#[async_trait::async_trait]
impl ApiServerStorageRead for ApiServerInMemoryStorageTransactionalRw<'_> {
    async fn is_initialized(&self) -> Result<bool, ApiServerStorageError> {
        self.transaction.is_initialized()
    }

    async fn get_storage_version(&self) -> Result<Option<u32>, ApiServerStorageError> {
        Ok(Some(self.transaction.get_storage_version()?))
    }

    async fn get_address_balance(
        &self,
        address: &str,
        coin_or_token_id: CoinOrTokenId,
    ) -> Result<Option<Amount>, ApiServerStorageError> {
        self.transaction.get_address_balance(address, coin_or_token_id)
    }

    async fn get_top_address_amounts(
        &self,
        coin_or_token_id: CoinOrTokenId,
        len: u32,
        cursor: Option<(String, Amount)>,
    ) -> Result<Vec<(String, Amount)>, ApiServerStorageError> {
        self.transaction.get_top_address_amounts(coin_or_token_id, len, cursor)
    }

    async fn get_address_balances(
        &self,
        address: &str,
    ) -> Result<BTreeMap<CoinOrTokenId, AmountWithDecimals>, ApiServerStorageError> {
        self.transaction.get_address_balances(address)
    }

    async fn get_address_locked_balance(
        &self,
        address: &str,
        coin_or_token_id: CoinOrTokenId,
    ) -> Result<Option<Amount>, ApiServerStorageError> {
        self.transaction.get_address_locked_balance(address, coin_or_token_id)
    }

    async fn get_address_transactions(
        &self,
        address: &str,
        max_rows: u32,
    ) -> Result<Vec<Id<Transaction>>, ApiServerStorageError> {
        self.transaction.get_address_transactions(address, max_rows)
    }

    async fn get_token_transactions(
        &self,
        token_id: TokenId,
        len: u32,
        offset: u64,
    ) -> Result<Vec<TokenTransaction>, ApiServerStorageError> {
        self.transaction.get_token_transactions(token_id, len, offset)
    }

    async fn get_latest_blocktimestamps(
        &self,
    ) -> Result<Vec<BlockTimestamp>, ApiServerStorageError> {
        self.transaction.get_latest_blocktimestamps()
    }

    async fn get_best_block(&self) -> Result<BlockAuxData, ApiServerStorageError> {
        self.transaction.get_best_block()
    }

    async fn secondary_indexed_height(&self) -> Result<Option<BlockHeight>, ApiServerStorageError> {
        self.transaction.secondary_indexed_height()
    }

    async fn get_block_transaction_indices(
        &self,
        block_height: BlockHeight,
    ) -> Result<Vec<(Id<Transaction>, u64)>, ApiServerStorageError> {
        self.transaction.get_block_transaction_indices(block_height)
    }

    async fn get_block(
        &self,
        block_id: Id<Block>,
    ) -> Result<Option<BlockInfo>, ApiServerStorageError> {
        self.transaction.get_block(block_id)
    }

    async fn get_block_aux_data(
        &self,
        block_id: Id<Block>,
    ) -> Result<Option<BlockAuxData>, ApiServerStorageError> {
        self.transaction.get_block_aux_data(block_id)
    }

    async fn get_block_range_from_time_range(
        &self,
        time_range: (BlockTimestamp, BlockTimestamp),
    ) -> Result<(BlockHeight, BlockHeight), ApiServerStorageError> {
        self.transaction.get_block_range_from_time_range(time_range)
    }

    async fn get_delegation(
        &self,
        delegation_id: DelegationId,
    ) -> Result<Option<Delegation>, ApiServerStorageError> {
        self.transaction.get_delegation(delegation_id)
    }

    async fn get_delegation_at_or_below_height(
        &self,
        delegation_id: DelegationId,
        block_height: BlockHeight,
    ) -> Result<Option<Delegation>, ApiServerStorageError> {
        self.transaction
            .get_delegation_at_or_below_height(delegation_id, Some(block_height))
    }

    async fn get_pool_block_stats(
        &self,
        pool_id: PoolId,
        time_range: (BlockHeight, BlockHeight),
    ) -> Result<Option<PoolBlockStats>, ApiServerStorageError> {
        self.transaction.get_pool_block_stats(pool_id, time_range)
    }

    async fn get_pool_delegations(
        &self,
        pool_id: PoolId,
        max_rows: u32,
    ) -> Result<BTreeMap<DelegationId, Delegation>, ApiServerStorageError> {
        self.transaction.get_pool_delegations(pool_id, max_rows)
    }

    async fn get_pool_delegations_at_or_below_height(
        &self,
        pool_id: PoolId,
        block_height: BlockHeight,
    ) -> Result<BTreeMap<DelegationId, Delegation>, ApiServerStorageError> {
        self.transaction
            .get_pool_delegations_at_or_below_height(pool_id, Some(block_height))
    }

    async fn get_main_chain_block_id(
        &self,
        block_height: BlockHeight,
    ) -> Result<Option<Id<Block>>, ApiServerStorageError> {
        self.transaction.get_main_chain_block_id(block_height)
    }

    async fn get_transaction_with_block(
        &self,
        transaction_id: Id<Transaction>,
    ) -> Result<Option<(Option<BlockAuxData>, TransactionInfo)>, ApiServerStorageError> {
        self.transaction.get_transaction_with_block(transaction_id)
    }

    async fn get_transactions_with_block_info(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<TransactionWithBlockInfo>, ApiServerStorageError> {
        self.transaction.get_transactions_with_block_info(len, offset)
    }

    async fn get_transactions_with_block_info_before_tx_global_index(
        &self,
        len: u32,
        tx_global_index: u64,
    ) -> Result<Vec<TransactionWithBlockInfo>, ApiServerStorageError> {
        self.transaction
            .get_transactions_with_block_before_tx_global_index(len, tx_global_index)
    }

    async fn get_last_transaction_global_index(
        &self,
    ) -> Result<Option<u64>, ApiServerStorageError> {
        self.transaction.get_last_transaction_global_indeex()
    }

    async fn get_pool_data(
        &self,
        pool_id: PoolId,
    ) -> Result<Option<PoolDataWithExtraInfo>, ApiServerStorageError> {
        self.transaction.get_pool_data(pool_id)
    }

    async fn get_pool_data_at_or_below_height(
        &self,
        pool_id: PoolId,
        block_height: BlockHeight,
    ) -> Result<Option<PoolDataWithExtraInfo>, ApiServerStorageError> {
        self.transaction.get_pool_data_at_or_below_height(pool_id, Some(block_height))
    }

    async fn get_latest_pool_data(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<(PoolId, PoolDataWithExtraInfo)>, ApiServerStorageError> {
        self.transaction.get_latest_pool_ids(len, offset)
    }

    async fn get_latest_pool_data_before(
        &self,
        len: u32,
        cursor: Option<(BlockHeight, PoolId)>,
    ) -> Result<Vec<(BlockHeight, PoolId, PoolDataWithExtraInfo)>, ApiServerStorageError> {
        self.transaction.get_latest_pool_ids_before(len, cursor)
    }

    async fn get_pool_data_with_largest_staker_balance(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<(PoolId, PoolDataWithExtraInfo)>, ApiServerStorageError> {
        self.transaction.get_pool_data_with_largest_staker_balance(len, offset)
    }

    async fn get_transaction(
        &self,
        transaction_id: Id<Transaction>,
    ) -> Result<Option<(Id<Block>, TransactionInfo)>, ApiServerStorageError> {
        self.transaction.get_transaction(transaction_id)
    }

    async fn get_utxo(
        &self,
        outpoint: UtxoOutPoint,
    ) -> Result<Option<Utxo>, ApiServerStorageError> {
        self.transaction.get_utxo(outpoint)
    }

    async fn get_address_available_utxos(
        &self,
        address: &str,
        max_rows: u32,
    ) -> Result<Vec<(UtxoOutPoint, UtxoWithExtraInfo)>, ApiServerStorageError> {
        self.transaction.get_address_available_utxos(address, max_rows)
    }

    async fn get_address_all_utxos(
        &self,
        address: &str,
        max_rows: u32,
    ) -> Result<Vec<(UtxoOutPoint, UtxoWithExtraInfo)>, ApiServerStorageError> {
        self.transaction.get_address_all_utxos(address, max_rows)
    }

    async fn get_locked_utxos_until_now(
        &self,
        block_height: BlockHeight,
        time_range: (BlockTimestamp, BlockTimestamp),
    ) -> Result<Vec<(UtxoOutPoint, UtxoWithExtraInfo)>, ApiServerStorageError> {
        self.transaction.get_locked_utxos_until_now(block_height, time_range)
    }

    async fn get_delegations_from_address(
        &self,
        address: &Destination,
        max_rows: u32,
    ) -> Result<Vec<(DelegationId, Delegation)>, ApiServerStorageError> {
        self.transaction.get_delegations_from_address(address, max_rows)
    }

    async fn get_fungible_tokens_by_authority(
        &self,
        authority: Destination,
    ) -> Result<Vec<TokenId>, ApiServerStorageError> {
        self.transaction.get_fungible_tokens_by_authority(authority)
    }

    async fn get_fungible_token_issuance(
        &self,
        token_id: TokenId,
    ) -> Result<Option<FungibleTokenData>, ApiServerStorageError> {
        self.transaction.get_fungible_token_issuance(token_id)
    }

    async fn get_fungible_token_issuance_at_or_below_height(
        &self,
        token_id: TokenId,
        block_height: BlockHeight,
    ) -> Result<Option<FungibleTokenData>, ApiServerStorageError> {
        self.transaction
            .get_fungible_token_issuance_at_or_below_height(token_id, Some(block_height))
    }

    async fn get_nft_token_issuance(
        &self,
        token_id: TokenId,
    ) -> Result<Option<NftWithOwner>, ApiServerStorageError> {
        self.transaction.get_nft_token_issuance(token_id)
    }

    async fn get_token_num_decimals(
        &self,
        token_id: TokenId,
    ) -> Result<Option<u8>, ApiServerStorageError> {
        self.transaction.get_token_num_decimals(token_id)
    }

    async fn get_token_ids(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<TokenId>, ApiServerStorageError> {
        self.transaction.get_token_ids(len, offset)
    }

    async fn get_token_ids_by_ticker(
        &self,
        len: u32,
        offset: u64,
        ticker: &str,
    ) -> Result<Vec<TokenId>, ApiServerStorageError> {
        self.transaction.get_token_ids_by_ticker(len, offset, ticker)
    }

    async fn get_statistic(
        &self,
        statistic: CoinOrTokenStatistic,
        coin_or_token_id: CoinOrTokenId,
    ) -> Result<Option<Amount>, ApiServerStorageError> {
        self.transaction.get_statistic(statistic, coin_or_token_id)
    }

    async fn get_all_statistic(
        &self,
        coin_or_token_id: CoinOrTokenId,
    ) -> Result<BTreeMap<CoinOrTokenStatistic, Amount>, ApiServerStorageError> {
        self.transaction.get_all_statistic(coin_or_token_id)
    }

    async fn get_order(&self, order_id: OrderId) -> Result<Option<Order>, ApiServerStorageError> {
        self.transaction.get_order(order_id)
    }

    async fn get_order_at_or_below_height(
        &self,
        order_id: OrderId,
        block_height: BlockHeight,
    ) -> Result<Option<Order>, ApiServerStorageError> {
        self.transaction.get_order_at_or_below_height(order_id, Some(block_height))
    }

    async fn get_all_orders(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<(OrderId, Order)>, ApiServerStorageError> {
        self.transaction.get_orders_by_height(len, offset)
    }

    async fn get_orders_by_destination(
        &self,
        destination: &Destination,
        before: Option<(BlockHeight, String)>,
        len: u32,
    ) -> Result<Vec<(OrderId, Order)>, ApiServerStorageError> {
        self.transaction.get_orders_by_destination(destination, before, len)
    }

    async fn get_orders_for_trading_pair(
        &self,
        pair: (CoinOrTokenId, CoinOrTokenId),
        len: u32,
        offset: u64,
    ) -> Result<Vec<(OrderId, Order)>, ApiServerStorageError> {
        self.transaction.get_orders_for_trading_pair(pair, len, offset)
    }

    async fn get_order_book_entries(
        &self,
        ask_currency: CoinOrTokenId,
        give_currency: CoinOrTokenId,
    ) -> Result<(Vec<(Amount, Amount)>, bool), ApiServerStorageError> {
        self.transaction.get_order_book_entries(ask_currency, give_currency)
    }
}
