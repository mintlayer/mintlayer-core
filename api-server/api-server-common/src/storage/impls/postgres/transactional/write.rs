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

use common::{
    address::Address,
    chain::{
        Block, ChainConfig, DelegationId, Destination, OrderId, PoolId, Transaction, UtxoOutPoint,
        block::timestamp::BlockTimestamp,
        tokens::{NftIssuance, TokenId},
    },
    primitives::{Amount, BlockHeight, CoinOrTokenId, Id},
};

use crate::storage::{
    impls::postgres::queries::QueryFromConnection,
    storage_api::{
        AmountWithDecimals, ApiServerStorageError, ApiServerStorageRead, ApiServerStorageWrite,
        BlockInfo, CoinOrTokenStatistic, Delegation, FungibleTokenData, LockedUtxo, NftWithOwner,
        Order, PoolBlockStats, PoolDataWithExtraInfo, TokenTransaction, TransactionInfo,
        TransactionWithBlockInfo, Utxo, UtxoWithExtraInfo,
        block_aux_data::{BlockAuxData, BlockWithExtraData},
    },
};
use crate::streaming::{StreamEvent, StreamEventId, StreamEventReadError};

use super::{ApiServerPostgresTransactionalRw, CONN_ERR};

#[async_trait::async_trait]
impl ApiServerStorageWrite for ApiServerPostgresTransactionalRw<'_> {
    async fn set_secondary_indexed_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.set_secondary_indexed_height(block_height).await
    }

    async fn upgrade_order_index(&mut self) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.upgrade_order_index(&self.chain_config).await
    }

    async fn reinitialize_storage(
        &mut self,
        chain_config: &ChainConfig,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.reinitialize_database(chain_config).await?;

        Ok(())
    }

    async fn del_address_balance_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.del_address_balance_above_height(block_height).await?;

        Ok(())
    }

    async fn del_address_locked_balance_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.del_address_locked_balance_above_height(block_height).await?;

        Ok(())
    }

    async fn del_address_transactions_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.del_address_transactions_above_height(block_height).await?;

        Ok(())
    }

    async fn del_token_transactions_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.del_token_transactions_above_height(block_height).await?;

        Ok(())
    }

    async fn set_address_balance_at_height(
        &mut self,
        address: &Address<Destination>,
        amount: Amount,
        coin_or_token_id: CoinOrTokenId,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.set_address_balance_at_height(address, amount, coin_or_token_id, block_height)
            .await?;

        Ok(())
    }

    async fn set_address_locked_balance_at_height(
        &mut self,
        address: &Address<Destination>,
        amount: Amount,
        coin_or_token_id: CoinOrTokenId,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.set_address_locked_balance_at_height(address, amount, coin_or_token_id, block_height)
            .await?;

        Ok(())
    }

    async fn set_address_transactions_at_height(
        &mut self,
        address: &str,
        transaction_ids: BTreeSet<Id<Transaction>>,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.set_address_transactions_at_height(address, transaction_ids, block_height)
            .await?;

        Ok(())
    }

    async fn set_token_transaction_at_height(
        &mut self,
        token_id: TokenId,
        transaction_id: Id<Transaction>,
        block_height: BlockHeight,
        tx_global_index: u64,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.set_token_transactions_at_height(
            token_id,
            transaction_id,
            block_height,
            tx_global_index,
        )
        .await?;

        Ok(())
    }

    async fn set_mainchain_block(
        &mut self,
        block_id: Id<Block>,
        block_height: BlockHeight,
        block: &BlockWithExtraData,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.set_mainchain_block(block_id, block_height, block).await?;

        Ok(())
    }

    async fn set_delegation_at_height(
        &mut self,
        delegation_id: DelegationId,
        delegation: &Delegation,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.set_delegation_at_height(delegation_id, delegation, block_height, &self.chain_config)
            .await?;

        Ok(())
    }

    async fn set_transaction(
        &mut self,
        transaction_id: Id<Transaction>,
        order_number: u64,
        owning_block: Id<Block>,
        transaction: &TransactionInfo,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.set_transaction(transaction_id, order_number, owning_block, transaction)
            .await?;

        Ok(())
    }

    async fn set_block_aux_data(
        &mut self,
        block_id: Id<Block>,
        block_aux_data: &BlockAuxData,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.set_block_aux_data(block_id, block_aux_data).await?;

        Ok(())
    }

    async fn del_transactions_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.del_transactions_above_height(block_height).await?;

        Ok(())
    }

    async fn del_block_aux_data_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.del_block_aux_data_above_height(block_height).await?;

        Ok(())
    }

    async fn del_main_chain_blocks_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.del_main_chain_blocks_above_height(block_height).await?;

        Ok(())
    }

    async fn set_pool_data_at_height(
        &mut self,
        pool_id: PoolId,
        pool_data: &PoolDataWithExtraInfo,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.set_pool_data_at_height(pool_id, pool_data, block_height, &self.chain_config)
            .await?;

        Ok(())
    }

    async fn del_delegations_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.del_delegations_above_height(block_height).await?;

        Ok(())
    }

    async fn del_pools_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.del_pools_above_height(block_height).await?;

        Ok(())
    }

    async fn set_utxo_at_height(
        &mut self,
        outpoint: UtxoOutPoint,
        utxo: Utxo,
        addresses: &[&str],
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.set_utxo_at_height(outpoint, utxo, addresses, block_height).await?;

        Ok(())
    }

    async fn set_locked_utxo_at_height(
        &mut self,
        outpoint: UtxoOutPoint,
        utxo: LockedUtxo,
        addresses: &[&str],
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.set_locked_utxo_at_height(outpoint, utxo, addresses, block_height).await?;

        Ok(())
    }

    async fn del_utxo_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.del_utxo_above_height(block_height).await?;

        Ok(())
    }

    async fn del_locked_utxo_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.del_locked_utxo_above_height(block_height).await?;

        Ok(())
    }

    async fn set_fungible_token_issuance(
        &mut self,
        token_id: TokenId,
        block_height: BlockHeight,
        issuance: FungibleTokenData,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.set_fungible_token_issuance(token_id, block_height, issuance, &self.chain_config)
            .await?;

        Ok(())
    }

    async fn set_fungible_token_data(
        &mut self,
        token_id: TokenId,
        block_height: BlockHeight,
        data: FungibleTokenData,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.set_fungible_token_data(token_id, block_height, data, &self.chain_config)
            .await?;

        Ok(())
    }

    async fn set_nft_token_issuance(
        &mut self,
        token_id: TokenId,
        block_height: BlockHeight,
        issuance: NftIssuance,
        owner: &Destination,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.set_nft_token_issuance(token_id, block_height, issuance, owner).await?;

        Ok(())
    }

    async fn set_nft_token_owner(
        &mut self,
        token_id: TokenId,
        block_height: BlockHeight,
        owner: Option<&Destination>,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.set_nft_token_owner(token_id, block_height, owner).await?;

        Ok(())
    }

    async fn del_token_issuance_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.del_token_issuance_above_height(block_height).await?;

        Ok(())
    }

    async fn del_nft_issuance_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.del_nft_issuance_above_height(block_height).await?;

        Ok(())
    }

    async fn del_coin_or_token_decimals_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.del_coin_or_token_decimals_above_height(block_height).await?;

        Ok(())
    }

    async fn set_statistic(
        &mut self,
        statistic: CoinOrTokenStatistic,
        coin_or_token_id: CoinOrTokenId,
        block_height: BlockHeight,
        amount: Amount,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.set_statistic(statistic, coin_or_token_id, block_height, amount).await?;

        Ok(())
    }

    async fn del_statistics_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.del_statistics_above_height(block_height).await?;

        Ok(())
    }

    async fn set_order_at_height(
        &mut self,
        order_id: OrderId,
        order: &Order,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.set_order_at_height(order_id, order, block_height, &self.chain_config)
            .await?;

        Ok(())
    }

    async fn del_orders_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.del_orders_above_height(block_height).await?;

        Ok(())
    }

    async fn append_stream_event(
        &mut self,
        event: &StreamEvent,
    ) -> Result<StreamEventId, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.append_stream_event(event).await?;

        Ok(res)
    }

    async fn notify_new_stream_events(
        &mut self,
        last_event_id: StreamEventId,
    ) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.notify_new_stream_events(last_event_id).await?;

        Ok(())
    }

    async fn prune_stream_events(&mut self) -> Result<(), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let deleted = conn.prune_stream_events().await?;
        if deleted > 0 {
            logging::log::warn!(
                "Pruned {deleted} stream events that fell out of the retention window"
            );
        }

        Ok(())
    }
}

#[async_trait::async_trait]
impl ApiServerStorageRead for ApiServerPostgresTransactionalRw<'_> {
    async fn is_initialized(&self) -> Result<bool, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.is_initialized().await?;

        Ok(res)
    }

    async fn get_storage_version(&self) -> Result<Option<u32>, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_storage_version().await?;

        Ok(res)
    }

    async fn get_address_balance(
        &self,
        address: &str,
        coin_or_token_id: CoinOrTokenId,
    ) -> Result<Option<Amount>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_address_balance(address, coin_or_token_id).await?;

        Ok(res)
    }

    async fn get_top_address_amounts(
        &self,
        coin_or_token_id: CoinOrTokenId,
        len: u32,
        cursor: Option<(String, Amount)>,
    ) -> Result<Vec<(String, Amount)>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.get_top_address_amounts(coin_or_token_id, len, cursor).await
    }

    async fn get_address_balances(
        &self,
        address: &str,
    ) -> Result<BTreeMap<CoinOrTokenId, AmountWithDecimals>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_address_balances(address).await?;

        Ok(res)
    }

    async fn get_address_locked_balance(
        &self,
        address: &str,
        coin_or_token_id: CoinOrTokenId,
    ) -> Result<Option<Amount>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_address_locked_balance(address, coin_or_token_id).await?;

        Ok(res)
    }

    async fn get_address_transactions(
        &self,
        address: &str,
        max_rows: u32,
    ) -> Result<Vec<Id<Transaction>>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_address_transactions(address, max_rows).await?;

        Ok(res)
    }

    async fn get_token_transactions(
        &self,
        token_id: TokenId,
        len: u32,
        offset: u64,
    ) -> Result<Vec<TokenTransaction>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_token_transactions(token_id, len, offset).await?;

        Ok(res)
    }

    async fn get_latest_blocktimestamps(
        &self,
    ) -> Result<Vec<BlockTimestamp>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_latest_blocktimestamps().await?;

        Ok(res)
    }

    async fn get_best_block(&self) -> Result<BlockAuxData, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_best_block().await?;

        Ok(res)
    }

    async fn secondary_indexed_height(&self) -> Result<Option<BlockHeight>, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.secondary_indexed_height().await?;

        Ok(res)
    }

    async fn get_block_transaction_indices(
        &self,
        block_height: BlockHeight,
    ) -> Result<Vec<(Id<Transaction>, u64)>, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_block_transaction_indices(block_height).await?;

        Ok(res)
    }

    async fn get_block(
        &self,
        block_id: Id<Block>,
    ) -> Result<Option<BlockInfo>, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_block(block_id).await?;

        Ok(res)
    }

    async fn get_block_aux_data(
        &self,
        block_id: Id<Block>,
    ) -> Result<Option<BlockAuxData>, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_block_aux_data(block_id).await?;

        Ok(res)
    }

    async fn get_block_range_from_time_range(
        &self,
        time_range: (BlockTimestamp, BlockTimestamp),
    ) -> Result<(BlockHeight, BlockHeight), ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_block_range_from_time_range(time_range).await?;

        Ok(res)
    }

    async fn get_delegation(
        &self,
        delegation_id: DelegationId,
    ) -> Result<Option<Delegation>, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_delegation(delegation_id, &self.chain_config).await?;

        Ok(res)
    }

    async fn get_delegation_at_or_below_height(
        &self,
        delegation_id: DelegationId,
        block_height: BlockHeight,
    ) -> Result<Option<Delegation>, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn
            .get_delegation_at_or_below_height(
                delegation_id,
                Some(block_height),
                &self.chain_config,
            )
            .await?;

        Ok(res)
    }

    async fn get_main_chain_block_id(
        &self,
        block_height: BlockHeight,
    ) -> Result<Option<Id<Block>>, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_main_chain_block_id(block_height).await?;

        Ok(res)
    }

    async fn get_transaction_with_block(
        &self,
        transaction_id: Id<Transaction>,
    ) -> Result<Option<(Option<BlockAuxData>, TransactionInfo)>, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_transaction_with_block(transaction_id).await?;

        Ok(res)
    }

    async fn get_transactions_with_block_info(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<TransactionWithBlockInfo>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_transactions_with_block(len, offset).await?;

        Ok(res)
    }

    async fn get_transactions_with_block_info_before_tx_global_index(
        &self,
        len: u32,
        tx_global_index: u64,
    ) -> Result<Vec<TransactionWithBlockInfo>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn
            .get_transactions_with_block_before_tx_global_index(len, tx_global_index)
            .await?;

        Ok(res)
    }

    async fn get_last_transaction_global_index(
        &self,
    ) -> Result<Option<u64>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_last_transaction_global_index().await?;

        Ok(res)
    }

    async fn get_pool_data(
        &self,
        pool_id: PoolId,
    ) -> Result<Option<PoolDataWithExtraInfo>, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_pool_data(pool_id, &self.chain_config).await?;

        Ok(res)
    }

    async fn get_pool_data_at_or_below_height(
        &self,
        pool_id: PoolId,
        block_height: BlockHeight,
    ) -> Result<Option<PoolDataWithExtraInfo>, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn
            .get_pool_data_at_or_below_height(pool_id, Some(block_height), &self.chain_config)
            .await?;

        Ok(res)
    }

    async fn get_latest_pool_data(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<(PoolId, PoolDataWithExtraInfo)>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_latest_pool_data(len, offset, &self.chain_config).await?;

        Ok(res)
    }

    async fn get_latest_pool_data_before(
        &self,
        len: u32,
        cursor: Option<(BlockHeight, PoolId)>,
    ) -> Result<Vec<(BlockHeight, PoolId, PoolDataWithExtraInfo)>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_latest_pool_data_before(len, cursor, &self.chain_config).await?;

        Ok(res)
    }

    async fn get_pool_data_with_largest_staker_balance(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<(PoolId, PoolDataWithExtraInfo)>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn
            .get_pool_data_with_largest_staker_balance(len, offset, &self.chain_config)
            .await?;

        Ok(res)
    }

    async fn get_pool_block_stats(
        &self,
        pool_id: PoolId,
        block_range: (BlockHeight, BlockHeight),
    ) -> Result<Option<PoolBlockStats>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_pool_block_stats(pool_id, block_range, &self.chain_config).await?;

        Ok(res)
    }

    async fn get_pool_delegations(
        &self,
        pool_id: PoolId,
        max_rows: u32,
    ) -> Result<BTreeMap<DelegationId, Delegation>, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_pool_delegation_shares(pool_id, max_rows, &self.chain_config).await?;

        Ok(res)
    }

    async fn get_pool_delegations_at_or_below_height(
        &self,
        pool_id: PoolId,
        block_height: BlockHeight,
    ) -> Result<BTreeMap<DelegationId, Delegation>, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn
            .get_pool_delegations_at_or_below_height(
                pool_id,
                Some(block_height),
                &self.chain_config,
            )
            .await?;

        Ok(res)
    }

    async fn get_transaction(
        &self,
        transaction_id: Id<Transaction>,
    ) -> Result<Option<(Id<Block>, TransactionInfo)>, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_transaction(transaction_id).await?;

        Ok(res)
    }

    async fn get_utxo(
        &self,
        outpoint: UtxoOutPoint,
    ) -> Result<Option<Utxo>, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_utxo(outpoint).await?;

        Ok(res)
    }

    async fn get_address_available_utxos(
        &self,
        address: &str,
        max_rows: u32,
    ) -> Result<Vec<(UtxoOutPoint, UtxoWithExtraInfo)>, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_address_available_utxos(address, max_rows).await?;

        Ok(res)
    }

    async fn get_address_all_utxos(
        &self,
        address: &str,
        max_rows: u32,
    ) -> Result<Vec<(UtxoOutPoint, UtxoWithExtraInfo)>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_address_all_utxos(address, max_rows).await?;

        Ok(res)
    }

    async fn get_locked_utxos_until_now(
        &self,
        block_height: BlockHeight,
        time_range: (BlockTimestamp, BlockTimestamp),
    ) -> Result<Vec<(UtxoOutPoint, UtxoWithExtraInfo)>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_locked_utxos_until_now(block_height, time_range).await?;

        Ok(res)
    }

    async fn get_delegations_from_address(
        &self,
        address: &Destination,
        max_rows: u32,
    ) -> Result<Vec<(DelegationId, Delegation)>, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_delegations_from_address(address, max_rows, &self.chain_config).await?;

        Ok(res)
    }

    async fn get_fungible_tokens_by_authority(
        &self,
        authority: Destination,
    ) -> Result<Vec<TokenId>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_fungible_tokens_by_authority(authority, &self.chain_config).await?;

        Ok(res)
    }

    async fn get_fungible_token_issuance(
        &self,
        token_id: TokenId,
    ) -> Result<Option<FungibleTokenData>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_fungible_token_issuance(token_id).await?;

        Ok(res)
    }

    async fn get_fungible_token_issuance_at_or_below_height(
        &self,
        token_id: TokenId,
        block_height: BlockHeight,
    ) -> Result<Option<FungibleTokenData>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn
            .get_fungible_token_issuance_at_or_below_height(token_id, Some(block_height))
            .await?;

        Ok(res)
    }

    async fn get_nft_token_issuance(
        &self,
        token_id: TokenId,
    ) -> Result<Option<NftWithOwner>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_nft_token_issuance(token_id).await?;

        Ok(res)
    }

    async fn get_token_num_decimals(
        &self,
        token_id: TokenId,
    ) -> Result<Option<u8>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_token_num_decimals(token_id).await?;

        Ok(res)
    }

    async fn get_token_ids(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<TokenId>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_token_ids(len, offset).await?;

        Ok(res)
    }

    async fn get_token_ids_by_ticker(
        &self,
        len: u32,
        offset: u64,
        ticker: &str,
    ) -> Result<Vec<TokenId>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_token_ids_by_ticker(len, offset, ticker).await?;

        Ok(res)
    }

    async fn get_statistic(
        &self,
        statistic: CoinOrTokenStatistic,
        coin_or_token_id: CoinOrTokenId,
    ) -> Result<Option<Amount>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_statistic(statistic, coin_or_token_id).await?;

        Ok(res)
    }

    async fn get_all_statistic(
        &self,
        coin_or_token_id: CoinOrTokenId,
    ) -> Result<BTreeMap<CoinOrTokenStatistic, Amount>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_all_statistic(coin_or_token_id).await?;

        Ok(res)
    }

    async fn get_order(&self, order_id: OrderId) -> Result<Option<Order>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_order(order_id, &self.chain_config).await?;

        Ok(res)
    }

    async fn get_order_at_or_below_height(
        &self,
        order_id: OrderId,
        block_height: BlockHeight,
    ) -> Result<Option<Order>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn
            .get_order_at_or_below_height(order_id, Some(block_height), &self.chain_config)
            .await?;

        Ok(res)
    }

    async fn get_all_orders(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<(OrderId, Order)>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_orders_by_height(len, offset, &self.chain_config).await?;

        Ok(res)
    }

    async fn get_orders_by_destination(
        &self,
        destination: &Destination,
        before: Option<(BlockHeight, String)>,
        len: u32,
    ) -> Result<Vec<(OrderId, Order)>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.get_orders_by_destination(destination, before, len, &self.chain_config)
            .await
    }

    async fn get_orders_for_trading_pair(
        &self,
        pair: (CoinOrTokenId, CoinOrTokenId),
        len: u32,
        offset: u64,
    ) -> Result<Vec<(OrderId, Order)>, ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.get_orders_for_trading_pair(pair, len, offset, &self.chain_config).await?;

        Ok(res)
    }

    async fn get_order_book_entries(
        &self,
        ask_currency: CoinOrTokenId,
        give_currency: CoinOrTokenId,
    ) -> Result<(Vec<(Amount, Amount)>, bool), ApiServerStorageError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        conn.get_order_book_entries(ask_currency, give_currency).await
    }

    async fn read_stream_events_after(
        &self,
        last_seen_id: StreamEventId,
    ) -> Result<Vec<(StreamEventId, StreamEvent)>, StreamEventReadError> {
        let conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.read_stream_events_after(last_seen_id).await?;

        Ok(res)
    }

    async fn latest_stream_event_id(&self) -> Result<Option<StreamEventId>, ApiServerStorageError> {
        let mut conn =
            QueryFromConnection::new(self.connection.as_ref().expect(CONN_ERR), &self.statements);
        let res = conn.latest_stream_event_id().await?;

        Ok(res)
    }
}
