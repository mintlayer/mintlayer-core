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

pub mod transactional;

use std::{
    cmp::{Ordering, Reverse},
    collections::{BTreeMap, BTreeSet},
    ops::Bound::{Excluded, Included, Unbounded},
    sync::Arc,
};

use itertools::Itertools as _;

use common::{
    address::Address,
    address::traits::Addressable,
    chain::{
        Block, ChainConfig, DelegationId, Destination, Genesis, OrderId, PoolId, Transaction,
        UtxoOutPoint,
        block::timestamp::BlockTimestamp,
        tokens::{NftIssuance, TokenId},
    },
    primitives::{Amount, BlockHeight, CoinOrTokenId, Id, Idable, id::WithId},
};

use crate::storage::storage_api::{
    AmountWithDecimals, ApiServerStorageError, BlockInfo, CoinOrTokenStatistic, Delegation,
    FungibleTokenData, LockedUtxo, NftWithOwner, ORDER_BOOK_MAX_ORDERS, Order, PoolBlockStats,
    PoolDataWithExtraInfo, TokenTransaction, TransactionInfo, TransactionWithBlockInfo, Utxo,
    UtxoLock, UtxoWithExtraInfo,
    block_aux_data::{BlockAuxData, BlockWithExtraData},
};

use super::CURRENT_STORAGE_VERSION;

#[derive(Debug, Clone, PartialEq, Eq)]
struct TokenTransactionOrderedByTxId(TokenTransaction);

impl PartialOrd for TokenTransactionOrderedByTxId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for TokenTransactionOrderedByTxId {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.tx_id.cmp(&other.0.tx_id)
    }
}

/// An offset that doesn't fit a usize is past the end of any in-memory result set.
/// Skipping by usize::MAX yields an empty page instead of wrapping to a small number
/// (which would return the first page) on targets with a narrower pointer width.
fn offset_to_usize(offset: u64) -> usize {
    usize::try_from(offset).unwrap_or(usize::MAX)
}

#[derive(Debug, Clone)]
/// An in-memory api-server storage, meant for tests.
///
/// The listing reads (pool listings, top holders, order book) scan and sort their full
/// tables on every call instead of maintaining the incrementally-updated caches the
/// postgres backend has (`ml.latest_pool_data_cache`, `ml.address_amount`,
/// `ml.latest_orders_cache`); the contracts (ordering, filters, caps) are identical,
/// only the asymptotics differ, which is acceptable for test-sized data.
struct ApiServerInMemoryStorage {
    block_table: BTreeMap<Id<Block>, BlockWithExtraData>,
    block_aux_data_table: BTreeMap<Id<Block>, BlockAuxData>,
    address_balance_table: BTreeMap<String, BTreeMap<CoinOrTokenId, BTreeMap<BlockHeight, Amount>>>,
    address_locked_balance_table: BTreeMap<String, BTreeMap<(CoinOrTokenId, BlockHeight), Amount>>,
    address_transactions_table: BTreeMap<String, BTreeMap<BlockHeight, Vec<Id<Transaction>>>>,
    token_transactions_table:
        BTreeMap<TokenId, BTreeMap<BlockHeight, BTreeSet<TokenTransactionOrderedByTxId>>>,
    delegation_table: BTreeMap<DelegationId, BTreeMap<BlockHeight, Delegation>>,
    main_chain_blocks_table: BTreeMap<BlockHeight, Id<Block>>,
    pool_data_table: BTreeMap<PoolId, BTreeMap<BlockHeight, PoolDataWithExtraInfo>>,
    transaction_table: BTreeMap<Id<Transaction>, (Id<Block>, TransactionInfo)>,
    ordered_transaction_table: BTreeMap<u64, Id<Transaction>>,
    utxo_table: BTreeMap<UtxoOutPoint, BTreeMap<BlockHeight, Utxo>>,
    address_utxos: BTreeMap<String, BTreeSet<UtxoOutPoint>>,
    locked_utxo_table: BTreeMap<UtxoOutPoint, BTreeMap<BlockHeight, LockedUtxo>>,
    address_locked_utxos: BTreeMap<String, BTreeSet<UtxoOutPoint>>,
    // expiry indexes over the latest lock of every outpoint in
    // locked_utxo_table (an outpoint sits in exactly one of them), so the
    // per-block expiry lookup below narrows candidates by an index range
    // scan instead of walking the whole locked-utxo table
    locked_utxo_expiry_by_height: BTreeMap<BlockHeight, BTreeSet<UtxoOutPoint>>,
    locked_utxo_expiry_by_time: BTreeMap<BlockTimestamp, BTreeSet<UtxoOutPoint>>,
    fungible_token_data: BTreeMap<TokenId, BTreeMap<BlockHeight, FungibleTokenData>>,
    nft_token_issuances: BTreeMap<TokenId, BTreeMap<BlockHeight, NftWithOwner>>,
    statistics:
        BTreeMap<CoinOrTokenStatistic, BTreeMap<CoinOrTokenId, BTreeMap<BlockHeight, Amount>>>,
    orders_table: BTreeMap<OrderId, BTreeMap<BlockHeight, Order>>,
    orders_by_destination: BTreeMap<Destination, BTreeMap<(BlockHeight, String), OrderId>>,
    genesis_block: Arc<WithId<Genesis>>,
    number_of_coin_decimals: u8,
    storage_version: u32,
    secondary_indexed_height: Option<BlockHeight>,
    // kept so that order/pool identifiers can be encoded exactly like the postgres
    // backend does (bech32 address strings), keeping tie-break orders identical
    chain_config: ChainConfig,
}

impl ApiServerInMemoryStorage {
    pub fn new(chain_config: &ChainConfig) -> Self {
        Self {
            block_table: BTreeMap::new(),
            block_aux_data_table: BTreeMap::new(),
            address_balance_table: BTreeMap::new(),
            address_locked_balance_table: BTreeMap::new(),
            address_transactions_table: BTreeMap::new(),
            token_transactions_table: BTreeMap::new(),
            delegation_table: BTreeMap::new(),
            main_chain_blocks_table: BTreeMap::new(),
            pool_data_table: BTreeMap::new(),
            transaction_table: BTreeMap::new(),
            ordered_transaction_table: BTreeMap::new(),
            utxo_table: BTreeMap::new(),
            address_utxos: BTreeMap::new(),
            locked_utxo_table: BTreeMap::new(),
            address_locked_utxos: BTreeMap::new(),
            locked_utxo_expiry_by_height: BTreeMap::new(),
            locked_utxo_expiry_by_time: BTreeMap::new(),
            fungible_token_data: BTreeMap::new(),
            nft_token_issuances: BTreeMap::new(),
            statistics: BTreeMap::new(),
            orders_table: BTreeMap::new(),
            orders_by_destination: BTreeMap::new(),
            genesis_block: chain_config.genesis_block().clone(),
            number_of_coin_decimals: chain_config.coin_decimals(),
            storage_version: CURRENT_STORAGE_VERSION,
            secondary_indexed_height: None,
            chain_config: chain_config.clone(),
        }
    }

    /// Encoded (bech32) form of an addressable object id — the exact string the
    /// postgres backend stores and orders by, keeping tie-break orders identical
    /// across backends. Shared by the pool-id and order-id sort keys.
    fn id_sort_key<T: Addressable + Copy + std::fmt::Display>(
        &self,
        id: T,
        label: &str,
    ) -> Result<String, ApiServerStorageError> {
        Address::new(&self.chain_config, id)
            .map_err(|e| {
                ApiServerStorageError::DeserializationError(format!("invalid {label} {id}: {e}"))
            })
            .map(|address| address.as_str().to_owned())
    }

    fn pool_id_sort_key(&self, pool_id: &PoolId) -> Result<String, ApiServerStorageError> {
        self.id_sort_key(*pool_id, "pool id")
    }

    fn order_id_sort_key(&self, order_id: &OrderId) -> Result<String, ApiServerStorageError> {
        self.id_sort_key(*order_id, "order id")
    }

    fn is_initialized(&self) -> Result<bool, ApiServerStorageError> {
        Ok(true)
    }

    fn get_address_balance(
        &self,
        address: &str,
        coin_or_token_id: CoinOrTokenId,
    ) -> Result<Option<Amount>, ApiServerStorageError> {
        self.address_balance_table
            .get(address)
            .and_then(|by_coin_or_token| by_coin_or_token.get(&coin_or_token_id))
            .map_or_else(
                || Ok(None),
                |by_height| Ok(by_height.values().last().copied()),
            )
    }

    fn get_top_address_amounts(
        &self,
        coin_or_token_id: CoinOrTokenId,
        len: u32,
        cursor: Option<(String, Amount)>,
    ) -> Result<Vec<(String, Amount)>, ApiServerStorageError> {
        let mut holders = self
            .address_balance_table
            .iter()
            .filter_map(|(address, by_coin_or_token)| {
                by_coin_or_token
                    .get(&coin_or_token_id)
                    .and_then(|by_height| by_height.values().last())
                    .filter(|amount| **amount != Amount::ZERO)
                    .map(|amount| (address.clone(), *amount))
            })
            .collect::<Vec<_>>();

        holders.sort_by(|(l_address, l_amount), (r_address, r_amount)| {
            (r_amount, r_address.as_str()).cmp(&(l_amount, l_address.as_str()))
        });

        if let Some((cursor_address, cursor_amount)) = cursor {
            holders.retain(|(address, amount)| {
                *amount < cursor_amount
                    || (*amount == cursor_amount && address.as_str() < cursor_address.as_str())
            });
        }

        Ok(holders.into_iter().take(len as usize).collect())
    }

    fn get_address_balances(
        &self,
        address: &str,
    ) -> Result<BTreeMap<CoinOrTokenId, AmountWithDecimals>, ApiServerStorageError> {
        let res = self.address_balance_table.get(address).map_or_else(
            BTreeMap::new,
            |by_coin_or_token| {
                by_coin_or_token
                    .iter()
                    .map(|(coin_or_token_id, by_height)| {
                        let number_of_decimals = match coin_or_token_id {
                            CoinOrTokenId::Coin => self.number_of_coin_decimals,
                            CoinOrTokenId::TokenId(token_id) => {
                                self.fungible_token_data.get(token_id).map_or(0, |by_height| {
                                    by_height.values().last().expect("not empty").number_of_decimals
                                })
                            }
                        };

                        (
                            *coin_or_token_id,
                            AmountWithDecimals {
                                amount: *by_height.values().last().expect("not empty"),
                                decimals: number_of_decimals,
                            },
                        )
                    })
                    .collect()
            },
        );
        Ok(res)
    }

    fn get_address_locked_balance(
        &self,
        address: &str,
        coin_or_token_id: CoinOrTokenId,
    ) -> Result<Option<Amount>, ApiServerStorageError> {
        self.address_locked_balance_table.get(address).map_or_else(
            || Ok(None),
            |balance| {
                let range_begin = (coin_or_token_id, BlockHeight::zero());
                let range_end = (coin_or_token_id, BlockHeight::max());
                let range = balance.range(range_begin..=range_end);
                Ok(range.last().map(|(_, v)| *v))
            },
        )
    }

    fn get_address_transactions(
        &self,
        address: &str,
        max_rows: u32,
    ) -> Result<Vec<Id<Transaction>>, ApiServerStorageError> {
        Ok(self
            .address_transactions_table
            .get(address)
            .map_or_else(Vec::new, |transactions| {
                // the table is keyed by ascending block height; iterate in
                // reverse so the retained rows are the newest ones, matching
                // the trait contract and the Postgres row order
                transactions
                    .values()
                    .rev()
                    .flat_map(|txs| txs.iter().rev())
                    .cloned()
                    .take(max_rows as usize)
                    .collect()
            }))
    }

    fn get_token_transactions(
        &self,
        token_id: TokenId,
        len: u32,
        offset: u64,
    ) -> Result<Vec<TokenTransaction>, ApiServerStorageError> {
        Ok(self
            .token_transactions_table
            .get(&token_id)
            .map_or_else(Vec::new, |transactions| {
                transactions
                    .iter()
                    .rev()
                    .flat_map(|(_, txs)| {
                        let mut txs: Vec<_> = txs.iter().map(|tx| &tx.0).collect();
                        txs.sort_by_key(|tx| std::cmp::Reverse(tx.tx_global_index));
                        txs
                    })
                    .skip(offset_to_usize(offset))
                    .cloned()
                    .take(len as usize)
                    .collect()
            }))
    }

    fn get_block(&self, block_id: Id<Block>) -> Result<Option<BlockInfo>, ApiServerStorageError> {
        let block_result = self.block_table.get(&block_id);
        let block = match block_result {
            Some(blk) => blk,
            None => return Ok(None),
        };
        let height = self.block_aux_data_table.get(&block_id).map(|data| data.block_height());

        Ok(Some(BlockInfo {
            block: block.clone(),
            height,
        }))
    }

    fn get_transactions_with_block_info(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<TransactionWithBlockInfo>, ApiServerStorageError> {
        Ok(self
            .main_chain_blocks_table
            .values()
            .rev()
            .flat_map(|block_id| {
                let block_aux = self.block_aux_data_table.get(block_id).expect("must exist");
                let block = self.block_table.get(block_id).expect("must exist");
                block.block.transactions().iter().zip(block.tx_additional_infos.iter()).map(
                    |(tx, additinal_data)| {
                        let tx_global_index = self
                            .ordered_transaction_table
                            .iter()
                            .find(|(_, tx_id)| **tx_id == tx.transaction().get_id())
                            .expect("must exist")
                            .0;

                        TransactionWithBlockInfo {
                            tx_info: TransactionInfo {
                                tx: tx.clone(),
                                additional_info: additinal_data.clone(),
                            },
                            block_aux: *block_aux,
                            tx_global_index: *tx_global_index,
                        }
                    },
                )
            })
            .skip(offset_to_usize(offset))
            .take(len as usize)
            .collect())
    }

    fn get_transactions_with_block_before_tx_global_index(
        &self,
        len: u32,
        tx_global_index: u64,
    ) -> Result<Vec<TransactionWithBlockInfo>, ApiServerStorageError> {
        // Main-chain membership guard: the transactions of the reorged-out
        // blocks must not appear in the listing.
        let main_chain_blocks: BTreeSet<Id<Block>> =
            self.main_chain_blocks_table.values().copied().collect();
        Ok(self
            .ordered_transaction_table
            .range(..tx_global_index)
            .rev()
            .filter(|(_, tx_id)| {
                self.transaction_table
                    .get(*tx_id)
                    .is_some_and(|(owning_block, _)| main_chain_blocks.contains(owning_block))
            })
            .take(len as usize)
            .map(|(tx_global_index, tx_id)| {
                let (block_id, tx_info) = self.transaction_table.get(tx_id).expect("must exist");
                let block_aux = self.block_aux_data_table.get(block_id).expect("must exist");
                TransactionWithBlockInfo {
                    tx_info: tx_info.clone(),
                    block_aux: *block_aux,
                    tx_global_index: *tx_global_index,
                }
            })
            .collect())
    }

    fn get_last_transaction_global_indeex(&self) -> Result<Option<u64>, ApiServerStorageError> {
        Ok(self.ordered_transaction_table.keys().last().copied())
    }

    #[allow(clippy::type_complexity)]
    fn get_transaction_with_block(
        &self,
        transaction_id: Id<Transaction>,
    ) -> Result<Option<(Option<BlockAuxData>, TransactionInfo)>, ApiServerStorageError> {
        let transaction_result = self.transaction_table.get(&transaction_id);
        let (block_id, tx) = match transaction_result {
            Some(tx) => tx,
            None => return Ok(None),
        };
        // Only the transactions owned by a main-chain block are served; the
        // rows of the reorged-out blocks are deleted by
        // `del_transactions_above_height`, and this check guards what that
        // cleanup may have missed.
        if !self.is_main_chain_block(block_id) {
            return Ok(None);
        }

        Ok(Some((
            self.block_aux_data_table.get(block_id).cloned(),
            tx.clone(),
        )))
    }

    #[allow(clippy::type_complexity)]
    fn get_transaction(
        &self,
        transaction_id: Id<Transaction>,
    ) -> Result<Option<(Id<Block>, TransactionInfo)>, ApiServerStorageError> {
        let transaction_result = self.transaction_table.get(&transaction_id);
        let tx = match transaction_result {
            Some(tx) => tx,
            None => return Ok(None),
        };
        // The same main-chain membership guard as `get_transaction_with_block`.
        if !self.is_main_chain_block(&tx.0) {
            return Ok(None);
        }
        Ok(Some(tx.clone()))
    }

    /// Whether `block_id` is on the main chain; the in-memory counterpart of
    /// the postgres reads' `ml.blocks.block_height IS NOT NULL` filter.
    fn is_main_chain_block(&self, block_id: &Id<Block>) -> bool {
        self.main_chain_blocks_table.values().any(|id| id == block_id)
    }

    fn get_storage_version(&self) -> Result<u32, ApiServerStorageError> {
        let version_table_handle = self.storage_version;
        Ok(version_table_handle)
    }

    fn secondary_indexed_height(&self) -> Result<Option<BlockHeight>, ApiServerStorageError> {
        Ok(self.secondary_indexed_height)
    }

    fn get_block_transaction_indices(
        &self,
        block_height: BlockHeight,
    ) -> Result<Vec<(Id<Transaction>, u64)>, ApiServerStorageError> {
        let Some(block_id) = self.main_chain_blocks_table.get(&block_height) else {
            return Ok(Vec::new());
        };
        Ok(self
            .ordered_transaction_table
            .iter()
            .filter(|(_, tx_id)| {
                self.transaction_table
                    .get(*tx_id)
                    .is_some_and(|(owning_block_id, _)| owning_block_id == block_id)
            })
            .map(|(index, tx_id)| (*tx_id, *index))
            .collect())
    }

    fn set_secondary_indexed_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.secondary_indexed_height = Some(block_height);
        Ok(())
    }

    fn get_best_block(&self) -> Result<BlockAuxData, ApiServerStorageError> {
        let result = self.main_chain_blocks_table.last_key_value().map_or_else(
            || {
                BlockAuxData::new(
                    self.genesis_block.get_id().into(),
                    0.into(),
                    self.genesis_block.timestamp(),
                )
            },
            |(_, id)| *self.block_aux_data_table.get(id).expect("must exist"),
        );

        Ok(result)
    }

    fn get_latest_blocktimestamps(&self) -> Result<Vec<BlockTimestamp>, ApiServerStorageError> {
        Ok(self
            .main_chain_blocks_table
            .iter()
            .rev()
            .map(|(_, id)| {
                self.block_table
                    .get(id)
                    .expect("Block id must be present in block_table")
                    .block
                    .timestamp()
            })
            .chain(std::iter::once(self.genesis_block.timestamp()))
            .take(chainstate::MEDIAN_TIME_SPAN)
            .collect())
    }

    fn get_block_aux_data(
        &self,
        block_id: Id<Block>,
    ) -> Result<Option<BlockAuxData>, ApiServerStorageError> {
        let block_aux_data_result = self.block_aux_data_table.get(&block_id);
        let block_aux_data = match block_aux_data_result {
            Some(data) => data,
            None => return Ok(None),
        };
        Ok(Some(*block_aux_data))
    }

    fn get_block_range_from_time_range(
        &self,
        time_range: (BlockTimestamp, BlockTimestamp),
    ) -> Result<(BlockHeight, BlockHeight), ApiServerStorageError> {
        let result = self
            .main_chain_blocks_table
            .iter()
            .filter_map(|(h, id)| {
                let ts = self.block_aux_data_table.get(id).expect("must exist").block_timestamp();
                (ts >= time_range.0 && ts <= time_range.1).then_some(*h)
            })
            .minmax()
            .into_option()
            .unwrap_or((BlockHeight::new(0), BlockHeight::new(0)));

        Ok(result)
    }

    fn get_delegation(
        &self,
        delegation_id: DelegationId,
    ) -> Result<Option<Delegation>, ApiServerStorageError> {
        self.get_delegation_at_or_below_height(delegation_id, None)
    }

    fn get_delegation_at_or_below_height(
        &self,
        delegation_id: DelegationId,
        max_height: Option<BlockHeight>,
    ) -> Result<Option<Delegation>, ApiServerStorageError> {
        let delegation_result = self.delegation_table.get(&delegation_id);
        let delegation = match delegation_result {
            Some(data) => data,
            None => return Ok(None),
        };
        let latest = match max_height {
            Some(max_height) => delegation.range(..=max_height).next_back().map(|(_, v)| v.clone()),
            None => delegation.last_key_value().map(|(_, v)| v.clone()),
        };
        Ok(latest)
    }

    fn get_pool_block_stats(
        &self,
        pool_id: PoolId,
        block_range: (BlockHeight, BlockHeight),
    ) -> Result<Option<PoolBlockStats>, ApiServerStorageError> {
        Ok(self.pool_data_table.get(&pool_id).map(|by_height| {
            // skip the first one as that is the pool creation
            let from = std::cmp::max(
                block_range.0,
                by_height.keys().next().expect("not empty").next_height(),
            );
            // skip the last if it is decommissioned
            let last = by_height.values().last().expect("not empty");
            let to = if last.is_decommissioned() {
                *by_height.keys().last().expect("not empty")
            } else {
                block_range.1
            };

            PoolBlockStats {
                block_count: by_height.range(from..to).count() as u64,
            }
        }))
    }

    fn get_pool_delegations(
        &self,
        pool_id: PoolId,
        max_rows: u32,
    ) -> Result<BTreeMap<DelegationId, Delegation>, ApiServerStorageError> {
        // Match the postgres backend, which truncates in the bech32 text order of
        // the delegation address: rank the candidates the same way before taking
        // the first `max_rows`, so both backends return the same subset.
        let mut ranked: Vec<(String, DelegationId, Delegation)> = Vec::new();
        for (delegation_id, delegation) in
            self.get_pool_delegations_at_or_below_height(pool_id, None)?
        {
            let address = Address::new(&self.chain_config, delegation_id)
                .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;
            ranked.push((address.into_string(), delegation_id, delegation));
        }
        ranked.sort_by(|lhs, rhs| lhs.0.cmp(&rhs.0));

        Ok(ranked
            .into_iter()
            .take(max_rows as usize)
            .map(|(_, delegation_id, delegation)| (delegation_id, delegation))
            .collect())
    }

    fn get_pool_delegations_at_or_below_height(
        &self,
        pool_id: PoolId,
        max_height: Option<BlockHeight>,
    ) -> Result<BTreeMap<DelegationId, Delegation>, ApiServerStorageError> {
        Ok(self
            .delegation_table
            .iter()
            .filter_map(|(delegation_id, delegation)| {
                let delegation = match max_height {
                    Some(max_height) => delegation.range(..=max_height).next_back()?.1.clone(),
                    None => delegation.values().last()?.clone(),
                };
                (*delegation.pool_id() == pool_id).then_some((*delegation_id, delegation))
            })
            .collect())
    }

    fn get_order(&self, order_id: OrderId) -> Result<Option<Order>, ApiServerStorageError> {
        self.get_order_at_or_below_height(order_id, None)
    }

    fn get_order_at_or_below_height(
        &self,
        order_id: OrderId,
        max_height: Option<BlockHeight>,
    ) -> Result<Option<Order>, ApiServerStorageError> {
        let order_result = self.orders_table.get(&order_id);
        let order = match order_result {
            Some(order) => order,
            None => return Ok(None),
        };
        let latest = match max_height {
            Some(max_height) => order.range(..=max_height).next_back().map(|(_, v)| v.clone()),
            None => order.last_key_value().map(|(_, v)| v.clone()),
        };
        Ok(latest)
    }

    fn get_orders_by_height(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<(OrderId, Order)>, ApiServerStorageError> {
        let len = len as usize;
        let offset = offset_to_usize(offset);

        if offset >= self.orders_table.len() {
            return Ok(vec![]);
        }

        let mut order_data: Vec<_> = self
            .orders_table
            .iter()
            .map(|(order_id, by_height)| {
                let created_height = by_height.keys().next().expect("not empty");
                let latest_data = by_height.values().last().expect("not empty");
                (order_id, (created_height, latest_data))
            })
            .collect();

        order_data.sort_by_key(|(_, (height, _data))| Reverse(*height));

        let latest_orders = order_data[offset..std::cmp::min(offset + len, order_data.len())]
            .iter()
            .map(|(order_id, (_, data))| (**order_id, (*data).clone()))
            .collect();

        Ok(latest_orders)
    }

    fn get_orders_by_destination(
        &self,
        destination: &Destination,
        before: Option<(BlockHeight, String)>,
        len: u32,
    ) -> Result<Vec<(OrderId, Order)>, ApiServerStorageError> {
        use std::ops::Bound::{Excluded, Unbounded};
        let Some(index) = self.orders_by_destination.get(destination) else {
            return Ok(Vec::new());
        };
        index
            .range((Unbounded, before.map_or(Unbounded, Excluded)))
            .rev()
            .take(len as usize)
            .map(|(_, id)| {
                let order = self.get_order(*id)?.ok_or_else(|| {
                    ApiServerStorageError::InvalidInitializedState(
                        "Missing indexed order".to_owned(),
                    )
                })?;
                Ok((*id, order))
            })
            .collect()
    }

    fn get_orders_for_trading_pair(
        &self,
        pair: (CoinOrTokenId, CoinOrTokenId),
        len: u32,
        offset: u64,
    ) -> Result<Vec<(OrderId, Order)>, ApiServerStorageError> {
        let len = len as usize;
        let offset = offset_to_usize(offset);

        let mut order_data: Vec<_> = self
            .orders_table
            .iter()
            .filter_map(|(id, by_height)| {
                let created_height = by_height.keys().next().expect("not empty");
                let latest_data = by_height.values().last().expect("not empty");
                ((latest_data.ask_currency == pair.0 && latest_data.give_currency == pair.1)
                    || (latest_data.ask_currency == pair.1 && latest_data.give_currency == pair.0))
                    .then_some((*id, (*created_height, latest_data.clone())))
            })
            .collect();

        if offset >= order_data.len() {
            return Ok(vec![]);
        }

        order_data.sort_by_key(|(_, (height, _data))| Reverse(*height));

        let latest_orders = order_data[offset..std::cmp::min(offset + len, order_data.len())]
            .iter()
            .map(|(order_id, (_, data))| (*order_id, (*data).clone()))
            .collect();

        Ok(latest_orders)
    }

    fn get_order_book_entries(
        &self,
        ask_currency: CoinOrTokenId,
        give_currency: CoinOrTokenId,
    ) -> Result<(Vec<(Amount, Amount)>, bool), ApiServerStorageError> {
        let entries: Vec<_> = self
            .orders_table
            .iter()
            .filter_map(|(order_id, by_height)| Some((order_id, by_height.values().last()?)))
            .filter(|(_order_id, order)| {
                order.ask_currency == ask_currency
                    && order.give_currency == give_currency
                    && !order.is_frozen
                    && order.ask_balance != Amount::ZERO
                    && order.give_balance != Amount::ZERO
            })
            .collect();

        // deepest orders first, ties broken by the encoded order id (byte order) and
        // capped exactly like the postgres query; has_more reports the truncation.
        // the sort key is encoded once per entry, not once per comparison
        let mut decorated: Vec<(String, Amount, Amount)> = entries
            .into_iter()
            .map(|(order_id, order)| {
                Ok((
                    self.order_id_sort_key(order_id)?,
                    order.ask_balance,
                    order.give_balance,
                ))
            })
            .collect::<Result<Vec<_>, ApiServerStorageError>>()?;
        // comparing references avoids re-allocating sort keys
        decorated.sort_by(|(key_a, ask_a, _), (key_b, ask_b, _)| {
            (Reverse(ask_a.into_atoms()), Reverse(&**key_a))
                .cmp(&(Reverse(ask_b.into_atoms()), Reverse(&**key_b)))
        });
        let has_more = decorated.len() > ORDER_BOOK_MAX_ORDERS;
        decorated.truncate(ORDER_BOOK_MAX_ORDERS);

        Ok((
            decorated
                .into_iter()
                .map(|(_key, ask_balance, give_balance)| (ask_balance, give_balance))
                .collect(),
            has_more,
        ))
    }

    /// The live pools (non-zero pledge), newest creation height first, ties broken
    /// by the encoded pool address in DESCENDING byte order (`Reverse`, matching
    /// the postgres listing's `pool_id COLLATE "C" DESC` tie-break); the sort key
    /// is encoded once per entry. Shared by the offset and the keyset (cursor)
    /// listings so their ordering cannot diverge.
    fn sorted_live_pools(
        &self,
    ) -> Result<Vec<(BlockHeight, String, PoolId, PoolDataWithExtraInfo)>, ApiServerStorageError>
    {
        let mut decorated: Vec<(BlockHeight, String, PoolId, PoolDataWithExtraInfo)> = self
            .pool_data_table
            .iter()
            .filter_map(|(pool_id, by_height)| {
                // a pool in the table always carries at least one versioned row; empty
                // maps (never produced by the current write paths) are skipped instead
                // of panicking in a read path, and the cheap zero-balance filter runs
                // before the (allocating) sort-key encoding, so decommissioned pools
                // skip the bech32 work entirely
                let (Some(created_height), Some(latest_data)) =
                    (by_height.keys().next(), by_height.values().last())
                else {
                    return None;
                };
                let created_height = *created_height;
                let latest_data = latest_data.clone();
                latest_data.staker_balance().is_ok_and(|b| b != Amount::ZERO).then_some((
                    *pool_id,
                    created_height,
                    latest_data,
                ))
            })
            .map(|(pool_id, created_height, latest_data)| {
                Ok((
                    created_height,
                    self.pool_id_sort_key(&pool_id)?,
                    pool_id,
                    latest_data,
                ))
            })
            .collect::<Result<Vec<_>, ApiServerStorageError>>()?;
        // comparing references avoids re-allocating sort keys
        decorated.sort_by(|(height_a, key_a, _, _), (height_b, key_b, _, _)| {
            (Reverse(*height_a), Reverse(&**key_a)).cmp(&(Reverse(*height_b), Reverse(&**key_b)))
        });
        Ok(decorated)
    }

    fn get_latest_pool_ids(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<(PoolId, PoolDataWithExtraInfo)>, ApiServerStorageError> {
        let len = len as usize;
        let offset = offset_to_usize(offset);
        let decorated = self.sorted_live_pools()?;
        if offset >= decorated.len() {
            return Ok(vec![]);
        }

        let latest_pools = decorated[offset..std::cmp::min(offset + len, decorated.len())]
            .iter()
            .map(|(_height, _key, pool_id, data)| (*pool_id, data.clone()))
            .collect();

        Ok(latest_pools)
    }

    fn get_latest_pool_ids_before(
        &self,
        len: u32,
        cursor: Option<(BlockHeight, PoolId)>,
    ) -> Result<Vec<(BlockHeight, PoolId, PoolDataWithExtraInfo)>, ApiServerStorageError> {
        let len = len as usize;
        let mut decorated = self.sorted_live_pools()?;
        let cursor_key = cursor
            .map(|(cursor_height, cursor_pool_id)| {
                Ok::<_, ApiServerStorageError>((
                    cursor_height,
                    self.pool_id_sort_key(&cursor_pool_id)?,
                ))
            })
            .transpose()?;
        decorated.retain(|(height, key, _pool_id, _data)| match &cursor_key {
            Some((cursor_height, cursor_pool_key)) => {
                *height < *cursor_height || (*height == *cursor_height && *key < *cursor_pool_key)
            }
            None => true,
        });

        let latest_pools = decorated
            .iter()
            .take(len)
            .map(|(height, _key, pool_id, data)| (*height, *pool_id, data.clone()))
            .collect();

        Ok(latest_pools)
    }

    fn get_pool_data_with_largest_staker_balance(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<(PoolId, PoolDataWithExtraInfo)>, ApiServerStorageError> {
        let len = len as usize;
        let offset = offset_to_usize(offset);
        // deepest pledge first, ties broken by the encoded pool address (byte order),
        // exactly like the postgres listing; the balance and the sort key are decoded
        // once per entry, and a pool whose stored balance fails to decode is surfaced
        // as a storage error instead of silently shrinking the listing (the
        // empty-history skip below stays silent because no write path produces one)
        let mut decorated: Vec<(Amount, String, PoolId, PoolDataWithExtraInfo)> = self
            .pool_data_table
            .iter()
            .filter_map(|(pool_id, by_height)| {
                let data = by_height.values().last()?.clone();
                let balance = match data.staker_balance() {
                    Ok(balance) => balance,
                    Err(e) => {
                        return Some(Err(ApiServerStorageError::DeserializationError(format!(
                            "pool {pool_id} has an invalid staker balance: {e}"
                        ))));
                    }
                };
                (balance != Amount::ZERO)
                    .then(|| Ok((balance, self.pool_id_sort_key(pool_id)?, *pool_id, data)))
            })
            .collect::<Result<Vec<_>, ApiServerStorageError>>()?;
        // comparing references avoids re-allocating sort keys
        decorated.sort_by(|(balance_a, key_a, _, _), (balance_b, key_b, _, _)| {
            (Reverse(balance_a.into_atoms()), Reverse(&**key_a))
                .cmp(&(Reverse(balance_b.into_atoms()), Reverse(&**key_b)))
        });
        if offset >= decorated.len() {
            return Ok(vec![]);
        }

        let latest_pools = decorated[offset..std::cmp::min(offset + len, decorated.len())]
            .iter()
            .map(|(_balance, _key, pool_id, data)| (*pool_id, data.clone()))
            .collect();

        Ok(latest_pools)
    }

    fn get_main_chain_block_id(
        &self,
        block_height: BlockHeight,
    ) -> Result<Option<Id<Block>>, ApiServerStorageError> {
        let block_id_result = self.main_chain_blocks_table.get(&block_height);
        let block_id = match block_id_result {
            Some(id) => id,
            None => return Ok(None),
        };
        Ok(Some(*block_id))
    }

    fn get_pool_data(
        &self,
        pool_id: PoolId,
    ) -> Result<Option<PoolDataWithExtraInfo>, ApiServerStorageError> {
        self.get_pool_data_at_or_below_height(pool_id, None)
    }

    fn get_pool_data_at_or_below_height(
        &self,
        pool_id: PoolId,
        max_height: Option<BlockHeight>,
    ) -> Result<Option<PoolDataWithExtraInfo>, ApiServerStorageError> {
        let pool_data_result = self.pool_data_table.get(&pool_id);
        let by_height = match pool_data_result {
            Some(data) => data,
            None => return Ok(None),
        };
        let latest = match max_height {
            Some(max_height) => by_height.range(..=max_height).next_back().map(|(_, v)| v.clone()),
            None => by_height.last_key_value().map(|(_, v)| v.clone()),
        };
        Ok(latest)
    }

    fn get_utxo(&self, outpoint: UtxoOutPoint) -> Result<Option<Utxo>, ApiServerStorageError> {
        Ok(self
            .utxo_table
            .get(&outpoint)
            .and_then(|by_height| by_height.values().last())
            .cloned())
    }

    fn get_address_available_utxos(
        &self,
        address: &str,
        max_rows: u32,
    ) -> Result<Vec<(UtxoOutPoint, UtxoWithExtraInfo)>, ApiServerStorageError> {
        let result = self.address_utxos.get(address).map_or(vec![], |outpoints| {
            outpoints
                .iter()
                .filter_map(|outpoint| {
                    let utxo =
                        self.get_utxo(outpoint.clone()).expect("no error").expect("must exist");
                    (!utxo.spent()).then_some((
                        outpoint.clone(),
                        self.get_utxo(outpoint.clone())
                            .expect("no error")
                            .expect("must exist")
                            .utxo_with_extra_info()
                            .clone(),
                    ))
                })
                .take(max_rows as usize)
                .collect()
        });
        Ok(result)
    }

    fn get_address_all_utxos(
        &self,
        address: &str,
        max_rows: u32,
    ) -> Result<Vec<(UtxoOutPoint, UtxoWithExtraInfo)>, ApiServerStorageError> {
        let result = self
            .address_utxos
            .get(address)
            .unwrap_or(&BTreeSet::new())
            .union(self.address_locked_utxos.get(address).unwrap_or(&BTreeSet::new()))
            .filter_map(|outpoint| {
                if let Some(utxo) = self.get_utxo(outpoint.clone()).expect("no error") {
                    (!utxo.spent())
                        .then_some((outpoint.clone(), utxo.utxo_with_extra_info().clone()))
                } else {
                    Some((
                        outpoint.clone(),
                        self.locked_utxo_table
                            .get(outpoint)
                            .expect("must exit")
                            .values()
                            .last()
                            .expect("not empty")
                            .utxo_with_extra_info()
                            .clone(),
                    ))
                }
            })
            .take(max_rows as usize)
            .collect();
        Ok(result)
    }

    fn get_locked_utxos_until_now(
        &self,
        block_height: BlockHeight,
        time_range: (BlockTimestamp, BlockTimestamp),
    ) -> Result<Vec<(UtxoOutPoint, UtxoWithExtraInfo)>, ApiServerStorageError> {
        // candidates from the expiry indexes: an exact scan for the height
        // locks and an open-ended range scan for the time locks; an outpoint
        // is indexed under exactly one lock, so the candidate set is duplicate
        // free
        let mut outpoints = BTreeSet::new();
        if let Some(expired) = self.locked_utxo_expiry_by_height.get(&block_height) {
            outpoints.extend(expired.iter());
        }
        // the median time past can move backwards between blocks (from > to);
        // like the postgres comparison, the window is then simply empty
        if time_range.0 < time_range.1 {
            for (_, expired) in self
                .locked_utxo_expiry_by_time
                .range((Excluded(&time_range.0), Included(&time_range.1)))
            {
                outpoints.extend(expired.iter());
            }
        }

        let result = outpoints
            .into_iter()
            // re-check the live row so a lookup can only return what the
            // locked-utxo table itself holds (the indexes above are kept in
            // lockstep by the two write paths, this only restates that)
            .filter_map(|outpoint| {
                let locked_utxo =
                    self.locked_utxo_table.get(outpoint)?.values().last().expect("not empty");
                match locked_utxo.lock() {
                    UtxoLock::UntilHeight(height) => height == block_height,
                    UtxoLock::UntilTime(time) => time > time_range.0 && time <= time_range.1,
                }
                .then_some((outpoint.clone(), locked_utxo.utxo_with_extra_info().clone()))
            })
            .collect();
        Ok(result)
    }

    /// The lock of the latest locked-utxo version of `outpoint`, i.e. exactly
    /// what the expiry lookup keys on.
    fn latest_locked_utxo_lock(&self, outpoint: &UtxoOutPoint) -> Option<UtxoLock> {
        self.locked_utxo_table
            .get(outpoint)
            .and_then(|by_height| by_height.values().last())
            .map(|locked_utxo| locked_utxo.lock())
    }

    fn index_locked_utxo_lock(&mut self, outpoint: &UtxoOutPoint, lock: &UtxoLock) {
        match lock {
            UtxoLock::UntilHeight(height) => {
                self.locked_utxo_expiry_by_height
                    .entry(*height)
                    .or_default()
                    .insert(outpoint.clone());
            }
            UtxoLock::UntilTime(time) => {
                self.locked_utxo_expiry_by_time
                    .entry(*time)
                    .or_default()
                    .insert(outpoint.clone());
            }
        }
    }

    fn unindex_locked_utxo_lock(&mut self, outpoint: &UtxoOutPoint, lock: &UtxoLock) {
        match lock {
            UtxoLock::UntilHeight(height) => {
                if let Some(expired) = self.locked_utxo_expiry_by_height.get_mut(height) {
                    expired.remove(outpoint);
                    if expired.is_empty() {
                        self.locked_utxo_expiry_by_height.remove(height);
                    }
                }
            }
            UtxoLock::UntilTime(time) => {
                if let Some(expired) = self.locked_utxo_expiry_by_time.get_mut(time) {
                    expired.remove(outpoint);
                    if expired.is_empty() {
                        self.locked_utxo_expiry_by_time.remove(time);
                    }
                }
            }
        }
    }

    fn get_delegations_from_address(
        &self,
        address: &Destination,
        max_rows: u32,
    ) -> Result<Vec<(DelegationId, Delegation)>, ApiServerStorageError> {
        Ok(self
            .delegation_table
            .iter()
            .filter_map(|(delegation_id, by_height)| {
                let last = by_height.values().last().expect("not empty");
                (last.spend_destination() == address)
                    .then_some((delegation_id.to_owned(), last.clone()))
            })
            .take(max_rows as usize)
            .collect())
    }

    fn get_fungible_tokens_by_authority(
        &self,
        authority: Destination,
    ) -> Result<Vec<TokenId>, ApiServerStorageError> {
        Ok(self
            .fungible_token_data
            .iter()
            .filter_map(|(token_id, by_height)| {
                by_height
                    .values()
                    .last()
                    .filter(|last| last.authority == authority)
                    .map(|_| *token_id)
            })
            .collect())
    }

    fn get_fungible_token_issuance(
        &self,
        token_id: TokenId,
    ) -> Result<Option<FungibleTokenData>, ApiServerStorageError> {
        self.get_fungible_token_issuance_at_or_below_height(token_id, None)
    }

    fn get_fungible_token_issuance_at_or_below_height(
        &self,
        token_id: TokenId,
        max_height: Option<BlockHeight>,
    ) -> Result<Option<FungibleTokenData>, ApiServerStorageError> {
        let by_height = match self.fungible_token_data.get(&token_id) {
            Some(by_height) => by_height,
            None => return Ok(None),
        };
        let latest = match max_height {
            Some(max_height) => by_height.range(..=max_height).next_back().map(|(_, v)| v.clone()),
            None => by_height.last_key_value().map(|(_, v)| v.clone()),
        };
        Ok(latest)
    }

    fn get_nft_token_issuance(
        &self,
        token_id: TokenId,
    ) -> Result<Option<NftWithOwner>, ApiServerStorageError> {
        Ok(self
            .nft_token_issuances
            .get(&token_id)
            .map(|by_height| by_height.values().last().cloned().expect("not empty")))
    }

    fn get_token_num_decimals(
        &self,
        token_id: TokenId,
    ) -> Result<Option<u8>, ApiServerStorageError> {
        Ok(self
            .fungible_token_data
            .get(&token_id)
            .map(|data| data.values().last().expect("not empty").number_of_decimals)
            .or_else(|| self.nft_token_issuances.get(&token_id).map(|_| 0)))
    }

    fn get_token_ids(&self, len: u32, offset: u64) -> Result<Vec<TokenId>, ApiServerStorageError> {
        Ok(self
            .fungible_token_data
            .keys()
            .chain(self.nft_token_issuances.keys())
            .skip(offset_to_usize(offset))
            .take(len as usize)
            .copied()
            .collect())
    }

    fn get_token_ids_by_ticker(
        &self,
        len: u32,
        offset: u64,
        ticker: &str,
    ) -> Result<Vec<TokenId>, ApiServerStorageError> {
        let lowercased_ticker = ticker.to_ascii_lowercase();

        Ok(self
            .fungible_token_data
            .iter()
            .filter_map(|(key, value)| {
                let token_ticker = &value.values().last().expect("not empty").token_ticker;
                let lowercased_token_ticker =
                    String::from_utf8_lossy(token_ticker).to_ascii_lowercase();
                (lowercased_token_ticker.contains(&lowercased_ticker)).then_some(key)
            })
            .chain(self.nft_token_issuances.iter().filter_map(|(key, value)| {
                let value_ticker = match &value.values().last().expect("not empty").nft {
                    NftIssuance::V0(data) => data.metadata.ticker(),
                };
                let lowercased_value_ticker =
                    String::from_utf8_lossy(value_ticker).to_ascii_lowercase();
                (lowercased_value_ticker.contains(&lowercased_ticker)).then_some(key)
            }))
            .skip(offset_to_usize(offset))
            .take(len as usize)
            .copied()
            .collect())
    }

    fn get_statistic(
        &self,
        statistic: CoinOrTokenStatistic,
        coin_or_token_id: CoinOrTokenId,
    ) -> Result<Option<Amount>, ApiServerStorageError> {
        Ok(self
            .statistics
            .get(&statistic)
            .and_then(|by_coin| by_coin.get(&coin_or_token_id))
            .map(|data| data.values().last().expect("not empty"))
            .copied())
    }

    fn get_all_statistic(
        &self,
        coin_or_token_id: CoinOrTokenId,
    ) -> Result<BTreeMap<CoinOrTokenStatistic, Amount>, ApiServerStorageError> {
        Ok(self
            .statistics
            .iter()
            .filter_map(|(statistic, by_coin)| Some((statistic, by_coin.get(&coin_or_token_id)?)))
            .map(|(statistic, data)| (*statistic, *data.values().last().expect("not empty")))
            .collect())
    }

    fn set_statistic(
        &mut self,
        statistic: CoinOrTokenStatistic,
        coin_or_token_id: CoinOrTokenId,
        block_height: BlockHeight,
        amount: Amount,
    ) -> Result<(), ApiServerStorageError> {
        self.statistics
            .entry(statistic)
            .or_default()
            .entry(coin_or_token_id)
            .or_default()
            .insert(block_height, amount);
        Ok(())
    }

    fn del_statistics_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.statistics.values_mut().for_each(|stat| {
            stat.retain(|_, by_height| {
                by_height.retain(|k, _| *k <= block_height);
                !by_height.is_empty()
            })
        });
        Ok(())
    }
}

impl ApiServerInMemoryStorage {
    fn reinitialize_storage(
        &mut self,
        chain_config: &ChainConfig,
    ) -> Result<(), ApiServerStorageError> {
        let mut new_storage = Self::new(chain_config);
        std::mem::swap(self, &mut new_storage);
        Ok(())
    }

    fn del_address_balance_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        // Inefficient, but acceptable for testing with InMemoryStorage

        self.address_balance_table.retain(|_, by_coin_or_token| {
            by_coin_or_token.retain(|_, by_block_height| {
                by_block_height.retain(|height, _| height <= &block_height);
                !by_block_height.is_empty()
            });
            !by_coin_or_token.is_empty()
        });

        Ok(())
    }

    fn del_address_locked_balance_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        // Inefficient, but acceptable for testing with InMemoryStorage

        self.address_locked_balance_table.iter_mut().for_each(|(_, balance)| {
            balance
                .iter()
                .filter(|((_, height), _)| *height > block_height)
                .map(|(key, _)| *key)
                .collect::<Vec<_>>()
                .iter()
                .for_each(|key| {
                    balance.remove(key);
                })
        });

        Ok(())
    }

    fn del_address_transactions_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        // Inefficient, but acceptable for testing with InMemoryStorage

        self.address_transactions_table.iter_mut().for_each(|(_, transactions)| {
            transactions
                .range((Excluded(block_height), Unbounded))
                .map(|b| b.0.into_int())
                .collect::<Vec<_>>()
                .iter()
                .for_each(|&b| {
                    transactions.remove(&BlockHeight::new(b));
                })
        });

        Ok(())
    }

    fn del_token_transactions_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        // Inefficient, but acceptable for testing with InMemoryStorage

        self.token_transactions_table.retain(|_, v| {
            v.retain(|k, _| k <= &block_height);
            !v.is_empty()
        });

        Ok(())
    }

    fn set_address_balance_at_height(
        &mut self,
        address: &Address<Destination>,
        amount: Amount,
        coin_or_token_id: CoinOrTokenId,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.address_balance_table
            .entry(address.to_string())
            .or_default()
            .entry(coin_or_token_id)
            .or_default()
            .entry(block_height)
            .and_modify(|e| *e = amount)
            .or_insert(amount);

        Ok(())
    }

    fn set_nft_token_owner(
        &mut self,
        token_id: TokenId,
        block_height: BlockHeight,
        owner: Option<&Destination>,
    ) -> Result<(), ApiServerStorageError> {
        if let Some(by_height) = self.nft_token_issuances.get_mut(&token_id) {
            let last = by_height.values().last().expect("not empty");
            let new = NftWithOwner {
                nft: last.nft.clone(),
                owner: owner.cloned(),
            };
            by_height.insert(block_height, new);
        };

        Ok(())
    }

    fn set_address_locked_balance_at_height(
        &mut self,
        address: &Address<Destination>,
        amount: Amount,
        coin_or_token_id: CoinOrTokenId,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.address_locked_balance_table
            .entry(address.to_string())
            .or_default()
            .entry((coin_or_token_id, block_height))
            .and_modify(|e| *e = amount)
            .or_insert(amount);

        Ok(())
    }

    fn set_address_transactions_at_height(
        &mut self,
        address: &str,
        transaction_ids: BTreeSet<Id<Transaction>>,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        // The postgres backend merges the new ids into the stored rows (INSERT
        // ... ON CONFLICT DO NOTHING), and several transactions of one block can
        // touch the same address, so a replace here would drop all but the last
        // transaction set for the height. The ids are kept sorted so the
        // newest-first read order matches the postgres query (ORDER BY
        // block_height DESC, transaction_id DESC).
        let rows = self
            .address_transactions_table
            .entry(address.to_string())
            .or_default()
            .entry(block_height)
            .or_default();
        for transaction_id in transaction_ids {
            if let Err(position) = rows.binary_search(&transaction_id) {
                rows.insert(position, transaction_id);
            }
        }

        Ok(())
    }

    fn set_token_transaction_at_height(
        &mut self,
        token_id: TokenId,
        tx_id: Id<Transaction>,
        block_height: BlockHeight,
        tx_global_index: u64,
    ) -> Result<(), ApiServerStorageError> {
        self.token_transactions_table
            .entry(token_id)
            .or_default()
            .entry(block_height)
            .or_default()
            .replace(TokenTransactionOrderedByTxId(TokenTransaction {
                tx_global_index,
                tx_id,
            }));

        Ok(())
    }

    fn set_mainchain_block(
        &mut self,
        block_id: Id<Block>,
        block_height: BlockHeight,
        block: &BlockWithExtraData,
    ) -> Result<(), ApiServerStorageError> {
        let previously_stored_height =
            self.block_aux_data_table.get(&block_id).map(|data| data.block_height());

        let aux_data = BlockAuxData::new(block_id.into(), block_height, block.block.timestamp());
        self.block_table.insert(block_id, block.clone());
        self.block_aux_data_table.insert(block_id, aux_data);
        self.main_chain_blocks_table.insert(block_height, block_id);

        // Handle a degenerate case when the block is stored several times using different heights
        // (to be consistent with the postgres implementation).
        if let Some(previously_stored_height) = previously_stored_height
            && previously_stored_height != block_height
        {
            self.main_chain_blocks_table.remove(&previously_stored_height);
        }

        Ok(())
    }

    fn set_delegation_at_height(
        &mut self,
        delegation_id: DelegationId,
        delegation: &Delegation,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.delegation_table
            .entry(delegation_id)
            .or_default()
            .insert(block_height, delegation.clone());
        Ok(())
    }

    fn set_order_at_height(
        &mut self,
        order_id: OrderId,
        order: Order,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let key = self.order_id_sort_key(&order_id)?;
        let history = self.orders_table.entry(order_id).or_default();
        if let Some((height, previous)) = history.last_key_value() {
            if *height > block_height {
                history.insert(block_height, order);
                return Ok(());
            }
            if let Some(index) = self.orders_by_destination.get_mut(&previous.conclude_destination)
            {
                index.remove(&(previous.creation_block_height, key.clone()));
            }
        }
        if !order.is_concluded {
            self.orders_by_destination
                .entry(order.conclude_destination.clone())
                .or_default()
                .insert((order.creation_block_height, key), order_id);
        }
        history.insert(block_height, order);
        Ok(())
    }

    fn set_transaction(
        &mut self,
        transaction_id: Id<Transaction>,
        tx_global_index: u64,
        owning_block: Id<Block>,
        transaction: &TransactionInfo,
    ) -> Result<(), ApiServerStorageError> {
        // Emulate the behavior of real db where foreign key must be present
        if !self.block_table.contains_key(&owning_block) {
            return Err(ApiServerStorageError::LowLevelStorageError(
                "Owning block must exist in block table".to_string(),
            ));
        }

        self.transaction_table
            .insert(transaction_id, (owning_block, transaction.clone()));
        self.ordered_transaction_table.insert(tx_global_index, transaction_id);
        Ok(())
    }

    fn set_block_aux_data(
        &mut self,
        block_id: Id<Block>,
        block_aux_data: &BlockAuxData,
    ) -> Result<(), ApiServerStorageError> {
        self.block_aux_data_table.insert(block_id, *block_aux_data);
        Ok(())
    }

    /// The block ids of the main-chain blocks above `block_height`; the
    /// in-memory counterpart of the postgres deletes' `block_height > $1`
    /// subquery (which must run before the heights are cleared).
    fn main_chain_block_ids_above_height(&self, block_height: BlockHeight) -> Vec<Id<Block>> {
        self.main_chain_blocks_table
            .range((Excluded(block_height), Unbounded))
            .map(|(_, block_id)| *block_id)
            .collect()
    }

    fn del_transactions_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let disconnected_blocks = self.main_chain_block_ids_above_height(block_height);

        self.transaction_table
            .retain(|_, (owning_block, _)| !disconnected_blocks.contains(owning_block));
        self.ordered_transaction_table
            .retain(|_, tx_id| self.transaction_table.contains_key(tx_id));

        Ok(())
    }

    fn del_block_aux_data_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        for block_id in self.main_chain_block_ids_above_height(block_height) {
            self.block_aux_data_table.remove(&block_id);
        }

        Ok(())
    }

    fn del_main_chain_blocks_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        // The disconnected blocks are only marked as disconnected (the block
        // rows stay); their transactions and aux data are deleted by
        // `del_transactions_above_height` and `del_block_aux_data_above_height`,
        // which `disconnect_tables_above_height` calls before this while the
        // heights are still identifiable. The aux removal below is kept for the
        // standalone callers (it is a no-op after the dedicated call) so that
        // `get_block` keeps reporting no height for a disconnected block, like
        // the postgres backend does through the reset `ml.blocks.block_height`.
        self.main_chain_blocks_table.retain(|k, id| {
            if k <= &block_height {
                true
            } else {
                self.block_aux_data_table.remove(id);
                false
            }
        });
        Ok(())
    }

    fn set_pool_data_at_height(
        &mut self,
        pool_id: PoolId,
        pool_data: &PoolDataWithExtraInfo,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.pool_data_table
            .entry(pool_id)
            .or_default()
            .insert(block_height, pool_data.clone());
        Ok(())
    }

    fn del_delegations_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.delegation_table.retain(|_, v| {
            v.retain(|k, _| k <= &block_height);
            !v.is_empty()
        });

        Ok(())
    }

    fn del_pools_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.pool_data_table.retain(|_, v| {
            v.retain(|k, _| k <= &block_height);
            !v.is_empty()
        });

        Ok(())
    }

    fn del_orders_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.orders_table.retain(|_, v| {
            v.retain(|k, _| k <= &block_height);
            !v.is_empty()
        });
        self.orders_by_destination.clear();
        for (id, history) in &self.orders_table {
            let order = history.last_key_value().expect("nonempty history").1;
            if !order.is_concluded {
                let key = self.order_id_sort_key(id)?;
                self.orders_by_destination
                    .entry(order.conclude_destination.clone())
                    .or_default()
                    .insert((order.creation_block_height, key), *id);
            }
        }

        Ok(())
    }

    fn set_utxo_at_height(
        &mut self,
        outpoint: UtxoOutPoint,
        utxo: Utxo,
        addresses: &[&str],
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.utxo_table.entry(outpoint.clone()).or_default().insert(block_height, utxo);
        for address in addresses {
            self.address_utxos
                .entry((*address).into())
                .or_default()
                .insert(outpoint.clone());
        }
        Ok(())
    }

    fn set_locked_utxo_at_height(
        &mut self,
        outpoint: UtxoOutPoint,
        utxo: LockedUtxo,
        addresses: &[&str],
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let previous_lock = self.latest_locked_utxo_lock(&outpoint);
        self.locked_utxo_table
            .entry(outpoint.clone())
            .or_default()
            .insert(block_height, utxo);
        // keep the expiry index on the latest version's lock (a re-creation
        // after a reorg can carry a different lock than the version it
        // replaces)
        let latest_lock = self.latest_locked_utxo_lock(&outpoint);
        if previous_lock != latest_lock {
            if let Some(lock) = previous_lock {
                self.unindex_locked_utxo_lock(&outpoint, &lock);
            }
            if let Some(lock) = latest_lock {
                self.index_locked_utxo_lock(&outpoint, &lock);
            }
        }
        for address in addresses {
            self.address_locked_utxos
                .entry((*address).into())
                .or_default()
                .insert(outpoint.clone());
        }
        Ok(())
    }

    fn del_utxo_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.utxo_table.retain(|outpoint, v| {
            v.retain(|k, _| k <= &block_height);
            if v.is_empty() {
                self.address_utxos.retain(|_, v| {
                    v.remove(outpoint);
                    !v.is_empty()
                });
            }
            !v.is_empty()
        });

        Ok(())
    }

    fn del_locked_utxo_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        // locks whose indexed latest version changed or disappeared during the
        // retain, applied to the expiry indexes afterwards (the borrow of
        // locked_utxo_table must end first)
        let mut relock_updates: Vec<(UtxoOutPoint, Option<UtxoLock>, Option<UtxoLock>)> =
            Vec::new();
        self.locked_utxo_table.retain(|outpoint, v| {
            let previous_lock = v.values().last().map(|locked_utxo| locked_utxo.lock());
            v.retain(|k, _| k <= &block_height);
            if v.is_empty() {
                self.address_locked_utxos.retain(|_, v| {
                    v.remove(outpoint);
                    !v.is_empty()
                });
            }
            let latest_lock = v.values().last().map(|locked_utxo| locked_utxo.lock());
            if previous_lock != latest_lock {
                relock_updates.push((outpoint.clone(), previous_lock, latest_lock));
            }
            !v.is_empty()
        });
        for (outpoint, previous_lock, latest_lock) in relock_updates {
            if let Some(lock) = previous_lock {
                self.unindex_locked_utxo_lock(&outpoint, &lock);
            }
            if let Some(lock) = latest_lock {
                self.index_locked_utxo_lock(&outpoint, &lock);
            }
        }

        Ok(())
    }

    fn set_fungible_token_data(
        &mut self,
        token_id: TokenId,
        block_height: BlockHeight,
        data: FungibleTokenData,
    ) -> Result<(), ApiServerStorageError> {
        self.fungible_token_data.entry(token_id).or_default().insert(block_height, data);
        Ok(())
    }

    fn set_nft_token_issuance(
        &mut self,
        token_id: TokenId,
        block_height: BlockHeight,
        issuance: NftIssuance,
        owner: &Destination,
    ) -> Result<(), ApiServerStorageError> {
        let res = self.nft_token_issuances.insert(
            token_id,
            BTreeMap::from([(
                block_height,
                NftWithOwner {
                    nft: issuance,
                    owner: Some(owner.clone()),
                },
            )]),
        );

        assert!(res.is_none(), "multiple nft issuances with same token_id");

        Ok(())
    }

    fn del_token_issuance_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.fungible_token_data.retain(|_, v| {
            v.retain(|k, _| k <= &block_height);
            !v.is_empty()
        });

        Ok(())
    }

    fn del_nft_issuance_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        self.nft_token_issuances.retain(|_, v| {
            v.retain(|k, _| k <= &block_height);
            !v.is_empty()
        });

        Ok(())
    }
}
