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

//! Chainstate subsystem RPC handler

mod types;

use std::{collections::BTreeMap, convert::Infallible, num::NonZeroUsize, sync::Arc};

use chainstate_types::BlockIndex;
use common::{
    TokenDecimals,
    address::{Address, RpcAddress, dehexify::to_dehexified_json},
    chain::{
        BlockTxFees, ChainConfig, DelegationId, Destination, OrderId, PoolId, RpcCurrency,
        RpcOrderInfo, TxOutput,
        output_values_holder::collect_token_v1_ids_from_output_values_holder,
        tokens::{RPCTokenInfo, TokenId},
    },
    primitives::{Amount, BlockHeight, Id},
};
use rpc::{RpcResult, subscription};
use serialization::hex_encoded::HexEncoded;

use crate::{
    Block, BlockSource, ChainInfo, ChainstateError, GenBlock,
    chainstate_interface::ChainstateInterface, export_bootstrap_file, import_bootstrap_file,
};

use self::types::{block::RpcBlock, event::RpcEvent};

pub use types::{
    RpcTypeError,
    dex_trades::{RpcDexTradeEvent, RpcTradingPair},
    input::RpcUtxoOutpoint,
    output::{RpcOutputValueIn, RpcOutputValueOut, RpcTxOutput},
    signed_transaction::RpcSignedTransaction,
};

/// The maximum number of blocks a `chainstate_get_mainchain_blocks` request can
/// return. Every block is read and hex-encoded while the chainstate read lock is
/// held, so an uncapped request materializes the whole chain in one response,
/// which can exhaust memory or stall other readers for minutes.
const GET_MAINCHAIN_BLOCKS_MAX_COUNT: usize = 10_000;

#[rpc::describe]
#[rpc::rpc(server, client, namespace = "chainstate")]
trait ChainstateRpc {
    /// Get the best block ID, which is the tip of the blockchain (i.e., longest chain, or mainchain).
    #[method(name = "best_block_id")]
    async fn best_block_id(&self) -> RpcResult<Id<GenBlock>>;

    /// Get block ID at a given height in the mainchain.
    ///
    /// Returns `None` (null) if the block at the given height does not exist.
    #[method(name = "block_id_at_height")]
    async fn block_id_at_height(&self, height: BlockHeight) -> RpcResult<Option<Id<GenBlock>>>;

    /// Returns a hex-encoded serialized block with the given id.
    ///
    /// Returns `None` (null) if a block with the given id is not found.
    /// Note that genesis cannot be retrieved with this function.
    #[method(name = "get_block")]
    async fn get_block(&self, id: Id<Block>) -> RpcResult<Option<HexEncoded<Block>>>;

    /// Same as get_block, but returns the block information in json format.
    #[method(name = "get_block_json")]
    async fn get_block_json(&self, id: Id<Block>) -> RpcResult<Option<serde_json::Value>>;

    /// Returns hex-encoded serialized blocks from the mainchain starting from a given block height.
    ///
    /// The number of returned blocks can be capped using the `max_count` parameter;
    /// values above the server-side cap are clamped to the cap.
    #[method(name = "get_mainchain_blocks")]
    async fn get_mainchain_blocks(
        &self,
        from: BlockHeight,
        max_count: usize,
    ) -> RpcResult<Vec<HexEncoded<Block>>>;

    /// Returns mainchain block ids with heights in the range start_height..end_height using
    /// the given step;
    #[method(name = "get_block_ids_as_checkpoints")]
    async fn get_block_ids_as_checkpoints(
        &self,
        start_height: BlockHeight,
        end_height: BlockHeight,
        step: NonZeroUsize,
    ) -> RpcResult<Vec<(BlockHeight, Id<GenBlock>)>>;

    /// Returns the TxOutput for a specified UtxoOutPoint.
    /// Returns `None` (null) if the UtxoOutPoint is not found or is already spent.
    #[method(name = "get_utxo")]
    async fn get_utxo(&self, outpoint: RpcUtxoOutpoint) -> RpcResult<Option<TxOutput>>;

    /// (experimental) Returns the per-transaction fees of a mainchain block,
    /// ordered by transaction index within the block. Fees are computed and
    /// persisted by the consensus layer at block connection time.
    ///
    /// Returns `None` (null) if the block predates fee persistence.
    #[method(name = "get_block_tx_fees")]
    async fn get_block_tx_fees(&self, block_id: Id<Block>) -> RpcResult<Option<BlockTxFees>>;

    /// Submit a block to be included in the blockchain.
    ///
    /// Note that the submission does not circumvent any validation process.
    /// This function is used by the wallet to submit valid blocks after successful staking.
    #[method(name = "submit_block")]
    async fn submit_block(&self, block_hex: HexEncoded<Block>) -> RpcResult<()>;

    /// Invalidate the specified block and its descendants.
    ///
    /// Use this function with caution, as invalidating a block that the network approves
    /// of can lead to staying behind.
    #[method(name = "invalidate_block")]
    async fn invalidate_block(&self, id: Id<Block>) -> RpcResult<()>;

    /// Reset failure flags for the specified block and its descendants.
    #[method(name = "reset_block_failure_flags")]
    async fn reset_block_failure_flags(&self, id: Id<Block>) -> RpcResult<()>;

    /// Get block height in mainchain, given a block id.
    #[method(name = "block_height_in_main_chain")]
    async fn block_height_in_main_chain(
        &self,
        block_id: Id<GenBlock>,
    ) -> RpcResult<Option<BlockHeight>>;

    /// Get best block height in mainchain.
    #[method(name = "best_block_height")]
    async fn best_block_height(&self) -> RpcResult<BlockHeight>;

    /// Returns last common block id and height of two chains.
    /// Returns None if no blocks are found and therefore the last common ancestor is unknown.
    #[method(name = "last_common_ancestor_by_id")]
    async fn last_common_ancestor_by_id(
        &self,
        first_block: Id<GenBlock>,
        second_block: Id<GenBlock>,
    ) -> RpcResult<Option<(Id<GenBlock>, BlockHeight)>>;

    /// Returns the balance of the pool associated with the given pool id.
    ///
    /// The balance contains both delegated balance and staker balance.
    /// Returns `None` (null) if the pool is not found.
    #[method(name = "stake_pool_balance")]
    async fn stake_pool_balance(
        &self,
        pool_address: RpcAddress<PoolId>,
    ) -> RpcResult<Option<Amount>>;

    /// Returns the balance of the staker (pool owner) of the pool associated with the given pool address.
    ///
    /// This excludes the delegation balances.
    /// Returns `None` (null) if the pool is not found.
    #[method(name = "staker_balance")]
    async fn staker_balance(&self, pool_address: RpcAddress<PoolId>) -> RpcResult<Option<Amount>>;

    /// Returns the pool's decommission destination associated with the given pool address.
    ///
    /// Returns `None` (null) if the pool is not found.
    #[method(name = "pool_decommission_destination")]
    async fn pool_decommission_destination(
        &self,
        pool_address: RpcAddress<PoolId>,
    ) -> RpcResult<Option<RpcAddress<Destination>>>;

    /// Given a pool defined by a pool address, and a delegation address,
    /// returns the amount of coins owned by that delegation in that pool.
    #[method(name = "delegation_share")]
    async fn delegation_share(
        &self,
        pool_address: RpcAddress<PoolId>,
        delegation_address: RpcAddress<DelegationId>,
    ) -> RpcResult<Option<Amount>>;

    /// Get token information, given a token id in address form.
    #[method(name = "token_info")]
    async fn token_info(&self, token_id: RpcAddress<TokenId>) -> RpcResult<Option<RPCTokenInfo>>;

    /// Get tokens information, given multiple token ids in address form.
    #[method(name = "tokens_info")]
    async fn tokens_info(
        &self,
        token_ids: Vec<RpcAddress<TokenId>>,
    ) -> RpcResult<Vec<RPCTokenInfo>>;

    /// Get order information, given an order id, in address form.
    #[method(name = "order_info")]
    async fn order_info(&self, order_id: RpcAddress<OrderId>) -> RpcResult<Option<RpcOrderInfo>>;

    /// Return infos for all orders that match the given currencies. Passing None for a currency
    /// means "any currency".
    #[method(name = "orders_info_by_currencies")]
    async fn orders_info_by_currencies(
        &self,
        ask_currency: Option<RpcCurrency>,
        give_currency: Option<RpcCurrency>,
    ) -> RpcResult<BTreeMap<OrderId, RpcOrderInfo>>;

    /// Exports a "bootstrap file", which contains all blocks
    #[method(name = "export_bootstrap_file")]
    async fn export_bootstrap_file(
        &self,
        file_path: std::path::PathBuf,
        include_stale_blocks: bool,
    ) -> RpcResult<()>;

    /// Imports a bootstrap file's blocks to this node
    #[method(name = "import_bootstrap_file")]
    async fn import_bootstrap_file(&self, file_path: std::path::PathBuf) -> RpcResult<()>;

    /// Return generic information about the chain, including the current best block, best block height and more.
    #[method(name = "info")]
    async fn info(&self) -> RpcResult<ChainInfo>;

    /// Subscribe to chainstate events, such as new tip.
    ///
    /// After a successful subscription, the node will message the subscriber with a message on every event.
    ///
    /// Delivery policy: the node keeps up with the events, not with the subscribers. At most
    /// 8 subscriptions are served at a time (a further one is rejected; try again later), and
    /// at most 1024 events are buffered per subscriber. A subscriber that falls behind by a
    /// full buffer loses its subscription, which the client sees as the
    /// "subscription closed by the node: the subscriber fell behind or the stream ended"
    /// error; a client that cannot keep up re-subscribes and re-derives what it missed
    /// through the regular chainstate queries.
    #[subscription(name = "subscribe_to_events", item = RpcEvent)]
    async fn subscribe_to_events(&self) -> rpc::subscription::Reply;

    /// Subscribe to the DEX trades (order fills) of the blocks that become the best chain.
    ///
    /// One event is produced per fill-order input of the transactions of a block, when the block
    /// is connected as part of the best chain; the events of a block are delivered in the order
    /// of the transactions in the block and of the inputs in each transaction. The trade is
    /// described from the point of view of the maker (the order being filled): `base_token_id`
    /// is the currency the maker gives and `quote_token_id` is the currency the maker asks for,
    /// so the price of the trade in quote per base is `quote_amount / base_amount`; the amounts
    /// are in atoms. `match_ordinal` is always 0 (a fill input matches exactly the order it
    /// references). A trade is uniquely identified by the tuple
    /// `(block_id, tx_id, input_ordinal, match_ordinal)`.
    ///
    /// `in_block_position` is `(tx_index << 20) | (input_ordinal << 4) | match_ordinal`, where
    /// `tx_index` is the index of the transaction in the block (`< 2^20`), `input_ordinal` is
    /// the index of the input in the transaction (`< 2^16`) and `match_ordinal` is `< 16`; the
    /// positions of the trades of a block are therefore increasing in delivery order, and a
    /// position is always below 2^40, i.e. an exactly representable JSON number.
    ///
    /// The `pairs` parameter filters the events by trading pair: a pair is
    /// `{ "base": <currency>, "quote": <currency> }` where a currency is either the literal
    /// `"coin"` or a token id as 64 hex digits of any case without a `0x` prefix (the events
    /// emit it in lowercase).
    /// A trade matches a pair only if both of its sides match, so a trade of the reversed pair
    /// does not match. An absent or empty list delivers all the events; a well-formed pair of a
    /// market that has no trades simply delivers nothing. A list of more than 256 distinct
    /// pairs (a pair listed twice counts once), or a malformed pair, rejects the subscription
    /// with an error naming the offending value.
    ///
    /// The events reflect what the best chain said when the block was connected: no compensating
    /// events are produced on a reorg. Consumers should detect reorgs with `subscribe_to_events`
    /// and re-derive the trades from the blocks of the new best chain.
    ///
    /// The events are only produced for the blocks connected once the initial block download
    /// of the node is complete: a node that is still syncing announces nothing. The trades of
    /// the blocks connected while the download was still running are never announced, except
    /// for the batch whose connection completes the download: those are announced with the
    /// first tip event that reports `is_initial_block_download: false` (see
    /// `subscribe_to_events`).
    ///
    /// Delivery policy: the node keeps up with the chain, not with the subscribers. Every
    /// subscriber has a bounded queue of events; a subscriber that stops reading is closed by
    /// the node once its queue overflows: the node sends a final error notification
    /// ("subscription closed by the node: the subscriber fell behind or the stream ended",
    /// the same one that ends every subscription when the node stops) and the subscription
    /// stream ends; jsonrpsee-based Rust clients observe that end as `next()` returning
    /// `None` (the client library does not surface the notification body). The client has
    /// to subscribe again, re-deriving what it missed from the blocks. The node closes every
    /// subscription the same way when its trade dispatcher falls more than 64 blocks behind
    /// the chain. At most 32 subscribers are served at a time; a subscription beyond that is
    /// rejected with an error. A slot is reclaimed when its client disconnects, when its queue
    /// overflows, or at the next dispatch after either; note that while no trades are being
    /// produced at all, connected subscribers keep their slots, so a quiet chain cannot free
    /// the slots of idle subscriptions.
    #[subscription(
        name = "dex_subscribe_to_trades",
        unsubscribe = "dex_unsubscribe_to_trades",
        item = RpcDexTradeEvent
    )]
    async fn dex_subscribe_to_trades(
        &self,
        pairs: Option<Vec<RpcTradingPair>>,
    ) -> rpc::subscription::Reply;
}

#[async_trait::async_trait]
impl ChainstateRpcServer for super::ChainstateHandle {
    async fn best_block_id(&self) -> RpcResult<Id<GenBlock>> {
        rpc::handle_result(self.call(|this| this.get_best_block_id()).await)
    }

    async fn block_id_at_height(&self, height: BlockHeight) -> RpcResult<Option<Id<GenBlock>>> {
        rpc::handle_result(self.call(move |this| this.get_block_id_from_height(height)).await)
    }

    async fn get_block(&self, id: Id<Block>) -> RpcResult<Option<HexEncoded<Block>>> {
        let block: Option<Block> =
            rpc::handle_result(self.call(move |this| this.get_block(&id)).await)?;
        Ok(block.map(HexEncoded::new))
    }

    async fn get_block_json(&self, id: Id<Block>) -> RpcResult<Option<serde_json::Value>> {
        let both: Option<(Block, BlockIndex)> = rpc::handle_result(
            self.call(move |this| {
                let block = this.get_block(&id);
                let block_index = this.get_block_index_for_persisted_block(&id);
                match (block, block_index) {
                    (Ok(block), Ok(block_index)) => Ok(block.zip(block_index)),
                    (Err(e), _) => Err(e),
                    (_, Err(e)) => Err(e),
                }
            })
            .await,
        )?;

        let chain_config: Arc<ChainConfig> = rpc::handle_result(
            self.call(move |this| {
                let chain_config = Arc::clone(this.get_chain_config());
                Ok::<_, Infallible>(chain_config)
            })
            .await,
        )?;

        if let Some((block, block_index)) = both {
            let token_ids = collect_token_v1_ids_from_output_values_holder(&block);
            let token_decimals: BTreeMap<TokenId, TokenDecimals> = rpc::handle_result(
                self.call(move |this| -> Result<_, ChainstateError> {
                    let infos = this.get_tokens_info_for_rpc(&token_ids)?;
                    let decimals = infos
                        .iter()
                        .map(|info| {
                            (
                                info.token_id(),
                                TokenDecimals(info.token_number_of_decimals()),
                            )
                        })
                        .collect::<BTreeMap<_, _>>();
                    Ok(decimals)
                })
                .await,
            )?;

            let rpc_block: RpcBlock = rpc::handle_result(RpcBlock::new(
                &chain_config,
                &token_decimals,
                block,
                block_index,
            ))?;
            let json = rpc::handle_result(to_dehexified_json(&chain_config, rpc_block))?;
            Ok(Some(json))
        } else {
            Ok(None)
        }
    }

    async fn get_mainchain_blocks(
        &self,
        from: BlockHeight,
        max_count: usize,
    ) -> RpcResult<Vec<HexEncoded<Block>>> {
        let max_count = max_count.min(GET_MAINCHAIN_BLOCKS_MAX_COUNT);
        let blocks: Vec<Block> = rpc::handle_result(
            self.call(move |this| this.get_mainchain_blocks(from, max_count)).await,
        )?;
        Ok(blocks.into_iter().map(HexEncoded::new).collect())
    }

    async fn get_block_ids_as_checkpoints(
        &self,
        start_height: BlockHeight,
        end_height: BlockHeight,
        step: NonZeroUsize,
    ) -> RpcResult<Vec<(BlockHeight, Id<GenBlock>)>> {
        rpc::handle_result(
            self.call(move |this| {
                this.get_block_ids_as_checkpoints(start_height, end_height, step)
            })
            .await,
        )
    }

    async fn get_utxo(&self, outpoint: RpcUtxoOutpoint) -> RpcResult<Option<TxOutput>> {
        let outpoint = outpoint.into_outpoint();
        rpc::handle_result(
            self.call_mut(move |this| {
                this.utxo(&outpoint).map(|utxo| utxo.map(|utxo| utxo.take_output()))
            })
            .await,
        )
    }

    async fn get_block_tx_fees(&self, block_id: Id<Block>) -> RpcResult<Option<BlockTxFees>> {
        rpc::handle_result(self.call(move |this| this.get_block_tx_fees(&block_id)).await)
    }

    async fn submit_block(&self, block: HexEncoded<Block>) -> RpcResult<()> {
        let res = self
            .call_mut(move |this| this.process_block(block.take(), BlockSource::Local))
            .await;
        // remove the block index from the return value
        let res = res.map(|v| v.map(|_bi| ()));
        rpc::handle_result(res)
    }

    async fn invalidate_block(&self, id: Id<Block>) -> RpcResult<()> {
        rpc::handle_result(self.call_mut(move |this| this.invalidate_block(&id)).await)
    }

    async fn reset_block_failure_flags(&self, id: Id<Block>) -> RpcResult<()> {
        rpc::handle_result(self.call_mut(move |this| this.reset_block_failure_flags(&id)).await)
    }

    async fn block_height_in_main_chain(
        &self,
        block_id: Id<GenBlock>,
    ) -> RpcResult<Option<BlockHeight>> {
        rpc::handle_result(
            self.call(move |this| this.get_block_height_in_main_chain(&block_id)).await,
        )
    }

    async fn best_block_height(&self) -> RpcResult<BlockHeight> {
        rpc::handle_result(self.call(move |this| this.get_best_block_height()).await)
    }

    async fn last_common_ancestor_by_id(
        &self,
        first_block: Id<GenBlock>,
        second_block: Id<GenBlock>,
    ) -> RpcResult<Option<(Id<GenBlock>, BlockHeight)>> {
        rpc::handle_result(
            self.call(move |this| this.last_common_ancestor_by_id(&first_block, &second_block))
                .await,
        )
    }

    async fn stake_pool_balance(
        &self,
        pool_address: RpcAddress<PoolId>,
    ) -> RpcResult<Option<Amount>> {
        rpc::handle_result(
            self.call(move |this| {
                let chain_config = this.get_chain_config();
                let id_result = pool_address.decode_object(chain_config);
                id_result.map(|address| this.get_stake_pool_balance(&address))
            })
            .await,
        )
    }

    async fn staker_balance(&self, pool_address: RpcAddress<PoolId>) -> RpcResult<Option<Amount>> {
        rpc::handle_result(
            self.call(move |this| {
                let chain_config = this.get_chain_config();
                let result: Result<Option<Amount>, _> =
                    dynamize_err(pool_address.decode_object(chain_config))
                        .and_then(|pool_id| dynamize_err(this.get_stake_pool_data(&pool_id)))
                        .and_then(|pool_data| {
                            dynamize_err(pool_data.map(|d| d.staker_balance()).transpose())
                        });

                result
            })
            .await,
        )
    }

    async fn pool_decommission_destination(
        &self,
        pool_address: RpcAddress<PoolId>,
    ) -> RpcResult<Option<RpcAddress<Destination>>> {
        rpc::handle_result(
            self.call(move |this| -> Result<_, DynamizedError> {
                let chain_config = this.get_chain_config();
                let pool_id = dynamize_err(pool_address.decode_object(chain_config))?;
                let pool_data = dynamize_err(this.get_stake_pool_data(&pool_id))?;

                pool_data
                    .map(|d| -> Result<_, DynamizedError> {
                        let addr = dynamize_err(Address::new(
                            chain_config,
                            d.decommission_destination().clone(),
                        ))?;

                        Ok(addr.into())
                    })
                    .transpose()
            })
            .await,
        )
    }

    async fn delegation_share(
        &self,
        pool_address: RpcAddress<PoolId>,
        delegation_address: RpcAddress<DelegationId>,
    ) -> RpcResult<Option<Amount>> {
        rpc::handle_result(
            self.call(move |this| {
                let chain_config = this.get_chain_config();

                let pool_id_result = dynamize_err(pool_address.decode_object(chain_config));
                let delegation_id_result =
                    dynamize_err(delegation_address.decode_object(chain_config));

                let ids = pool_id_result.and_then(|x| delegation_id_result.map(|y| (x, y)));

                ids.and_then(|(pool_id, del_id)| {
                    dynamize_err(this.get_stake_pool_delegation_share(&pool_id, &del_id))
                })
            })
            .await,
        )
    }

    async fn token_info(&self, token_id: RpcAddress<TokenId>) -> RpcResult<Option<RPCTokenInfo>> {
        rpc::handle_result(
            self.call(move |this| {
                let chain_config = this.get_chain_config();
                let token_info_result: Result<Option<RPCTokenInfo>, _> =
                    dynamize_err(token_id.decode_object(chain_config))
                        .and_then(|token_id| dynamize_err(this.get_token_info_for_rpc(&token_id)));

                token_info_result
            })
            .await,
        )
    }

    async fn tokens_info(
        &self,
        token_ids: Vec<RpcAddress<TokenId>>,
    ) -> RpcResult<Vec<RPCTokenInfo>> {
        rpc::handle_result(
            self.call(move |this| -> Result<_, DynamizedError> {
                let chain_config = this.get_chain_config();

                let token_ids = token_ids
                    .into_iter()
                    .map(|token_id| -> Result<_, DynamizedError> {
                        Ok(token_id.decode_object(chain_config)?)
                    })
                    .collect::<Result<_, _>>()?;

                dynamize_err(this.get_tokens_info_for_rpc(&token_ids))
            })
            .await,
        )
    }

    async fn order_info(&self, order_id: RpcAddress<OrderId>) -> RpcResult<Option<RpcOrderInfo>> {
        rpc::handle_result(
            self.call(move |this| {
                let chain_config = this.get_chain_config();
                let result: Result<Option<RpcOrderInfo>, _> =
                    dynamize_err(order_id.decode_object(chain_config))
                        .and_then(|order_id| dynamize_err(this.get_order_info_for_rpc(&order_id)));

                result
            })
            .await,
        )
    }

    async fn orders_info_by_currencies(
        &self,
        ask_currency: Option<RpcCurrency>,
        give_currency: Option<RpcCurrency>,
    ) -> RpcResult<BTreeMap<OrderId, RpcOrderInfo>> {
        rpc::handle_result(
            self.call(move |this| -> Result<_, DynamizedError> {
                let chain_config = this.get_chain_config();
                Ok(this.get_orders_info_for_rpc_by_currencies(
                    ask_currency
                        .map(|rpc_currency| dynamize_err(rpc_currency.to_currency(chain_config)))
                        .transpose()?
                        .as_ref(),
                    give_currency
                        .map(|rpc_currency| dynamize_err(rpc_currency.to_currency(chain_config)))
                        .transpose()?
                        .as_ref(),
                ))
            })
            .await,
        )
    }

    async fn export_bootstrap_file(
        &self,
        file_path: std::path::PathBuf,
        include_stale_blocks: bool,
    ) -> RpcResult<()> {
        rpc::handle_result(
            self.call(move |this| export_bootstrap_file(this, &file_path, include_stale_blocks))
                .await,
        )
    }

    async fn import_bootstrap_file(&self, file_path: std::path::PathBuf) -> RpcResult<()> {
        rpc::handle_result(self.call_mut(move |this| import_bootstrap_file(this, &file_path)).await)
    }

    async fn info(&self) -> RpcResult<ChainInfo> {
        rpc::handle_result(self.call(move |this| this.info()).await)
    }

    async fn subscribe_to_events(&self, pending: subscription::Pending) -> subscription::Reply {
        let event_rx = self.call_mut(move |this| this.subscribe_to_rpc_events()).await?;
        // Note: the subscription is bounded (a subscriber cap and a per-subscriber event
        // buffer with a slow-subscriber drop policy), so a credential holder reading slower
        // than the events are produced cannot make the node buffer them without bound; see
        // the trait documentation for the delivery policy.
        rpc::subscription::connect_bounded_broadcast_map(event_rx, pending, RpcEvent::from_event)
            .await
    }

    async fn dex_subscribe_to_trades(
        &self,
        pending: subscription::Pending,
        pairs: Option<Vec<RpcTradingPair>>,
    ) -> subscription::Reply {
        // the pairs are validated before the subscription is accepted, so that a malformed or
        // oversized list is reported to the client in reply to the subscription request
        let pairs = match RpcTradingPair::parse_pairs(pairs) {
            Ok(pairs) => pairs,
            Err(err) => {
                rpc::subscription::reject(pending, err).await;
                return Ok(());
            }
        };
        // the chainstate filters the trades by the pairs before queueing them for the subscriber
        let trade_rx =
            match self.call_mut(move |this| this.subscribe_to_rpc_dex_trades(pairs)).await {
                Ok(Ok(trade_rx)) => trade_rx,
                Ok(Err(err)) => {
                    rpc::subscription::reject(pending, err).await;
                    return Ok(());
                }
                // the chainstate handle call itself failed, e.g. the node is shutting down:
                // an error returned from a subscription method does not reach the client, so
                // the pending subscription is rejected explicitly instead of being left hanging;
                // the failure is not a client mistake, so it is reported as an internal error
                Err(err) => {
                    rpc::subscription::reject_internal(pending, err).await;
                    return Ok(());
                }
            };
        rpc::subscription::connect_mpsc_map(trade_rx, pending, |trade| {
            RpcDexTradeEvent::from_trade(&trade)
        })
        .await
    }
}

type DynamizedError = Box<dyn std::error::Error + Send + Sync>;

fn dynamize_err<T, E: std::error::Error + Send + Sync>(o: Result<T, E>) -> Result<T, DynamizedError>
where
    DynamizedError: From<E>,
{
    o.map_err(Into::into)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{ChainstateConfig, DefaultTransactionVerificationStrategy};
    use rpc::RpcCallResult;
    use serde_json::Value;
    use std::{future::Future, sync::Arc};

    async fn with_chainstate<F: Send + Future<Output = ()> + 'static>(
        proc: impl Send + FnOnce(crate::ChainstateHandle) -> F + 'static,
    ) {
        let storage = chainstate_storage::inmemory::Store::new_empty().unwrap();
        let chain_config = Arc::new(common::chain::config::create_unit_test_config());
        let chainstate_config = ChainstateConfig::new();
        let mut man = subsystem::Manager::new("rpctest");
        let shutdown = man.make_shutdown_trigger();
        let handle = man.add_subsystem(
            "chainstate",
            crate::make_chainstate(
                chain_config,
                chainstate_config,
                storage,
                DefaultTransactionVerificationStrategy::new(),
                None,
                Default::default(),
                None,
            )
            .unwrap(),
        );
        let tester = tokio::spawn(async move {
            proc(handle);
            shutdown.initiate();
        });
        let _ = tokio::join!(man.main(), tester);
    }

    #[tokio::test]
    async fn rpc_requests() {
        with_chainstate(|handle| async {
            let rpc = handle.into_rpc();

            let res = rpc.call("chainstate_best_block_height", [(); 0]).await;
            let best_height = match res {
                Ok(Value::Number(height)) => height,
                _ => panic!("expected a json value with a number"),
            };
            assert_eq!(best_height, 0.into());

            let res = rpc.call("chainstate_best_block_id", [(); 0]).await;
            let genesis_hash = match res {
                Ok(Value::String(hash_str)) => {
                    assert_eq!(hash_str.len(), 64);
                    assert!(hash_str.chars().all(|ch| ch.is_ascii_hexdigit()));
                    hash_str
                }
                _ => panic!("expected a json value with a string"),
            };

            let res: RpcCallResult<Value> = rpc.call("chainstate_block_id_at_height", [0u32]).await;
            assert!(matches!(res, Ok(Value::String(hash)) if hash == genesis_hash));

            let res: RpcCallResult<Value> = rpc.call("chainstate_block_id_at_height", [1u32]).await;
            assert!(matches!(res, Ok(Value::Null)));
        })
        .await
    }

    // An oversized request resolves to exactly what the cap-sized request
    // returns, instead of materializing an unbounded number of blocks.
    #[tokio::test]
    async fn get_mainchain_blocks_max_count_is_clamped() {
        with_chainstate(|handle| async {
            let rpc = handle.into_rpc();

            let oversized: RpcCallResult<Value> =
                rpc.call("chainstate_get_mainchain_blocks", [1u64, u64::MAX]).await;
            let capped: RpcCallResult<Value> = rpc
                .call(
                    "chainstate_get_mainchain_blocks",
                    [1u64, GET_MAINCHAIN_BLOCKS_MAX_COUNT as u64],
                )
                .await;

            let oversized = oversized.expect("an oversized request must be clamped, not rejected");
            assert_eq!(oversized, capped.expect("the capped request must succeed"));
            assert!(matches!(oversized, Value::Array(_)));
        })
        .await
    }
}
