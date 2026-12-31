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

use crate::{
    MempoolQueryClient, TxSubmitClient,
    api::{
        cursor::{self, Cursor},
        json_helpers::{
            self, TokenDecimals, amount_to_json, block_header_to_json, pool_data_to_json,
            to_tx_json_with_block_info, tx_to_json, txoutput_to_json, utxo_outpoint_to_json,
        },
    },
    error::{
        ApiServerWebServerClientError, ApiServerWebServerError, ApiServerWebServerForbiddenError,
        ApiServerWebServerNotFoundError, ApiServerWebServerServerError,
    },
    tx_dependency_ordering,
};
use api_server_common::storage::storage_api::{
    AmountWithDecimals, ApiServerStorage, ApiServerStorageError, ApiServerStorageRead,
    ApiServerTransactionRo, BlockInfo, CoinOrTokenStatistic, Order, TransactionInfo,
    TxAdditionalInfo, block_aux_data::BlockAuxData,
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::HeaderMap,
    response::IntoResponse,
    routing::{get, post},
};
use common::{
    Uint256,
    address::Address,
    chain::{
        AccountCommand, Block, ChainConfig, Destination, OrderId, OutPointSourceId,
        SignedTransaction, Transaction, TxInput, TxOutput, UtxoOutPoint,
        block::timestamp::BlockTimestamp,
        make_token_id,
        tokens::{IsTokenFreezable, IsTokenFrozen, IsTokenUnfreezable, TokenId},
    },
    primitives::{Amount, BlockHeight, CoinOrTokenId, H256, Id, Idable, rational::Rational},
};
use hex::ToHex;
use serde::Deserialize;
use serde_json::json;
use serialization::hex_encoded::HexEncoded;
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Sub,
    str::FromStr,
    sync::Arc,
    time::Duration,
};
use tokio::sync::Semaphore;
use utils::ensure;

use crate::ApiServerWebServerState;

use super::json_helpers::{nft_with_owner_to_json, to_json_string};

fn next_inclusion_height(best_height: BlockHeight) -> Result<BlockHeight, ApiServerWebServerError> {
    best_height.checked_add(1).ok_or_else(|| {
        logging::log::error!("block height overflow advancing {best_height}");
        ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
    })
}

pub const API_VERSION: &str = "2.0.0";

const TX_BODY_LIMIT: usize = 10240;

/// The hard row cap of the unpaginated listings (the address transaction history,
/// the address UTXO listings and the delegations listings). The paginated listings
/// are instead bounded by the shared page cap (see `get_offset_and_items`). Without
/// a cap, such a request pays for materializing and rendering the complete history
/// of the queried entity, which lets any unauthenticated client turn one request
/// into an arbitrarily large response. The cap is enforced by the storage reads
/// themselves (they stop at [`UNPAGINATED_LISTING_MAX_ROWS_READ`] rows) and the
/// web layer truncates the result and reports the truncation.
const UNPAGINATED_LISTING_MAX_ROWS: usize = 1_000;

/// Caps the rows of an unpaginated listing at [`UNPAGINATED_LISTING_MAX_ROWS`];
/// the returned flag reports whether the cap truncated the result, so the caller
/// can surface it to the client (see `capped_listing_response`).
fn cap_listing_rows<Row>(rows: &mut Vec<Row>) -> bool {
    let truncated = rows.len() > UNPAGINATED_LISTING_MAX_ROWS;
    rows.truncate(UNPAGINATED_LISTING_MAX_ROWS);
    truncated
}

/// The row budget the capped listings read from the storage: one row more than
/// [`UNPAGINATED_LISTING_MAX_ROWS`], so `cap_listing_rows` can tell a truncated
/// listing from a complete one. The cap is enforced by the storage reads
/// themselves (a `max_rows` parameter on the backing queries), so a request can
/// no longer make the backend materialize and transfer the complete history.
const UNPAGINATED_LISTING_MAX_ROWS_READ: u32 = UNPAGINATED_LISTING_MAX_ROWS as u32 + 1;

/// Renders the response of an unpaginated listing: the plain row array, or, when
/// the hard row cap truncated the result, an object that carries the capped rows
/// plus a `truncated` flag, so a partial listing is never silently presented as
/// complete. The flag follows the additive `truncated` field of the order book
/// listing (which responds with an object anyway); the array shape is kept for the
/// common non-truncated case for backward compatibility.
fn capped_listing_response(items: Vec<serde_json::Value>, truncated: bool) -> serde_json::Value {
    if truncated {
        json!({
            "items": items,
            "truncated": true,
        })
    } else {
        serde_json::Value::Array(items)
    }
}

/// The maximum number of the concurrently served requests to the mempool-proxying
/// endpoints, whose cost is proportional to the size of the mempool of the node
/// instead of the size of the requested page. Additional requests wait for a free
/// permit (up to [`MEMPOOL_QUERY_WAIT_TIMEOUT`]) instead of loading the node in
/// parallel.
static MEMPOOL_QUERY_PERMITS: Semaphore = Semaphore::const_new(8);

/// How long a request waits for a free mempool query permit before it is rejected.
const MEMPOOL_QUERY_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

pub fn routes<
    T: ApiServerStorage + Send + Sync + 'static,
    R: TxSubmitClient + MempoolQueryClient + Send + Sync + 'static,
>(
    enable_post_routes: bool,
) -> Router<ApiServerWebServerState<Arc<T>, Arc<R>>> {
    let router = Router::new();

    let router = router
        .route("/chain/genesis", get(chain_genesis))
        .route("/chain/tip", get(chain_tip))
        .route("/chain/:height", get(chain_at_height));

    let router = router
        .route("/block/:id", get(block))
        .route("/block/:id/header", get(block_header))
        .route("/block/:id/reward", get(block_reward))
        .route("/block/:id/transaction-ids", get(block_transaction_ids));

    let router = if enable_post_routes {
        router.route(
            "/transaction",
            post(submit_transaction).layer(DefaultBodyLimit::max(TX_BODY_LIMIT)),
        )
    } else {
        router.route("/transaction", post(forbidden_request))
    };

    let router = router.route("/feerate", get(feerate));

    let router = router
        .route("/transaction", get(transactions))
        .route("/transaction/:id", get(transaction))
        .route("/transaction/:id/merkle-path", get(transaction_merkle_path))
        .route("/transaction/:id/output/:idx", get(transaction_output));

    let router = router.route("/mempool/transactions", get(mempool_transactions));

    let router = router
        .route("/address/:address", get(address))
        .route("/address/:address/all-utxos", get(all_address_utxos))
        .route("/address/:address/spendable-utxos", get(address_utxos))
        .route("/address/:address/delegations", get(address_delegations))
        .route("/address/:address/orders", get(address_orders))
        .route(
            "/address/:address/token-authority",
            get(address_token_authority),
        );

    let router = router
        .route("/pool", get(pools))
        .route("/pool/:id", get(pool))
        .route("/pool/:id/block-stats", get(pool_block_stats))
        .route("/pool/:id/delegations", get(pool_delegations));

    let router = router.route("/delegation/:id", get(delegation));

    let router = router
        .route("/statistics/coin", get(coin_statistics))
        .route("/statistics/coin/holders", get(coin_holders))
        .route("/statistics/token/:id", get(token_statistics))
        .route("/statistics/token/:id/holders", get(token_holders));

    let router = router
        .route("/token", get(token_ids))
        .route("/token/:id", get(token))
        .route("/token/:id/transactions", get(token_transactions))
        .route("/token/ticker/:ticker", get(token_ids_by_ticker))
        .route("/nft/:id", get(nft));

    router
        .route("/order", get(orders))
        .route("/order/:id", get(order))
        .route("/order/pair/:pair", get(order_pair))
        .route("/order/pair/:pair/book", get(order_pair_book))
        // Note: the real-time event stream is exposed together with the v2 endpoints, since the
        // events reference data that is served by them.
        .route("/stream", get(super::stream::stream_events))
}

async fn forbidden_request() -> Result<(), ApiServerWebServerError> {
    Err(ApiServerWebServerForbiddenError::Forbidden)?
}

//
// block/
//

async fn get_block(
    block_id: &str,
    state: &ApiServerWebServerState<Arc<impl ApiServerStorage>, Arc<impl TxSubmitClient>>,
) -> Result<BlockInfo, ApiServerWebServerError> {
    let block_id: Id<Block> = H256::from_str(block_id)
        .map_err(|_| {
            ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidBlockId)
        })?
        .into();

    state
        .db
        .transaction_ro()
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .get_block(block_id)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .ok_or(ApiServerWebServerError::NotFound(
            ApiServerWebServerNotFoundError::BlockNotFound,
        ))
}

#[allow(clippy::unused_async)]
pub async fn block<T: ApiServerStorage>(
    Path(block_id): Path<String>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let BlockInfo { block, height } = get_block(&block_id, &state).await?;

    Ok(Json(json!({
        "height": height,
        "header": block_header_to_json(&block.block),
        "body": {
            "reward": block
                .block
                .block_reward()
                .outputs()
                .iter()
                .map(|out| txoutput_to_json(out, &state.chain_config, &TokenDecimals::Single(None)))
                .collect::<Vec<_>>(),
            "transactions": block
                .block
                .transactions()
                .iter()
                .zip(block.tx_additional_infos.iter())
                .map(|(tx, additinal_info)| {
                    tx_to_json(tx, additinal_info, &state.chain_config)
                })
                .collect::<Vec<_>>(),
        },
    })))
}

#[allow(clippy::unused_async)]
pub async fn block_header<T: ApiServerStorage>(
    Path(block_id): Path<String>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let block = get_block(&block_id, &state).await?.block;

    Ok(Json(block_header_to_json(&block.block)))
}

#[allow(clippy::unused_async)]
pub async fn block_reward<T: ApiServerStorage>(
    Path(block_id): Path<String>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let block = get_block(&block_id, &state).await?.block;

    Ok(Json(json!(
        block
            .block
            .block_reward()
            .outputs()
            .iter()
            .map(|out| txoutput_to_json(out, &state.chain_config, &TokenDecimals::Single(None)))
            .collect::<Vec<_>>()
    )))
}

pub async fn block_transaction_ids<T: ApiServerStorage>(
    Path(block_id): Path<String>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let block = get_block(&block_id, &state).await?.block;

    let transaction_ids = block
        .block
        .transactions()
        .iter()
        .map(|tx| tx.transaction().get_id())
        .collect::<Vec<_>>();

    Ok(Json(json!(transaction_ids)))
}

//
// chain/
//

#[allow(clippy::unused_async)]
pub async fn chain_genesis<T: ApiServerStorage>(
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let genesis = state.chain_config.genesis_block();

    Ok(Json(json!({
        "block_id": genesis.get_id(),
        "genesis_message": genesis.genesis_message(),
        "timestamp": genesis.timestamp(),
        "utxos": genesis
            .utxos()
            .iter()
            .map(|out| txoutput_to_json(out, &state.chain_config, &TokenDecimals::Single(None)))
            .collect::<Vec<_>>(),
    })))
}

pub async fn chain_at_height<T: ApiServerStorage>(
    Path(block_height): Path<String>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let block_height = block_height.parse::<BlockHeight>().map_err(|_| {
        ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidBlockHeight)
    })?;

    // Heights beyond the storage layer's bigint range are a bad request, not an
    // internal storage error.
    if i64::try_from(block_height.into_int()).is_err() {
        return Err(ApiServerWebServerError::ClientError(
            ApiServerWebServerClientError::InvalidBlockHeight,
        ));
    }

    let block_id = state
        .db
        .transaction_ro()
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .get_main_chain_block_id(block_height)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?;

    match block_id {
        Some(block_id) => Ok(Json(block_id)),
        None => Err(ApiServerWebServerError::NotFound(
            ApiServerWebServerNotFoundError::NoBlockAtHeight,
        )),
    }
}

pub async fn chain_tip<T: ApiServerStorage>(
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let best_block = best_block(&state).await?;

    Ok(Json(json!({
        "block_height": best_block.block_height(),
        "block_id": best_block.block_id().to_hash().encode_hex::<String>(),
    })))
}

async fn best_block<T: ApiServerStorage>(
    state: &ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>,
) -> Result<BlockAuxData, ApiServerWebServerError> {
    state
        .db
        .transaction_ro()
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .get_best_block()
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })
}

//
// transaction/
//

async fn get_transaction(
    transaction_id: &str,
    state: &ApiServerWebServerState<Arc<impl ApiServerStorage>, Arc<impl TxSubmitClient>>,
) -> Result<(Option<BlockAuxData>, TransactionInfo), ApiServerWebServerError> {
    let transaction_id: Id<Transaction> = H256::from_str(transaction_id)
        .map_err(|_| {
            ApiServerWebServerError::ClientError(
                ApiServerWebServerClientError::InvalidTransactionId,
            )
        })?
        .into();

    state
        .db
        .transaction_ro()
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .get_transaction_with_block(transaction_id)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .ok_or(ApiServerWebServerError::NotFound(
            ApiServerWebServerNotFoundError::TransactionNotFound,
        ))
}

pub async fn feerate<T: ApiServerStorage>(
    Query(params): Query<BTreeMap<String, String>>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    const REFRESH_INTERVAL_SEC: Duration = Duration::from_secs(30);
    const IN_TOP_X_MB: &str = "in_top_x_mb";
    const DEFAULT_IN_TOP_X_MB: usize = 5;
    let in_top_x_mb = params
        .get(IN_TOP_X_MB)
        .map(|str| usize::from_str(str))
        .transpose()
        .map_err(|_| ApiServerWebServerClientError::InvalidInTopX)?
        .unwrap_or(DEFAULT_IN_TOP_X_MB);

    let feerate_points = &state.cached_values.feerate_points;

    let feerate_points: BTreeMap<_, _> = {
        let current_time = state.time_getter.get_time();
        let last_cache_time = feerate_points.read().expect("should not fail normally").0;

        if (last_cache_time + REFRESH_INTERVAL_SEC).expect("no overflow") < current_time {
            let new_feerate_points = {
                state.rpc.get_feerate_points().await.map_err(|e| {
                    logging::log::error!("internal error: {e}");
                    ApiServerWebServerError::ServerError(
                        ApiServerWebServerServerError::InternalServerError,
                    )
                })?
            };

            let mut guard = feerate_points.write().expect("should not fail normally");
            guard.0 = current_time;
            guard.1 = new_feerate_points;
            guard.1.iter().map(|(size, feerate)| (*size, *feerate)).collect()
        } else {
            let guard = feerate_points.read().expect("should not fail normally");
            guard.1.iter().map(|(size, feerate)| (*size, *feerate)).collect()
        }
    };

    // Note: the points come from the node's RPC, so an empty set (no usable fee rate
    // estimate) is a reachable condition, not an internal error: it is reported as a
    // typed "unavailable" the client can retry, instead of unwrapping into a panic.
    let Some((min_size, max_feerate)) = feerate_points.first_key_value() else {
        return Err(ApiServerWebServerError::FeerateUnavailable);
    };
    let Some((max_size, min_feerate)) = feerate_points.last_key_value() else {
        return Err(ApiServerWebServerError::FeerateUnavailable);
    };
    let feerate = if in_top_x_mb <= *min_size {
        *max_feerate
    } else if in_top_x_mb >= *max_size {
        *min_feerate
    } else {
        mempool::find_interpolated_value(&feerate_points, in_top_x_mb).ok_or_else(|| {
            logging::log::error!(
                "internal error: could not calculate feerate {in_top_x_mb} {feerate_points:?}"
            );
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
    };

    Ok(Json(
        serde_json::to_value(feerate.atoms_per_kb().to_string()).expect("should not fail"),
    ))
}

pub async fn submit_transaction<T: ApiServerStorage>(
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
    body: String,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let tx = HexEncoded::<SignedTransaction>::from_str(&body)
        .map_err(|_| {
            ApiServerWebServerError::ClientError(
                ApiServerWebServerClientError::InvalidSignedTransaction,
            )
        })?
        .take();

    let tx_id = tx.transaction().get_id();

    state.rpc.submit_tx(tx).await.map_err(|e| {
        // Note: the node's error text can disclose internal details (its state, its
        // configuration, the exact mempool rejection reasons), so it is kept in the
        // server log and the client gets a generic error instead. The log line is at
        // the debug level: the endpoint is unauthenticated where it is enabled, so a
        // hostile client must not be able to flood the log with one line per request
        // (the same policy as the failed RPC authentication attempts).
        logging::log::debug!("transaction submission failed: {e}");
        ApiServerWebServerError::ClientError(ApiServerWebServerClientError::TransactionSubmitFailed)
    })?;

    Ok(Json(
        json!({"tx_id": tx_id.to_hash().encode_hex::<String>()}),
    ))
}

enum OffsetMode {
    Legacy,
    Absolute,
}

impl FromStr for OffsetMode {
    type Err = ApiServerWebServerClientError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        match input {
            "legacy" => Ok(Self::Legacy),
            "absolute" => Ok(Self::Absolute),
            _ => Err(ApiServerWebServerClientError::InvalidOffsetMode),
        }
    }
}

/// The order in which the mempool transactions are returned.
enum TxOrdering {
    /// The order in which the transactions entered the mempool of the node.
    Insertion,
    /// Transactions that other returned transactions depend on come first.
    Dependency,
}

impl FromStr for TxOrdering {
    type Err = ApiServerWebServerClientError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        match input {
            "insertion" => Ok(Self::Insertion),
            "dependency" => Ok(Self::Dependency),
            _ => Err(ApiServerWebServerClientError::InvalidTransactionOrdering),
        }
    }
}

/// Additional info of a pending (mempool) transaction.
///
/// The fee and the utxos spent by the inputs are not known to the api-server without
/// indexing the mempool: the fee field is omitted from the response and the input
/// entries carry no utxo details; the number of the input entries still matches the
/// number of the transaction inputs.
///
/// The decimals of the tokens transferred by the outputs or referenced by the
/// inputs (like a token minted by the transaction without being transferred by
/// any output) are resolved from the api-server storage or, if the issuance of
/// the token is part of the pending listing itself, from the issuing transaction;
/// tokens whose decimals cannot be known are rendered with zero decimals.
async fn pending_tx_additional_info<S: ApiServerStorageRead>(
    db_tx: &S,
    tx: &SignedTransaction,
    pending_issuance_decimals: &BTreeMap<TokenId, u8>,
    decimals_cache: &mut BTreeMap<TokenId, u8>,
) -> Result<TxAdditionalInfo, ApiServerWebServerError> {
    let internal_error = |e: ApiServerStorageError| {
        logging::log::error!("internal error: {e}");
        ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
    };

    let mut token_decimals = BTreeMap::new();
    for token_id in tx_token_ids(tx) {
        let decimals = match pending_issuance_decimals.get(&token_id) {
            // The issuance of the token is pending as well: the storage has no decimals
            // for it yet, but the issuing transaction carries them.
            Some(decimals) => *decimals,
            None => match decimals_cache.get(&token_id) {
                Some(decimals) => *decimals,
                None => {
                    let decimals = db_tx
                        .get_token_num_decimals(token_id)
                        .await
                        .map_err(internal_error)?
                        // The issuance of the token is neither pending in the listing
                        // nor indexed, so its decimals cannot be known, and the token
                        // is rendered with zero decimals. Note that the rendering is
                        // presentational: the atoms amounts of the response are
                        // authoritative regardless of the decimals.
                        .unwrap_or(0);
                    decimals_cache.insert(token_id, decimals);
                    decimals
                }
            },
        };
        token_decimals.insert(token_id, decimals);
    }

    Ok(TxAdditionalInfo {
        fee: Amount::ZERO,
        input_utxos: vec![None; tx.transaction().inputs().len()],
        token_decimals,
    })
}

/// The decimals of the fungible token issuances carried by the given transactions.
///
/// Returns the decimals by token id; the token ids are derived like the consensus
/// derives them for a block at the given height. Issuances whose id cannot be derived
/// are skipped.
///
/// Note: the given height is the tip of the storage at the time of the call, while
/// a pending transaction is actually included at some later height. The derivation
/// only diverges from the consensus one if a consensus upgrade activating a new
/// token id generation version lands in between, in which case the derived ids
/// (and thus the resolved decimals and the dependency edges) are wrong until the
/// transactions are confirmed; the pending data is provisional by nature.
fn pending_issuance_decimals(
    txs: &[SignedTransaction],
    chain_config: &ChainConfig,
    block_height: BlockHeight,
) -> BTreeMap<TokenId, u8> {
    // Note: walking the transactions is cheap (a match per output); the token id
    // derivation only runs for the rare fungible token issuances of the mempool.
    let mut decimals = BTreeMap::new();
    for tx in txs {
        for out in tx.transaction().outputs() {
            if let TxOutput::IssueFungibleToken(issuance) = out {
                let common::chain::tokens::TokenIssuance::V1(issuance) = issuance.as_ref();
                if let Ok(token_id) =
                    make_token_id(chain_config, block_height, tx.transaction().inputs())
                {
                    decimals.insert(token_id, issuance.number_of_decimals);
                }
            }
        }
    }
    decimals
}

/// The ids of the version 1 tokens referenced by the transaction: the ones
/// transferred by the outputs and the ones referenced by the account command
/// inputs, like a token minted by the transaction without being transferred
/// by any of its outputs.
fn tx_token_ids(tx: &SignedTransaction) -> BTreeSet<TokenId> {
    let mut token_ids =
        common::chain::output_values_holder::collect_token_v1_ids_from_output_values_holder(tx);
    for input in tx.transaction().inputs() {
        if let TxInput::AccountCommand(_, cmd) = input {
            match cmd {
                AccountCommand::MintTokens(token_id, _)
                | AccountCommand::UnmintTokens(token_id)
                | AccountCommand::FreezeToken(token_id, _)
                | AccountCommand::UnfreezeToken(token_id)
                | AccountCommand::LockTokenSupply(token_id)
                | AccountCommand::ChangeTokenAuthority(token_id, _)
                | AccountCommand::ChangeTokenMetadataUri(token_id, _) => {
                    token_ids.insert(*token_id);
                }
                // The tokens of an order-referencing command are those of the
                // referenced order, which may not be indexed yet (it can be
                // created by a transaction still pending in the same mempool),
                // and the rendered responses of these commands carry no decimal
                // amounts, so unlike the confirmed-path collection in the
                // scanner, the orders are not looked up here.
                AccountCommand::ConcludeOrder(_) | AccountCommand::FillOrder(..) => {}
            }
        }
    }
    token_ids
}

pub async fn mempool_transactions<
    T: ApiServerStorage,
    R: TxSubmitClient + MempoolQueryClient + Send + Sync + 'static,
>(
    Query(params): Query<BTreeMap<String, String>>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<R>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    const ORDERING: &str = "order";
    let ordering = params
        .get(ORDERING)
        .map(|order| TxOrdering::from_str(order))
        .transpose()?
        .unwrap_or(TxOrdering::Insertion);

    let offset_and_items = get_offset_and_items(&params)?;

    // Note: the cost of this endpoint is proportional to the size of the mempool of
    // the node, so the number of the concurrently served requests is bounded, and a
    // request that waits for a permit for too long is rejected.
    let _query_permit =
        tokio::time::timeout(MEMPOOL_QUERY_WAIT_TIMEOUT, MEMPOOL_QUERY_PERMITS.acquire())
            .await
            .map_err(|_timed_out| ApiServerWebServerError::TooManyMempoolRequests)?
            .map_err(|e| {
                logging::log::error!("internal error: {e}");
                ApiServerWebServerError::ServerError(
                    ApiServerWebServerServerError::InternalServerError,
                )
            })?;

    // Note: the tip of the storage is read once and used for both the token id
    // derivation of the dependency ordering and of the pending issuances.
    let inclusion_height = next_inclusion_height(best_block(&state).await?.block_height())?;

    let mut txs = state.rpc.mempool_transactions().await.map_err(|e| {
        logging::log::error!("internal error: {e}");
        ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
    })?;

    // Whether the listing is ordered by the dependencies between the transactions;
    // a request for the dependency ordering can fall back to the insertion order.
    let mut ordered_by_dependency = matches!(ordering, TxOrdering::Dependency);

    match ordering {
        TxOrdering::Insertion => {}
        TxOrdering::Dependency => {
            let chain_config = Arc::clone(&state.chain_config);
            // The sorting is CPU-bound and proportional to the mempool size; run it
            // off the async runtime threads. A transaction that cannot be sorted (an
            // id derivation failure of an invalid transaction) must not take down the
            // whole listing: serve the insertion order instead.
            txs = match tokio::task::spawn_blocking(move || {
                tx_dependency_ordering::order_transactions_by_dependency(
                    txs,
                    &chain_config,
                    inclusion_height,
                )
            })
            .await
            {
                Ok(Ok(sorted)) => sorted,
                Ok(Err((err, fallback_txs))) => {
                    // The failed ordering returns the transactions unsorted in
                    // the original (insertion) order, so the listing falls back
                    // to it without refetching the mempool: a refetch could
                    // return a different snapshot, which would skew both the
                    // listing and the pending issuance decimals resolved below.
                    ordered_by_dependency = false;
                    logging::log::warn!("Falling back to the mempool insertion order: {err}");
                    fallback_txs
                }
                Err(err) => {
                    logging::log::error!("internal error: {err}");
                    return Err(ApiServerWebServerError::ServerError(
                        ApiServerWebServerServerError::InternalServerError,
                    ));
                }
            };
        }
    }

    // The decimals of the issuances of the whole fetched mempool listing are resolved
    // before the pagination: a transaction of the requested page may spend or transfer
    // a token issued by a transaction outside of it.
    let issuance_decimals = pending_issuance_decimals(&txs, &state.chain_config, inclusion_height);

    let txs = txs
        .into_iter()
        .skip(offset_and_items.offset as usize)
        .take(offset_and_items.items as usize)
        .collect::<Vec<_>>();

    let mut jsons = Vec::with_capacity(txs.len());
    if !txs.is_empty() {
        let db_tx = state.db.transaction_ro().await.map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?;
        // The decimals of the same token are looked up only once per request.
        let mut decimals_cache = BTreeMap::new();

        for tx in &txs {
            let additional_info =
                pending_tx_additional_info(&db_tx, tx, &issuance_decimals, &mut decimals_cache)
                    .await?;
            let mut json = tx_to_json(tx, &additional_info, &state.chain_config);
            let obj = json.as_object_mut().expect("object");
            // The fee of a pending transaction is not known to the api-server.
            obj.remove("fee");
            // The block-related fields of a pending transaction are null: the
            // values are not applicable until the transaction is confirmed.
            obj.insert("block_id".into(), serde_json::Value::Null);
            obj.insert("timestamp".into(), serde_json::Value::Null);
            obj.insert("confirmations".into(), serde_json::Value::Null);
            jsons.push(json);
        }
    }

    // Tell the clients which ordering the listing ended up in: a request for the
    // dependency ordering can be served in the insertion order as a fallback.
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-mempool-ordering",
        if ordered_by_dependency {
            "dependency"
        } else {
            "insertion"
        }
        .parse()
        .expect("valid header value"),
    );

    Ok((headers, Json(serde_json::Value::Array(jsons))))
}

pub async fn transactions<T: ApiServerStorage>(
    Query(params): Query<BTreeMap<String, String>>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    const OFFSET_MODE: &str = "offset_mode";
    const CURSOR: &str = "cursor";
    let offset_mode = params
        .get(OFFSET_MODE)
        .map(|mode| OffsetMode::from_str(mode))
        .transpose()?
        .unwrap_or(OffsetMode::Legacy);

    let cursor_param = params.get(CURSOR);
    if cursor_param.is_some() && params.contains_key(OFFSET_MODE) {
        // the cursor walks the global index of the transactions, the offset modes are
        // the legacy ways of walking the listing
        return Err(ApiServerWebServerError::ClientError(
            ApiServerWebServerClientError::BadRequest,
        ));
    }

    let offset_and_items = match offset_mode {
        // the absolute mode is a seek: its offset parameter is a transaction
        // global index bound, not a skip count, so it is exempt from the skip
        // cap and bounded by the transaction index range instead; a request
        // carrying a cursor has rejected the offset modes above, so the cursor
        // mode takes the legacy branch, where the cap only gates the offset
        // the cursor ignores
        OffsetMode::Absolute => get_absolute_offset_and_items(&params)?,
        OffsetMode::Legacy => get_offset_and_items(&params)?,
    };

    let db_tx = state.db.transaction_ro().await.map_err(|e| {
        logging::log::error!("internal error: {e}");
        ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
    })?;

    let fetch_len = offset_and_items.items.saturating_add(1);

    let (txs, next_cursor) = if let Some(cursor_str) = cursor_param {
        let txs = match Cursor::decode_start(cursor_str)? {
            Some(cursor) => {
                // the tie-break id of the cursor is ignored for this tag: the global
                // transaction index is unique per transaction, so the index key alone is
                // already a total order (the pools and holders endpoints need the
                // tie-break because their amounts can repeat)
                let (keys, _tie_break_id) = cursor.into_parts("transactions")?;
                // the transactions cursor carries exactly one key; reject anything
                // else instead of silently ignoring extra entries
                ensure!(
                    keys.len() == 1,
                    ApiServerWebServerError::ClientError(
                        ApiServerWebServerClientError::InvalidCursor
                    )
                );
                let tx_global_index =
                    keys.first().expect("the cursor carries exactly one key, checked above");
                let tx_global_index = u64::from_str(tx_global_index).map_err(|_| {
                    ApiServerWebServerError::ClientError(
                        ApiServerWebServerClientError::InvalidCursor,
                    )
                })?;
                // reject out-of-range indices as a client error before they reach the
                // storage layer, which maps the overflow to an internal server error
                if i64::try_from(tx_global_index).is_err() {
                    return Err(ApiServerWebServerError::ClientError(
                        ApiServerWebServerClientError::InvalidCursor,
                    ));
                }

                db_tx
                    .get_transactions_with_block_info_before_tx_global_index(
                        fetch_len,
                        tx_global_index,
                    )
                    .await
                    .map_err(|e| {
                        logging::log::error!("internal error: {e}");
                        ApiServerWebServerError::ServerError(
                            ApiServerWebServerServerError::InternalServerError,
                        )
                    })?
            }
            // an empty cursor starts the listing from the beginning; the cursor and
            // offset variants of the listing must agree on the (newest-first,
            // ascending global index) order for the cursor boundary to stay
            // consistent — the backends derive both orderings from the same scanned
            // main-chain state, so they cannot diverge without a storage bug
            None => db_tx.get_transactions_with_block_info(fetch_len, 0).await.map_err(|e| {
                logging::log::error!("internal error: {e}");
                ApiServerWebServerError::ServerError(
                    ApiServerWebServerServerError::InternalServerError,
                )
            })?,
        };

        // the shared validator guarantees items > 0 and the fetch above requests
        // one extra row, so the indexing below stays in bounds; keep those
        // cross-function invariants locally asserted
        debug_assert!(offset_and_items.items > 0);
        let has_next_page = txs.len() > offset_and_items.items as usize;
        debug_assert!(
            txs.len() <= offset_and_items.items as usize + 1,
            "the storage returned at most the requested page plus the extra row"
        );
        let next_cursor = has_next_page.then(|| {
            let last_returned = &txs[offset_and_items.items as usize - 1];
            Cursor::new(
                "transactions",
                vec![last_returned.tx_global_index.to_string()],
                last_returned.tx_info.tx.transaction().get_id().to_hash().encode_hex::<String>(),
            )
        });
        let txs = txs.into_iter().take(offset_and_items.items as usize).collect();

        (txs, next_cursor)
    } else {
        let txs = match offset_mode {
            OffsetMode::Absolute => {
                db_tx
                    .get_transactions_with_block_info_before_tx_global_index(
                        offset_and_items.items,
                        offset_and_items.offset,
                    )
                    .await
            }
            OffsetMode::Legacy => {
                db_tx
                    .get_transactions_with_block_info(
                        offset_and_items.items,
                        offset_and_items.offset,
                    )
                    .await
            }
        }
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?;

        (txs, None)
    };

    let tip_height = best_block(&state).await?.block_height();
    let txs = txs
        .into_iter()
        .map(|tx| {
            to_tx_json_with_block_info(
                &tx.tx_info,
                &state.chain_config,
                tip_height,
                tx.block_aux,
                tx.tx_global_index,
            )
        })
        .collect();

    Ok(Json(match next_cursor {
        Some(next_cursor) => cursor::paged_response(txs, Some(next_cursor)),
        None if cursor_param.is_some() => cursor::paged_response(txs, None),
        None => serde_json::Value::Array(txs),
    }))
}

pub async fn transaction<
    T: ApiServerStorage,
    R: TxSubmitClient + MempoolQueryClient + Send + Sync + 'static,
>(
    Path(transaction_id): Path<String>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<R>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let (block, tx_info) = match get_transaction(&transaction_id, &state).await {
        Ok(tx_info) => tx_info,
        Err(ApiServerWebServerError::NotFound(
            ApiServerWebServerNotFoundError::TransactionNotFound,
        )) => {
            // The transaction is not confirmed (yet); it may still be pending in the
            // mempool of the connected node.
            let transaction_id: Id<Transaction> = H256::from_str(&transaction_id)
                .map_err(|_| {
                    ApiServerWebServerError::ClientError(
                        ApiServerWebServerClientError::InvalidTransactionId,
                    )
                })?
                .into();

            let tx = state
                .rpc
                .mempool_transaction(transaction_id)
                .await
                .map_err(|e| {
                    logging::log::error!("internal error: {e}");
                    ApiServerWebServerError::ServerError(
                        ApiServerWebServerServerError::InternalServerError,
                    )
                })?
                .ok_or(ApiServerWebServerError::NotFound(
                    ApiServerWebServerNotFoundError::TransactionNotFound,
                ))?;
            // If the transaction transfers or references (e.g. mints) tokens
            // whose issuance is pending as well, the decimals are taken from
            // the mempool listing, like in the listing endpoint; otherwise the
            // storage is the only source. The listing is only fetched if some
            // of the referenced tokens is not indexed yet, i.e. it may be an
            // issuance pending in the mempool itself, so that the cost of the
            // request does not scale with the size of the mempool for the
            // transactions transferring the already known tokens.
            //
            // The query permit is acquired before any storage connection is
            // opened: the wait for a permit can last up to
            // MEMPOOL_QUERY_WAIT_TIMEOUT, and the requests that wait must not
            // hold pool connections, or a burst of pending-transaction queries
            // would starve the whole pool. After the acquisition the permit is
            // held only briefly: the indexed decimals are resolved from the
            // storage and only the missing ones need the mempool listing. The
            // number of the concurrently served mempool queries is bounded, and
            // a request that waits for a permit for too long is rejected.
            //
            // Note that a transaction referencing a token that does not exist
            // at all keeps taking this path: the cost of a listing fetch per
            // such request is accepted, since it is the same cost class as the
            // listing endpoint itself, and the concurrency (and the wait for
            // it) is bounded by the query permits.
            let token_ids = tx_token_ids(&tx);
            let _query_permit = if token_ids.is_empty() {
                None
            } else {
                Some(
                    tokio::time::timeout(
                        MEMPOOL_QUERY_WAIT_TIMEOUT,
                        MEMPOOL_QUERY_PERMITS.acquire(),
                    )
                    .await
                    .map_err(|_timed_out| ApiServerWebServerError::TooManyMempoolRequests)?
                    .map_err(|e| {
                        logging::log::error!("internal error: {e}");
                        ApiServerWebServerError::ServerError(
                            ApiServerWebServerServerError::InternalServerError,
                        )
                    })?,
                )
            };
            let db_tx = state.db.transaction_ro().await.map_err(|e| {
                logging::log::error!("internal error: {e}");
                ApiServerWebServerError::ServerError(
                    ApiServerWebServerServerError::InternalServerError,
                )
            })?;
            // The decimals of the same token are looked up only once.
            let mut decimals_cache = BTreeMap::new();
            let pending_issuance_decimals = if token_ids.is_empty() {
                BTreeMap::new()
            } else {
                // The tokens with the decimals already indexed are resolved
                // from the storage right away; only the missing ones can be
                // the issuances pending in the mempool listing.
                let mut pending_token_ids = BTreeSet::new();
                for token_id in token_ids {
                    match db_tx.get_token_num_decimals(token_id).await.map_err(|e| {
                        logging::log::error!("internal error: {e}");
                        ApiServerWebServerError::ServerError(
                            ApiServerWebServerServerError::InternalServerError,
                        )
                    })? {
                        Some(decimals) => {
                            decimals_cache.insert(token_id, decimals);
                        }
                        None => {
                            pending_token_ids.insert(token_id);
                        }
                    }
                }

                if pending_token_ids.is_empty() {
                    BTreeMap::new()
                } else {
                    let mempool_txs = state.rpc.mempool_transactions().await.map_err(|e| {
                        logging::log::error!("internal error: {e}");
                        ApiServerWebServerError::ServerError(
                            ApiServerWebServerServerError::InternalServerError,
                        )
                    })?;
                    let inclusion_height =
                        next_inclusion_height(best_block(&state).await?.block_height())?;
                    pending_issuance_decimals(&mempool_txs, &state.chain_config, inclusion_height)
                }
            };

            let additional_info = pending_tx_additional_info(
                &db_tx,
                &tx,
                &pending_issuance_decimals,
                &mut decimals_cache,
            )
            .await?;

            (
                None,
                TransactionInfo {
                    tx,
                    additional_info,
                },
            )
        }
        Err(err) => return Err(err),
    };

    let TransactionInfo {
        tx,
        additional_info,
    } = tx_info;

    let confirmations = if let Some(block) = &block {
        let tip_height = best_block(&state).await?.block_height();
        tip_height.sub(block.block_height())
    } else {
        None
    };
    let mut json = tx_to_json(&tx, &additional_info, &state.chain_config);
    let obj = json.as_object_mut().expect("object");

    if block.is_none() {
        // The transaction is pending in the mempool: the fee of a pending
        // transaction is not known to the api-server.
        obj.remove("fee");
    }

    obj.insert(
        "block_id".into(),
        block.as_ref().map_or(serde_json::Value::Null, |b| {
            b.block_id().to_hash().encode_hex::<String>().into()
        }),
    );
    obj.insert(
        "timestamp".into(),
        block.as_ref().map_or(serde_json::Value::Null, |b| {
            b.block_timestamp().to_string().into()
        }),
    );
    obj.insert(
        "confirmations".into(),
        confirmations.map_or(serde_json::Value::Null, |c| c.to_string().into()),
    );

    Ok(Json(json))
}

pub async fn transaction_output<T: ApiServerStorage>(
    Path((transaction_id, output_idx)): Path<(String, u32)>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let transaction_id: Id<Transaction> = H256::from_str(&transaction_id)
        .map_err(|_| {
            ApiServerWebServerError::ClientError(
                ApiServerWebServerClientError::InvalidTransactionId,
            )
        })?
        .into();

    let outpoint = UtxoOutPoint::new(OutPointSourceId::Transaction(transaction_id), output_idx);

    let db_tx = state.db.transaction_ro().await.map_err(|e| {
        logging::log::error!("internal error: {e}");
        ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
    })?;

    let utxo = db_tx
        .get_utxo(outpoint)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .ok_or(ApiServerWebServerError::NotFound(
            ApiServerWebServerNotFoundError::TransactionOutputNotFound,
        ))?;

    let mut json = txoutput_to_json(
        utxo.output(),
        &state.chain_config,
        &TokenDecimals::Single(utxo.utxo_with_extra_info().token_decimals),
    );
    let obj = json.as_object_mut().expect("object");

    obj.insert(
        "spent_at_block_height".into(),
        utxo.spent_at_block_height().map(BlockHeight::into_int).into(),
    );

    Ok(Json(json))
}

pub async fn transaction_merkle_path<T: ApiServerStorage>(
    Path(transaction_id): Path<String>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let (block, transaction) = match get_transaction(&transaction_id, &state).await? {
        (Some(block_data), tx_info) => {
            // Note: this second read runs in its own read-only transaction, so a
            // reorg can commit between the two reads; the first read only proves
            // membership at its own snapshot. Re-check the main-chain membership
            // here: a disconnected block row keeps its data but has no height,
            // so the proof below is never served for a reorged-out block.
            let block_info = get_block(
                &block_data.block_id().to_hash().encode_hex::<String>(),
                &state,
            )
            .await?;
            if block_info.height.is_none() {
                return Err(ApiServerWebServerError::NotFound(
                    ApiServerWebServerNotFoundError::TransactionNotPartOfBlock,
                ));
            }
            let block = block_info.block;
            (block, tx_info.tx.transaction().clone())
        }
        (None, _) => {
            return Err(ApiServerWebServerError::NotFound(
                ApiServerWebServerNotFoundError::TransactionNotPartOfBlock,
            ));
        }
    };

    let transaction_index: u32 = block
        .block
        .transactions()
        .iter()
        .position(|t| t.transaction().get_id() == transaction.get_id())
        .ok_or(ApiServerWebServerError::ServerError(
            ApiServerWebServerServerError::CannotFindTransactionInBlock,
        ))?
        .try_into()
        .map_err(|_| {
            ApiServerWebServerError::ServerError(
                ApiServerWebServerServerError::TransactionIndexOverflow,
            )
        })?;

    let merkle_tree = block
        .block
        .body()
        .merkle_tree_proxy()
        .map_err(|_| {
            ApiServerWebServerError::ServerError(
                ApiServerWebServerServerError::ErrorCalculatingMerkleTree,
            )
        })?
        .merkle_tree()
        .transaction_inclusion_proof(transaction_index)
        .map_err(|_| {
            ApiServerWebServerError::ServerError(
                ApiServerWebServerServerError::ErrorCalculatingMerklePath,
            )
        })?
        .into_hashes()
        .into_iter()
        .map(|h| h.encode_hex::<String>())
        .collect::<Vec<_>>();

    Ok(Json(json!({
        "block_id": block.block.get_id(),
        "transaction_index": transaction_index,
        "merkle_root": block.block.merkle_root().encode_hex::<String>(),
        "merkle_path": merkle_tree,
    })))
}

//
// address/
//

pub async fn address<T: ApiServerStorage>(
    Path(address): Path<String>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let address =
        Address::<Destination>::from_string(&state.chain_config, &address).map_err(|_| {
            ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidAddress)
        })?;
    let tx = state.db.transaction_ro().await.map_err(|e| {
        logging::log::error!("internal error: {e}");
        ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
    })?;

    let mut transaction_history = tx
        .get_address_transactions(&address.to_string(), UNPAGINATED_LISTING_MAX_ROWS_READ)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?;

    // If there is no transaction history, the address is reported as unknown
    // — unless the scanner is in fast catch-up: in that mode the history
    // rows are deferred and rebuilt by the backfill pass, so an empty
    // history cannot distinguish an unknown address from one whose rows are
    // not rebuilt yet. When the secondary-history watermark is behind the
    // best height, report the lookup as retryable (503) instead of a wrong
    // 404; once the watermark reaches the tip the answer is final again.
    if transaction_history.is_empty() {
        let watermark = tx.secondary_indexed_height().await.map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?;
        let best_height = tx
            .get_best_block()
            .await
            .map_err(|e| {
                logging::log::error!("internal error: {e}");
                ApiServerWebServerError::ServerError(
                    ApiServerWebServerServerError::InternalServerError,
                )
            })?
            .block_height();
        if watermark.is_some_and(|watermark| watermark < best_height) {
            return Err(ApiServerWebServerError::CatchupInProgress);
        }
        return Err(ApiServerWebServerError::NotFound(
            ApiServerWebServerNotFoundError::AddressNotFound,
        ));
    }

    // Note: the storage read above returns at most one row more than the hard row
    // cap, so `cap_listing_rows` bounds the response size; when it is hit, the
    // additive `truncated` flag tells the client that the history is partial.
    let history_truncated = cap_listing_rows(&mut transaction_history);

    let address_balances = tx.get_address_balances(&address.to_string()).await.map_err(|e| {
        logging::log::error!("internal error: {e}");
        ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
    })?;

    let locked_coin_balance = tx
        .get_address_locked_balance(&address.to_string(), CoinOrTokenId::Coin)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .unwrap_or(Amount::ZERO);

    let mut tokens = Vec::with_capacity(address_balances.len());
    let mut coin_balance = AmountWithDecimals {
        amount: Amount::ZERO,
        decimals: state.chain_config.coin_decimals(),
    };

    for (coin_or_token_id, balance) in address_balances {
        match coin_or_token_id {
            CoinOrTokenId::Coin => {
                coin_balance = balance;
            }
            CoinOrTokenId::TokenId(token_id) => {
                tokens.push(json!({
                    "token_id": Address::new(&state.chain_config, token_id).expect("no error").as_str(),
                    "amount": amount_to_json(balance.amount, balance.decimals),
                }));
            }
        }
    }

    let mut response = json!({
        "coin_balance": amount_to_json(coin_balance.amount, coin_balance.decimals),
        "locked_coin_balance": amount_to_json(locked_coin_balance, state.chain_config.coin_decimals()),
        "transaction_history": transaction_history,
        "tokens": tokens
    });
    if history_truncated {
        response["truncated"] = json!(true);
    }

    Ok(Json(response))
}

pub async fn address_utxos<T: ApiServerStorage>(
    Path(address): Path<String>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let address =
        Address::<Destination>::from_string(&state.chain_config, &address).map_err(|_| {
            ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidAddress)
        })?;

    let utxos = state
        .db
        .transaction_ro()
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .get_address_available_utxos(&address.to_string(), UNPAGINATED_LISTING_MAX_ROWS_READ)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?;

    // Note: the storage read above returns at most one row more than the hard row
    // cap, so `cap_listing_rows` bounds the response size; when it is hit, the
    // response is wrapped with the `truncated` flag (see `capped_listing_response`).
    let mut utxos: Vec<_> = utxos
        .into_iter()
        .map(|utxo| {
            json!({
                "outpoint": utxo_outpoint_to_json(&utxo.0),
                "utxo": txoutput_to_json(
                    &utxo.1.output,
                    &state.chain_config,
                    &TokenDecimals::Single(utxo.1.token_decimals),
                ),
            })
        })
        .collect();
    let truncated = cap_listing_rows(&mut utxos);

    Ok(Json(capped_listing_response(utxos, truncated)))
}

pub async fn all_address_utxos<T: ApiServerStorage>(
    Path(address): Path<String>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let address =
        Address::<Destination>::from_string(&state.chain_config, &address).map_err(|_| {
            ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidAddress)
        })?;

    let utxos = state
        .db
        .transaction_ro()
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .get_address_all_utxos(&address.to_string(), UNPAGINATED_LISTING_MAX_ROWS_READ)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?;

    // Note: the storage read above returns at most one row more than the hard row
    // cap, so `cap_listing_rows` bounds the response size; when it is hit, the
    // response is wrapped with the `truncated` flag (see `capped_listing_response`).
    let mut utxos: Vec<_> = utxos
        .into_iter()
        .map(|utxo| {
            json!({
                "outpoint": utxo_outpoint_to_json(&utxo.0),
                "utxo": txoutput_to_json(
                    &utxo.1.output,
                    &state.chain_config,
                    &TokenDecimals::Single(utxo.1.token_decimals),
                ),
            })
        })
        .collect();
    let truncated = cap_listing_rows(&mut utxos);

    Ok(Json(capped_listing_response(utxos, truncated)))
}

pub async fn address_delegations<T: ApiServerStorage>(
    Path(address): Path<String>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let address =
        Address::<Destination>::from_string(&state.chain_config, &address).map_err(|_| {
            ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidAddress)
        })?;

    let delegations = state
        .db
        .transaction_ro()
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .get_delegations_from_address(&address.into_object(), UNPAGINATED_LISTING_MAX_ROWS_READ)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?;

    // Note: the storage read above returns at most one row more than the hard row
    // cap, so `cap_listing_rows` bounds the response size; when it is hit, the
    // response is wrapped with the `truncated` flag (see `capped_listing_response`).
    let mut delegations: Vec<_> = delegations.into_iter().collect();
    let truncated = cap_listing_rows(&mut delegations);
    let delegations = delegations
        .into_iter()
        .map(|(delegation_id, delegation)|
            json!({
                "delegation_id": Address::new(&state.chain_config, delegation_id)
                    .expect("no error in encoding")
                    .as_str(),
                "pool_id": Address::new(&state.chain_config, *delegation.pool_id())
                    .expect("no error in encoding")
                    .as_str(),
                "next_nonce": delegation.next_nonce(),
                "spend_destination": Address::new(
                    &state.chain_config,
                    delegation.spend_destination().clone(),
                )
                .expect("no error in encoding")
                .as_str(),
                "balance": amount_to_json(*delegation.balance(), state.chain_config.coin_decimals()),
            })
        ).collect::<Vec<_>>();

    Ok(Json(capped_listing_response(delegations, truncated)))
}

pub async fn address_token_authority<T: ApiServerStorage>(
    Path(address): Path<String>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let address =
        Address::<Destination>::from_string(&state.chain_config, &address).map_err(|_| {
            ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidAddress)
        })?;

    let tokens = state
        .db
        .transaction_ro()
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .get_fungible_tokens_by_authority(address.into_object())
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?;

    Ok(Json(
        tokens
            .into_iter()
            .map(|token_id| {
                Address::new(&state.chain_config, token_id)
                    .expect("no error in encoding")
                    .into_string()
            })
            .collect::<Vec<_>>(),
    ))
}

//
// pool/
//

enum PoolSorting {
    ByHeight,
    ByPledge,
}

impl FromStr for PoolSorting {
    type Err = ApiServerWebServerClientError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        match input {
            "by_height" => Ok(Self::ByHeight),
            "by_pledge" => Ok(Self::ByPledge),
            _ => Err(ApiServerWebServerClientError::InvalidPoolsSortOrder),
        }
    }
}

/// List pools, newest creation height first (or deepest pledge first with
/// `sort=by_pledge`).
///
/// Note: pages are only stable once the scanner is fully caught up. A late
/// lower-height write (reorg catch-up) adjusts a pool's creation height in the
/// backing cache, so a keyset walk performed concurrently with such a write may
/// skip or repeat that pool.
pub async fn pools<T: ApiServerStorage>(
    Query(params): Query<BTreeMap<String, String>>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    const SORT: &str = "sort";
    const CURSOR: &str = "cursor";

    let sort = params
        .get(SORT)
        .map(|sort| PoolSorting::from_str(sort))
        .transpose()?
        .unwrap_or(PoolSorting::ByHeight);

    let cursor_param = params.get(CURSOR);
    if cursor_param.is_some() && !matches!(sort, PoolSorting::ByHeight) {
        // the cursor orders pools by creation height, the only ordering it supports
        return Err(ApiServerWebServerError::ClientError(
            ApiServerWebServerClientError::BadRequest,
        ));
    }

    let offset_and_items = get_offset_and_items(&params)?;

    let db_tx = state.db.transaction_ro().await.map_err(|e| {
        logging::log::error!("internal error: {e}");
        ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
    })?;

    let pools_json = if let Some(cursor_str) = cursor_param {
        let cursor = match Cursor::decode_start(cursor_str)? {
            Some(cursor) => {
                let (keys, id) = cursor.into_parts("pools")?;
                // the pools cursor carries exactly one key; reject anything else
                // instead of silently ignoring extra entries
                ensure!(
                    keys.len() == 1,
                    ApiServerWebServerError::ClientError(
                        ApiServerWebServerClientError::InvalidCursor
                    )
                );

                match keys.first() {
                    Some(creation_height) if !id.is_empty() => {
                        let creation_height = u64::from_str(creation_height).map_err(|_| {
                            ApiServerWebServerError::ClientError(
                                ApiServerWebServerClientError::InvalidCursor,
                            )
                        })?;
                        // reject out-of-range heights as a client error before they
                        // reach the storage layer, which maps the overflow to a panic
                        if i64::try_from(creation_height).is_err() {
                            return Err(ApiServerWebServerError::ClientError(
                                ApiServerWebServerClientError::InvalidCursor,
                            ));
                        }
                        // re-encode through Address::new so the id used as the
                        // keyset boundary is the canonical lowercase form: bech32
                        // accepts all-uppercase strings and `from_string` keeps the
                        // input verbatim, so an all-uppercase cursor id would
                        // validate but silently break the byte-wise comparison
                        // against the canonical strings in storage
                        let pool_address =
                            Address::from_string(&state.chain_config, &id).map_err(|_| {
                                ApiServerWebServerError::ClientError(
                                    ApiServerWebServerClientError::InvalidCursor,
                                )
                            })?;
                        let pool_address =
                            Address::new(&state.chain_config, pool_address.into_object()).map_err(
                                |_| {
                                    ApiServerWebServerError::ClientError(
                                        ApiServerWebServerClientError::InvalidCursor,
                                    )
                                },
                            )?;
                        let pool_id = pool_address.into_object();
                        Some((BlockHeight::new(creation_height), pool_id))
                    }
                    _ => {
                        return Err(ApiServerWebServerError::ClientError(
                            ApiServerWebServerClientError::InvalidCursor,
                        ));
                    }
                }
            }
            // an empty cursor starts the listing from the beginning
            None => None,
        };

        // an extra item tells whether the result set continues past the page
        let items_to_fetch = offset_and_items.items.saturating_add(1);
        let pools =
            db_tx.get_latest_pool_data_before(items_to_fetch, cursor).await.map_err(|e| {
                logging::log::error!("internal error: {e}");
                ApiServerWebServerError::ServerError(
                    ApiServerWebServerServerError::InternalServerError,
                )
            })?;

        let has_next_page = pools.len() > offset_and_items.items as usize;
        let pools = pools.into_iter().take(offset_and_items.items as usize).collect::<Vec<_>>();

        // a next page implies a non-empty page, unless `items` was zero; the shared
        // validator rejects that, but degrade to "no cursor" instead of panicking
        // should a future caller ever bypass it
        let next_cursor = if has_next_page && !pools.is_empty() {
            let (creation_height, pool_id, _pool_data) =
                pools.last().expect("the page is not empty");
            // the pool id comes from the storage, so encoding cannot fail; map the
            // error anyway instead of risking a panic inside a request handler
            let pool_id_str = Address::new(&state.chain_config, *pool_id)
                .map_err(|e| {
                    logging::log::error!("internal error: pool id encoding failed: {e}");
                    ApiServerWebServerError::ServerError(
                        ApiServerWebServerServerError::InternalServerError,
                    )
                })?
                .as_str()
                .to_owned();
            Some(Cursor::new(
                "pools",
                vec![creation_height.into_int().to_string()],
                pool_id_str,
            ))
        } else {
            None
        };

        let items = pools
            .into_iter()
            .map(|(_creation_height, pool_id, pool_data)| {
                pool_data_to_json(&state.chain_config, pool_data, pool_id)
            })
            .collect();

        cursor::paged_response(items, next_cursor)
    } else {
        let pools = match sort {
            PoolSorting::ByHeight => db_tx
                .get_latest_pool_data(offset_and_items.items, offset_and_items.offset)
                .await
                .map_err(|e| {
                    logging::log::error!("internal error: {e}");
                    ApiServerWebServerError::ServerError(
                        ApiServerWebServerServerError::InternalServerError,
                    )
                })?,
            PoolSorting::ByPledge => db_tx
                .get_pool_data_with_largest_staker_balance(
                    offset_and_items.items,
                    offset_and_items.offset,
                )
                .await
                .map_err(|e| {
                    logging::log::error!("internal error: {e}");
                    ApiServerWebServerError::ServerError(
                        ApiServerWebServerServerError::InternalServerError,
                    )
                })?,
        };

        let pools = pools
            .into_iter()
            .map(|(pool_id, pool_data)| pool_data_to_json(&state.chain_config, pool_data, pool_id));

        serde_json::Value::Array(pools.collect())
    };

    Ok(Json(pools_json))
}

pub async fn pool<T: ApiServerStorage>(
    Path(pool_id): Path<String>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let pool_id = Address::from_string(&state.chain_config, &pool_id)
        .map_err(|_| {
            ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidPoolId)
        })?
        .into_object();

    let pool_data = state
        .db
        .transaction_ro()
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .get_pool_data(pool_id)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .ok_or(ApiServerWebServerError::NotFound(
            ApiServerWebServerNotFoundError::PoolNotFound,
        ))?;

    Ok(Json(pool_data_to_json(
        &state.chain_config,
        pool_data,
        pool_id,
    )))
}

#[derive(Debug, Deserialize)]
pub struct TimeFilter {
    from: u64,
    to: u64,
}

/// The time range of a pool block stats request is fully caller-chosen; unbounded, the
/// COUNT in `get_pool_block_stats` would scan the pool's entire per-block history (one
/// row per PoS block). Clamp the derived height span so a single request stays bounded.
const POOL_BLOCK_STATS_MAX_RANGE: u64 = 100_000;

fn clamp_pool_block_stats_range(
    (from_height, to_height): (BlockHeight, BlockHeight),
) -> (BlockHeight, BlockHeight) {
    let clamped_to =
        u64::from(to_height).min(u64::from(from_height).saturating_add(POOL_BLOCK_STATS_MAX_RANGE));
    (from_height, BlockHeight::new(clamped_to))
}

pub async fn pool_block_stats<T: ApiServerStorage>(
    Path(pool_id): Path<String>,
    Query(params): Query<TimeFilter>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let pool_id = Address::from_string(&state.chain_config, &pool_id)
        .map_err(|_| {
            ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidPoolId)
        })?
        .into_object();

    let tx = state.db.transaction_ro().await.map_err(|e| {
        logging::log::error!("internal error: {e}");
        ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
    })?;

    let block_range = tx
        .get_block_range_from_time_range((
            BlockTimestamp::from_int_seconds(params.from),
            BlockTimestamp::from_int_seconds(params.to),
        ))
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?;

    let block_range = clamp_pool_block_stats_range(block_range);

    let pool_block_stats = tx
        .get_pool_block_stats(pool_id, block_range)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .ok_or(ApiServerWebServerError::NotFound(
            ApiServerWebServerNotFoundError::PoolNotFound,
        ))?;

    Ok(Json(json!({
        "block_count": pool_block_stats.block_count,
    })))
}

pub async fn pool_delegations<T: ApiServerStorage>(
    Path(pool_id): Path<String>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let pool_id = Address::from_string(&state.chain_config, &pool_id)
        .map_err(|_| {
            ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidPoolId)
        })?
        .into_object();

    let delegations = state
        .db
        .transaction_ro()
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .get_pool_delegations(pool_id, UNPAGINATED_LISTING_MAX_ROWS_READ)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?;

    // Note: the storage read above returns at most one row more than the hard row
    // cap, so `cap_listing_rows` bounds the response size; when it is hit, the
    // response is wrapped with the `truncated` flag (see `capped_listing_response`).
    let mut delegations: Vec<_> = delegations.into_iter().collect();
    let truncated = cap_listing_rows(&mut delegations);
    let delegations = delegations
        .into_iter()
        .map(|(delegation_id, delegation)|
            json!({
                "delegation_id": Address::new(&state.chain_config, delegation_id)
                    .expect("no error in encoding")
                    .as_str(),
                "next_nonce": delegation.next_nonce(),
                "spend_destination": Address::new(
                    &state.chain_config,
                    delegation.spend_destination().clone(),
                )
                .expect("no error in encoding")
                .as_str(),
                "balance": amount_to_json(*delegation.balance(), state.chain_config.coin_decimals()),
                "creation_block_height": delegation.creation_block_height(),
            })
        ).collect::<Vec<_>>();

    Ok(Json(capped_listing_response(delegations, truncated)))
}

pub async fn delegation<T: ApiServerStorage>(
    Path(delegation_id): Path<String>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let delegation_id = Address::from_string(&state.chain_config, delegation_id)
        .map_err(|_| {
            ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidPoolId)
        })?
        .into_object();

    let delegation = state
        .db
        .transaction_ro()
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .get_delegation(delegation_id)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .ok_or(ApiServerWebServerError::NotFound(
            ApiServerWebServerNotFoundError::DelegationNotFound,
        ))?;

    Ok(Json(json!({
        "spend_destination": Address::new(
            &state.chain_config,
            delegation.spend_destination().clone(),
        )
        .expect("no error in encoding")
        .as_str(),
        "balance": amount_to_json(*delegation.balance(), state.chain_config.coin_decimals()),
        "creation_block_height": delegation.creation_block_height(),
        "next_nonce": delegation.next_nonce(),
        "pool_id": Address::new(&state.chain_config, *delegation.pool_id())
            .expect("no error in encoding")
            .as_str(),
    })))
}

pub async fn token<T: ApiServerStorage>(
    Path(token_id): Path<String>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let token_id = Address::from_string(&state.chain_config, &token_id)
        .map_err(|_| {
            ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidTokenId)
        })?
        .into_object();

    let token = state
        .db
        .transaction_ro()
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .get_fungible_token_issuance(token_id)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .ok_or(ApiServerWebServerError::NotFound(
            ApiServerWebServerNotFoundError::TokenNotFound,
        ))?;

    let (frozen, freezable, unfreezable) = match token.frozen {
        IsTokenFrozen::No(changable) => {
            let freezable = match changable {
                IsTokenFreezable::Yes => true,
                IsTokenFreezable::No => false,
            };
            (false, Some(freezable), None)
        }
        IsTokenFrozen::Yes(changable) => {
            let unfreezable = match changable {
                IsTokenUnfreezable::Yes => true,
                IsTokenUnfreezable::No => false,
            };
            (true, None, Some(unfreezable))
        }
    };

    Ok(Json(json!({
        "authority": Address::new(&state.chain_config, token.authority)
            .expect("no error in encoding")
            .as_str(),
        "is_locked": token.is_locked,
        "circulating_supply": amount_to_json(token.circulating_supply, token.number_of_decimals),
        "token_ticker": to_json_string(&token.token_ticker),
        "metadata_uri": to_json_string(&token.metadata_uri),
        "number_of_decimals": token.number_of_decimals,
        "total_supply": token.total_supply,
        "frozen": frozen,
        "is_token_unfreezable": unfreezable,
        "is_token_freezable": freezable,
        "next_nonce": token.next_nonce,
    })))
}

pub async fn nft<T: ApiServerStorage>(
    Path(nft_id): Path<String>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let nft_id = Address::from_string(&state.chain_config, &nft_id)
        .map_err(|_| {
            ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidNftId)
        })?
        .into_object();

    let nft = state
        .db
        .transaction_ro()
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .get_nft_token_issuance(nft_id)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .ok_or(ApiServerWebServerError::NotFound(
            ApiServerWebServerNotFoundError::NftNotFound,
        ))?;

    Ok(Json(nft_with_owner_to_json(&nft, &state.chain_config)))
}

pub async fn coin_statistics<T: ApiServerStorage>(
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let mut statistics = state
        .db
        .transaction_ro()
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .get_all_statistic(CoinOrTokenId::Coin)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?;
    Ok(Json(json!({
        "circulating_supply": amount_to_json(
            statistics
                .remove(&CoinOrTokenStatistic::CirculatingSupply)
                .unwrap_or(Amount::ZERO),
            state.chain_config.coin_decimals(),
        ),
        "preminted": amount_to_json(
            statistics.remove(&CoinOrTokenStatistic::Preminted).unwrap_or(Amount::ZERO),
            state.chain_config.coin_decimals(),
        ),
        "burned": amount_to_json(
            statistics.remove(&CoinOrTokenStatistic::Burned).unwrap_or(Amount::ZERO),
            state.chain_config.coin_decimals(),
        ),
        "staked": amount_to_json(
            statistics.remove(&CoinOrTokenStatistic::Staked).unwrap_or(Amount::ZERO),
            state.chain_config.coin_decimals(),
        ),
        // The value locked in open HTLC outputs and open order accounts; the
        // reconciliation identity of the served balances reads
        // circulating_supply == sum(address balances) + locked balances +
        // staked + open_htlc + open_order (each unit of circulating supply is
        // attributable to exactly one of the buckets).
        "open_htlc": amount_to_json(
            statistics.remove(&CoinOrTokenStatistic::OpenHtlc).unwrap_or(Amount::ZERO),
            state.chain_config.coin_decimals(),
        ),
        // The value locked in open order accounts: the makers' remaining give
        // amounts plus the takers' accumulated ask payments, both released at
        // the conclusion (the scanner's OpenOrder statistic).
        "open_order": amount_to_json(
            statistics.remove(&CoinOrTokenStatistic::OpenOrder).unwrap_or(Amount::ZERO),
            state.chain_config.coin_decimals(),
        ),
    })))
}

pub async fn token_statistics<T: ApiServerStorage>(
    Path(token_id): Path<String>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let token_id = Address::from_string(&state.chain_config, token_id)
        .map_err(|_| {
            ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidTokenId)
        })?
        .into_object();

    let tx = state.db.transaction_ro().await.map_err(|e| {
        logging::log::error!("internal error: {e}");
        ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
    })?;

    let token_decimals = tx
        .get_token_num_decimals(token_id)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .ok_or(ApiServerWebServerError::NotFound(
            ApiServerWebServerNotFoundError::TokenNotFound,
        ))?;

    let mut statistics =
        tx.get_all_statistic(CoinOrTokenId::TokenId(token_id)).await.map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?;

    Ok(Json(json!({
        "circulating_supply": amount_to_json(
            statistics
                .remove(&CoinOrTokenStatistic::CirculatingSupply)
                .unwrap_or(Amount::ZERO),
            token_decimals,
        ),
        "preminted": amount_to_json(
            statistics.remove(&CoinOrTokenStatistic::Preminted).unwrap_or(Amount::ZERO),
            token_decimals,
        ),
        "burned": amount_to_json(
            statistics.remove(&CoinOrTokenStatistic::Burned).unwrap_or(Amount::ZERO),
            token_decimals,
        ),
        "staked": amount_to_json(
            statistics.remove(&CoinOrTokenStatistic::Staked).unwrap_or(Amount::ZERO),
            token_decimals,
        ),
        // The token amount locked in open HTLC outputs and open order
        // accounts; see the reconciliation note in coin_statistics above.
        "open_htlc": amount_to_json(
            statistics.remove(&CoinOrTokenStatistic::OpenHtlc).unwrap_or(Amount::ZERO),
            token_decimals,
        ),
        "open_order": amount_to_json(
            statistics.remove(&CoinOrTokenStatistic::OpenOrder).unwrap_or(Amount::ZERO),
            token_decimals,
        ),
    })))
}

/// Re-encode an address string in its canonical bech32 form. `Address::from_string`
/// keeps the input verbatim, so an all-uppercase encoding would validate fine yet break
/// the byte-order keyset comparison against the canonical lowercase strings in storage;
/// re-encoding (as the pools listing does for pool ids) removes that. Returns `None` if
/// the string is not a valid address.
fn canonical_address_string(chain_config: &ChainConfig, address: &str) -> Option<String> {
    let parsed = Address::<Destination>::from_string(chain_config, address).ok()?;
    Address::new(chain_config, parsed.into_object())
        .ok()
        .map(|address| address.into_string())
}

/// Shared implementation of the holders endpoints: the top holders of an asset,
/// ordered by the balance, with optional keyset (cursor) pagination.
async fn holders_response<T: ApiServerStorage>(
    params: &BTreeMap<String, String>,
    state: &ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>,
    coin_or_token_id: CoinOrTokenId,
    number_of_decimals: u8,
) -> Result<serde_json::Value, ApiServerWebServerError> {
    const CURSOR: &str = "cursor";

    let offset_and_items = get_offset_and_items(params)?;

    let cursor = match params.get(CURSOR) {
        Some(cursor_str) => match Cursor::decode_start(cursor_str)? {
            Some(cursor) => {
                let (keys, tie_break_id) = cursor.into_parts("holders")?;
                // the holders cursor carries exactly one key; reject anything else
                // instead of silently ignoring extra entries
                ensure!(
                    keys.len() == 1,
                    ApiServerWebServerError::ClientError(
                        ApiServerWebServerClientError::InvalidCursor
                    )
                );
                // `Amount::from_atoms` does not range-check, so reject atoms above
                // the representable maximum up front: a fabricated boundary amount
                // would otherwise be handed to the storage layer unchecked
                let amount = match keys.first() {
                    Some(atoms) => u128::from_str(atoms)
                        .ok()
                        .filter(|atoms| *atoms <= Amount::MAX.into_atoms())
                        .map(Amount::from_atoms)
                        .ok_or(ApiServerWebServerError::ClientError(
                            ApiServerWebServerClientError::InvalidCursor,
                        ))?,
                    None => {
                        return Err(ApiServerWebServerError::ClientError(
                            ApiServerWebServerClientError::InvalidCursor,
                        ));
                    }
                };
                // the tie-break is an encoded address; reject garbage up front and
                // canonicalize the encoding: `from_string` keeps the input verbatim, so
                // an all-uppercase cursor would otherwise be compared byte-wise against
                // the canonical lowercase strings in storage and mis-order the keyset
                let tie_break_id = canonical_address_string(&state.chain_config, &tie_break_id)
                    .ok_or(ApiServerWebServerError::ClientError(
                        ApiServerWebServerClientError::InvalidCursor,
                    ))?;
                Some((tie_break_id, amount))
            }
            None => None,
        },
        None => None,
    };

    // an extra item is requested to detect the presence of the next page
    let fetch_len = offset_and_items.items.saturating_add(1);

    let mut holders = state
        .db
        .transaction_ro()
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .get_top_address_amounts(coin_or_token_id, fetch_len, cursor)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?;

    let has_next_page = holders.len() > offset_and_items.items as usize;
    holders.truncate(offset_and_items.items as usize);

    // a next page implies a non-empty page, unless `items` was zero; the shared
    // validator rejects that, but degrade to "no cursor" instead of panicking should a
    // future caller ever bypass it
    let next_cursor = if has_next_page && !holders.is_empty() {
        let (address, amount) = holders.last().expect("the page is not empty");
        // re-encode so the cursor id is canonical and guaranteed to round-trip through
        // the decode-side validation; a stored address that fails to re-encode is a
        // storage anomaly, surfaced as a server error instead of a cursor the client
        // could not consume on the next page
        let address = match canonical_address_string(&state.chain_config, address) {
            Some(address) => address,
            None => {
                logging::log::error!("non-canonical address in the holders listing: {address}");
                return Err(ApiServerWebServerError::ServerError(
                    ApiServerWebServerServerError::InternalServerError,
                ));
            }
        };
        Some(Cursor::new(
            "holders",
            vec![amount.into_atoms().to_string()],
            address,
        ))
    } else {
        None
    };

    let items = holders
        .into_iter()
        .map(|(address, amount)| {
            json!({
                "address": address,
                "amount": amount_to_json(amount, number_of_decimals),
            })
        })
        .collect();

    Ok(cursor::paged_response(items, next_cursor))
}

pub async fn coin_holders<T: ApiServerStorage>(
    Query(params): Query<BTreeMap<String, String>>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let response = holders_response(
        &params,
        &state,
        CoinOrTokenId::Coin,
        state.chain_config.coin_decimals(),
    )
    .await?;

    Ok(Json(response))
}

pub async fn token_holders<T: ApiServerStorage>(
    Path(token_id): Path<String>,
    Query(params): Query<BTreeMap<String, String>>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let token_id = Address::from_string(&state.chain_config, token_id)
        .map_err(|_| {
            ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidTokenId)
        })?
        .into_object();

    let tx = state.db.transaction_ro().await.map_err(|e| {
        logging::log::error!("internal error: {e}");
        ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
    })?;

    let token_decimals = tx
        .get_token_num_decimals(token_id)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .ok_or(ApiServerWebServerError::NotFound(
            ApiServerWebServerNotFoundError::TokenNotFound,
        ))?;

    let response = holders_response(
        &params,
        &state,
        CoinOrTokenId::TokenId(token_id),
        token_decimals,
    )
    .await?;

    Ok(Json(response))
}

pub async fn token_ids<T: ApiServerStorage>(
    Query(params): Query<BTreeMap<String, String>>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let offset_and_items = get_offset_and_items(&params)?;

    let token_ids: Vec<_> = state
        .db
        .transaction_ro()
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .get_token_ids(offset_and_items.items, offset_and_items.offset)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .into_iter()
        .map(|token_id| {
            serde_json::Value::String(
                Address::new(&state.chain_config, token_id).expect("addressable").into_string(),
            )
        })
        .collect();

    Ok(Json(serde_json::Value::Array(token_ids)))
}

pub async fn token_ids_by_ticker<T: ApiServerStorage>(
    Path(ticker): Path<String>,
    Query(params): Query<BTreeMap<String, String>>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let offset_and_items = get_offset_and_items(&params)?;

    let token_ids: Vec<_> = state
        .db
        .transaction_ro()
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .get_token_ids_by_ticker(offset_and_items.items, offset_and_items.offset, &ticker)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .into_iter()
        .map(|token_id| {
            serde_json::Value::String(
                Address::new(&state.chain_config, token_id).expect("addressable").into_string(),
            )
        })
        .collect();

    Ok(Json(serde_json::Value::Array(token_ids)))
}

pub async fn token_transactions<T: ApiServerStorage>(
    Path(token_id): Path<String>,
    Query(params): Query<BTreeMap<String, String>>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let token_id = Address::from_string(&state.chain_config, token_id)
        .map_err(|_| {
            ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidTokenId)
        })?
        .into_object();
    let offset_and_items = get_offset_and_items(&params)?;

    let db_tx = state.db.transaction_ro().await.map_err(|e| {
        logging::log::error!("internal error: {e}");
        ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
    })?;

    let txs = db_tx
        .get_token_transactions(token_id, offset_and_items.items, offset_and_items.offset)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?;

    let txs = txs
        .into_iter()
        .map(|tx| {
            json!({
                "tx_global_index": tx.tx_global_index,
                "tx_id": tx.tx_id,
            })
        })
        .collect();

    Ok(Json(serde_json::Value::Array(txs)))
}

async fn collect_currency_decimals_for_orders(
    db_tx: &impl ApiServerStorageRead,
    orders: impl Iterator<Item = &Order>,
    chain_config: &ChainConfig,
) -> Result<BTreeMap<CoinOrTokenId, u8>, ApiServerWebServerError> {
    let get_token_id = |currency| match currency {
        CoinOrTokenId::Coin => None,
        CoinOrTokenId::TokenId(id) => Some(id),
    };

    // Grep decimals for all tokens encountered in orders
    let token_decimals = {
        let mut token_ids = BTreeSet::<TokenId>::new();
        for data in orders {
            if let Some(token_id) = get_token_id(data.give_currency) {
                token_ids.insert(token_id);
            }
            if let Some(token_id) = get_token_id(data.ask_currency) {
                token_ids.insert(token_id);
            }
        }

        get_tokens_decimals(db_tx, token_ids.iter().copied()).await?
    };

    let mut token_decimals = token_decimals
        .into_iter()
        .map(|(id, decimals)| (CoinOrTokenId::TokenId(id), decimals))
        .collect::<BTreeMap<_, _>>();
    token_decimals.insert(CoinOrTokenId::Coin, chain_config.coin_decimals());

    Ok(token_decimals)
}

async fn get_tokens_decimals(
    db_tx: &impl ApiServerStorageRead,
    token_ids: impl Iterator<Item = TokenId>,
) -> Result<BTreeMap<TokenId, u8>, ApiServerWebServerError> {
    let mut token_decimals = BTreeMap::new();
    for token_id in token_ids {
        // An unissued token has no known scale. Keep it distinct from a known
        // zero-decimal token or NFT until the final display formatting.
        let decimals = db_tx.get_token_num_decimals(token_id).await.map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?;
        if let Some(decimals) = decimals {
            token_decimals.insert(token_id, decimals);
        }
    }
    Ok(token_decimals)
}

/// A walk is valid only at the original indexed tip. The sort key is the
/// creation height and the canonical (not decoded) order id, both descending.
pub async fn address_orders<T: ApiServerStorage>(
    Path(address): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    const TAG: &str = "address-orders-v1";
    let invalid = || ApiServerWebServerClientError::InvalidCursor;
    let internal = |err: ApiServerStorageError| {
        logging::log::error!("order discovery: {err}");
        ApiServerWebServerServerError::InternalServerError
    };
    let cfg = &state.chain_config;
    let dest = Address::<Destination>::from_string(cfg, &address)
        .map_err(|_| ApiServerWebServerClientError::InvalidAddress)?
        .into_object();
    let owner = Address::new(cfg, dest.clone())
        .map_err(|_| ApiServerWebServerClientError::InvalidAddress)?
        .into_string();
    let mut params = BTreeMap::new();
    for (name, value) in query {
        if !matches!(name.as_str(), "items" | "cursor") || params.insert(name, value).is_some() {
            return Err(ApiServerWebServerClientError::BadRequest.into());
        }
    }
    let items = parse_num_items(&params)?;
    let cursor = Cursor::decode_start(params.get("cursor").map_or("", String::as_str))?;
    let db = state.db.transaction_ro().await.map_err(internal)?;
    db.pin_snapshot().await.map_err(internal)?;
    if db.get_storage_version().await.map_err(internal)?
        != Some(api_server_common::storage::impls::CURRENT_STORAGE_VERSION)
    {
        return Err(ApiServerWebServerError::CatchupInProgress);
    }
    let tip = db.get_best_block().await.map_err(internal)?;
    let genesis = cfg.genesis_block_id().to_hash().encode_hex::<String>();
    let block_id = tip.block_id().to_hash().encode_hex::<String>();
    let height = tip.block_height().into_int();
    let before = if let Some(cursor) = cursor {
        let (keys, id) = cursor.into_parts(TAG)?;
        let [chain, destination, pinned_height, pinned_id, creation] = keys.as_slice() else {
            return Err(invalid().into());
        };
        if chain != &genesis || destination != &owner {
            return Err(invalid().into());
        }
        let created = BlockHeight::new(creation.parse().map_err(|_| invalid())?);
        let order_id =
            Address::<OrderId>::from_string(cfg, &id).map_err(|_| invalid())?.into_object();
        if pinned_height != &height.to_string() || pinned_id != &block_id {
            return Err(ApiServerWebServerError::StaleCursor);
        }
        let anchor = db.get_order(order_id).await.map_err(internal)?.ok_or_else(invalid)?;
        if anchor.is_concluded
            || anchor.conclude_destination != dest
            || anchor.creation_block_height != created
        {
            return Err(invalid().into());
        }
        let encoded = Address::new(cfg, order_id).map_err(|_| invalid())?.into_string();
        Some((created, encoded))
    } else {
        None
    };
    let mut page =
        db.get_orders_by_destination(&dest, before, items + 1).await.map_err(internal)?;
    let complete = page.len() <= items as usize;
    page.truncate(items as usize);
    let next_cursor = if complete {
        None
    } else {
        let (id, order) = page.last().expect("positive page size with a lookahead row");
        Some(
            Cursor::new(
                TAG,
                vec![
                    genesis,
                    owner,
                    height.to_string(),
                    block_id.clone(),
                    order.creation_block_height.into_int().to_string(),
                ],
                Address::new(cfg, *id).expect("encodable order id").into_string(),
            )
            .encode(),
        )
    };
    let decimals =
        collect_currency_decimals_for_orders(&db, page.iter().map(|(_, o)| o), cfg).await?;
    let orders: Vec<_> = page
        .into_iter()
        .map(|(id, order)| json_helpers::order_to_json(cfg, id, &order, &decimals))
        .collect();
    Ok(Json(json!({
        "block_id": block_id,
        "block_height": height,
        "orders": orders,
        "complete": complete,
        "next_cursor": next_cursor,
    })))
}

pub async fn order<T: ApiServerStorage>(
    Path(order_id): Path<String>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let order_id = Address::from_string(&state.chain_config, &order_id)
        .map_err(|_| {
            ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidOrderId)
        })?
        .into_object();

    let db_tx = state.db.transaction_ro().await.map_err(|e| {
        logging::log::error!("internal error: {e}");
        ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
    })?;

    let order = db_tx
        .get_order(order_id)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?
        .ok_or(ApiServerWebServerError::NotFound(
            ApiServerWebServerNotFoundError::OrderNotFound,
        ))?;

    let decimals =
        collect_currency_decimals_for_orders(&db_tx, std::iter::once(&order), &state.chain_config)
            .await?;

    let result = json_helpers::order_to_json(&state.chain_config, order_id, &order, &decimals);
    Ok(Json(result))
}

pub async fn orders<T: ApiServerStorage>(
    Query(params): Query<BTreeMap<String, String>>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let offset_and_items = get_offset_and_items(&params)?;

    let db_tx = state.db.transaction_ro().await.map_err(|e| {
        logging::log::error!("internal error: {e}");
        ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
    })?;

    let orders = db_tx
        .get_all_orders(offset_and_items.items, offset_and_items.offset)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?;

    let decimals = collect_currency_decimals_for_orders(
        &db_tx,
        orders.iter().map(|(_, order)| order),
        &state.chain_config,
    )
    .await?;

    let orders = orders.into_iter().map(|(order_id, data)| {
        json_helpers::order_to_json(&state.chain_config, order_id, &data, &decimals)
    });

    Ok(Json(orders.collect::<Vec<_>>()))
}

pub async fn order_pair<T: ApiServerStorage>(
    Path(pair): Path<String>,
    Query(params): Query<BTreeMap<String, String>>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    let parse_currency = |s: &str| -> Result<CoinOrTokenId, ApiServerWebServerError> {
        if s.to_uppercase() == state.chain_config.coin_ticker() {
            Ok(CoinOrTokenId::Coin)
        } else {
            let token_id = Address::from_string(&state.chain_config, s)
                .map_err(|_| {
                    ApiServerWebServerError::ClientError(
                        ApiServerWebServerClientError::InvalidTokenId,
                    )
                })?
                .into_object();
            Ok(CoinOrTokenId::TokenId(token_id))
        }
    };

    let parse_trading_pair =
        |s: &str| -> Result<(CoinOrTokenId, CoinOrTokenId), ApiServerWebServerError> {
            let parts: Vec<_> = s.split("_").collect();
            ensure!(
                parts.len() == 2 && parts.iter().all(|part| !part.is_empty()),
                ApiServerWebServerError::ClientError(
                    ApiServerWebServerClientError::InvalidOrderTradingPair
                )
            );
            let first = parse_currency(parts[0])?;
            let second = parse_currency(parts[1])?;
            Ok((first, second))
        };

    let pair = parse_trading_pair(&pair)?;

    let offset_and_items = get_offset_and_items(&params)?;

    let db_tx = state.db.transaction_ro().await.map_err(|e| {
        logging::log::error!("internal error: {e}");
        ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
    })?;

    let orders = db_tx
        .get_orders_for_trading_pair(pair, offset_and_items.items, offset_and_items.offset)
        .await
        .map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?;

    let decimals = collect_currency_decimals_for_orders(
        &db_tx,
        orders.iter().map(|(_, order)| order),
        &state.chain_config,
    )
    .await?;

    let orders = orders.into_iter().map(|(order_id, data)| {
        json_helpers::order_to_json(&state.chain_config, order_id, &data, &decimals)
    });

    Ok(Json(orders.collect::<Vec<_>>()))
}

/// The order book of a trading pair: the live orders of the pair aggregated into price
/// levels. `side` selects the side of the book: `ask` lists the orders asking for the
/// base currency (first in the pair) while giving the quote currency, `bid` the reverse.
/// The price of a level is the remaining quote amount per remaining base unit (a
/// rational number, in atoms); `amount` is the remaining base amount at the level. The
/// ask book is ordered by the ascending price, the bid book by the descending price;
/// keyset (cursor) pagination over the levels.
///
/// The levels are computed from a fresh storage snapshot on every request, so a
/// paginated walk is not a consistent snapshot of a moving book: a level whose
/// remaining balance changes after a cursor was issued can be skipped or duplicated
/// on the next page. Clients needing a consistent view should re-fetch from the
/// start (an empty cursor).
///
/// The levels are aggregated from at most `ORDER_BOOK_MAX_ORDERS` orders per request
/// (the additive `truncated` flag reports when that cap was hit). The flag is
/// informational: levels beyond the cap cannot be reached by continuing the cursor
/// walk.
///
/// The `price.decimal` field is truncated (floored) toward zero; the exact price is
/// available in the `price.atoms` field. Cursors are side-specific: one minted for
/// `side=ask` is rejected with `invalid cursor` on `side=bid` and vice versa.
pub async fn order_pair_book<T: ApiServerStorage>(
    Path(pair): Path<String>,
    Query(params): Query<BTreeMap<String, String>>,
    State(state): State<ApiServerWebServerState<Arc<T>, Arc<impl TxSubmitClient>>>,
) -> Result<impl IntoResponse, ApiServerWebServerError> {
    const SIDE: &str = "side";
    const CURSOR: &str = "cursor";
    const SIDE_ASK: &str = "ask";
    const SIDE_BID: &str = "bid";

    let parse_currency = |s: &str| -> Result<CoinOrTokenId, ApiServerWebServerError> {
        // the coin ticker is matched case-insensitively for client convenience, while
        // token ids are exact bech32 strings (bech32 decoding is case-sensitive by
        // design) — an accepted asymmetry, not an oversight
        if s.to_uppercase() == state.chain_config.coin_ticker() {
            Ok(CoinOrTokenId::Coin)
        } else {
            let token_id = Address::from_string(&state.chain_config, s)
                .map_err(|_| {
                    ApiServerWebServerError::ClientError(
                        ApiServerWebServerClientError::InvalidTokenId,
                    )
                })?
                .into_object();
            Ok(CoinOrTokenId::TokenId(token_id))
        }
    };

    let parts: Vec<_> = pair.split("_").collect();
    ensure!(
        parts.len() == 2 && parts.iter().all(|part| !part.is_empty()),
        ApiServerWebServerError::ClientError(
            ApiServerWebServerClientError::InvalidOrderTradingPair
        )
    );
    let base = parse_currency(parts[0])?;
    let quote = parse_currency(parts[1])?;

    // an ask of the (base, quote) pair is an order asking for the base and giving the
    // quote; a bid is the reverse. In both cases the price is expressed in the quote
    // currency per one base unit.
    let (ask_currency, give_currency, base_is_ask) = match params.get(SIDE).map(String::as_str) {
        Some(SIDE_ASK) => (base, quote, true),
        Some(SIDE_BID) => (quote, base, false),
        _ => {
            return Err(ApiServerWebServerError::ClientError(
                ApiServerWebServerClientError::BadRequest,
            ));
        }
    };

    // the cursor tag is side-specific: the same price walks in opposite directions on
    // the two sides, so a cursor minted for one side must be rejected on the other
    let cursor_tag = if base_is_ask { "book-ask" } else { "book-bid" };

    let offset_and_items = get_offset_and_items(&params)?;

    // the cursor is the (numerator, denominator) of the last returned level price
    let cursor_price = match params.get(CURSOR) {
        Some(cursor_str) => match Cursor::decode_start(cursor_str)? {
            Some(cursor) => {
                let (keys, tie_break_id) = cursor.into_parts(cursor_tag)?;
                // the book cursor keys are exactly (numerator, denominator) and the
                // tie-break id is always empty; reject anything else up front
                ensure!(
                    keys.len() == 2,
                    ApiServerWebServerError::ClientError(
                        ApiServerWebServerClientError::InvalidCursor
                    )
                );
                ensure!(
                    tie_break_id.is_empty(),
                    ApiServerWebServerError::ClientError(
                        ApiServerWebServerClientError::InvalidCursor
                    )
                );
                let parse_key = |key: Option<&String>| {
                    key.and_then(|key| u128::from_str(key).ok()).ok_or(
                        ApiServerWebServerError::ClientError(
                            ApiServerWebServerClientError::InvalidCursor,
                        ),
                    )
                };
                let numer = parse_key(keys.first())?;
                let denom = parse_key(keys.get(1))?;
                ensure!(
                    denom != 0,
                    ApiServerWebServerError::ClientError(
                        ApiServerWebServerClientError::InvalidCursor
                    )
                );
                Some(Rational::new(numer, denom))
            }
            None => None,
        },
        None => None,
    };

    let db_tx = state.db.transaction_ro().await.map_err(|e| {
        logging::log::error!("internal error: {e}");
        ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
    })?;

    let (entries, has_more_orders) =
        db_tx.get_order_book_entries(ask_currency, give_currency).await.map_err(|e| {
            logging::log::error!("internal error: {e}");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?;

    let levels = aggregate_order_book_levels(entries, base_is_ask)?;

    // the ask book is ordered by the ascending price, the bid book by the descending one
    let mut levels: Vec<_> = levels.into_iter().collect();
    if !base_is_ask {
        levels.reverse();
    }

    if let Some(cursor_price) = cursor_price {
        levels.retain(|(price, _amount)| {
            if base_is_ask {
                *price > cursor_price
            } else {
                *price < cursor_price
            }
        });
    }

    let has_next_page = levels.len() > offset_and_items.items as usize;
    levels.truncate(offset_and_items.items as usize);

    // a next page implies a non-empty page, unless `items` was zero; the shared
    // validator rejects that, but degrade to "no cursor" instead of panicking should a
    // future caller ever bypass it. When the storage cap truncated the book
    // (`has_more_orders`), no cursor is minted: the levels in hand are an incomplete
    // aggregation, and walking them would present a partial book as authoritative.
    let next_cursor = (has_next_page && !levels.is_empty() && !has_more_orders).then(|| {
        let (price, _amount) = levels.last().expect("the page is not empty");
        Cursor::new(
            cursor_tag,
            vec![price.numer().to_string(), price.denom().to_string()],
            String::new(),
        )
    });

    let decimals = currency_decimals_for_pair(&db_tx, &base, &quote, &state.chain_config).await?;
    let base_decimals = decimals[&base];
    let quote_decimals = decimals[&quote];

    let items = levels
        .into_iter()
        .map(
            |(price, level_amount)| -> Result<serde_json::Value, ApiServerWebServerError> {
                let (numer, denom) = (*price.numer(), *price.denom());
                // the price in atoms is the quote amount per one base atom; to express it
                // in the currency units, scale the numerator by the base currency's
                // decimals (and represent the result with the quote currency's decimals)
                let price_decimal =
                    price_to_decimal_string(numer, denom, base_decimals, quote_decimals)?;

                Ok(json!({
                    "price": {
                        "decimal": price_decimal,
                        "atoms": format!("{numer}/{denom}"),
                    },
                    "amount": amount_to_json(Amount::from_atoms(level_amount), base_decimals),
                }))
            },
        )
        .collect::<Result<Vec<_>, ApiServerWebServerError>>()?;

    // the hard cap on aggregated live orders may have truncated the book; surface
    // that to the client as an additive field so a partial book is never presented
    // as complete
    let response = if has_more_orders {
        let mut response = cursor::paged_response(items, next_cursor);
        response["truncated"] = json!(true);
        response
    } else {
        cursor::paged_response(items, next_cursor)
    };

    Ok(Json(response))
}

/// The exact decimal representation of a price given as `numer/denom` quote atoms per
/// base atom: `numer * 10^base_decimals / denom`, displayed with `quote_decimals`
/// fractional digits, computed in exact u256 arithmetic (no floating point).
///
/// The result is truncated (floored) toward zero, so it can be slightly lower than the
/// exact level price; the exact value is available alongside in the `atoms` field.
fn price_to_decimal_string(
    numer: u128,
    denom: u128,
    base_decimals: u8,
    quote_decimals: u8,
) -> Result<String, ApiServerWebServerError> {
    // the price equals (numer * 10^base_decimals / denom) * 10^-quote_decimals; the
    // digits are computed exactly in u256 arithmetic (the scaled numerator fits a
    // u256 for any realistic decimal count and is checked anyway), because a
    // financial price must not silently lose precision through floating point
    // 10^base_decimals by exponentiation-by-squaring (`Uint256` has no pow); at most
    // eight squarings for the maximum 255 decimals a token can declare
    let overflow = || {
        logging::log::error!("order book price scaling overflow");
        ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
    };
    let ten = Uint256::from_u64(10);
    let (mut scale, mut base, mut exp) = (Uint256::from_u64(1), ten, u32::from(base_decimals));
    loop {
        if exp & 1 == 1 {
            scale = scale.checked_mul(&base).ok_or_else(overflow)?;
        }
        exp >>= 1;
        if exp == 0 {
            break;
        }
        base = base.checked_mul(&base).ok_or_else(overflow)?;
    }
    let scaled = Uint256::from(numer).checked_mul(&scale).ok_or_else(overflow)?;
    let scaled = scaled.checked_div(&Uint256::from(denom)).expect("denominator is not zero");

    // the decimal digits of the scaled price, least significant last, by repeated
    // division by ten
    let mut digits = Vec::new();
    let mut value = scaled;
    while value != Uint256::ZERO {
        let rem = value.checked_rem(&ten).expect("ten is not zero");
        let rem = u128::try_from(rem).expect("a digit fits a u128");
        digits.push(u8::try_from(rem).expect("a digit fits a u8") + b'0');
        value = value.checked_div(&ten).expect("ten is not zero");
    }
    if digits.is_empty() {
        digits.push(b'0');
    }
    digits.reverse();
    let digits = String::from_utf8(digits).expect("digits are ascii");

    // place the decimal point `quote_decimals` digits from the right
    let point = usize::from(quote_decimals);
    let price = if point == 0 {
        digits
    } else if digits.len() > point {
        let (int_part, frac_part) = digits.split_at(digits.len() - point);
        format!("{int_part}.{frac_part}")
    } else {
        format!("0.{}{digits}", "0".repeat(point - digits.len()))
    };
    Ok(price)
}

fn reduce_rational(rational: Rational<u128>) -> Option<Rational<u128>> {
    let (mut numer, mut denom) = (*rational.numer(), *rational.denom());
    // the caller skips zero-balance entries, so a zero denominator (a price that
    // would compare equal to every other level and corrupt the ordering) must
    // never reach this function; the debug assertion keeps the two invariants
    // tied together, and the None return lets the caller surface the broken
    // invariant instead of silently degrading in release builds
    debug_assert_ne!(denom, 0);
    if denom == 0 {
        return None;
    }
    while denom != 0 {
        (numer, denom) = (denom, numer % denom);
    }
    if numer == 0 {
        // gcd(0, 0) == 0; only reachable when both the numerator and the denominator
        // are zero, i.e. the same bypassed caller invariant as above
        return None;
    }
    Some(Rational::new(
        *rational.numer() / numer,
        *rational.denom() / numer,
    ))
}

/// Aggregates the remaining balances of the book entries into price levels: the
/// map key is the price in quote atoms per one base atom (reduced, so equal
/// prices always map to the same level), the value is the summed base amount.
fn aggregate_order_book_levels(
    entries: Vec<(Amount, Amount)>,
    base_is_ask: bool,
) -> Result<BTreeMap<Rational<u128>, u128>, ApiServerWebServerError> {
    // the storage layer caps the input at ORDER_BOOK_MAX_ORDERS entries, so each
    // request (regardless of the requested page size) pays one
    // O(ORDER_BOOK_MAX_ORDERS) scan+aggregate — acceptable for the capped input,
    // but worth knowing before adding pages to the walk
    let mut levels = BTreeMap::<Rational<u128>, u128>::new();
    for (ask_balance, give_balance) in entries {
        // defensive: the storage layer filters these out, but a zero balance would
        // yield a zero-denominator price whose `Ord` compares equal to every other
        // key and silently corrupts the level map, so skip it here as well
        if ask_balance == Amount::ZERO || give_balance == Amount::ZERO {
            continue;
        }
        let (price, base_amount) = if base_is_ask {
            (
                Rational::new(give_balance.into_atoms(), ask_balance.into_atoms()),
                ask_balance.into_atoms(),
            )
        } else {
            (
                Rational::new(ask_balance.into_atoms(), give_balance.into_atoms()),
                give_balance.into_atoms(),
            )
        };
        // reduce the fraction so equal prices always map to the same level; a zero
        // denominator would corrupt the level ordering, so it maps to an internal
        // server error instead of degrading silently
        let price = reduce_rational(price).ok_or_else(|| {
            logging::log::error!("order book price with a zero denominator reached reduction");
            ApiServerWebServerError::ServerError(ApiServerWebServerServerError::InternalServerError)
        })?;

        let level = levels.entry(price).or_insert(0);
        // the levels are display-only aggregations; a few orders at one price
        // level can overflow the summed amount, so saturate the level instead of
        // failing the whole book for the pair
        *level = level.saturating_add(base_amount);
    }
    Ok(levels)
}

async fn currency_decimals_for_pair(
    db_tx: &impl ApiServerStorageRead,
    base: &CoinOrTokenId,
    quote: &CoinOrTokenId,
    chain_config: &ChainConfig,
) -> Result<BTreeMap<CoinOrTokenId, u8>, ApiServerWebServerError> {
    let mut decimals = BTreeMap::new();
    decimals.insert(CoinOrTokenId::Coin, chain_config.coin_decimals());

    for currency in [base, quote] {
        if let CoinOrTokenId::TokenId(token_id) = currency {
            // Consensus-valid history can reference a token id without an issuance
            // record (e.g. zero-amount transfers or orders); such a reference
            // carries no decimals information, so default to 0 (display-only)
            // instead of failing the whole book, consistent with the listing's
            // get_tokens_decimals. The default may misgroup the digits of a token
            // that is issued only later, until a re-index.
            let token_decimals = db_tx
                .get_token_num_decimals(*token_id)
                .await
                .map_err(|e| {
                    logging::log::error!("internal error: {e}");
                    ApiServerWebServerError::ServerError(
                        ApiServerWebServerServerError::InternalServerError,
                    )
                })?
                .unwrap_or(0);
            decimals.insert(*currency, token_decimals);
        }
    }

    Ok(decimals)
}

/// The largest accepted `offset` of the legacy offset pagination. A positional
/// offset cannot seek: the backend (a Postgres `OFFSET`, the in-memory `skip`) has
/// to produce and discard the skipped rows on every request, so an unbounded offset
/// lets a single request force a near-complete walk of the underlying index (the
/// order book listing even window-functions the complete order history first). The
/// cap bounds one request to skipping at most a million rows, which covers the
/// plausible reach of the existing skip-count consumers with a wide margin; clients
/// walking deeper into a listing must use its keyset (cursor) pagination, which
/// carries no skipped-row cost.
const OFFSET_MAX: u64 = 1_000_000;

struct OffsetAndItems {
    offset: u64,
    items: u32,
}

/// Parses the `offset` query parameter as an unsigned decimal.
fn parse_offset(params: &BTreeMap<String, String>) -> Result<u64, ApiServerWebServerError> {
    const OFFSET: &str = "offset";

    Ok(params
        .get(OFFSET)
        .map(|offset| u64::from_str(offset))
        .transpose()
        .map_err(|_| {
            ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidOffset)
        })?
        .unwrap_or_default())
}

/// Parses the `items` query parameter into a page size bounded by `MAX_NUM_ITEMS`,
/// defaulting to `DEFAULT_NUM_ITEMS` when the parameter is absent.
fn parse_num_items(params: &BTreeMap<String, String>) -> Result<u32, ApiServerWebServerError> {
    const ITEMS: &str = "items";
    const DEFAULT_NUM_ITEMS: u32 = 10;
    const MAX_NUM_ITEMS: u32 = 100;

    let items = params
        .get(ITEMS)
        .map(|items| u32::from_str(items))
        .transpose()
        .map_err(|_| {
            ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidNumItems)
        })?
        .unwrap_or(DEFAULT_NUM_ITEMS);
    // `items=0` is rejected here for every endpoint using this parser, including the
    // legacy offset-mode listings which used to return an empty page; the behavior
    // change is noted in the CHANGELOG
    ensure!(
        items > 0,
        ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidNumItems)
    );
    ensure!(
        items <= MAX_NUM_ITEMS,
        ApiServerWebServerError::ClientError(ApiServerWebServerClientError::InvalidNumItems)
    );

    Ok(items)
}

/// The parser of the legacy offset pagination: the offset is a skip count, capped
/// at [`OFFSET_MAX`] rows.
fn get_offset_and_items(
    params: &BTreeMap<String, String>,
) -> Result<OffsetAndItems, ApiServerWebServerError> {
    let offset = parse_offset(params)?;
    // past the documented cap the request is rejected as a client error instead of
    // being served; the error names the cap and points at the cursor pagination
    ensure!(
        offset <= OFFSET_MAX,
        ApiServerWebServerError::ClientError(ApiServerWebServerClientError::OffsetTooLarge(
            OFFSET_MAX
        ))
    );

    Ok(OffsetAndItems {
        offset,
        items: parse_num_items(params)?,
    })
}

/// The parser of the absolute offset mode of `/api/v2/transaction`: its `offset`
/// parameter is a transaction global index bound the backends seek with
/// (`WHERE tx_global_index < $1` in the Postgres backend, `range(..tx_global_index)`
/// in the in-memory one), not a skip count, so the skipped-row cap of
/// [`get_offset_and_items`] doesn't apply and the index is only bounded by the
/// signed 64-bit range it occupies in the Postgres storage; past that range the
/// request is rejected here as a client error instead of surfacing as the
/// storage-layer `TxGlobalIndexTooHigh` overflow, which the endpoint maps to an
/// internal server error.
fn get_absolute_offset_and_items(
    params: &BTreeMap<String, String>,
) -> Result<OffsetAndItems, ApiServerWebServerError> {
    const TX_GLOBAL_INDEX_MAX: u64 = i64::MAX as u64;

    let offset = parse_offset(params)?;
    ensure!(
        offset <= TX_GLOBAL_INDEX_MAX,
        ApiServerWebServerError::ClientError(ApiServerWebServerClientError::TxGlobalIndexTooHigh(
            TX_GLOBAL_INDEX_MAX
        ))
    );

    Ok(OffsetAndItems {
        offset,
        items: parse_num_items(params)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chainstate_test_framework::TransactionBuilder;
    use common::{
        chain::{TxInput, config::create_regtest, signature::inputsig::InputWitness},
        primitives::Id,
    };

    /// The pending-transaction responses are derived from the output of
    /// `tx_to_json` by removing the `fee` key (the fee of a pending transaction
    /// is not known to the api-server) and overwriting the block-related keys.
    /// This pins the contract: `tx_to_json` must always emit the `fee` key, so
    /// that its removal in the pending responses cannot silently stop working.
    #[test]
    fn tx_to_json_always_emits_the_fee_key_removed_by_the_pending_responses() {
        let chain_config = create_regtest();
        let tx = TransactionBuilder::new()
            .add_input(
                TxInput::Utxo(UtxoOutPoint::new(
                    OutPointSourceId::Transaction(Id::<Transaction>::new(H256::zero())),
                    0,
                )),
                InputWitness::NoSignature(None),
            )
            .build();
        let additional_info = TxAdditionalInfo {
            fee: Amount::ZERO,
            input_utxos: vec![],
            token_decimals: BTreeMap::new(),
        };

        let json = tx_to_json(&tx, &additional_info, &chain_config);

        let obj = json.as_object().expect("tx_to_json must produce an object");
        assert!(
            obj.contains_key("fee"),
            "tx_to_json must emit the `fee` key: {obj:?}"
        );
    }

    /// A transaction that mints a token without transferring it by any output
    /// references the token from the account command input alone: the pending
    /// rendering must resolve the decimals of such a token too, like it does
    /// for the tokens transferred by the outputs.
    #[test]
    fn tx_token_ids_include_the_tokens_of_the_account_command_inputs() {
        use common::chain::{AccountCommand, AccountNonce, tokens::TokenId};

        let minted_token_id = TokenId::new(H256::zero());
        let tx = TransactionBuilder::new()
            .add_input(
                TxInput::from_command(
                    AccountNonce::new(0),
                    AccountCommand::MintTokens(minted_token_id, Amount::from_atoms(1000)),
                ),
                InputWitness::NoSignature(None),
            )
            .build();

        let token_ids = tx_token_ids(&tx);

        assert_eq!(token_ids.iter().collect::<Vec<_>>(), vec![&minted_token_id]);
    }

    /// The hard row cap of the unpaginated listings truncates the result and reports
    /// it, while a result that fits is passed through unchanged.
    #[test]
    fn unpaginated_listing_rows_are_capped_and_the_truncation_is_reported() {
        let mut rows: Vec<usize> = (0..UNPAGINATED_LISTING_MAX_ROWS + 1).collect();
        assert!(cap_listing_rows(&mut rows));
        assert_eq!(rows.len(), UNPAGINATED_LISTING_MAX_ROWS);
        assert_eq!(rows[0], 0);
        assert_eq!(
            rows[UNPAGINATED_LISTING_MAX_ROWS - 1],
            UNPAGINATED_LISTING_MAX_ROWS - 1
        );

        let mut rows: Vec<usize> = (0..UNPAGINATED_LISTING_MAX_ROWS).collect();
        assert!(!cap_listing_rows(&mut rows));
        assert_eq!(rows.len(), UNPAGINATED_LISTING_MAX_ROWS);
    }

    /// The pool block stats height span is clamped to `POOL_BLOCK_STATS_MAX_RANGE` while
    /// an in-range span passes through unchanged.
    #[test]
    fn pool_block_stats_range_is_clamped_to_the_max_span() {
        let from = BlockHeight::new(1_000);

        // A span past the cap is cut to `from + cap`.
        assert_eq!(
            clamp_pool_block_stats_range((
                from,
                BlockHeight::new(1_000 + POOL_BLOCK_STATS_MAX_RANGE + 500)
            )),
            (from, BlockHeight::new(1_000 + POOL_BLOCK_STATS_MAX_RANGE)),
        );

        // The cap boundary itself is kept intact.
        assert_eq!(
            clamp_pool_block_stats_range((
                from,
                BlockHeight::new(1_000 + POOL_BLOCK_STATS_MAX_RANGE)
            )),
            (from, BlockHeight::new(1_000 + POOL_BLOCK_STATS_MAX_RANGE)),
        );

        // A small span passes through unchanged.
        assert_eq!(
            clamp_pool_block_stats_range((from, BlockHeight::new(2_000))),
            (from, BlockHeight::new(2_000)),
        );
    }

    /// The capped array-shaped listings keep the plain array response in the common
    /// (non-truncated) case, and wrap the rows with the `truncated` flag only when
    /// the cap was hit.
    #[test]
    fn capped_listing_response_carries_the_truncated_flag_only_when_truncated() {
        let response = capped_listing_response(vec![json!(1), json!(2)], false);
        assert_eq!(response, serde_json::Value::Array(vec![json!(1), json!(2)]));

        let response = capped_listing_response(vec![json!(1), json!(2)], true);
        assert_eq!(
            response,
            json!({
                "items": [1, 2],
                "truncated": true,
            })
        );
    }

    /// The legacy offset parser rejects an offset past the skip cap as a client
    /// error naming the cap, and accepts the cap boundary.
    #[test]
    fn legacy_offset_parser_caps_the_skip_count() {
        let params = BTreeMap::from([("offset".to_string(), "1000001".to_string())]);
        assert!(matches!(
            get_offset_and_items(&params),
            Err(ApiServerWebServerError::ClientError(
                ApiServerWebServerClientError::OffsetTooLarge(OFFSET_MAX)
            ))
        ));

        let params = BTreeMap::from([("offset".to_string(), "1000000".to_string())]);
        let offset_and_items =
            get_offset_and_items(&params).expect("the cap boundary offset is valid");
        assert_eq!(offset_and_items.offset, OFFSET_MAX);
    }

    /// The absolute offset parser is exempt from the skip cap: its offset is a
    /// transaction global index bound, not a skip count, so an index past the cap
    /// parses fine and only the signed 64-bit range of the index is rejected.
    #[test]
    fn absolute_offset_parser_is_exempt_from_the_skip_cap() {
        let params = BTreeMap::from([("offset".to_string(), "1000001".to_string())]);
        let offset_and_items =
            get_absolute_offset_and_items(&params).expect("a seek bound needs no skip cap");
        assert_eq!(offset_and_items.offset, 1000001);

        let params = BTreeMap::from([("offset".to_string(), (i64::MAX as u64 + 1).to_string())]);
        let index_range_bound = i64::MAX as u64;
        assert!(matches!(
            get_absolute_offset_and_items(&params),
            Err(ApiServerWebServerError::ClientError(
                ApiServerWebServerClientError::TxGlobalIndexTooHigh(bound)
            )) if bound == index_range_bound
        ));

        let params = BTreeMap::from([("offset".to_string(), i64::MAX.to_string())]);
        let offset_and_items =
            get_absolute_offset_and_items(&params).expect("the index range boundary is valid");
        assert_eq!(offset_and_items.offset, i64::MAX as u64);
    }

    /// The order book level aggregation is a display-only sum: entries at the
    /// same price level whose base amounts sum past the u128 bound saturate the
    /// level instead of failing the whole book, while the levels that fit are
    /// summed exactly.
    #[test]
    fn order_book_level_aggregation_saturates_instead_of_failing() {
        // two asks of the same price (one quote atom per one base atom) whose
        // base amounts sum past the u128 bound
        let levels = aggregate_order_book_levels(
            vec![
                (Amount::from_atoms(u128::MAX), Amount::from_atoms(1)),
                (Amount::from_atoms(u128::MAX), Amount::from_atoms(1)),
            ],
            true,
        )
        .expect("the aggregation must not fail");
        assert_eq!(levels.get(&Rational::new(1, u128::MAX)), Some(&u128::MAX));

        let levels = aggregate_order_book_levels(
            vec![
                (Amount::from_atoms(10), Amount::from_atoms(10)),
                (Amount::from_atoms(20), Amount::from_atoms(20)),
            ],
            true,
        )
        .expect("the aggregation must not fail");
        assert_eq!(levels.get(&Rational::new(1, 1)), Some(&30));
    }

    #[tokio::test]
    async fn unissued_token_reference_has_unknown_order_precision() {
        use api_server_common::storage::impls::in_memory::transactional::TransactionalApiServerInMemoryStorage;
        use api_server_common::storage::storage_api::{
            ApiServerStorageWrite as _, ApiServerTransactionRw as _, FungibleTokenData,
            Transactional as _,
        };
        use common::chain::{
            AccountNonce, Destination,
            tokens::{IsTokenFreezable, IsTokenFrozen, TokenTotalSupply},
        };
        use common::primitives::BlockHeight;
        use test_utils::random::{Seed, make_seedable_rng};

        let chain_config = create_regtest();
        let mut storage = TransactionalApiServerInMemoryStorage::new(&chain_config);
        let mut rng = make_seedable_rng(Seed::from_entropy());

        let issued_token_id = TokenId::new(H256::random_using(&mut rng));
        {
            let mut db_tx = storage.transaction_rw().await.unwrap();
            db_tx
                .set_fungible_token_issuance(
                    issued_token_id,
                    BlockHeight::new(1),
                    FungibleTokenData {
                        token_ticker: b"XYZ".to_vec(),
                        number_of_decimals: 5,
                        metadata_uri: Vec::new(),
                        circulating_supply: Amount::ZERO,
                        total_supply: TokenTotalSupply::Unlimited,
                        is_locked: false,
                        frozen: IsTokenFrozen::No(IsTokenFreezable::No),
                        authority: Destination::AnyoneCanSpend,
                        next_nonce: AccountNonce::new(0),
                    },
                )
                .await
                .unwrap();
            db_tx.commit().await.unwrap();
        }

        let unissued_token_id = TokenId::new(H256::random_using(&mut rng));

        let db_tx = storage.transaction_ro().await.unwrap();
        let decimals =
            get_tokens_decimals(&db_tx, [issued_token_id, unissued_token_id].into_iter())
                .await
                .unwrap();
        assert_eq!(decimals, BTreeMap::from([(issued_token_id, 5)]));
    }

    /// The order book pair decimals follow the same display-only tolerance as the
    /// listing: a pair referencing a token without an issuance record must not
    /// fail the whole book, so the unissued currency gets the default of 0
    /// decimals while the coin and the issued token keep their real decimals.
    #[tokio::test]
    async fn order_book_pair_with_unissued_currency_gets_zero_decimals() {
        use api_server_common::storage::impls::in_memory::transactional::TransactionalApiServerInMemoryStorage;
        use api_server_common::storage::storage_api::{
            ApiServerStorageWrite as _, ApiServerTransactionRw as _, FungibleTokenData,
            Transactional as _,
        };
        use common::chain::{
            AccountNonce, Destination,
            tokens::{IsTokenFreezable, IsTokenFrozen, TokenTotalSupply},
        };
        use common::primitives::BlockHeight;
        use test_utils::random::{Seed, make_seedable_rng};

        let chain_config = create_regtest();
        let mut storage = TransactionalApiServerInMemoryStorage::new(&chain_config);
        let mut rng = make_seedable_rng(Seed::from_entropy());

        let issued_token_id = TokenId::new(H256::random_using(&mut rng));
        {
            let mut db_tx = storage.transaction_rw().await.unwrap();
            db_tx
                .set_fungible_token_issuance(
                    issued_token_id,
                    BlockHeight::new(1),
                    FungibleTokenData {
                        token_ticker: b"XYZ".to_vec(),
                        number_of_decimals: 5,
                        metadata_uri: Vec::new(),
                        circulating_supply: Amount::ZERO,
                        total_supply: TokenTotalSupply::Unlimited,
                        is_locked: false,
                        frozen: IsTokenFrozen::No(IsTokenFreezable::No),
                        authority: Destination::AnyoneCanSpend,
                        next_nonce: AccountNonce::new(0),
                    },
                )
                .await
                .unwrap();
            db_tx.commit().await.unwrap();
        }

        let unissued_token_id = TokenId::new(H256::random_using(&mut rng));
        let base = CoinOrTokenId::TokenId(issued_token_id);
        let quote = CoinOrTokenId::TokenId(unissued_token_id);

        let db_tx = storage.transaction_ro().await.unwrap();
        let decimals =
            currency_decimals_for_pair(&db_tx, &base, &quote, &chain_config).await.unwrap();
        assert_eq!(
            decimals,
            BTreeMap::from([
                (CoinOrTokenId::Coin, chain_config.coin_decimals()),
                (base, 5),
                (quote, 0),
            ]),
        );
    }
}
