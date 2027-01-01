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

use api_server_common::storage::storage_api::ApiServerStorageError;
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;
use serde_json::json;
use thiserror::Error;

#[derive(thiserror::Error, Debug)]
pub enum ApiServerWebServerInitError {
    #[error("RPC error: {0}")]
    RpcError(#[from] node_comm::rpc_client::NodeRpcError),
    #[error(
        "Node chain does not match Explorer configuration: expected genesis {expected}, got {actual:?}"
    )]
    NodeChainMismatch {
        expected: common::primitives::Id<common::chain::GenBlock>,
        actual: Option<common::primitives::Id<common::chain::GenBlock>>,
    },
    #[error("Invalid config: {0}")]
    InvalidConfig(String),
    #[error("Postgres connection error: {0}")]
    PostgresConnectionError(ApiServerStorageError),
    #[error("Web server I/O error: {0}")]
    IoError(#[from] std::io::Error),
}

#[derive(Debug, Error, Serialize)]
pub enum ApiServerWebServerError {
    #[error("Client error: {0}")]
    ClientError(#[from] ApiServerWebServerClientError),
    #[error("Not found error: {0}")]
    NotFound(#[from] ApiServerWebServerNotFoundError),
    #[error("{0}")]
    Forbidden(#[from] ApiServerWebServerForbiddenError),
    #[error("Server error: {0}")]
    ServerError(#[from] ApiServerWebServerServerError),
    #[error("stale_cursor")]
    StaleCursor,
    #[error("Too many concurrent stream connections")]
    TooManyStreamConnections,
    #[error("Too many concurrent mempool requests")]
    TooManyMempoolRequests,
    /// The feerate estimation could not be produced from the data of the connected node
    /// (e.g. it served no fee rate points); the request is safe to retry.
    #[error("Feerate estimation is unavailable")]
    FeerateUnavailable,
    /// The scanner is in fast catch-up and the requested data (e.g. the
    /// address history this endpoint tests existence by) has not been
    /// backfilled yet; the request is safe to retry once the catch-up and
    /// the backfill pass have completed.
    #[error("Indexing catch-up in progress")]
    CatchupInProgress,
}

#[derive(Debug, Error, Serialize)]
pub enum ApiServerWebServerNotFoundError {
    #[error("Address not found")]
    AddressNotFound,
    #[error("Block not found")]
    BlockNotFound,
    #[error("No block found at supplied height")]
    NoBlockAtHeight,
    #[error("Transaction not found")]
    TransactionNotFound,
    #[error("Transaction not part of any block")]
    TransactionNotPartOfBlock,
    #[error("Transaction output not found")]
    TransactionOutputNotFound,
    #[error("Stake pool not found")]
    PoolNotFound,
    #[error("Delegation not found")]
    DelegationNotFound,
    #[error("Token not found")]
    TokenNotFound,
    #[error("NFT not found")]
    NftNotFound,
    #[error("Order not found")]
    OrderNotFound,
}

#[derive(Debug, Error, Serialize)]
pub enum ApiServerWebServerForbiddenError {
    #[error("Forbidden endpoint")]
    Forbidden,
}

#[derive(Debug, Error, Serialize)]
pub enum ApiServerWebServerClientError {
    #[error("Bad request")]
    BadRequest,
    #[error("Invalid block height")]
    InvalidBlockHeight,
    #[error("Invalid block Id")]
    InvalidBlockId,
    #[error("Invalid address")]
    InvalidAddress,
    #[error("Invalid transaction Id")]
    InvalidTransactionId,
    #[error("Invalid pool Id")]
    InvalidPoolId,
    #[error("Invalid offset")]
    InvalidOffset,
    #[error("Offset too large: legacy offset pagination is capped at {0}, use cursor pagination")]
    OffsetTooLarge(u64),
    #[error(
        "Offset too large: in the absolute offset mode the offset is a transaction global index, which cannot exceed {0}"
    )]
    TxGlobalIndexTooHigh(u64),
    #[error("Invalid offset mode")]
    InvalidOffsetMode,
    #[error("Invalid transaction ordering")]
    InvalidTransactionOrdering,
    #[error("Invalid number of items")]
    InvalidNumItems,
    #[error("Invalid pools sort order")]
    InvalidPoolsSortOrder,
    #[error("Invalid signed transaction")]
    InvalidSignedTransaction,
    #[error("Transaction submission failed")]
    TransactionSubmitFailed,
    #[error("Invalid token Id")]
    InvalidTokenId,
    #[error("Invalid NFT Id")]
    InvalidNftId,
    #[error("Invalid in top X MB query parameter")]
    InvalidInTopX,
    #[error("Invalid order Id")]
    InvalidOrderId,
    #[error("Invalid order trading pair")]
    InvalidOrderTradingPair,
    #[error("Invalid cursor")]
    InvalidCursor,
}

#[allow(dead_code)]
#[derive(Debug, Error, Serialize)]
pub enum ApiServerWebServerServerError {
    #[error("Cannot find transaction in block")]
    CannotFindTransactionInBlock,
    #[error("Error calculating merkle path")]
    ErrorCalculatingMerklePath,
    #[error("Error calculating merkle tree")]
    ErrorCalculatingMerkleTree,
    #[error("Internal server error")]
    InternalServerError,
    #[error("Transaction index overflowed")]
    TransactionIndexOverflow,
    #[error("RPC error: {0}")]
    RpcError(String),
}

impl IntoResponse for ApiServerWebServerError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            ApiServerWebServerError::ClientError(error) => {
                (StatusCode::BAD_REQUEST, error.to_string())
            }
            ApiServerWebServerError::NotFound(error) => (StatusCode::NOT_FOUND, error.to_string()),
            ApiServerWebServerError::Forbidden(error) => (StatusCode::FORBIDDEN, error.to_string()),
            ApiServerWebServerError::ServerError(error) => {
                (StatusCode::INTERNAL_SERVER_ERROR, error.to_string())
            }
            ApiServerWebServerError::StaleCursor => (StatusCode::CONFLICT, self.to_string()),
            ApiServerWebServerError::TooManyStreamConnections => {
                (StatusCode::TOO_MANY_REQUESTS, self.to_string())
            }
            ApiServerWebServerError::TooManyMempoolRequests => {
                (StatusCode::TOO_MANY_REQUESTS, self.to_string())
            }
            ApiServerWebServerError::FeerateUnavailable => {
                (StatusCode::SERVICE_UNAVAILABLE, self.to_string())
            }
            ApiServerWebServerError::CatchupInProgress => {
                (StatusCode::SERVICE_UNAVAILABLE, self.to_string())
            }
        };

        (status, Json(json!({ "error": message }))).into_response()
    }
}
