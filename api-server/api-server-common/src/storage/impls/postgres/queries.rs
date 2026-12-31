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

use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
};

use bb8_postgres::{PostgresConnectionManager, bb8::PooledConnection};
use serialization::{DecodeAll, Encode};

use common::{
    address::Address,
    chain::{
        AccountNonce, Block, ChainConfig, DelegationId, Destination, GenBlock, OrderId, PoolId,
        Transaction, UtxoOutPoint,
        block::timestamp::BlockTimestamp,
        tokens::{NftIssuance, TokenId},
    },
    primitives::{Amount, BlockHeight, CoinOrTokenId, Id},
};
use tokio_postgres::NoTls;

use crate::storage::{
    impls::CURRENT_STORAGE_VERSION,
    storage_api::{
        AmountWithDecimals, ApiServerStorageError, BlockInfo, CoinOrTokenStatistic, Delegation,
        FungibleTokenData, LockedUtxo, NftWithOwner, ORDER_BOOK_MAX_ORDERS, Order, PoolBlockStats,
        PoolDataWithExtraInfo, TokenTransaction, TransactionInfo, TransactionWithBlockInfo, Utxo,
        UtxoWithExtraInfo,
        block_aux_data::{BlockAuxData, BlockWithExtraData},
    },
};
use crate::streaming::{
    STREAM_EVENTS_NOTIFY_CHANNEL, STREAM_EVENTS_PUMP_CURSOR_KEY, STREAM_EVENTS_READ_BATCH_SIZE,
    STREAM_EVENTS_RETENTION_COUNT, STREAM_EVENTS_RETENTION_HARD_LIMIT_FACTOR, StreamEvent,
    StreamEventId, StreamEventReadError,
};

use std::collections::HashMap;

mod order_upgrade;

const VERSION_STR: &str = "version";
const ORDER_OWNER_INDEX: &str = "CREATE INDEX latest_orders_owner_index ON ml.latest_orders_cache
    (conclude_destination, creation_block_height DESC, order_id DESC) WHERE NOT concluded";

// (experimental) Statement counting for scanner profiling. Enabled via
// ML_SCANNER_STAGE_TIMING=1; the counter is read and reset per sync batch by
// the scanner's perf_timing module.
//
// Caveat: these counters are process-global across all
// postgres connections. Numbers are exact when the scanner is the only
// postgres traffic in the process (dedicated scanner-daemon); if an api-server
// serves requests in the same process, stmts/block absorbs that traffic too.
static STMT_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static STMT_COUNT_ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

fn stmt_counting_enabled() -> bool {
    *STMT_COUNT_ENABLED.get_or_init(|| {
        std::env::var("ML_SCANNER_STAGE_TIMING")
            .is_ok_and(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
    })
}

/// Returns and resets the number of postgres statements issued since the last
/// call. Meaningful only when ML_SCANNER_STAGE_TIMING is enabled.
pub fn take_postgres_statement_count() -> u64 {
    if stmt_counting_enabled() {
        STMT_COUNT.swap(0, std::sync::atomic::Ordering::Relaxed)
    } else {
        0
    }
}

// (experimental) step 7: per-transaction prepared statement cache.
// tokio_postgres::Statement is an Arc handle holding only a Weak reference to
// the client, so cached statements are plain safe Rust and stay valid for the
// lifetime of the cache; they are cleared when the transaction struct is
// dropped, before its connection returns to the pool.
pub type StatementCache = std::sync::Mutex<HashMap<String, tokio_postgres::Statement>>;

static STMT_CACHE_HITS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static STMT_CACHE_MISSES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Returns and resets (cache hits, cache misses) since the last call.
/// Meaningful only when ML_SCANNER_STAGE_TIMING is enabled.
pub fn take_postgres_statement_cache_stats() -> (u64, u64) {
    if stmt_counting_enabled() {
        use std::sync::atomic::Ordering::Relaxed;
        (
            STMT_CACHE_HITS.swap(0, Relaxed),
            STMT_CACHE_MISSES.swap(0, Relaxed),
        )
    } else {
        (0, 0)
    }
}

/// Thin forwarding wrapper around a pooled postgres connection that counts
/// issued statements. Method signatures mirror the tokio-postgres ones used by
/// `QueryFromConnection`, so call sites don't change.
pub struct CountingConnection<'a, 'b> {
    inner: &'a PooledConnection<'b, PostgresConnectionManager<NoTls>>,
    statements: &'a StatementCache,
}

impl<'a, 'b> CountingConnection<'a, 'b> {
    pub fn new(
        inner: &'a PooledConnection<'b, PostgresConnectionManager<NoTls>>,
        statements: &'a StatementCache,
    ) -> Self {
        Self { inner, statements }
    }

    fn count(&self) {
        if stmt_counting_enabled() {
            STMT_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Prepares the statement unless it is already in this transaction's
    /// cache; saves one Parse+Describe round trip per execution.
    async fn cached_statement(
        &self,
        statement: &str,
    ) -> Result<tokio_postgres::Statement, tokio_postgres::Error> {
        use std::sync::atomic::Ordering::Relaxed;

        // Degrade gracefully if the mutex is poisoned: never panic before the
        // connection returns to the pool (matching the Drop paths in transactional).
        let cached = self
            .statements
            .lock()
            .ok()
            .and_then(|statements| statements.get(statement).cloned());
        match cached {
            Some(prepared) => {
                if stmt_counting_enabled() {
                    STMT_CACHE_HITS.fetch_add(1, Relaxed);
                }
                Ok(prepared)
            }
            None => {
                if stmt_counting_enabled() {
                    STMT_CACHE_MISSES.fetch_add(1, Relaxed);
                }
                let prepared = self.inner.prepare(statement).await?;
                if let Ok(mut statements) = self.statements.lock() {
                    statements.insert(statement.to_string(), prepared.clone());
                }
                Ok(prepared)
            }
        }
    }

    pub async fn execute(
        &self,
        statement: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> Result<u64, tokio_postgres::Error> {
        self.count();
        let prepared = self.cached_statement(statement).await?;
        self.inner.execute(&prepared, params).await
    }

    pub async fn query(
        &self,
        statement: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> Result<Vec<tokio_postgres::Row>, tokio_postgres::Error> {
        self.count();
        let prepared = self.cached_statement(statement).await?;
        self.inner.query(&prepared, params).await
    }

    pub async fn query_opt(
        &self,
        statement: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> Result<Option<tokio_postgres::Row>, tokio_postgres::Error> {
        self.count();
        let prepared = self.cached_statement(statement).await?;
        self.inner.query_opt(&prepared, params).await
    }

    pub async fn query_one(
        &self,
        statement: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> Result<tokio_postgres::Row, tokio_postgres::Error> {
        self.count();
        let prepared = self.cached_statement(statement).await?;
        self.inner.query_one(&prepared, params).await
    }
}

pub struct QueryFromConnection<'a, 'b> {
    tx: CountingConnection<'a, 'b>,
}

/// Largest `$n` placeholder index across up to four query-text fragments
/// (const-evaluable); used to tie bound-parameter array lengths to the assembled
/// query text at compile time.
#[allow(dead_code)]
const fn placeholder_count(a: &str, b: &str, c: &str, d: &str) -> usize {
    let mut largest = placeholder_count_1(a);
    let candidate = placeholder_count_1(b);
    if candidate > largest {
        largest = candidate;
    }
    let candidate = placeholder_count_1(c);
    if candidate > largest {
        largest = candidate;
    }
    let candidate = placeholder_count_1(d);
    if candidate > largest {
        largest = candidate;
    }
    largest
}

/// `placeholder_count` for a single fragment; counts DISTINCT placeholder indices
/// (`$n` with the largest n), not occurrences, because a placeholder index is
/// bound exactly once regardless of how often the query text references it.
#[allow(dead_code)]
const fn placeholder_count_1(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut largest = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
            // single-digit placeholder indices only; the largest bound parameter
            // in these queries is single-digit by construction
            let digit = (bytes[i + 1] - b'0') as usize;
            if digit > largest {
                largest = digit;
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    largest
}

impl<'a, 'b> QueryFromConnection<'a, 'b> {
    fn get_table_exists_query(table_name: &str) -> String {
        format!(
            "SELECT COALESCE( (
            SELECT 1
            FROM information_schema.tables
            WHERE table_name = '{}' AND table_schema = 'ml'
        ), 0) AS count;",
            table_name
        )
    }

    pub fn new(
        tx: &'a PooledConnection<'b, PostgresConnectionManager<NoTls>>,
        statements: &'a StatementCache,
    ) -> Self {
        Self {
            tx: CountingConnection::new(tx, statements),
        }
    }

    fn block_height_to_postgres_friendly(
        block_height: BlockHeight,
    ) -> Result<i64, ApiServerStorageError> {
        // Postgres doesn't like u64, so we have to convert it to i64, and given BlockDistance limitations, it's OK.
        block_height
            .into_int()
            .try_into()
            .map_err(|_| ApiServerStorageError::BlockHeightTooHigh(block_height))
    }

    fn block_time_to_postgres_friendly(
        block_timestamp: BlockTimestamp,
    ) -> Result<i64, ApiServerStorageError> {
        // Postgres doesn't like u64, so we have to convert it to i64, and given BlockDistance limitations, it's OK.
        block_timestamp
            .as_int_seconds()
            .try_into()
            .map_err(|_| ApiServerStorageError::TimestampTooHigh(block_timestamp))
    }

    fn tx_global_index_to_postgres_friendly(
        tx_global_index: u64,
    ) -> Result<i64, ApiServerStorageError> {
        // Postgres doesn't like u64, so we have to convert it to i64
        tx_global_index
            .try_into()
            .map_err(|_| ApiServerStorageError::TxGlobalIndexTooHigh(tx_global_index))
    }

    /// An offset that doesn't fit a bigint is past the end of any result set.
    /// Postgres rejects a negative OFFSET, so callers map overflow to an empty
    /// page instead of wrapping.
    fn offset_to_bigint(offset: u64) -> Option<i64> {
        i64::try_from(offset).ok()
    }

    /// Whether the schema exists and carries a storage version. Note that a `true`
    /// result does NOT mean the stored version is current: the caller must compare
    /// [`Self::get_storage_version`] with the current version and reinitialize when
    /// they differ (the scanner daemon does exactly that).
    pub async fn is_initialized(&mut self) -> Result<bool, ApiServerStorageError> {
        let query_str = Self::get_table_exists_query("misc_data");
        let row_count = self
            .tx
            .query_one(&query_str, &[])
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let row_count: i32 = row_count.get(0);

        if row_count == 0 {
            return Ok(false);
        }

        let version = self.get_storage_version().await?;

        let version = match version {
            Some(v) => v,
            None => return Ok(false),
        };

        logging::log::info!("Found database version: {version}");

        Ok(true)
    }

    pub async fn get_storage_version(&mut self) -> Result<Option<u32>, ApiServerStorageError> {
        let query_result = self
            .tx
            .query_opt(
                "SELECT value FROM ml.misc_data WHERE name = 'version';",
                &[],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let row = match query_result {
            Some(d) => d,
            None => return Ok(None),
        };

        let data: Vec<u8> = row.get(0);

        let version = u32::decode_all(&mut data.as_slice()).map_err(|e| {
            ApiServerStorageError::InvalidInitializedState(format!(
                "Version deserialization failed: {}",
                e
            ))
        })?;

        Ok(Some(version))
    }

    pub async fn get_address_balance(
        &self,
        address: &str,
        coin_or_token_id: CoinOrTokenId,
    ) -> Result<Option<Amount>, ApiServerStorageError> {
        self.tx
            .query_opt(
                r#"
                    SELECT amount
                    FROM ml.latest_address_balance_cache
                    WHERE address = $1 AND coin_or_token_id = $2
                    LIMIT 1;
                "#,
                &[&address, &coin_or_token_id.encode()],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?
            .map_or_else(
                || Ok(None),
                |row| {
                    let amount: Vec<u8> = row.get(0);
                    let amount = Amount::decode_all(&mut amount.as_slice()).map_err(|e| {
                        ApiServerStorageError::DeserializationError(format!(
                            "Amount deserialization failed: {}",
                            e
                        ))
                    })?;

                    Ok(Some(amount))
                },
            )
    }

    /// Top holders of an asset, ordered by the balance (descending, ties broken by the
    /// address); keyset (cursor) pagination, the cursor is the (amount, address) of the
    /// last returned holder, exclusive. Addresses with a zero balance are excluded.
    pub async fn get_top_address_amounts(
        &self,
        coin_or_token_id: CoinOrTokenId,
        len: u32,
        cursor: Option<(String, Amount)>,
    ) -> Result<Vec<(String, Amount)>, ApiServerStorageError> {
        // the cursor and no-cursor variants share one query text: the cursor
        // predicate is appended from a constant, so the ordering and the cursor
        // comparison cannot drift apart between the two branches (all query parts
        // are compile-time constants; only bound parameters carry runtime values)
        // NOTE: the select ALIASES the text cast (amount_text). A bare
        // `amount::text` output column would be named `amount`, and ORDER BY
        // resolves a bare name to the OUTPUT column first — sorting by the
        // TEXT representation of the atoms instead of the numeric value
        // (lexicographic order, e.g. '999999997' after '99999999998'). The
        // alias keeps `ORDER BY amount` bound to the numeric input column,
        // matching the cursor predicate, which already compares numerically.
        const QUERY_HEAD: &str = r#"
            SELECT address, amount::text AS amount_text
            FROM ml.address_amount
            WHERE coin_or_token_id = $1 AND amount != 0"#;
        const CURSOR_PREDICATE: &str = r#"
                AND (amount < $2::text::numeric
                    OR (amount = $2::text::numeric
                        AND address COLLATE "C" < $3))"#;
        const QUERY_TAIL: &str = r#"
            ORDER BY amount DESC, address COLLATE "C" DESC
            LIMIT "#;
        // the largest placeholder of each query variant, derived from the ACTUAL
        // constants above at compile time (const-concatenation): editing a constant
        // without adjusting the matching parameter array fails to compile, including
        // in release builds
        const CURSOR_PARAM_COUNT: usize =
            placeholder_count(QUERY_HEAD, CURSOR_PREDICATE, QUERY_TAIL, "$4;");
        const NO_CURSOR_PARAM_COUNT: usize = placeholder_count(QUERY_HEAD, QUERY_TAIL, "$2;", "");
        let coin_or_token_id = coin_or_token_id.encode();
        let len = len as i64;
        let rows = match cursor {
            Some((address, amount)) => {
                let amount_str = amount.into_atoms().to_string();
                let params: [&(dyn tokio_postgres::types::ToSql + Sync); CURSOR_PARAM_COUNT] =
                    [&coin_or_token_id, &amount_str, &address, &len];
                self.tx
                    .query(
                        &format!("{QUERY_HEAD}{CURSOR_PREDICATE}{QUERY_TAIL}$4;"),
                        &params,
                    )
                    .await
                    .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?
            }
            None => {
                let params: [&(dyn tokio_postgres::types::ToSql + Sync); NO_CURSOR_PARAM_COUNT] =
                    [&coin_or_token_id, &len];
                self.tx
                    .query(&format!("{QUERY_HEAD}{QUERY_TAIL}$2;"), &params)
                    .await
                    .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?
            }
        };

        rows.into_iter()
            .map(|row| -> Result<(String, Amount), ApiServerStorageError> {
                let address: String = row.get(0);
                let amount_str: String = row.get(1);
                // fail fast on a corrupt row rather than silently returning wrong
                // balances; the message carries the offending value for diagnosis
                let atoms = amount_str.parse::<u128>().map_err(|e| {
                    ApiServerStorageError::DeserializationError(format!(
                        "invalid amount {amount_str} for address {address}: {e}"
                    ))
                })?;
                Ok((address, Amount::from_atoms(atoms)))
            })
            .collect()
    }

    pub async fn get_address_balances(
        &self,
        address: &str,
    ) -> Result<BTreeMap<CoinOrTokenId, AmountWithDecimals>, ApiServerStorageError> {
        let rows = self
            .tx
            .query(
                r#"
                    SELECT coin_or_token_id, amount, number_of_decimals
                    FROM ml.latest_address_balance_cache
                    WHERE address = $1;
                "#,
                &[&address],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        rows.into_iter()
            .map(|row| {
                let coin_or_token_id: Vec<u8> = row.get(0);
                let amount: Vec<u8> = row.get(1);
                let number_of_decimals: i16 = row.get(2);

                let amount = Amount::decode_all(&mut amount.as_slice()).map_err(|e| {
                    ApiServerStorageError::DeserializationError(format!(
                        "Amount deserialization failed: {}",
                        e
                    ))
                })?;

                let coin_or_token_id = CoinOrTokenId::decode_all(&mut coin_or_token_id.as_slice())
                    .map_err(|e| {
                        ApiServerStorageError::DeserializationError(format!(
                            "CoinOrTokenId deserialization failed: {}",
                            e
                        ))
                    })?;

                Ok((
                    coin_or_token_id,
                    AmountWithDecimals {
                        amount,
                        decimals: number_of_decimals as u8,
                    },
                ))
            })
            .collect()
    }

    pub async fn get_address_locked_balance(
        &self,
        address: &str,
        coin_or_token_id: CoinOrTokenId,
    ) -> Result<Option<Amount>, ApiServerStorageError> {
        self.tx
            .query_opt(
                r#"
                    SELECT amount
                    FROM ml.address_locked_balance
                    WHERE address = $1 AND coin_or_token_id = $2
                    ORDER BY block_height DESC
                    LIMIT 1;
                "#,
                &[&address, &coin_or_token_id.encode()],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?
            .map_or_else(
                || Ok(None),
                |row| {
                    let amount: Vec<u8> = row.get(0);
                    let amount = Amount::decode_all(&mut amount.as_slice()).map_err(|e| {
                        ApiServerStorageError::DeserializationError(format!(
                            "Amount deserialization failed: {}",
                            e
                        ))
                    })?;

                    Ok(Some(amount))
                },
            )
    }

    pub async fn del_address_balance_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        // the versioned-history delete and the holders re-derivation form one
        // dependency unit (the re-derivation is only correct immediately after
        // the delete); keeping the two in a single helper makes that coupling
        // structural instead of comment-enforced
        self.del_address_balance_and_rederive_holders(height).await?;

        // roll back the latest-address-balance cache of the disconnected
        // blocks; this is only correct because the versioned delete inside the
        // helper above already ran within this same rollback call
        self.tx
            .execute(
                r#"
                WITH deleted_cache_rows AS (
                    DELETE FROM ml.latest_address_balance_cache
                    WHERE block_height > $1
                    RETURNING address, coin_or_token_id
                ),
                latest_address_balances_for_deleted AS (
                    SELECT
                        dcr.address,
                        dcr.coin_or_token_id,
                        ld.block_height,
                        ld.amount,
                        dec.number_of_decimals
                    FROM deleted_cache_rows dcr, ml.coin_or_token_decimals dec
                    CROSS JOIN LATERAL (
                        SELECT block_height, amount, dec.number_of_decimals
                        FROM ml.address_balance d_inner
                        WHERE d_inner.address = dcr.address AND d_inner.coin_or_token_id = dcr.coin_or_token_id AND d_inner.coin_or_token_id = dec.coin_or_token_id
                        ORDER BY block_height DESC
                        LIMIT 1
                    ) AS ld
                )
                INSERT INTO ml.latest_address_balance_cache (address, block_height, coin_or_token_id, amount, number_of_decimals)
                SELECT
                    ld.address,
                    ld.block_height,
                    ld.coin_or_token_id,
                    ld.amount,
                    ld.number_of_decimals
                FROM latest_address_balances_for_deleted ld;
                "#,
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    /// Delete the versioned address-balance rows above the height and re-derive
    /// the holders (`ml.address_amount`) rows from what remains; set-based, in a
    /// constant number of round trips, so the two steps cannot drift apart.
    async fn del_address_balance_and_rederive_holders(
        &mut self,
        height: i64,
    ) -> Result<(), ApiServerStorageError> {
        self.tx
            .execute(
                "DELETE FROM ml.address_balance WHERE block_height > $1;",
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        // roll back the holders table rows of the disconnected blocks; set-based, in a
        // constant number of round trips: delete the rolled-back rows, drop rows whose
        // whole versioned history was orphaned, then re-derive and re-insert the rest
        // in bulk (the numeric amount is decoded from the versioned balances).
        // NOTE: this re-derivation is only correct because the versioned
        // `ml.address_balance` rows above the height were deleted by the statement
        // above, within this same call; the ordering of the two statements is
        // load-bearing. `top_address_amounts` in the storage test suite guards this by
        // rolling back through this function and asserting the re-derived listing.
        let deleted_holders_rows = self
            .tx
            .query(
                "DELETE FROM ml.address_amount WHERE block_height > $1 RETURNING address, coin_or_token_id;",
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        if !deleted_holders_rows.is_empty() {
            let addresses: Vec<String> =
                deleted_holders_rows.iter().map(|row| row.get(0)).collect();
            let coin_or_token_ids: Vec<Vec<u8>> =
                deleted_holders_rows.iter().map(|row| row.get(1)).collect();

            // rows whose versioned history was fully orphaned leave the table
            self.tx
                .execute(
                    r#"
                        DELETE FROM ml.address_amount aa
                        WHERE (aa.address, aa.coin_or_token_id) IN (
                            SELECT address, coin_or_token_id
                            FROM unnest($1::text[], $2::bytea[]) AS d(address, coin_or_token_id)
                        )
                        AND NOT EXISTS (
                            SELECT 1 FROM ml.address_balance ab
                            WHERE ab.address = aa.address AND ab.coin_or_token_id = aa.coin_or_token_id
                        );
                    "#,
                    &[&addresses, &coin_or_token_ids],
                )
                .await
                .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

            // the latest remaining versioned balance of every affected pair
            let latest_versioned = self
                .tx
                .query(
                    r#"
                        SELECT DISTINCT ON (a.address, a.coin_or_token_id)
                            a.address, a.coin_or_token_id, a.block_height, a.amount
                        FROM ml.address_balance a
                        JOIN unnest($1::text[], $2::bytea[]) AS d(address, coin_or_token_id)
                            ON a.address = d.address AND a.coin_or_token_id = d.coin_or_token_id
                        ORDER BY a.address, a.coin_or_token_id, a.block_height DESC;
                    "#,
                    &[&addresses, &coin_or_token_ids],
                )
                .await
                .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

            let mut upsert_addresses: Vec<String> = Vec::with_capacity(latest_versioned.len());
            let mut upsert_coin_or_token_ids: Vec<Vec<u8>> =
                Vec::with_capacity(latest_versioned.len());
            let mut upsert_block_heights: Vec<i64> = Vec::with_capacity(latest_versioned.len());
            let mut upsert_amounts: Vec<String> = Vec::with_capacity(latest_versioned.len());

            for row in latest_versioned {
                let amount: Vec<u8> = row.get(3);
                let amount = Amount::decode_all(&mut amount.as_slice()).map_err(|e| {
                    ApiServerStorageError::DeserializationError(format!(
                        "Amount deserialization failed: {e}"
                    ))
                })?;
                upsert_addresses.push(row.get(0));
                upsert_coin_or_token_ids.push(row.get(1));
                upsert_block_heights.push(row.get::<_, i64>(2));
                upsert_amounts.push(amount.into_atoms().to_string());
            }

            self.tx
                .execute(
                    r#"
                        INSERT INTO ml.address_amount (address, coin_or_token_id, block_height, amount)
                        SELECT address, coin_or_token_id, block_height, amount
                        FROM unnest($1::text[], $2::bytea[], $3::bigint[], $4::text[]::numeric[])
                            AS t(address, coin_or_token_id, block_height, amount)
                        ON CONFLICT (address, coin_or_token_id) DO UPDATE
                        SET block_height = EXCLUDED.block_height, amount = EXCLUDED.amount
                        WHERE ml.address_amount.block_height <= EXCLUDED.block_height;
                    -- unlike the pool cache there is no LEAST/GREATEST envelope here,
                    -- by design: the holders listing orders by `amount DESC`, which
                    -- rollback does not touch, so a stale cache row can only be wrong
                    -- in VALUE, never out of order. The height guard `<=` lets any
                    -- write at the same or newer height than the cached row replace
                    -- it (including same-height reorg rewrites); cache rows older
                    -- than the incoming versioned row are exactly the rows this
                    -- write corrects. A cache row NEWER than the versioned table can
                    -- only exist if a rollback was interrupted after truncating the
                    -- versioned history but before rolling the cache back — the
                    -- rollback helper (del_address_balance_and_rederive_holders)
                    -- always runs both steps in one transaction, so that state is
                    -- unreachable outside a crash mid-transaction, which postgres
                    -- atomicity also rules out.
                    "#,
                    &[
                        &upsert_addresses,
                        &upsert_coin_or_token_ids,
                        &upsert_block_heights,
                        &upsert_amounts,
                    ],
                )
                .await
                .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;
        }

        Ok(())
    }

    pub async fn del_address_locked_balance_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        self.tx
            .execute(
                "DELETE FROM ml.address_locked_balance WHERE block_height > $1;",
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn set_address_balance_at_height(
        &mut self,
        address: &Address<Destination>,
        amount: Amount,
        coin_or_token_id: CoinOrTokenId,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        // the versioned insert and the holders-cache upsert below both run on every
        // balance write: the cache row is rewritten even when the amount is unchanged
        // (the height guard still updates it), which is intentional — re-parsing the
        // listing from the versioned table per read would cost more than the
        // redundant upsert (the listing is served from this cache alone)
        self.tx
            .execute(
                r#"
                    INSERT INTO ml.latest_address_balance_cache (address, block_height, coin_or_token_id, amount, number_of_decimals)
                    VALUES($1, $2, $3, $4,
                        (SELECT number_of_decimals
                         FROM ml.coin_or_token_decimals
                         WHERE coin_or_token_id = $3
                         LIMIT 1)
                     )
                    ON CONFLICT (address, coin_or_token_id) DO UPDATE
                    SET block_height = EXCLUDED.block_height, amount = EXCLUDED.amount
                    WHERE ml.latest_address_balance_cache.block_height <= EXCLUDED.block_height;
                "#,
                &[&address.to_string(), &height, &coin_or_token_id.encode(), &amount.encode()],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        self.tx
            .execute(
                r#"
                    INSERT INTO ml.address_balance (address, block_height, coin_or_token_id, amount)
                    VALUES ($1, $2, $3, $4)
                    ON CONFLICT (address, block_height, coin_or_token_id)
                    DO UPDATE SET amount = EXCLUDED.amount;
                "#,
                &[&address.to_string(), &height, &coin_or_token_id.encode(), &amount.encode()],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        // the holders table tracks the same latest balance, but with the amount in the
        // NUMERIC form so the holders listing can order the addresses by it
        let amount_str = amount.into_atoms().to_string();
        self.tx
            .execute(
                r#"
                    INSERT INTO ml.address_amount (address, coin_or_token_id, block_height, amount)
                    VALUES ($1, $2, $3, $4::text::numeric)
                    ON CONFLICT (address, coin_or_token_id) DO UPDATE
                    SET block_height = EXCLUDED.block_height, amount = EXCLUDED.amount
                    WHERE ml.address_amount.block_height <= EXCLUDED.block_height;
                "#,
                &[&address.to_string(), &coin_or_token_id.encode(), &height, &amount_str],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn set_nft_token_owner(
        &mut self,
        token_id: TokenId,
        block_height: BlockHeight,
        owner: Option<&Destination>,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        self.tx
            .execute(
                r#"
                    WITH LastRow AS (
                        SELECT
                            nft_id,
                            block_height,
                            ticker,
                            issuance
                        FROM
                            ml.nft_issuance
                        WHERE
                            nft_id = $1
                        ORDER BY
                            block_height DESC
                        LIMIT 1
                    )
                    INSERT INTO ml.nft_issuance (nft_id, block_height, ticker, issuance, owner)
                    SELECT
                        lr.nft_id,
                        $2,
                        lr.ticker,
                        lr.issuance,
                        $3
                    FROM
                        LastRow lr
                    ON CONFLICT (nft_id, block_height) DO UPDATE
                    SET
                        ticker = EXCLUDED.ticker,
                        owner = EXCLUDED.owner;
                "#,
                &[&token_id.encode(), &height, &owner.map(|owner| owner.encode())],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;
        Ok(())
    }

    pub async fn set_address_locked_balance_at_height(
        &mut self,
        address: &Address<Destination>,
        amount: Amount,
        coin_or_token_id: CoinOrTokenId,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        self.tx
            .execute(
                r#"
                    INSERT INTO ml.address_locked_balance (address, block_height, coin_or_token_id, amount)
                    VALUES ($1, $2, $3, $4)
                    ON CONFLICT (address, block_height, coin_or_token_id)
                    DO UPDATE SET amount = $4;
                "#,
                &[&address.to_string(), &height, &coin_or_token_id.encode(), &amount.encode()],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn get_address_transactions(
        &self,
        address: &str,
        max_rows: u32,
    ) -> Result<Vec<Id<Transaction>>, ApiServerStorageError> {
        let max_rows = max_rows as i64;
        let rows = self
            .tx
            .query(
                r#"
                    SELECT transaction_id
                    FROM ml.address_transactions
                    WHERE address = $1
                    ORDER BY block_height DESC, transaction_id DESC
                    LIMIT $2;
                "#,
                &[&address, &max_rows],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let mut transaction_ids = Vec::with_capacity(rows.len());

        for row in &rows {
            let transaction_id: Vec<u8> = row.get(0);
            let transaction_id = Id::<Transaction>::decode_all(&mut transaction_id.as_slice())
                .map_err(|e| {
                    ApiServerStorageError::DeserializationError(format!(
                        "Transaction id deserialization failed: {}",
                        e
                    ))
                })?;

            transaction_ids.push(transaction_id);
        }

        Ok(transaction_ids)
    }

    pub async fn get_token_transactions(
        &self,
        token_id: TokenId,
        len: u32,
        offset: u64,
    ) -> Result<Vec<TokenTransaction>, ApiServerStorageError> {
        let Some(offset) = Self::offset_to_bigint(offset) else {
            return Ok(Vec::new());
        };
        let len = len as i64;
        let rows = self
            .tx
            .query(
                r#"
                    SELECT tx_global_index, transaction_id
                    FROM ml.token_transactions
                    WHERE token_id = $1
                    ORDER BY tx_global_index DESC
                    OFFSET $2
                    LIMIT $3;
                "#,
                &[&token_id.encode(), &offset, &len],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let mut transactions = Vec::with_capacity(rows.len());

        for row in &rows {
            let tx_global_index: i64 = row.get(0);
            let tx_id: Vec<u8> = row.get(1);
            let tx_id = Id::<Transaction>::decode_all(&mut tx_id.as_slice()).map_err(|e| {
                ApiServerStorageError::DeserializationError(format!(
                    "Transaction id deserialization failed: {}",
                    e
                ))
            })?;

            transactions.push(TokenTransaction {
                tx_global_index: tx_global_index as u64,
                tx_id,
            });
        }

        Ok(transactions)
    }

    pub async fn del_address_transactions_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        self.tx
            .execute(
                "DELETE FROM ml.address_transactions WHERE block_height > $1;",
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn del_token_transactions_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        self.tx
            .execute(
                "DELETE FROM ml.token_transactions WHERE block_height > $1;",
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn set_address_transactions_at_height(
        &mut self,
        address: &str,
        transaction_ids: BTreeSet<Id<Transaction>>,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        for transaction_id in transaction_ids {
            self.tx
                .execute(
                    r#"
                        INSERT INTO ml.address_transactions (address, block_height, transaction_id)
                        VALUES ($1, $2, $3)
                        ON CONFLICT (address, block_height, transaction_id)
                        DO NOTHING;
                    "#,
                    &[&address.to_string(), &height, &transaction_id.encode()],
                )
                .await
                .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;
        }

        Ok(())
    }

    pub async fn set_token_transactions_at_height(
        &mut self,
        token_id: TokenId,
        transaction_id: Id<Transaction>,
        block_height: BlockHeight,
        tx_global_index: u64,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;
        let tx_global_index = Self::tx_global_index_to_postgres_friendly(tx_global_index)?;

        self.tx
            .execute(
                r#"
                    INSERT INTO ml.token_transactions (token_id, block_height, transaction_id, tx_global_index)
                    VALUES ($1, $2, $3, $4)
                    ON CONFLICT (token_id, transaction_id, block_height) DO UPDATE
                    SET tx_global_index = $4;
                "#,
                &[&token_id.encode(), &height, &transaction_id.encode(), &tx_global_index],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn get_latest_blocktimestamps(
        &self,
    ) -> Result<Vec<BlockTimestamp>, ApiServerStorageError> {
        const MEDIAN_TIME_SPAN: i64 = chainstate::MEDIAN_TIME_SPAN as i64;
        let rows = self
            .tx
            .query(
                r#"
                SELECT block_timestamp
                FROM
                (
                (
                    SELECT block_height, block_timestamp
                    FROM ml.blocks
                    WHERE block_height IS NOT NULL
                    ORDER BY block_height DESC
                    LIMIT $1
                )
                UNION ALL
                (
                    SELECT block_height, block_timestamp
                    FROM ml.genesis
                    LIMIT 1
                )
                ORDER BY block_height DESC
                LIMIT $1
                ) as blocks
                "#,
                &[&MEDIAN_TIME_SPAN],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let timestamps = rows
            .into_iter()
            .map(|row| {
                let block_timestamp: i64 = row.get(0);
                BlockTimestamp::from_int_seconds(block_timestamp as u64)
            })
            .collect();

        Ok(timestamps)
    }

    pub async fn get_best_block(&mut self) -> Result<BlockAuxData, ApiServerStorageError> {
        let row = self
            .tx
            .query_one(
                r#"
                (
                    SELECT block_height, block_id, block_timestamp
                    FROM ml.blocks
                    WHERE block_height IS NOT NULL
                    ORDER BY block_height DESC
                    LIMIT 1
                )
                UNION ALL
                (
                    SELECT block_height, block_id, block_timestamp
                    FROM ml.genesis
                    LIMIT 1
                )
                ORDER BY block_height DESC
                LIMIT 1
                "#,
                &[],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let block_height: i64 = row.get(0);
        let block_id: Vec<u8> = row.get(1);
        let block_timestamp: i64 = row.get(2);

        let block_height = BlockHeight::new(block_height as u64);
        let block_timestamp = BlockTimestamp::from_int_seconds(block_timestamp as u64);
        let block_id = Id::<GenBlock>::decode_all(&mut block_id.as_slice()).map_err(|e| {
            ApiServerStorageError::InvalidInitializedState(format!(
                "BlockId deserialization failed: {}",
                e
            ))
        })?;

        Ok(BlockAuxData::new(block_id, block_height, block_timestamp))
    }

    async fn just_execute(&mut self, query: &str) -> Result<(), ApiServerStorageError> {
        self.tx
            .execute(query, &[])
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    async fn create_tables(&mut self) -> Result<(), ApiServerStorageError> {
        logging::log::info!("Creating database tables");

        self.just_execute("CREATE SCHEMA ml;").await?;

        self.just_execute(
            "CREATE TABLE ml.misc_data (
            name TEXT PRIMARY KEY,
            value bytea NOT NULL
        );",
        )
        .await?;

        self.just_execute(
            "CREATE TABLE ml.genesis (
            block_height bigint PRIMARY KEY,
            block_id bytea NOT NULL,
            block_timestamp bigint NOT NULL,
            block_data bytea NOT NULL
        );",
        )
        .await?;

        self.just_execute(
            "CREATE TABLE ml.blocks (
                block_id bytea PRIMARY KEY,
                block_height bigint,
                block_timestamp bigint NOT NULL,
                block_data bytea NOT NULL
            );",
        )
        .await?;

        // Add ml.blocks indexes on height and timestamp
        self.just_execute("CREATE INDEX blocks_block_height_index ON ml.blocks (block_height) WHERE block_height IS NOT NULL;")
            .await?;
        self.just_execute(
            "CREATE INDEX blocks_block_timestamp_index ON ml.blocks (block_timestamp) WHERE block_height IS NOT NULL;",
        )
        .await?;

        self.just_execute(
            "CREATE TABLE ml.transactions (
                    transaction_id bytea PRIMARY KEY,
                    tx_global_index bigint NOT NULL,
                    owning_block_id bytea NOT NULL REFERENCES ml.blocks(block_id),
                    transaction_data bytea NOT NULL
                );", // block_id can be null if the transaction is not in the main chain
        )
        .await?;

        // index for the keyset (cursor) pagination of the transaction listing
        self.just_execute(
            "CREATE INDEX transactions_tx_global_index ON ml.transactions (tx_global_index DESC);",
        )
        .await?;

        self.just_execute(
            "CREATE TABLE ml.address_balance (
                    address TEXT NOT NULL,
                    block_height bigint NOT NULL,
                    coin_or_token_id bytea NOT NULL,
                    amount bytea NOT NULL,
                    PRIMARY KEY (address, coin_or_token_id, block_height)
                );",
        )
        .await?;

        self.just_execute(
            "CREATE TABLE ml.latest_address_balance_cache (
                    address TEXT NOT NULL,
                    block_height bigint NOT NULL,
                    coin_or_token_id bytea NOT NULL,
                    amount bytea NOT NULL,
                    number_of_decimals smallint NOT NULL,
                    PRIMARY KEY (address, coin_or_token_id)
                );",
        )
        .await?;

        // index for reorgs
        self.just_execute("CREATE INDEX latest_address_balance_cache_block_height ON ml.latest_address_balance_cache (block_height DESC);")
            .await?;

        self.just_execute(
            "CREATE TABLE ml.address_locked_balance (
                    address TEXT NOT NULL,
                    block_height bigint NOT NULL,
                    coin_or_token_id bytea NOT NULL,
                    amount bytea NOT NULL,
                    PRIMARY KEY (address, coin_or_token_id, block_height)
                );",
        )
        .await?;

        self.just_execute(
            "CREATE TABLE ml.address_transactions (
                    address TEXT NOT NULL,
                    block_height bigint NOT NULL,
                    transaction_id bytea NOT NULL,
                    PRIMARY KEY (address, block_height, transaction_id)
                );",
        )
        .await?;

        self.just_execute(
            "CREATE TABLE ml.token_transactions (
                    tx_global_index bigint,
                    token_id bytea NOT NULL,
                    block_height bigint NOT NULL,
                    transaction_id bytea NOT NULL,
                    PRIMARY KEY (token_id, transaction_id, block_height)
                );",
        )
        .await?;

        self.just_execute("CREATE INDEX token_transactions_global_tx_index ON ml.token_transactions (token_id, tx_global_index DESC);")
            .await?;

        self.just_execute(
            "CREATE TABLE ml.utxo (
                    outpoint bytea NOT NULL,
                    block_height bigint,
                    spent BOOLEAN NOT NULL,
                    utxo bytea NOT NULL,
                    PRIMARY KEY (outpoint, block_height)
                );",
        )
        .await?;

        // index for reorgs
        self.just_execute("CREATE INDEX utxo_block_height ON ml.utxo (block_height DESC);")
            .await?;

        self.just_execute(
            "CREATE TABLE ml.locked_utxo (
                    outpoint bytea NOT NULL,
                    block_height bigint,
                    utxo bytea NOT NULL,
                    lock_until_block bigint,
                    lock_until_timestamp bigint,
                    PRIMARY KEY (outpoint)
                );",
        )
        .await?;

        // indexes for the per-block expiry lookup of
        // get_locked_utxos_until_now: every row sets exactly one of the two
        // columns, so each index holds half the rows and the OR of the two
        // branches plans as a BitmapOr of an equality scan and a range scan
        self.just_execute(
            "CREATE INDEX locked_utxo_lock_until_block_index ON ml.locked_utxo (lock_until_block);",
        )
        .await?;
        self.just_execute(
            "CREATE INDEX locked_utxo_lock_until_timestamp_index
                ON ml.locked_utxo (lock_until_timestamp);",
        )
        .await?;

        self.just_execute(
            "CREATE TABLE ml.utxo_addresses (
                    outpoint bytea NOT NULL,
                    block_height bigint NOT NULL,
                    address TEXT NOT NULL,
                    PRIMARY KEY (outpoint, address)
                );",
        )
        .await?;

        self.just_execute("CREATE INDEX utxo_addresses_index ON ml.utxo_addresses (address);")
            .await?;

        // index for reorgs
        self.just_execute(
            "CREATE INDEX utxo_addresses_block_height_index ON ml.utxo_addresses (block_height DESC);",
        )
        .await?;

        self.just_execute(
            "CREATE TABLE ml.block_aux_data (
                    block_id bytea PRIMARY KEY REFERENCES ml.blocks(block_id),
                    aux_data bytea NOT NULL
                );",
        )
        .await?;

        self.just_execute(
            "CREATE TABLE ml.pool_data (
                    pool_id TEXT NOT NULL,
                    block_height bigint NOT NULL,
                    staker_balance TEXT NOT NULL,
                    data bytea NOT NULL,
                    PRIMARY KEY (pool_id, block_height)
                );",
        )
        .await?;

        // index when searching for number of minted blocks
        self.just_execute(
            "CREATE INDEX pool_data_block_height ON ml.pool_data (pool_id, block_height DESC) WHERE (staker_balance::NUMERIC != 0);",
        )
        .await?;

        self.just_execute(
            "CREATE TABLE ml.delegations (
                    delegation_id TEXT NOT NULL,
                    block_height bigint NOT NULL,
                    creation_block_height bigint NOT NULL,
                    pool_id TEXT NOT NULL,
                    balance TEXT NOT NULL,
                    next_nonce bytea NOT NULL,
                    spend_destination bytea NOT NULL,
                    PRIMARY KEY (delegation_id, block_height)
                );",
        )
        .await?;

        self.just_execute(
            "CREATE TABLE ml.latest_delegations_cache (
                    delegation_id TEXT NOT NULL,
                    block_height bigint NOT NULL,
                    creation_block_height bigint NOT NULL,
                    pool_id TEXT NOT NULL,
                    balance TEXT NOT NULL,
                    next_nonce bytea NOT NULL,
                    spend_destination bytea NOT NULL,
                    PRIMARY KEY (pool_id, delegation_id)
                );",
        )
        .await?;

        // index when searching for delegations by address
        self.just_execute(
            "CREATE INDEX latest_delegations_spend_destination_index ON ml.latest_delegations_cache (spend_destination);",
        )
        .await?;

        // index for reorgs for latest_delegations_cache
        self.just_execute(
            "CREATE INDEX latest_delegations_by_block_height_index ON ml.latest_delegations_cache (block_height);",
        )
        .await?;

        self.just_execute(
            "CREATE TABLE ml.fungible_token (
                    token_id bytea NOT NULL,
                    block_height bigint NOT NULL,
                    ticker TEXT NOT NULL,
                    authority TEXT NOT NULL,
                    issuance bytea NOT NULL,
                    PRIMARY KEY (token_id, block_height)
                );",
        )
        .await?;

        // index when searching for token tickers
        self.just_execute(
            "CREATE INDEX fungible_token_ticker_case_insensitive_idx ON ml.fungible_token (ticker text_pattern_ops);"
        )
        .await?;

        // index for searching token_ids by authority
        self.just_execute(
            "CREATE INDEX fungible_token_authority_index ON ml.fungible_token (authority, token_id, block_height DESC);",
        )
        .await?;

        self.just_execute(
            "CREATE TABLE ml.nft_issuance (
                    nft_id bytea NOT NULL,
                    block_height bigint NOT NULL,
                    ticker TEXT NOT NULL,
                    issuance bytea NOT NULL,
                    owner bytea,
                    PRIMARY KEY (nft_id, block_height)
                );",
        )
        .await?;

        // index when searching for token tickers
        self.just_execute(
            "CREATE INDEX nft_token_ticker_case_insensitive_idx ON ml.nft_issuance (ticker text_pattern_ops);"
        )
        .await?;

        self.just_execute(
            "CREATE TABLE ml.coin_or_token_decimals (
                    coin_or_token_id bytea NOT NULL,
                    block_height bigint NOT NULL,
                    number_of_decimals smallint NOT NULL,
                    PRIMARY KEY (coin_or_token_id)
                );",
        )
        .await?;

        // index for reorgs
        self.just_execute(
            "CREATE INDEX coin_or_token_decimals_block_height ON ml.coin_or_token_decimals (block_height DESC);",
        )
        .await?;

        self.just_execute(
            "CREATE TABLE ml.statistics (
            statistic TEXT NOT NULL,
            coin_or_token_id bytea NOT NULL,
            block_height bigint NOT NULL,
            amount bytea NOT NULL,
            PRIMARY KEY (statistic, coin_or_token_id, block_height)
        );",
        )
        .await?;

        // index for reorgs
        self.just_execute(
            "CREATE INDEX statistics_block_height ON ml.statistics (block_height DESC);",
        )
        .await?;

        self.just_execute(
            "CREATE TABLE ml.orders (
                    order_id TEXT NOT NULL,
                    block_height bigint NOT NULL,
                    creation_block_height bigint NOT NULL,
                    initially_asked TEXT NOT NULL,
                    ask_balance TEXT NOT NULL,
                    ask_currency bytea NOT NULL,
                    initially_given TEXT NOT NULL,
                    give_balance TEXT NOT NULL,
                    give_currency bytea NOT NULL,
                    next_nonce bytea NOT NULL,
                    conclude_destination bytea NOT NULL,
                    frozen BOOLEAN NOT NULL,
                    concluded BOOLEAN NOT NULL,
                    PRIMARY KEY (order_id, block_height)
                );",
        )
        .await?;

        // Index for searching for trading pairs
        self.just_execute(
            "CREATE INDEX orders_currencies_index ON ml.orders (ask_currency, give_currency);",
        )
        .await?;

        // Latest state of every pool; maintained alongside ml.pool_data by the scanner so
        // that the pool listings do not have to derive the newest state of each pool from
        // the full versioned history (which is touched at every PoS block).
        self.just_execute(
            "CREATE TABLE ml.latest_pool_data_cache (
                    pool_id TEXT COLLATE \"C\" NOT NULL,
                    block_height bigint NOT NULL,
                    creation_block_height bigint NOT NULL,
                    staker_balance NUMERIC NOT NULL,
                    data bytea NOT NULL,
                    PRIMARY KEY (pool_id)
                );",
        )
        .await?;

        // index for the keyset pagination of the pool listing (by creation height)
        self.just_execute(
            "CREATE INDEX latest_pool_data_created_index
                ON ml.latest_pool_data_cache (creation_block_height DESC, pool_id DESC);",
        )
        .await?;

        // index for the pool listing sorted by pledge; includes the tie-break column
        // so the listing's ORDER BY is index-satisfiable (matching
        // latest_pool_data_created_index)
        self.just_execute(
            "CREATE INDEX latest_pool_data_staker_balance_index
                ON ml.latest_pool_data_cache (staker_balance DESC, pool_id DESC);",
        )
        .await?;

        // index for reorgs
        self.just_execute(
            "CREATE INDEX latest_pool_data_block_height_index
                ON ml.latest_pool_data_cache (block_height DESC);",
        )
        .await?;

        // Latest balance of every (address, asset) pair as an orderable numeric amount;
        // maintained alongside ml.address_balance by the scanner so that the top holders
        // listing can be served by an index scan instead of decoding every balance.
        self.just_execute(
            "CREATE TABLE ml.address_amount (
                    address TEXT COLLATE \"C\" NOT NULL,
                    coin_or_token_id bytea NOT NULL,
                    block_height bigint NOT NULL,
                    amount NUMERIC NOT NULL,
                    PRIMARY KEY (address, coin_or_token_id)
                );",
        )
        .await?;

        // index for the keyset pagination of the holders listing
        self.just_execute(
            "CREATE INDEX address_amount_top_holders_index
                ON ml.address_amount (coin_or_token_id, amount DESC, address DESC);",
        )
        .await?;

        // index for reorgs
        self.just_execute(
            "CREATE INDEX address_amount_block_height ON ml.address_amount (block_height DESC);",
        )
        .await?;

        // Latest state of every order; maintained alongside ml.orders by the scanner so
        // that the order book does not have to derive the newest state of each order from
        // the full versioned history.
        self.just_execute(
            "CREATE TABLE ml.latest_orders_cache (
                    order_id TEXT COLLATE \"C\" NOT NULL,
                    block_height bigint NOT NULL,
                    creation_block_height bigint NOT NULL,
                    ask_currency bytea NOT NULL,
                    ask_balance NUMERIC NOT NULL,
                    give_currency bytea NOT NULL,
                    give_balance NUMERIC NOT NULL,
                    frozen BOOLEAN NOT NULL,
                    conclude_destination bytea NOT NULL,
                    concluded BOOLEAN NOT NULL,
                    PRIMARY KEY (order_id)
                );",
        )
        .await?;

        self.just_execute(ORDER_OWNER_INDEX).await?;

        // index for the order book pair lookups; the trailing columns cover the
        // book read's ordering (deepest ask first, encoded order id as tie-break) so
        // no separate sort of the pair's live orders is needed
        self.just_execute(
            "CREATE INDEX latest_orders_currencies_index
                ON ml.latest_orders_cache (ask_currency, give_currency, ask_balance DESC, order_id DESC);",
        )
        .await?;

        // index for reorgs
        self.just_execute(
            "CREATE INDEX latest_orders_block_height_index ON ml.latest_orders_cache (block_height DESC);",
        )
        .await?;

        // Append-only log of stream events for real-time clients; the primary key index also
        // serves the `WHERE id > $1 ORDER BY id` reads of the event pump.
        self.just_execute(
            "CREATE TABLE ml.emitted_events (
                id BIGSERIAL PRIMARY KEY,
                kind TEXT NOT NULL,
                payload JSONB NOT NULL
            );",
        )
        .await?;

        logging::log::info!("Done creating database tables");

        Ok(())
    }

    async fn drop_tables(&mut self) -> Result<(), ApiServerStorageError> {
        logging::log::info!("Dropping database tables");

        // drop any legacy tables from before version 8
        self.just_execute("DROP TABLE IF EXISTS ml_misc_data CASCADE;").await?;
        self.just_execute("DROP TABLE IF EXISTS ml_transactions CASCADE;").await?;
        self.just_execute("DROP TABLE IF EXISTS ml_address_balance CASCADE;").await?;
        self.just_execute("DROP TABLE IF EXISTS ml_address_locked_balance CASCADE;")
            .await?;
        self.just_execute("DROP TABLE IF EXISTS ml_address_transactions CASCADE;")
            .await?;
        self.just_execute("DROP TABLE IF EXISTS ml_utxo CASCADE;").await?;
        self.just_execute("DROP TABLE IF EXISTS ml_locked_utxo CASCADE;").await?;
        self.just_execute("DROP TABLE IF EXISTS ml_block_aux_data CASCADE;").await?;
        self.just_execute("DROP TABLE IF EXISTS ml_pool_data CASCADE;").await?;
        self.just_execute("DROP TABLE IF EXISTS ml_delegations CASCADE;").await?;
        self.just_execute("DROP TABLE IF EXISTS ml_fungible_token CASCADE;").await?;
        self.just_execute("DROP TABLE IF EXISTS ml_nft_issuance CASCADE;").await?;
        self.just_execute("DROP TABLE IF EXISTS ml_genesis CASCADE;").await?;
        self.just_execute("DROP TABLE IF EXISTS ml_blocks CASCADE;").await?;

        // drop the new ml schema since version 8
        self.just_execute("DROP SCHEMA IF EXISTS ml CASCADE;").await?;

        logging::log::info!("Done dropping database tables");

        Ok(())
    }

    /// The height through which the secondary history tables are complete;
    /// `None` when no fast catch-up has deferred them. See the scanner-lib
    /// backfill pass.
    pub async fn secondary_indexed_height(
        &mut self,
    ) -> Result<Option<BlockHeight>, ApiServerStorageError> {
        let row = self
            .tx
            .query_opt(
                "SELECT value FROM ml.misc_data WHERE name = 'secondary_indexed_height';",
                &[],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let Some(bytes) = row.map(|row| row.get::<_, Vec<u8>>(0)) else {
            return Ok(None);
        };
        let bytes: [u8; 8] = bytes.try_into().map_err(|_| {
            ApiServerStorageError::DeserializationError(
                "Invalid secondary indexed height stored in the database".to_owned(),
            )
        })?;
        Ok(Some(BlockHeight::new(u64::from_be_bytes(bytes))))
    }

    /// Records the height through which the secondary history tables are
    /// complete.
    pub async fn set_secondary_indexed_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let bytes = u64::to_be_bytes(block_height.into_int()).to_vec();
        self.tx
            .execute(
                "INSERT INTO ml.misc_data (name, value) VALUES ('secondary_indexed_height', $1)
                 ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value;",
                &[&bytes],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;
        Ok(())
    }

    /// The `(transaction id, global index)` pairs of all transactions owned by
    /// the main-chain block at `block_height`, ascending by index.
    pub async fn get_block_transaction_indices(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<Vec<(Id<Transaction>, u64)>, ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;
        let rows = self
            .tx
            .query(
                "SELECT t.transaction_id, t.tx_global_index
                 FROM ml.transactions t
                 JOIN ml.blocks b ON t.owning_block_id = b.block_id
                 WHERE b.block_height = $1
                 ORDER BY t.tx_global_index ASC;",
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let mut result = Vec::with_capacity(rows.len());
        for row in rows {
            let tx_id_bytes: Vec<u8> = row.get(0);
            let index: i64 = row.get(1);
            let tx_id =
                Id::<Transaction>::decode_all(&mut tx_id_bytes.as_slice()).map_err(|_| {
                    ApiServerStorageError::DeserializationError(
                        "Invalid transaction id in transactions table".to_owned(),
                    )
                })?;
            result.push((
                tx_id,
                u64::try_from(index).map_err(|_| {
                    ApiServerStorageError::DeserializationError(
                        "Invalid transaction global index".to_owned(),
                    )
                })?,
            ));
        }
        Ok(result)
    }

    pub async fn initialize_database(
        &mut self,
        chain_config: &ChainConfig,
    ) -> Result<(), ApiServerStorageError> {
        self.create_tables().await?;

        let timestamp =
            Self::block_time_to_postgres_friendly(chain_config.genesis_block().timestamp())?;
        // Insert row to the table
        self.tx
            .execute(
                "INSERT INTO ml.misc_data (name, value) VALUES ($1, $2)",
                &[&VERSION_STR, &CURRENT_STORAGE_VERSION.encode()],
            )
            .await
            .map_err(|e| ApiServerStorageError::InitializationError(e.to_string()))?;

        self.tx
            .execute(
                "INSERT INTO ml.genesis (block_height, block_id, block_timestamp, block_data) VALUES ($1, $2, $3, $4)",
                &[
                    &(0i64),
                    &chain_config.genesis_block_id().encode(),
                    &timestamp,
                    &chain_config.genesis_block().encode(),
                ],
            )
            .await
            .map_err(|e| ApiServerStorageError::InitializationError(e.to_string()))?;

        let coin_or_token_id = CoinOrTokenId::Coin;
        self.tx
            .execute(
                "INSERT INTO ml.coin_or_token_decimals (coin_or_token_id, block_height, number_of_decimals) VALUES ($1, $2, $3);",
                &[&coin_or_token_id.encode(), &0_i64, &(chain_config.coin_decimals() as i16)],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn reinitialize_database(
        &mut self,
        chain_config: &ChainConfig,
    ) -> Result<(), ApiServerStorageError> {
        self.drop_tables().await?;

        self.initialize_database(chain_config).await?;

        Ok(())
    }

    pub async fn get_main_chain_block_id(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<Option<Id<Block>>, ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        let row = self
            .tx
            .query_opt(
                "SELECT block_id FROM ml.blocks WHERE block_height = $1;",
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let data = match row {
            Some(d) => d,
            None => return Ok(None),
        };

        let data: Vec<u8> = data.get(0);

        let block_id = Id::<Block>::decode_all(&mut data.as_slice()).map_err(|e| {
            ApiServerStorageError::DeserializationError(format!(
                "Block id deserialization failed: {}",
                e
            ))
        })?;

        Ok(Some(block_id))
    }

    pub async fn del_transactions_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        // The disconnected transactions are found through the owning blocks'
        // heights, which `del_main_chain_blocks_above_height` resets to NULL;
        // this delete must run while the heights are still in place.
        self.tx
            .execute(
                "DELETE FROM ml.transactions
                WHERE owning_block_id IN (
                    SELECT block_id FROM ml.blocks WHERE block_height > $1
                );",
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn del_block_aux_data_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        // The same height-reset ordering constraint as
        // `del_transactions_above_height` above.
        self.tx
            .execute(
                "DELETE FROM ml.block_aux_data
                WHERE block_id IN (
                    SELECT block_id FROM ml.blocks WHERE block_height > $1
                );",
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn del_main_chain_blocks_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        self.tx
            .execute(
                "UPDATE ml.blocks
                SET block_height = NULL
                WHERE block_height > $1;",
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn get_block(
        &mut self,
        block_id: Id<Block>,
    ) -> Result<Option<BlockInfo>, ApiServerStorageError> {
        let row = self
            .tx
            .query_opt(
                "SELECT block_data, block_height FROM ml.blocks WHERE block_id = $1;",
                &[&block_id.encode()],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let row = match row {
            Some(d) => d,
            None => return Ok(None),
        };

        let data: Vec<u8> = row.get(0);
        let height: Option<i64> = row.get(1);
        let height = height.map(|h| BlockHeight::new(h as u64));

        let block = BlockWithExtraData::decode_all(&mut data.as_slice()).map_err(|e| {
            ApiServerStorageError::DeserializationError(format!(
                "Block {} deserialization failed: {}",
                block_id, e
            ))
        })?;

        Ok(Some(BlockInfo { block, height }))
    }

    pub async fn get_block_range_from_time_range(
        &mut self,
        time_range: (BlockTimestamp, BlockTimestamp),
    ) -> Result<(BlockHeight, BlockHeight), ApiServerStorageError> {
        let from = Self::block_time_to_postgres_friendly(time_range.0)?;
        let to = Self::block_time_to_postgres_friendly(time_range.1)?;
        let row = self
            .tx
            .query_one(
                r"
                SELECT COALESCE(MIN(block_height), 0), COALESCE(MAX(block_height), 0)
                FROM ml.blocks
                WHERE block_timestamp BETWEEN $1 AND $2 AND block_height IS NOT NULL
                ;",
                &[&from, &to],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let from_height: i64 = row.get(0);
        let to_height: i64 = row.get(1);

        Ok((
            BlockHeight::new(from_height as u64),
            BlockHeight::new(to_height as u64),
        ))
    }

    pub async fn set_mainchain_block(
        &mut self,
        block_id: Id<Block>,
        block_height: BlockHeight,
        block: &BlockWithExtraData,
    ) -> Result<(), ApiServerStorageError> {
        logging::log::debug!("Inserting block with id: {:?}", block_id);
        let height = Self::block_height_to_postgres_friendly(block_height)?;
        let timestamp = Self::block_time_to_postgres_friendly(block.block.timestamp())?;

        // Note: we need to update the block height on conflict, because the block may have been
        // added as a stale one in the past, in which case its block_height hasn't been set.
        // Regarding the rest of the columns, updating them on conflict makes no sense from the
        // consensus point of view, because the data, if calculated correctly, can never change,
        // provided that the block id stays the same. However, this is a low-level db call,
        // so it'd be better if the caller decides what data can change and what can't.
        // Also, this way it's consistent with the in-memory implementation.
        self.tx
            .execute(
                "INSERT INTO ml.blocks (block_id, block_height, block_timestamp, block_data)
                    VALUES ($1, $2, $3, $4)
                    ON CONFLICT (block_id) DO UPDATE
                    SET block_height = $2, block_timestamp = $3, block_data = $4;",
                &[&block_id.encode(), &height, &timestamp, &block.encode()],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn get_delegation(
        &mut self,
        delegation_id: DelegationId,
        chain_config: &ChainConfig,
    ) -> Result<Option<Delegation>, ApiServerStorageError> {
        self.get_delegation_at_or_below_height(delegation_id, None, chain_config).await
    }

    /// Returns the delegation state as of `max_height`: the latest `ml.delegations`
    /// history row with `block_height <= max_height` (`None` means unbounded).
    ///
    /// Note this reads the history table directly and deliberately bypasses
    /// `ml.latest_delegations_cache`, which only ever reflects the latest state.
    pub async fn get_delegation_at_or_below_height(
        &mut self,
        delegation_id: DelegationId,
        max_height: Option<BlockHeight>,
        chain_config: &ChainConfig,
    ) -> Result<Option<Delegation>, ApiServerStorageError> {
        let delegation_id = Address::new(chain_config, delegation_id)
            .map_err(|_| ApiServerStorageError::AddressableError)?;
        let max_height = max_height.map(Self::block_height_to_postgres_friendly).transpose()?;
        let row = self
            .tx
            .query_opt(
                r#"
                SELECT pool_id, balance, spend_destination, next_nonce, creation_block_height
                FROM ml.delegations
                WHERE delegation_id = $1 AND ($2::bigint IS NULL OR block_height <= $2)
                ORDER BY block_height DESC
                LIMIT 1;
                "#,
                &[&delegation_id.as_str(), &max_height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let data = match row {
            Some(d) => d,
            None => return Ok(None),
        };

        let pool_id: String = data.get(0);
        let pool_id = Address::<PoolId>::from_string(chain_config, &pool_id)
            .map_err(|e| {
                ApiServerStorageError::DeserializationError(format!(
                    "invalid pool id {pool_id}: {e}"
                ))
            })?
            .into_object();
        let balance: String = data.get(1);
        let spend_destination: Vec<u8> = data.get(2);
        let next_nonce: Vec<u8> = data.get(3);
        let creation_block_height: i64 = data.get(4);

        let balance = Amount::from_fixedpoint_str(&balance, 0).ok_or_else(|| {
            ApiServerStorageError::DeserializationError(format!(
                "Delegation {delegation_id} Deserialization failed invalid balance {balance}"
            ))
        })?;

        let spend_destination = Destination::decode_all(&mut spend_destination.as_slice())
            .map_err(|e| {
                ApiServerStorageError::DeserializationError(format!(
                    "Delegation {} deserialization failed: {}",
                    delegation_id, e
                ))
            })?;

        let next_nonce = AccountNonce::decode_all(&mut next_nonce.as_slice()).map_err(|e| {
            ApiServerStorageError::DeserializationError(format!(
                "Delegation {} deserialization failed: {}",
                delegation_id, e
            ))
        })?;

        let delegation = Delegation::new(
            BlockHeight::new(creation_block_height as u64),
            spend_destination,
            pool_id,
            balance,
            next_nonce,
        );
        Ok(Some(delegation))
    }

    pub async fn get_delegations_from_address(
        &mut self,
        address: &Destination,
        max_rows: u32,
        chain_config: &ChainConfig,
    ) -> Result<Vec<(DelegationId, Delegation)>, ApiServerStorageError> {
        let max_rows = max_rows as i64;
        let rows = self
            .tx
            .query(
                r#"
                SELECT delegation_id, pool_id, balance, spend_destination, next_nonce, creation_block_height
                FROM ml.latest_delegations_cache
                WHERE spend_destination = $1
                ORDER BY delegation_id
                LIMIT $2;
                "#,
                &[&address.encode(), &max_rows],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        rows.into_iter()
            .map(|row| {
                let delegation_id: String = row.get(0);
                let delegation_id =
                    Address::<DelegationId>::from_string(chain_config, &delegation_id)
                        .map_err(|e| {
                            ApiServerStorageError::DeserializationError(format!(
                                "invalid delegation id {delegation_id}: {e}"
                            ))
                        })?
                        .into_object();
                let pool_id: String = row.get(1);
                let pool_id = Address::<PoolId>::from_string(chain_config, &pool_id)
                    .map_err(|e| {
                        ApiServerStorageError::DeserializationError(format!(
                            "invalid pool id {pool_id}: {e}"
                        ))
                    })?
                    .into_object();
                let balance: String = row.get(2);
                let spend_destination: Vec<u8> = row.get(3);
                let next_nonce: Vec<u8> = row.get(4);
                let creation_block_height: i64 = row.get(5);

                let balance = Amount::from_fixedpoint_str(&balance, 0).ok_or_else(|| {
                    ApiServerStorageError::DeserializationError(format!(
                "Delegation {delegation_id} Deserialization failed invalid balance {balance}"
                    ))
                })?;

                let spend_destination = Destination::decode_all(&mut spend_destination.as_slice())
                    .map_err(|e| {
                        ApiServerStorageError::DeserializationError(format!(
                            "Delegation deserialization failed: {e}",
                        ))
                    })?;

                let next_nonce =
                    AccountNonce::decode_all(&mut next_nonce.as_slice()).map_err(|e| {
                        ApiServerStorageError::DeserializationError(format!(
                            "Delegation deserialization failed: {e}",
                        ))
                    })?;

                let delegation = Delegation::new(
                    BlockHeight::new(creation_block_height as u64),
                    spend_destination,
                    pool_id,
                    balance,
                    next_nonce,
                );
                Ok((delegation_id, delegation))
            })
            .collect()
    }

    pub async fn set_delegation_at_height(
        &mut self,
        delegation_id: DelegationId,
        delegation: &Delegation,
        block_height: BlockHeight,
        chain_config: &ChainConfig,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;
        let creation_block_height =
            Self::block_height_to_postgres_friendly(delegation.creation_block_height())?;
        let pool_id = Address::new(chain_config, *delegation.pool_id())
            .map_err(|_| ApiServerStorageError::AddressableError)?;
        let delegation_id = Address::new(chain_config, delegation_id)
            .map_err(|_| ApiServerStorageError::AddressableError)?;

        self.tx
            .execute(
                r#"
                    INSERT INTO ml.latest_delegations_cache (delegation_id, block_height, pool_id, balance, spend_destination, next_nonce, creation_block_height)
                    VALUES($1, $2, $3, $4, $5, $6, $7)
                    ON CONFLICT (pool_id, delegation_id) DO UPDATE
                    SET block_height = EXCLUDED.block_height,
                    balance = EXCLUDED.balance,
                    spend_destination = EXCLUDED.spend_destination,
                    next_nonce = EXCLUDED.next_nonce,
                    creation_block_height = EXCLUDED.creation_block_height
                    WHERE ml.latest_delegations_cache.block_height <= EXCLUDED.block_height;
                "#,
                &[
                    &delegation_id.as_str(),
                    &height,
                    &pool_id.as_str(),
                    &amount_to_str(*delegation.balance()),
                    &delegation.spend_destination().encode(),
                    &delegation.next_nonce().encode(),
                    &creation_block_height,
                ],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        self.tx
            .execute(
                r#"
                    INSERT INTO ml.delegations (delegation_id, block_height, pool_id, balance, spend_destination, next_nonce, creation_block_height)
                    VALUES($1, $2, $3, $4, $5, $6, $7)
                    ON CONFLICT (delegation_id, block_height) DO UPDATE
                    SET pool_id = EXCLUDED.pool_id,
                    balance = EXCLUDED.balance,
                    spend_destination = EXCLUDED.spend_destination,
                    next_nonce = EXCLUDED.next_nonce,
                    creation_block_height = EXCLUDED.creation_block_height;
                "#,
                &[
                    &delegation_id.as_str(),
                    &height,
                    &pool_id.as_str(),
                    &amount_to_str(*delegation.balance()),
                    &delegation.spend_destination().encode(),
                    &delegation.next_nonce().encode(),
                    &creation_block_height,
                ],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn del_delegations_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        // delete the delegations from the main table
        self.tx
            .execute(
                "DELETE FROM ml.delegations WHERE block_height > $1;",
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        // delete and update the delegations from the cache table
        self.tx
            .execute(
                r#"
                WITH deleted_cache_rows AS (
                    DELETE FROM ml.latest_delegations_cache
                    WHERE block_height > $1
                    RETURNING delegation_id
                ),
                latest_delegations_for_deleted AS (
                    SELECT
                        dcr.delegation_id,
                        ld.block_height,
                        ld.creation_block_height,
                        ld.pool_id,
                        ld.balance,
                        ld.next_nonce,
                        ld.spend_destination
                    FROM deleted_cache_rows dcr
                    CROSS JOIN LATERAL (
                        SELECT
                            delegation_id,
                            block_height,
                            creation_block_height,
                            pool_id,
                            balance,
                            next_nonce,
                            spend_destination
                        FROM ml.delegations d_inner
                        WHERE d_inner.delegation_id = dcr.delegation_id
                        ORDER BY block_height DESC
                        LIMIT 1
                    ) AS ld
                )
                INSERT INTO ml.latest_delegations_cache (delegation_id, block_height, creation_block_height, pool_id, balance, next_nonce, spend_destination)
                SELECT
                    ld.delegation_id,
                    ld.block_height,
                    ld.creation_block_height,
                    ld.pool_id,
                    ld.balance,
                    ld.next_nonce,
                    ld.spend_destination
                FROM latest_delegations_for_deleted ld;
                "#,
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn del_pools_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        self.tx
            .execute(
                "DELETE FROM ml.pool_data WHERE block_height > $1;",
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        // delete and re-derive the pool rows of the latest-state cache from the versioned
        // table (a deleted row whose pool still exists below the disconnected height must
        // not be lost)
        self.tx
            .execute(
                r#"
                WITH deleted_cache_rows AS (
                    DELETE FROM ml.latest_pool_data_cache
                    WHERE block_height > $1
                    RETURNING pool_id
                ),
                latest_pool_data_for_deleted AS (
                    SELECT
                        dcr.pool_id,
                        ld.block_height,
                        created.creation_block_height,
                        ld.staker_balance,
                        ld.data
                    FROM deleted_cache_rows dcr
                    CROSS JOIN LATERAL (
                        SELECT
                            pool_id,
                            block_height,
                            staker_balance,
                            data
                        FROM ml.pool_data d_inner
                        WHERE d_inner.pool_id = dcr.pool_id
                        ORDER BY block_height DESC
                        LIMIT 1
                    ) AS ld
                    CROSS JOIN LATERAL (
                        SELECT MIN(p_min.block_height) AS creation_block_height
                        FROM ml.pool_data p_min
                        WHERE p_min.pool_id = dcr.pool_id
                    ) AS created
                )
                INSERT INTO ml.latest_pool_data_cache (pool_id, block_height, creation_block_height, staker_balance, data)
                SELECT
                    pool_id,
                    block_height,
                    creation_block_height,
                    staker_balance::numeric,
                    data
                FROM latest_pool_data_for_deleted;
                "#,
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn get_pool_block_stats(
        &self,
        pool_id: PoolId,
        block_range: (BlockHeight, BlockHeight),
        chain_config: &ChainConfig,
    ) -> Result<Option<PoolBlockStats>, ApiServerStorageError> {
        let from_height = Self::block_height_to_postgres_friendly(block_range.0)?;
        let to_height = Self::block_height_to_postgres_friendly(block_range.1)?;
        let pool_id_str = Address::new(chain_config, pool_id)
            .map_err(|_| ApiServerStorageError::AddressableError)?;
        let row = self
            .tx
            .query_one(
                r#"
                SELECT COUNT(*)
                    FROM ml.pool_data
                    WHERE pool_id = $1 AND block_height BETWEEN $2 AND $3
                    AND block_height != (SELECT COALESCE(MIN(block_height), 0) FROM ml.pool_data WHERE pool_id = $1)
                    AND staker_balance::NUMERIC != 0
                "#,
                &[&pool_id_str.as_str(), &from_height, &to_height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;
        let count: i64 = row.get(0);

        Ok(Some(PoolBlockStats {
            block_count: count as u64,
        }))
    }

    /// Returns the delegation shares of `pool_id`, at most `max_rows` entries (the
    /// ones with the smallest delegation-id string encodings), read directly from
    /// `ml.latest_delegations_cache` (one primary-key range scan per pool).
    pub async fn get_pool_delegation_shares(
        &mut self,
        pool_id: PoolId,
        max_rows: u32,
        chain_config: &ChainConfig,
    ) -> Result<BTreeMap<DelegationId, Delegation>, ApiServerStorageError> {
        let pool_id_str = Address::new(chain_config, pool_id)
            .map_err(|_| ApiServerStorageError::AddressableError)?;
        let pool_id_param = pool_id_str.as_str();
        let max_rows = max_rows as i64;
        let params: [&(dyn tokio_postgres::types::ToSql + Sync); 2] = [&pool_id_param, &max_rows];
        self.tx
            .query(
                "SELECT delegation_id, balance, spend_destination, next_nonce,
                        creation_block_height
                 FROM ml.latest_delegations_cache
                 WHERE pool_id = $1
                 ORDER BY delegation_id
                 LIMIT $2;",
                &params,
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?
            .into_iter()
            .map(|row| Self::decode_delegation_share_row(&row, chain_config, &pool_id))
            .collect()
    }

    /// Returns the delegation shares of `pool_id` as of `max_height`: for every
    /// delegation of the pool, its latest `ml.delegations` history row with
    /// `block_height <= max_height`.
    ///
    /// With `max_height: None` the latest state is read directly from
    /// `ml.latest_delegations_cache` (one primary-key range scan per pool).
    ///
    /// With a bound, the set of delegation ids is taken from
    /// `ml.latest_delegations_cache` (kept in lockstep with the history table by
    /// `set_delegation_at_height` and the rollback paths; a delegation's pool
    /// never changes after creation). For each id, a primary-key point lookup
    /// picks the newest history row at or below `max_height`, so a delegation
    /// created above `max_height` contributes no row and the cost is one index
    /// lookup per delegation instead of a scan of the pool's whole history.
    /// Replay code must use the bounded form so that connecting a block at
    /// height `h` never observes state written by blocks above `h`.
    pub async fn get_pool_delegations_at_or_below_height(
        &mut self,
        pool_id: PoolId,
        max_height: Option<BlockHeight>,
        chain_config: &ChainConfig,
    ) -> Result<BTreeMap<DelegationId, Delegation>, ApiServerStorageError> {
        let pool_id_str = Address::new(chain_config, pool_id)
            .map_err(|_| ApiServerStorageError::AddressableError)?;
        let sql = if max_height.is_none() {
            // latest state: a direct primary-key range scan of the cache; `$2` is
            // always NULL here and the condition always true, the parameter exists
            // only to keep both queries on the same two-parameter call shape
            "SELECT delegation_id, balance, spend_destination, next_nonce, creation_block_height
             FROM ml.latest_delegations_cache
             WHERE pool_id = $1 AND $2::bigint IS NULL;"
        } else {
            "SELECT d.delegation_id, d.balance, d.spend_destination, d.next_nonce,
                    d.creation_block_height
             FROM ml.latest_delegations_cache AS c
             CROSS JOIN LATERAL (
                 SELECT delegation_id, balance, spend_destination, next_nonce,
                        creation_block_height
                 FROM ml.delegations
                 WHERE delegation_id = c.delegation_id
                   AND block_height <= $2
                 ORDER BY block_height DESC
                 LIMIT 1
             ) AS d
             WHERE c.pool_id = $1;"
        };
        let pool_id_param = pool_id_str.as_str();
        let height_param = max_height.map(Self::block_height_to_postgres_friendly).transpose()?;
        let params: [&(dyn tokio_postgres::types::ToSql + Sync); 2] =
            [&pool_id_param, &height_param];
        self.tx
            .query(sql, &params)
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?
            .into_iter()
            .map(|row| Self::decode_delegation_share_row(&row, chain_config, &pool_id))
            .collect()
    }

    fn decode_delegation_share_row(
        row: &tokio_postgres::Row,
        chain_config: &ChainConfig,
        pool_id: &PoolId,
    ) -> Result<(DelegationId, Delegation), ApiServerStorageError> {
        let delegation_id_str: String = row.get(0);
        let delegation_id = Address::<DelegationId>::from_string(chain_config, &delegation_id_str)
            .map_err(|e| {
                ApiServerStorageError::DeserializationError(format!(
                    "invalid delegation id {delegation_id_str}: {e}"
                ))
            })?
            .into_object();
        let balance: String = row.get(1);
        let spend_destination: Vec<u8> = row.get(2);
        let next_nonce: Vec<u8> = row.get(3);
        let creation_block_height: i64 = row.get(4);

        let balance = Amount::from_fixedpoint_str(&balance, 0).ok_or_else(|| {
            ApiServerStorageError::DeserializationError(format!(
                "Delegation {delegation_id_str} Deserialization failed invalid balance {balance}"
            ))
        })?;
        let spend_destination = Destination::decode_all(&mut spend_destination.as_slice())
            .map_err(|e| {
                ApiServerStorageError::DeserializationError(format!(
                    "Amount for PoolId {} deserialization failed: {}",
                    pool_id, e
                ))
            })?;
        let next_nonce = AccountNonce::decode_all(&mut next_nonce.as_slice()).map_err(|e| {
            ApiServerStorageError::DeserializationError(format!(
                "Delegation {} deserialization failed: {}",
                delegation_id_str, e
            ))
        })?;

        Ok((
            delegation_id,
            Delegation::new(
                BlockHeight::new(creation_block_height as u64),
                spend_destination,
                *pool_id,
                balance,
                next_nonce,
            ),
        ))
    }

    pub async fn get_pool_data(
        &mut self,
        pool_id: PoolId,
        chain_config: &ChainConfig,
    ) -> Result<Option<PoolDataWithExtraInfo>, ApiServerStorageError> {
        self.get_pool_data_at_or_below_height(pool_id, None, chain_config).await
    }

    /// Returns the pool state as of `max_height`: the latest history row with
    /// `block_height <= max_height` (`None` means unbounded, i.e. the latest row).
    ///
    /// Replay code must use this instead of [`Self::get_pool_data`]: connecting a
    /// block at height `h` must never observe state written by blocks above `h`,
    /// otherwise rewards get credited on top of future state and the accumulated
    /// balances silently drift from the chain.
    pub async fn get_pool_data_at_or_below_height(
        &mut self,
        pool_id: PoolId,
        max_height: Option<BlockHeight>,
        chain_config: &ChainConfig,
    ) -> Result<Option<PoolDataWithExtraInfo>, ApiServerStorageError> {
        let pool_id = Address::new(chain_config, pool_id)
            .map_err(|_| ApiServerStorageError::AddressableError)?;
        let max_height = max_height.map(Self::block_height_to_postgres_friendly).transpose()?;
        self.tx
            .query_opt(
                r#"
                SELECT data
                FROM ml.pool_data
                WHERE pool_id = $1 AND ($2::bigint IS NULL OR block_height <= $2)
                ORDER BY block_height DESC
                LIMIT 1;
            "#,
                &[&pool_id.as_str(), &max_height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?
            .map_or_else(
                || Ok(None),
                |row| {
                    let pool_data: Vec<u8> = row.get(0);
                    let pool_data = PoolDataWithExtraInfo::decode_all(&mut pool_data.as_slice())
                        .map_err(|e| {
                            ApiServerStorageError::DeserializationError(format!(
                                "Pool data deserialization failed: {}",
                                e
                            ))
                        })?;

                    Ok(Some(pool_data))
                },
            )
    }

    fn decode_pool_id_and_data_rows(
        rows: Vec<tokio_postgres::Row>,
        chain_config: &ChainConfig,
    ) -> Result<Vec<(PoolId, PoolDataWithExtraInfo)>, ApiServerStorageError> {
        rows.into_iter()
            .map(
                |row| -> Result<(PoolId, PoolDataWithExtraInfo), ApiServerStorageError> {
                    let pool_id: String = row.get(0);
                    let pool_id = Address::<PoolId>::from_string(chain_config, &pool_id)
                        .map_err(|e| {
                            ApiServerStorageError::DeserializationError(format!(
                                "invalid pool id {pool_id}: {e}"
                            ))
                        })?
                        .into_object();
                    let pool_data: Vec<u8> = row.get(1);
                    let pool_data = PoolDataWithExtraInfo::decode_all(&mut pool_data.as_slice())
                        .map_err(|e| {
                            ApiServerStorageError::DeserializationError(format!(
                                "Pool data deserialization failed: {}",
                                e
                            ))
                        })?;

                    Ok((pool_id, pool_data))
                },
            )
            .collect()
    }

    pub async fn get_latest_pool_data(
        &self,
        len: u32,
        offset: u64,
        chain_config: &ChainConfig,
    ) -> Result<Vec<(PoolId, PoolDataWithExtraInfo)>, ApiServerStorageError> {
        let len = len as i64;
        let Some(offset) = Self::offset_to_bigint(offset) else {
            return Ok(Vec::new());
        };
        let rows = self
            .tx
            .query(
                r#"
                SELECT pool_id, data
                FROM ml.latest_pool_data_cache
                WHERE staker_balance != 0
                ORDER BY creation_block_height DESC, pool_id COLLATE "C" DESC
                OFFSET $1
                LIMIT $2;
            "#,
                &[&offset, &len],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Self::decode_pool_id_and_data_rows(rows, chain_config)
    }

    /// Keyset (cursor) pagination of the pool listing by creation height; the cursor is
    /// the (creation height, pool id) of the last returned pool, exclusive.
    pub async fn get_latest_pool_data_before(
        &self,
        len: u32,
        cursor: Option<(BlockHeight, PoolId)>,
        chain_config: &ChainConfig,
    ) -> Result<Vec<(BlockHeight, PoolId, PoolDataWithExtraInfo)>, ApiServerStorageError> {
        let len = len as i64;
        let rows = match cursor {
            Some((creation_height, pool_id)) => {
                let creation_height = Self::block_height_to_postgres_friendly(creation_height)?;
                let pool_id = Address::new(chain_config, pool_id)
                    .map_err(|_| ApiServerStorageError::AddressableError)?;
                self.tx
                    .query(
                        r#"
                        SELECT creation_block_height, pool_id, data
                        FROM ml.latest_pool_data_cache
                        WHERE staker_balance != 0
                            AND (creation_block_height < $1
                                OR (creation_block_height = $1
                                    AND pool_id COLLATE "C" < $2))
                        ORDER BY creation_block_height DESC, pool_id COLLATE "C" DESC
                        LIMIT $3;
                    "#,
                        &[&creation_height, &pool_id.as_str(), &len],
                    )
                    .await
                    .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?
            }
            None => self
                .tx
                .query(
                    r#"
                        SELECT creation_block_height, pool_id, data
                        FROM ml.latest_pool_data_cache
                        WHERE staker_balance != 0
                        ORDER BY creation_block_height DESC, pool_id COLLATE "C" DESC
                        LIMIT $1;
                    "#,
                    &[&len],
                )
                .await
                .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?,
        };

        rows.into_iter()
            .map(|row| -> Result<(BlockHeight, PoolId, PoolDataWithExtraInfo), ApiServerStorageError> {
                let creation_block_height: i64 = row.get(0);
                let creation_block_height = u64::try_from(creation_block_height).map_err(|_| {
                    ApiServerStorageError::DeserializationError(format!(
                        "invalid negative creation block height: {creation_block_height}"
                    ))
                })?;
                let creation_block_height = BlockHeight::new(creation_block_height);
                let pool_id: String = row.get(1);
                let pool_id = Address::<PoolId>::from_string(chain_config, &pool_id)
                    .map_err(|e| {
                        ApiServerStorageError::DeserializationError(format!(
                            "invalid pool id {pool_id}: {e}"
                        ))
                    })?
                    .into_object();
                let pool_data: Vec<u8> = row.get(2);
                let pool_data = PoolDataWithExtraInfo::decode_all(&mut pool_data.as_slice()).map_err(|e| {
                    ApiServerStorageError::DeserializationError(format!(
                        "Pool data deserialization failed: {}",
                        e
                    ))
                })?;

                Ok((creation_block_height, pool_id, pool_data))
            })
            .collect()
    }

    pub async fn get_pool_data_with_largest_staker_balance(
        &self,
        len: u32,
        offset: u64,
        chain_config: &ChainConfig,
    ) -> Result<Vec<(PoolId, PoolDataWithExtraInfo)>, ApiServerStorageError> {
        let len = len as i64;
        let Some(offset) = Self::offset_to_bigint(offset) else {
            return Ok(Vec::new());
        };
        let rows = self
            .tx
            .query(
                r#"
                SELECT pool_id, data
                FROM ml.latest_pool_data_cache
                WHERE staker_balance != 0
                ORDER BY staker_balance DESC, pool_id COLLATE "C" DESC
                OFFSET $1
                LIMIT $2;
            "#,
                &[&offset, &len],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Self::decode_pool_id_and_data_rows(rows, chain_config)
    }

    pub async fn set_pool_data_at_height(
        &mut self,
        pool_id: PoolId,
        pool_data: &PoolDataWithExtraInfo,
        block_height: BlockHeight,
        chain_config: &ChainConfig,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;
        let staker_balance = pool_data.staker_balance().map_err(|err| {
            ApiServerStorageError::LowLevelStorageError(format!(
                "staker balance overflow for pool {pool_id}: {err}"
            ))
        })?;
        let amount_str = amount_to_str(staker_balance);
        let pool_id = Address::new(chain_config, pool_id)
            .map_err(|_| ApiServerStorageError::AddressableError)?;

        self.tx
            .execute(
                r#"
                    INSERT INTO ml.pool_data (pool_id, block_height, staker_balance, data)
                    VALUES ($1, $2, $3, $4)
                    ON CONFLICT (pool_id, block_height) DO UPDATE
                    SET staker_balance = $3, data = $4;
                "#,
                &[&pool_id.as_str(), &height, &amount_str, &pool_data.encode()],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        // maintain the latest-state cache used by the pool listings as the envelope of
        // the versioned table: the creation height is the lowest height the pool was
        // ever written at, the latest state is the highest one (in the normal
        // genesis-ascending scan that is simply the first and the last write). The
        // update is monotone — the same-height write of a reorg replaces the cached
        // state (the `>=` CASE branches), a late lower-height write only corrects the
        // creation height — so a pool first seen mid-history (a re-seed that started at
        // a higher height) gets its creation height corrected when the lower rows
        // arrive, matching the `MIN(block_height)` re-derivation of the rollback path
        // and the in-memory backend.
        self.tx
            .execute(
                r#"
                    INSERT INTO ml.latest_pool_data_cache (pool_id, block_height, creation_block_height, staker_balance, data)
                    VALUES ($1, $2, $2, $3::text::numeric, $4)
                    ON CONFLICT (pool_id) DO UPDATE
                    SET block_height = GREATEST(ml.latest_pool_data_cache.block_height, EXCLUDED.block_height),
                        creation_block_height = LEAST(ml.latest_pool_data_cache.creation_block_height, EXCLUDED.creation_block_height),
                        staker_balance = CASE
                            WHEN EXCLUDED.block_height >= ml.latest_pool_data_cache.block_height THEN EXCLUDED.staker_balance
                            ELSE ml.latest_pool_data_cache.staker_balance END,
                        data = CASE
                            WHEN EXCLUDED.block_height >= ml.latest_pool_data_cache.block_height THEN EXCLUDED.data
                            ELSE ml.latest_pool_data_cache.data END;
                "#,
                &[&pool_id.as_str(), &height, &amount_str, &pool_data.encode()],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    #[allow(clippy::type_complexity)]
    pub async fn get_transaction(
        &mut self,
        transaction_id: Id<Transaction>,
    ) -> Result<Option<(Id<Block>, TransactionInfo)>, ApiServerStorageError> {
        let row = self
            .tx
            .query_opt(
                // Only the transactions owned by a main-chain block are served;
                // the rows of the reorged-out blocks are deleted by
                // `del_transactions_above_height`, and the height filter below
                // guards what that cleanup may have missed.
                r#"SELECT t.owning_block_id, t.transaction_data
                 FROM ml.transactions t
                 INNER JOIN ml.blocks b ON t.owning_block_id = b.block_id
                 WHERE t.transaction_id = $1 AND b.block_height IS NOT NULL;
            "#,
                &[&transaction_id.encode()],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let data = match row {
            Some(d) => d,
            None => return Ok(None),
        };

        let block_id_data: Vec<u8> = data.get(0);
        let transaction_data: Vec<u8> = data.get(1);

        let block_id = {
            let deserialized_block_id = Id::<Block>::decode_all(&mut block_id_data.as_slice());
            deserialized_block_id.map_err(|e| {
                ApiServerStorageError::DeserializationError(format!(
                    "Block deserialization failed: {}",
                    e
                ))
            })?
        };

        let transaction =
            TransactionInfo::decode_all(&mut transaction_data.as_slice()).map_err(|e| {
                ApiServerStorageError::DeserializationError(format!(
                    "Transaction {} deserialization failed: {}",
                    transaction_id, e
                ))
            })?;

        Ok(Some((block_id, transaction)))
    }

    #[allow(clippy::type_complexity)]
    pub async fn get_transaction_with_block(
        &mut self,
        transaction_id: Id<Transaction>,
    ) -> Result<Option<(Option<BlockAuxData>, TransactionInfo)>, ApiServerStorageError> {
        let row = self
            .tx
            .query_opt(
                // Only the transactions owned by a main-chain block are served;
                // the same read guard as `get_transaction`.
                r#"
                SELECT
                    t.transaction_data,
                    b.aux_data
                FROM
                    ml.transactions t
                INNER JOIN
                    ml.blocks m ON t.owning_block_id = m.block_id
                    AND m.block_height IS NOT NULL
                LEFT JOIN
                    ml.block_aux_data b ON t.owning_block_id = b.block_id
                WHERE
                    t.transaction_id = $1;
                "#,
                &[&transaction_id.encode()],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let data = match row {
            Some(d) => d,
            None => return Ok(None),
        };

        let transaction_data: Vec<u8> = data.get(0);
        let block_data: Option<Vec<u8>> = data.get(1);

        let block_data = {
            let deserialized_block_id =
                block_data.map(|d| BlockAuxData::decode_all(&mut d.as_slice())).transpose();
            deserialized_block_id.map_err(|e| {
                ApiServerStorageError::DeserializationError(format!(
                    "Block deserialization failed: {}",
                    e
                ))
            })?
        };

        let transaction =
            TransactionInfo::decode_all(&mut transaction_data.as_slice()).map_err(|e| {
                ApiServerStorageError::DeserializationError(format!(
                    "Transaction {} deserialization failed: {}",
                    transaction_id, e
                ))
            })?;

        Ok(Some((block_data, transaction)))
    }

    pub async fn get_transactions_with_block(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<TransactionWithBlockInfo>, ApiServerStorageError> {
        let len = len as i64;
        let Some(offset) = Self::offset_to_bigint(offset) else {
            return Ok(Vec::new());
        };
        let rows = self
            .tx
            .query(
                // Main-chain membership guard: the transactions of the
                // reorged-out blocks must not appear in the listing.
                r#"
                SELECT
                    t.transaction_data,
                    b.aux_data,
                    t.tx_global_index
                FROM
                    ml.transactions t
                INNER JOIN
                    ml.block_aux_data b ON t.owning_block_id = b.block_id
                INNER JOIN
                    ml.blocks m ON t.owning_block_id = m.block_id
                    AND m.block_height IS NOT NULL
                ORDER BY t.tx_global_index DESC
                OFFSET $1
                LIMIT $2;
                "#,
                &[&offset, &len],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        rows.into_iter()
            .map(|data| {
                let transaction_data: Vec<u8> = data.get(0);
                let block_data: Vec<u8> = data.get(1);
                let tx_global_index: i64 = data.get(2);

                let block_aux =
                    BlockAuxData::decode_all(&mut block_data.as_slice()).map_err(|e| {
                        ApiServerStorageError::DeserializationError(format!(
                            "Block deserialization failed: {}",
                            e
                        ))
                    })?;

                let tx_info = TransactionInfo::decode_all(&mut transaction_data.as_slice())
                    .map_err(|e| {
                        ApiServerStorageError::DeserializationError(format!(
                            "Transaction deserialization failed: {e}"
                        ))
                    })?;

                Ok(TransactionWithBlockInfo {
                    tx_info,
                    block_aux,
                    tx_global_index: tx_global_index as u64,
                })
            })
            .collect()
    }

    pub async fn get_transactions_with_block_before_tx_global_index(
        &self,
        len: u32,
        tx_global_index: u64,
    ) -> Result<Vec<TransactionWithBlockInfo>, ApiServerStorageError> {
        let len = len as i64;
        let tx_global_index = Self::tx_global_index_to_postgres_friendly(tx_global_index)?;
        let rows = self
            .tx
            .query(
                // Main-chain membership guard: the transactions of the
                // reorged-out blocks must not appear in the listing.
                r#"
                SELECT
                    t.transaction_data,
                    b.aux_data,
                    t.tx_global_index
                FROM
                    ml.transactions t
                INNER JOIN
                    ml.block_aux_data b ON t.owning_block_id = b.block_id
                INNER JOIN
                    ml.blocks m ON t.owning_block_id = m.block_id
                    AND m.block_height IS NOT NULL
                WHERE t.tx_global_index < $1
                ORDER BY t.tx_global_index DESC
                LIMIT $2;
                "#,
                &[&tx_global_index, &len],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        rows.into_iter()
            .map(|data| {
                let transaction_data: Vec<u8> = data.get(0);
                let block_data: Vec<u8> = data.get(1);
                let tx_global_index: i64 = data.get(2);

                let block_aux =
                    BlockAuxData::decode_all(&mut block_data.as_slice()).map_err(|e| {
                        ApiServerStorageError::DeserializationError(format!(
                            "Block deserialization failed: {}",
                            e
                        ))
                    })?;

                let tx_info = TransactionInfo::decode_all(&mut transaction_data.as_slice())
                    .map_err(|e| {
                        ApiServerStorageError::DeserializationError(format!(
                            "Transaction deserialization failed: {e}"
                        ))
                    })?;

                Ok(TransactionWithBlockInfo {
                    tx_info,
                    block_aux,
                    tx_global_index: tx_global_index as u64,
                })
            })
            .collect()
    }

    pub async fn get_last_transaction_global_index(
        &self,
    ) -> Result<Option<u64>, ApiServerStorageError> {
        let row = self
            .tx
            .query_one(
                r#"
                SELECT
                    MAX(t.tx_global_index)
                FROM
                    ml.transactions t;
                "#,
                &[],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let last_tx_global_index: Option<i64> = row.get(0);

        Ok(last_tx_global_index.map(|last_tx_global_index| last_tx_global_index as u64))
    }

    pub async fn set_transaction(
        &mut self,
        transaction_id: Id<Transaction>,
        tx_global_index: u64,
        owning_block: Id<Block>,
        transaction: &TransactionInfo,
    ) -> Result<(), ApiServerStorageError> {
        logging::log::debug!(
            "Inserting transaction with id {}, owned by block {:?}",
            transaction_id,
            owning_block
        );
        let tx_global_index = Self::tx_global_index_to_postgres_friendly(tx_global_index)?;

        self.tx.execute(
                "INSERT INTO ml.transactions (transaction_id, owning_block_id, transaction_data, tx_global_index) VALUES ($1, $2, $3, $4)
                    ON CONFLICT (transaction_id) DO UPDATE
                    SET owning_block_id = $2, transaction_data = $3, tx_global_index = $4;",
                &[&transaction_id.encode(), &owning_block.encode(), &transaction.encode(), &tx_global_index]
            ).await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn get_utxo(
        &mut self,
        outpoint: UtxoOutPoint,
    ) -> Result<Option<Utxo>, ApiServerStorageError> {
        let row = self
            .tx
            .query_opt(
                "SELECT utxo, spent, block_height FROM ml.utxo WHERE outpoint = $1 ORDER BY block_height DESC LIMIT 1;",
                &[&outpoint.encode()],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let row = match row {
            Some(d) => d,
            None => return Ok(None),
        };

        let serialized_data: Vec<u8> = row.get(0);
        let spent: bool = row.get(1);
        let block_height: i64 = row.get(2);
        let spent_at_block_height = spent.then_some(BlockHeight::new(block_height as u64));

        let output =
            UtxoWithExtraInfo::decode_all(&mut serialized_data.as_slice()).map_err(|e| {
                ApiServerStorageError::DeserializationError(format!(
                    "Utxo for outpoint {:?} deserialization failed: {}",
                    outpoint, e
                ))
            })?;

        Ok(Some(Utxo::new_with_info(output, spent_at_block_height)))
    }

    /// (experimental) Batched variant of `get_utxo`; one query for all
    /// outpoints. Rows are matched back to the requested outpoints, so the
    /// result order mirrors the input order.
    pub async fn get_utxos(
        &mut self,
        outpoints: &[UtxoOutPoint],
    ) -> Result<Vec<Option<Utxo>>, ApiServerStorageError> {
        use std::collections::BTreeMap;

        if outpoints.is_empty() {
            return Ok(Vec::new());
        }

        let encoded: Vec<Vec<u8>> = outpoints.iter().map(|op| op.encode()).collect();
        // The utxo table can hold multiple versioned rows per
        // outpoint (one per height); DISTINCT ON with block_height DESC makes
        // the batched fetch pick the same newest row the single get_utxo
        // (ORDER BY block_height DESC LIMIT 1) would pick.
        let rows = self
            .tx
            .query(
                "SELECT DISTINCT ON (outpoint) outpoint, utxo, spent, block_height \
                 FROM ml.utxo WHERE outpoint = ANY($1) \
                 ORDER BY outpoint, block_height DESC;",
                &[&encoded],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let mut by_outpoint: BTreeMap<Vec<u8>, Utxo> = BTreeMap::new();
        for row in rows {
            let outpoint: Vec<u8> = row.get(0);
            let serialized_data: Vec<u8> = row.get(1);
            let spent: bool = row.get(2);
            let block_height: i64 = row.get(3);
            let spent_at_block_height = spent.then_some(BlockHeight::new(block_height as u64));

            let utxo =
                UtxoWithExtraInfo::decode_all(&mut serialized_data.as_slice()).map_err(|e| {
                    ApiServerStorageError::DeserializationError(format!(
                        "Utxo deserialization failed in batched fetch: {}",
                        e
                    ))
                })?;
            by_outpoint.insert(outpoint, Utxo::new_with_info(utxo, spent_at_block_height));
        }

        Ok(outpoints.iter().map(|op| by_outpoint.get(&op.encode()).cloned()).collect())
    }

    pub async fn get_address_available_utxos(
        &mut self,
        address: &str,
        max_rows: u32,
    ) -> Result<Vec<(UtxoOutPoint, UtxoWithExtraInfo)>, ApiServerStorageError> {
        let max_rows = max_rows as i64;
        let rows = self
            .tx
            .query(
                r#"SELECT ua.outpoint, u.utxo
                FROM ml.utxo_addresses ua
                CROSS JOIN LATERAL (
                    SELECT utxo, spent
                    FROM ml.utxo
                    WHERE outpoint = ua.outpoint
                    ORDER BY block_height DESC
                    LIMIT 1
                ) u
                WHERE ua.address = $1 AND u.spent = false
                ORDER BY ua.outpoint
                LIMIT $2;"#,
                &[&address, &max_rows],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        rows.into_iter()
            .map(|row| {
                let outpoint: Vec<u8> = row.get(0);
                let utxo: Vec<u8> = row.get(1);

                let outpoint = UtxoOutPoint::decode_all(&mut outpoint.as_slice()).map_err(|e| {
                    ApiServerStorageError::DeserializationError(format!(
                        "Outpoint for address {:?} deserialization failed: {}",
                        address, e
                    ))
                })?;

                let output = UtxoWithExtraInfo::decode_all(&mut utxo.as_slice()).map_err(|e| {
                    ApiServerStorageError::DeserializationError(format!(
                        "Utxo for address {:?} deserialization failed: {}",
                        address, e
                    ))
                })?;
                Ok((outpoint, output))
            })
            .collect()
    }

    pub async fn get_address_all_utxos(
        &self,
        address: &str,
        max_rows: u32,
    ) -> Result<Vec<(UtxoOutPoint, UtxoWithExtraInfo)>, ApiServerStorageError> {
        let max_rows = max_rows as i64;
        let rows = self
            .tx
            .query(
                r#"SELECT ua.outpoint, u.utxo
                FROM ml.utxo_addresses ua
                CROSS JOIN LATERAL (
                    SELECT utxo, spent
                    FROM ml.utxo
                    WHERE outpoint = ua.outpoint
                    ORDER BY block_height DESC
                    LIMIT 1
                ) u
                WHERE ua.address = $1 AND u.spent = false
                UNION ALL
                SELECT l.outpoint, l.utxo
                FROM ml.locked_utxo AS l
                INNER JOIN ml.utxo_addresses ua ON l.outpoint = ua.outpoint
                WHERE ua.address = $1 AND NOT EXISTS (SELECT 1 FROM ml.utxo WHERE outpoint = l.outpoint)
                ORDER BY outpoint
                LIMIT $2
                ;"#,
                &[&address, &max_rows],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        rows.into_iter()
            .map(|row| {
                let outpoint: Vec<u8> = row.get(0);
                let utxo: Vec<u8> = row.get(1);

                let outpoint = UtxoOutPoint::decode_all(&mut outpoint.as_slice()).map_err(|e| {
                    ApiServerStorageError::DeserializationError(format!(
                        "Outpoint for address {:?} deserialization failed: {}",
                        address, e
                    ))
                })?;

                let output = UtxoWithExtraInfo::decode_all(&mut utxo.as_slice()).map_err(|e| {
                    ApiServerStorageError::DeserializationError(format!(
                        "Utxo for address {:?} deserialization failed: {}",
                        address, e
                    ))
                })?;
                Ok((outpoint, output))
            })
            .collect()
    }

    /// Returns the locked UTXOs whose lock expires at `block_height` or whose
    /// time lock crossed between the two median times. The scanner re-drives
    /// this query once per connected block, so it must not degrade into a
    /// sequential scan of `ml.locked_utxo` (which retains expired rows, see
    /// the retention note on the storage-api trait method): the
    /// `locked_utxo_lock_until_block_index` and
    /// `locked_utxo_lock_until_timestamp_index` indexes serve the OR branches
    /// directly.
    pub async fn get_locked_utxos_until_now(
        &self,
        block_height: BlockHeight,
        time_range: (BlockTimestamp, BlockTimestamp),
    ) -> Result<Vec<(UtxoOutPoint, UtxoWithExtraInfo)>, ApiServerStorageError> {
        let block_height = Self::block_height_to_postgres_friendly(block_height)?;
        let from_time = Self::block_time_to_postgres_friendly(time_range.0)?;
        let to_time = Self::block_time_to_postgres_friendly(time_range.1)?;

        let rows = self
            .tx
            .query(
                r#"SELECT outpoint, utxo
                FROM ml.locked_utxo
                WHERE lock_until_block = $1 OR lock_until_timestamp > $2 AND lock_until_timestamp <= $3
                ;"#,
                &[&block_height, &from_time, &to_time],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        rows.into_iter()
            .map(|row| {
                let outpoint: Vec<u8> = row.get(0);
                let utxo: Vec<u8> = row.get(1);

                let outpoint = UtxoOutPoint::decode_all(&mut outpoint.as_slice()).map_err(|e| {
                    ApiServerStorageError::DeserializationError(format!(
                        "Outpoint deserialization failed: {e}",
                    ))
                })?;
                let output = UtxoWithExtraInfo::decode_all(&mut utxo.as_slice()).map_err(|e| {
                    ApiServerStorageError::DeserializationError(format!(
                        "Utxo deserialization failed: {e}",
                    ))
                })?;
                Ok((outpoint, output))
            })
            .collect()
    }

    pub async fn set_utxo_at_height(
        &mut self,
        outpoint: UtxoOutPoint,
        utxo: Utxo,
        addresses: &[&str],
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        logging::log::debug!("Inserting utxo {:?} for outpoint {:?}", utxo, outpoint);
        let height = Self::block_height_to_postgres_friendly(block_height)?;
        let spent = utxo.spent();

        self.tx
            .execute(
                "INSERT INTO ml.utxo (outpoint, utxo, spent, block_height) VALUES ($1, $2, $3, $4)
                    ON CONFLICT (outpoint, block_height) DO UPDATE
                    SET utxo = $2, spent = $3;",
                &[&outpoint.encode(), &utxo.utxo_with_extra_info().encode(), &spent, &height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        for address in addresses {
            self.tx
                .execute(
                    "INSERT INTO ml.utxo_addresses (outpoint, block_height, address) VALUES ($1, $2, $3)
                     ON CONFLICT (outpoint, address) DO NOTHING;",
                    &[&outpoint.encode(), &height, &address],
                )
                .await
                .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;
        }

        Ok(())
    }

    pub async fn set_locked_utxo_at_height(
        &mut self,
        outpoint: UtxoOutPoint,
        utxo: LockedUtxo,
        addresses: &[&str],
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        logging::log::debug!("Inserting utxo {:?} for outpoint {:?}", utxo, outpoint);
        let height = Self::block_height_to_postgres_friendly(block_height)?;
        let (lock_time, lock_height) = utxo.lock().into_time_and_height();
        let lock_time = lock_time.map(Self::block_time_to_postgres_friendly).transpose()?;
        let lock_height = lock_height.map(Self::block_height_to_postgres_friendly).transpose()?;

        self.tx
            .execute(
                "INSERT INTO ml.locked_utxo (outpoint, utxo, lock_until_timestamp, lock_until_block, block_height)
                    VALUES ($1, $2, $3, $4, $5);",
                &[&outpoint.encode(), &utxo.utxo_with_extra_info().encode(), &lock_time, &lock_height, &height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        for address in addresses {
            self.tx
                .execute(
                    "INSERT INTO ml.utxo_addresses (outpoint, block_height, address) VALUES ($1, $2, $3)
                     ON CONFLICT (outpoint, address) DO NOTHING;",
                    &[&outpoint.encode(), &height, &address],
                )
                .await
                .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;
        }

        Ok(())
    }

    pub async fn del_utxo_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        self.tx
            .execute("DELETE FROM ml.utxo WHERE block_height > $1;", &[&height])
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        self.tx
            .execute(
                "DELETE FROM ml.utxo_addresses WHERE block_height > $1;",
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn del_locked_utxo_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        self.tx
            .execute(
                "DELETE FROM ml.locked_utxo WHERE block_height > $1;",
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        self.tx
            .execute(
                "DELETE FROM ml.utxo_addresses WHERE block_height > $1;",
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    fn decode_ticker_utf8(bytes: &[u8], kind: &str) -> Result<String, ApiServerStorageError> {
        String::from_utf8(bytes.to_vec()).map_err(|err| {
            ApiServerStorageError::InvalidBlock(format!("invalid UTF-8 {kind} ticker: {err}"))
        })
    }

    pub async fn set_fungible_token_issuance(
        &mut self,
        token_id: TokenId,
        block_height: BlockHeight,
        issuance: FungibleTokenData,
        chain_config: &ChainConfig,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        let authority = Address::new(chain_config, issuance.authority.clone())
            .map_err(|_| ApiServerStorageError::AddressableError)?;
        let ticker = Self::decode_ticker_utf8(&issuance.token_ticker, "token")?;

        self.tx
            .execute(
                "INSERT INTO ml.fungible_token (token_id, block_height, issuance, ticker, authority) VALUES ($1, $2, $3, $4, $5);",
                &[
                    &token_id.encode(),
                    &height,
                    &issuance.encode(),
                    &ticker,
                    &authority.into_string(),
                ],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let coin_or_token_id = CoinOrTokenId::TokenId(token_id);
        self.tx
            .execute(
                "INSERT INTO ml.coin_or_token_decimals (coin_or_token_id, block_height, number_of_decimals) VALUES ($1, $2, $3);",
                &[&coin_or_token_id.encode(), &height, &(issuance.number_of_decimals as i16)],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn set_fungible_token_data(
        &mut self,
        token_id: TokenId,
        block_height: BlockHeight,
        issuance: FungibleTokenData,
        chain_config: &ChainConfig,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;
        let authority = Address::new(chain_config, issuance.authority.clone())
            .map_err(|_| ApiServerStorageError::AddressableError)?;
        let ticker = Self::decode_ticker_utf8(&issuance.token_ticker, "token")?;

        self.tx
            .execute(
                // Note: the authority is denormalized into its own (indexed)
                // column for get_fungible_tokens_by_authority; it must be
                // updated together with the payload, otherwise a same-height
                // rewrite (two token commands for one token in one block,
                // e.g. a state write followed by ChangeTokenAuthority) would
                // leave the column holding the stale authority.
                "INSERT INTO ml.fungible_token (token_id, block_height, issuance, ticker, authority) VALUES ($1, $2, $3, $4, $5)
                    ON CONFLICT (token_id, block_height) DO UPDATE
                    SET issuance = $3, ticker = $4, authority = $5;",
                &[
                    &token_id.encode(),
                    &height,
                    &issuance.encode(),
                    &ticker,
                    &authority.into_string(),
                ],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;
        Ok(())
    }

    pub async fn get_fungible_tokens_by_authority(
        &self,
        authority: Destination,
        chain_config: &ChainConfig,
    ) -> Result<Vec<TokenId>, ApiServerStorageError> {
        let authority = Address::new(chain_config, authority)
            .map_err(|_| ApiServerStorageError::AddressableError)?;
        let rows = self
            .tx
            .query(
                r#"WITH candidate AS (
                        SELECT token_id, MAX(block_height) AS block_height
                        FROM ml.fungible_token
                        WHERE authority = $1
                        GROUP BY token_id
                    )
                    SELECT c.token_id
                    FROM candidate c
                    WHERE c.block_height = (
                            SELECT MAX(block_height)
                            FROM ml.fungible_token
                            WHERE token_id = c.token_id);
                "#,
                &[&authority.into_string()],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        rows.into_iter()
            .map(|row| {
                let token_id: Vec<u8> = row.get(0);

                let token_id = TokenId::decode_all(&mut token_id.as_slice()).map_err(|e| {
                    ApiServerStorageError::DeserializationError(format!(
                        "TokenId deserialization failed: {}",
                        e
                    ))
                })?;

                Ok(token_id)
            })
            .collect()
    }

    pub async fn get_fungible_token_issuance(
        &self,
        token_id: TokenId,
    ) -> Result<Option<FungibleTokenData>, ApiServerStorageError> {
        self.get_fungible_token_issuance_at_or_below_height(token_id, None).await
    }

    /// Returns the token issuance state as of `max_height`: the latest
    /// `ml.fungible_token` history row with `block_height <= max_height`
    /// (`None` means unbounded, i.e. the latest row).
    pub async fn get_fungible_token_issuance_at_or_below_height(
        &self,
        token_id: TokenId,
        max_height: Option<BlockHeight>,
    ) -> Result<Option<FungibleTokenData>, ApiServerStorageError> {
        let max_height = max_height.map(Self::block_height_to_postgres_friendly).transpose()?;
        let row = self
            .tx
            .query_opt(
                "SELECT issuance FROM ml.fungible_token WHERE token_id = $1
                    AND ($2::bigint IS NULL OR block_height <= $2)
                    ORDER BY block_height DESC
                    LIMIT 1;",
                &[&token_id.encode(), &max_height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let row = match row {
            Some(d) => d,
            None => return Ok(None),
        };

        let serialized_data: Vec<u8> = row.get(0);

        let issuance =
            FungibleTokenData::decode_all(&mut serialized_data.as_slice()).map_err(|e| {
                ApiServerStorageError::DeserializationError(format!(
                    "Token data for token id {} deserialization failed: {}",
                    token_id, e
                ))
            })?;

        Ok(Some(issuance))
    }

    pub async fn get_token_num_decimals(
        &self,
        token_id: TokenId,
    ) -> Result<Option<u8>, ApiServerStorageError> {
        if let Some(data) = self.get_fungible_token_issuance(token_id).await? {
            return Ok(Some(data.number_of_decimals));
        }

        Ok(self.get_nft_token_issuance(token_id).await?.map(|_| 0))
    }

    pub async fn get_token_ids(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<TokenId>, ApiServerStorageError> {
        let len = len as i64;
        let Some(offset) = Self::offset_to_bigint(offset) else {
            return Ok(Vec::new());
        };
        self.tx
            .query(
                r#"
                SELECT id FROM (
                    (SELECT DISTINCT 0 AS grp, token_id AS id FROM ml.fungible_token)
                    UNION ALL
                    (SELECT DISTINCT 1, nft_id FROM ml.nft_issuance)
                ) t
                ORDER BY grp, id
                OFFSET $1
                LIMIT $2;
            "#,
                &[&offset, &len],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?
            .into_iter()
            .map(|row| -> Result<TokenId, ApiServerStorageError> {
                let token_id: Vec<u8> = row.get(0);
                let token_id = TokenId::decode_all(&mut token_id.as_slice())
                    .map_err(|_| ApiServerStorageError::AddressableError)?;
                Ok(token_id)
            })
            .collect()
    }

    pub async fn get_token_ids_by_ticker(
        &self,
        len: u32,
        offset: u64,
        ticker: &str,
    ) -> Result<Vec<TokenId>, ApiServerStorageError> {
        let len = len as i64;
        let Some(offset) = Self::offset_to_bigint(offset) else {
            return Ok(Vec::new());
        };
        let escaped_ticker = escape_for_like(ticker);
        let ticker_patern = format!("%{escaped_ticker}%");
        self.tx
            .query(
                r#"
                SELECT id FROM (
                    (SELECT DISTINCT 0 AS grp, token_id AS id
                     FROM ml.fungible_token
                     WHERE ticker ILIKE $3)
                    UNION ALL
                    (SELECT DISTINCT 1, nft_id
                     FROM ml.nft_issuance
                     WHERE ticker ILIKE $3)
                ) t
                ORDER BY grp, id
                OFFSET $1
                LIMIT $2;
            "#,
                &[&offset, &len, &ticker_patern],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?
            .into_iter()
            .map(|row| -> Result<TokenId, ApiServerStorageError> {
                let token_id: Vec<u8> = row.get(0);
                let token_id = TokenId::decode_all(&mut token_id.as_slice())
                    .map_err(|_| ApiServerStorageError::AddressableError)?;
                Ok(token_id)
            })
            .collect()
    }

    pub async fn get_statistic(
        &self,
        statistic: CoinOrTokenStatistic,
        coin_or_token_id: CoinOrTokenId,
    ) -> Result<Option<Amount>, ApiServerStorageError> {
        let row = self
            .tx
            .query_opt(
                "SELECT amount FROM ml.statistics WHERE statistic = $1 AND coin_or_token_id = $2
                    ORDER BY block_height DESC
                    LIMIT 1;",
                &[&statistic.to_string(), &coin_or_token_id.encode()],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let row = match row {
            Some(d) => d,
            None => return Ok(None),
        };

        let serialized_data: Vec<u8> = row.get(0);

        let amount = Amount::decode_all(&mut serialized_data.as_slice()).map_err(|e| {
            ApiServerStorageError::DeserializationError(format!(
                "Amount for statistic {} and coin or token id {:?} deserialization failed: {}",
                statistic, coin_or_token_id, e
            ))
        })?;

        Ok(Some(amount))
    }

    pub async fn get_all_statistic(
        &self,
        coin_or_token_id: CoinOrTokenId,
    ) -> Result<BTreeMap<CoinOrTokenStatistic, Amount>, ApiServerStorageError> {
        // Note: the newest value of each statistic is read with one indexed lookup per
        // statistic instead of a `ROW_NUMBER()` window over the whole table: the primary
        // key is (statistic, coin_or_token_id, block_height), so a lookup that filters by
        // the coin or token id alone cannot use the key prefix and degrades into a scan of
        // every historical row of the asset (the circulating supply and the staked amount
        // are touched at every PoS block, so there can be millions of such rows).
        let rows = self
            .tx
            .query(
                // DISTINCT ON picks the highest row per requested statistic; a
                // statistic with no rows at all is silently omitted from the result
                // (the endpoints treat a missing statistic as absent rather than
                // zero) — keep the endpoint defaults in sync with this behavior
                r#"
                SELECT statistic, amount
                FROM (
                    SELECT DISTINCT ON (statistic)
                        statistic, amount
                    FROM ml.statistics
                    WHERE statistic = ANY($1) AND coin_or_token_id = $2
                    ORDER BY statistic, block_height DESC
                ) AS sub;
                "#,
                &[
                    &CoinOrTokenStatistic::VARIANTS
                        .iter()
                        .map(|variant| variant.to_string())
                        .collect::<Vec<_>>(),
                    &coin_or_token_id.encode(),
                ],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        rows.into_iter()
            .map(|row| {
                let statistic: String = row.get(0);
                let serialized_amount: Vec<u8> = row.get(1);

                let amount =
                    Amount::decode_all(&mut serialized_amount.as_slice()).map_err(|e| {
                        ApiServerStorageError::DeserializationError(format!(
                            "Amount for statistic {} and coin or token id {:?} deserialization failed: {}",
                            statistic, coin_or_token_id, e
                        ))
                    })?;

                Ok((CoinOrTokenStatistic::from_str(&statistic)?, amount))
            })
            .collect()
    }

    pub async fn set_statistic(
        &mut self,
        statistic: CoinOrTokenStatistic,
        coin_or_token_id: CoinOrTokenId,
        block_height: BlockHeight,
        amount: Amount,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        self.tx
            .execute(
                "INSERT INTO ml.statistics (statistic, coin_or_token_id, block_height, amount)
                    VALUES ($1, $2, $3, $4)
                    ON CONFLICT (statistic, coin_or_token_id, block_height) DO UPDATE
                    SET amount = $4;",
                &[&statistic.to_string(), &coin_or_token_id.encode(), &height, &amount.encode()],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn del_statistics_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        self.tx
            .execute(
                "DELETE FROM ml.statistics WHERE block_height > $1;",
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn del_coin_or_token_decimals_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        self.tx
            .execute(
                "DELETE FROM ml.coin_or_token_decimals WHERE block_height > $1;",
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn get_nft_token_issuance(
        &self,
        token_id: TokenId,
    ) -> Result<Option<NftWithOwner>, ApiServerStorageError> {
        let row = self
            .tx
            .query_opt(
                "SELECT issuance, owner FROM ml.nft_issuance WHERE nft_id = $1
                    ORDER BY block_height DESC
                    LIMIT 1;",
                &[&token_id.encode()],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let row = match row {
            Some(d) => d,
            None => return Ok(None),
        };

        let serialized_data: Vec<u8> = row.get(0);
        let owner: Option<Vec<u8>> = row.get(1);

        let nft = NftIssuance::decode_all(&mut serialized_data.as_slice()).map_err(|e| {
            ApiServerStorageError::DeserializationError(format!(
                "Nft issuance data for nft id {} deserialization failed: {}",
                token_id, e
            ))
        })?;

        let owner = owner
            .map(|owner| {
                Destination::decode_all(&mut owner.as_slice()).map_err(|e| {
                    ApiServerStorageError::DeserializationError(format!(
                        "Deserialization failed for nft owner {token_id}: {e}"
                    ))
                })
            })
            .transpose()?;

        Ok(Some(NftWithOwner { nft, owner }))
    }

    pub async fn set_nft_token_issuance(
        &mut self,
        token_id: TokenId,
        block_height: BlockHeight,
        issuance: NftIssuance,
        owner: &Destination,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        let ticker = match &issuance {
            NftIssuance::V0(data) => data.metadata.ticker(),
        };
        let ticker = Self::decode_ticker_utf8(ticker, "NFT")?;

        self.tx
            .execute(
                "INSERT INTO ml.nft_issuance (nft_id, block_height, issuance, ticker, owner) VALUES ($1, $2, $3, $4, $5);",
                &[
                    &token_id.encode(),
                    &height,
                    &issuance.encode(),
                    &ticker,
                    &owner.encode()
                ],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let coin_or_token_id = CoinOrTokenId::TokenId(token_id);
        self.tx
            .execute(
                "INSERT INTO ml.coin_or_token_decimals (coin_or_token_id, block_height, number_of_decimals) VALUES ($1, $2, $3);",
                &[&coin_or_token_id.encode(), &height, &0_i16],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn del_token_issuance_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        self.tx
            .execute(
                "DELETE FROM ml.fungible_token WHERE block_height > $1;",
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn del_nft_issuance_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        self.tx
            .execute(
                "DELETE FROM ml.nft_issuance WHERE block_height > $1;",
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn get_block_aux_data(
        &mut self,
        block_id: Id<Block>,
    ) -> Result<Option<BlockAuxData>, ApiServerStorageError> {
        let row = self
            .tx
            .query_opt(
                "SELECT aux_data FROM ml.block_aux_data WHERE block_id = $1;",
                &[&block_id.encode()],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let row = match row {
            Some(d) => d,
            None => return Ok(None),
        };

        let serialized_data: Vec<u8> = row.get(0);

        let block_aux_data =
            BlockAuxData::decode_all(&mut serialized_data.as_slice()).map_err(|e| {
                ApiServerStorageError::DeserializationError(format!(
                    "Block aux data of block id {} deserialization failed: {}",
                    block_id, e
                ))
            })?;

        Ok(Some(block_aux_data))
    }

    pub async fn set_block_aux_data(
        &mut self,
        block_id: Id<Block>,
        block_aux_data: &BlockAuxData,
    ) -> Result<(), ApiServerStorageError> {
        logging::log::debug!("Inserting block aux data with block_id {}", block_id);

        // Note: we update the data on block id conflict, the reasons are the same as in set_mainchain_block.
        self.tx
            .execute(
                "INSERT INTO ml.block_aux_data (block_id, aux_data) VALUES ($1, $2)
                    ON CONFLICT (block_id) DO UPDATE
                    SET aux_data = $2;",
                &[&block_id.encode(), &block_aux_data.encode()],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn get_order(
        &self,
        order_id: OrderId,
        chain_config: &ChainConfig,
    ) -> Result<Option<Order>, ApiServerStorageError> {
        self.get_order_at_or_below_height(order_id, None, chain_config).await
    }

    /// Returns the order state as of `max_height`: the latest `ml.orders` history
    /// row with `block_height <= max_height` (`None` means unbounded, i.e. the
    /// latest row).
    pub async fn get_order_at_or_below_height(
        &self,
        order_id: OrderId,
        max_height: Option<BlockHeight>,
        chain_config: &ChainConfig,
    ) -> Result<Option<Order>, ApiServerStorageError> {
        let order_id_addr = Address::new(chain_config, order_id)
            .map_err(|_| ApiServerStorageError::AddressableError)?;
        let max_height = max_height.map(Self::block_height_to_postgres_friendly).transpose()?;
        let row = self
            .tx
            .query_opt(
                r#"
                SELECT order_id, initially_asked, ask_balance, ask_currency, initially_given, give_balance, give_currency, conclude_destination, next_nonce, creation_block_height, frozen, concluded
                FROM ml.orders
                WHERE order_id = $1 AND ($2::bigint IS NULL OR block_height <= $2)
                ORDER BY block_height DESC
                LIMIT 1;
                "#,
                &[&order_id_addr.as_str(), &max_height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let data = match row {
            Some(d) => d,
            None => return Ok(None),
        };

        let (decoded_order_id, order) = decode_order_from_row(&data, chain_config)?;
        if order_id != decoded_order_id {
            return Err(ApiServerStorageError::DeserializationError(format!(
                "order id mismatch: expected {order_id}, decoded {decoded_order_id}"
            )));
        }

        Ok(Some(order))
    }

    pub async fn set_order_at_height(
        &mut self,
        order_id: OrderId,
        order: &Order,
        block_height: BlockHeight,
        chain_config: &ChainConfig,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;
        let creation_block_height =
            Self::block_height_to_postgres_friendly(order.creation_block_height)?;
        let order_id = Address::new(chain_config, order_id)
            .map_err(|_| ApiServerStorageError::AddressableError)?;

        self.tx
            .execute(
                r#"
                    INSERT INTO ml.orders (order_id, block_height, initially_asked, ask_balance, ask_currency, initially_given, give_balance, give_currency, conclude_destination, next_nonce, creation_block_height, frozen, concluded)
                    VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
                    ON CONFLICT (order_id, block_height) DO UPDATE
                    SET initially_asked = $3, ask_balance = $4, ask_currency = $5, initially_given = $6, give_balance = $7, give_currency = $8, conclude_destination = $9, next_nonce = $10, creation_block_height = $11, frozen = $12, concluded = $13;
                "#,
                &[
                    &order_id.as_str(),
                    &height,
                    &amount_to_str(order.initially_asked),
                    &amount_to_str(order.ask_balance),
                    &order.ask_currency.encode(),
                    &amount_to_str(order.initially_given),
                    &amount_to_str(order.give_balance),
                    &order.give_currency.encode(),
                    &order.conclude_destination.encode(),
                    &order.next_nonce.encode(),
                    &creation_block_height,
                    &order.is_frozen,
                    &order.is_concluded,
                ],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        // maintain the latest-orders cache as a mirror of the latest versioned state;
        // concluded orders (both balances zeroed) are stored as well, they are filtered
        // out by the order book reads
        let ask_balance = order.ask_balance.into_atoms().to_string();
        let give_balance = order.give_balance.into_atoms().to_string();

        self.tx
            .execute(
                r#"
                    INSERT INTO ml.latest_orders_cache
                        (order_id, block_height, creation_block_height, ask_currency, ask_balance, give_currency, give_balance, frozen, conclude_destination, concluded)
                    VALUES ($1, $2, $3, $4, $5::text::numeric, $6, $7::text::numeric, $8, $9, $10)
                    ON CONFLICT (order_id) DO UPDATE
                    SET block_height = EXCLUDED.block_height,
                        creation_block_height = EXCLUDED.creation_block_height,
                        ask_currency = EXCLUDED.ask_currency,
                        ask_balance = EXCLUDED.ask_balance,
                        give_currency = EXCLUDED.give_currency,
                        give_balance = EXCLUDED.give_balance,
                        frozen = EXCLUDED.frozen,
                        conclude_destination = EXCLUDED.conclude_destination,
                        concluded = EXCLUDED.concluded
                    WHERE ml.latest_orders_cache.block_height <= EXCLUDED.block_height;
                "#,
                &[
                    &order_id.as_str(),
                    &height,
                    &creation_block_height,
                    &order.ask_currency.encode(),
                    &ask_balance,
                    &order.give_currency.encode(),
                    &give_balance,
                    &order.is_frozen,
                    &order.conclude_destination.encode(),
                    &order.is_concluded,
                ],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    pub async fn del_orders_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError> {
        let height = Self::block_height_to_postgres_friendly(block_height)?;

        self.tx
            .execute("DELETE FROM ml.orders WHERE block_height > $1;", &[&height])
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        // roll back the latest-orders cache rows of the disconnected blocks; the cache is
        // a mirror of the latest versioned state (concluded orders included, filtered by
        // the order book reads), so the surviving versioned history of every order with a
        // deleted cache row fully determines its restored state.
        //
        // No ON CONFLICT clause is needed: `order_id` is the primary key of the cache
        // table and the deleting CTE returns each affected order exactly once, so the
        // lateral join inserts at most one row per order. The lateral join can also
        // produce NO row for a deleted cache row only if that order has no surviving
        // versioned history at all — impossible in practice, because every cache row is
        // written from a versioned row (the upsert's `WHERE block_height <=
        // EXCLUDED.block_height` guard keeps one cache row per order), and rollback
        // heights only ever move to heights where the versioned rows already exist.
        self.tx
            .execute(
                r#"
                    WITH deleted_cache_rows AS (
                        DELETE FROM ml.latest_orders_cache WHERE block_height > $1 RETURNING order_id
                    )
                    INSERT INTO ml.latest_orders_cache
                        (order_id, block_height, creation_block_height, ask_currency, ask_balance, give_currency, give_balance, frozen, conclude_destination, concluded)
                    SELECT
                        o.order_id, o.block_height, o.creation_block_height, o.ask_currency,
                        o.ask_balance::numeric, o.give_currency, o.give_balance::numeric, o.frozen,
                        o.conclude_destination, o.concluded
                    FROM deleted_cache_rows d
                    CROSS JOIN LATERAL (
                        SELECT
                            o.order_id, o.block_height, o.creation_block_height,
                            o.ask_currency, o.ask_balance, o.give_currency,
                            o.give_balance, o.frozen, o.conclude_destination, o.concluded
                        FROM ml.orders o
                        WHERE o.order_id = d.order_id
                        ORDER BY o.block_height DESC
                        LIMIT 1
                    ) o;
                "#,
                &[&height],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }

    /// Remaining balances of the live (not concluded, not frozen) orders of a trading
    /// pair, as (ask_balance, give_balance) pairs, ordered by ask balance (descending,
    /// ties broken by the order id in descending byte order); capped at
    /// [`ORDER_BOOK_MAX_ORDERS`] entries, `has_more` reports truncation.
    pub async fn get_order_book_entries(
        &self,
        ask_currency: CoinOrTokenId,
        give_currency: CoinOrTokenId,
    ) -> Result<(Vec<(Amount, Amount)>, bool), ApiServerStorageError> {
        let ask_currency = ask_currency.encode();
        let give_currency = give_currency.encode();
        // one extra row detects truncation
        let cap = ORDER_BOOK_MAX_ORDERS as i64 + 1;

        // NOTE: the select ALIASES the text casts (ask_balance_text,
        // give_balance_text). A bare `ask_balance::text` output column would be
        // named `ask_balance`, and ORDER BY resolves a bare name to the OUTPUT
        // column first — sorting by the TEXT representation of the atoms
        // instead of the numeric value (lexicographic order, e.g. '99' before
        // '100' or before '1000000000000000000'). The alias keeps `ORDER BY
        // ask_balance` bound to the numeric input column, matching the
        // in-memory backend and the ask_balance index ordering (the row
        // parsing below is positional, so the aliases cannot drift from it).
        let rows = self
            .tx
            .query(
                r#"
                    SELECT ask_balance::text AS ask_balance_text, give_balance::text AS give_balance_text, order_id
                    FROM ml.latest_orders_cache
                    WHERE ask_currency = $1 AND give_currency = $2
                        AND frozen = FALSE
                        AND ask_balance != 0 AND give_balance != 0
                    ORDER BY ask_balance DESC, order_id DESC
                    LIMIT $3;
                "#,
                &[&ask_currency, &give_currency, &cap],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        let has_more = rows.len() > ORDER_BOOK_MAX_ORDERS;

        rows.into_iter()
            .take(ORDER_BOOK_MAX_ORDERS)
            .map(|row| -> Result<(Amount, Amount), ApiServerStorageError> {
                let ask_str: String = row.get(0);
                let give_str: String = row.get(1);
                let order_id: String = row.get(2);

                // fail fast on a corrupt row rather than silently returning wrong
                // balances; the message carries the offending value for diagnosis
                let ask = ask_str.parse::<u128>().map_err(|e| {
                    ApiServerStorageError::DeserializationError(format!(
                        "invalid ask balance {ask_str} for order {order_id}: {e}"
                    ))
                })?;
                let give = give_str.parse::<u128>().map_err(|e| {
                    ApiServerStorageError::DeserializationError(format!(
                        "invalid give balance {give_str} for order {order_id}: {e}"
                    ))
                })?;

                Ok((Amount::from_atoms(ask), Amount::from_atoms(give)))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(|entries| (entries, has_more))
    }

    pub async fn get_orders_by_height(
        &self,
        len: u32,
        offset: u64,
        chain_config: &ChainConfig,
    ) -> Result<Vec<(OrderId, Order)>, ApiServerStorageError> {
        let len = len as i64;
        let Some(offset) = Self::offset_to_bigint(offset) else {
            return Ok(Vec::new());
        };
        self.tx
            .query(
                r#"
                SELECT order_id, initially_asked, ask_balance, ask_currency, initially_given, give_balance, give_currency, conclude_destination, next_nonce, creation_block_height, frozen, concluded
                FROM (
                    SELECT *, ROW_NUMBER() OVER(PARTITION BY order_id ORDER BY block_height DESC) as newest
                    FROM ml.orders
                ) AS sub
                WHERE newest = 1
                ORDER BY creation_block_height DESC
                OFFSET $1
                LIMIT $2;
            "#,
                &[&offset, &len],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?
            .into_iter()
            .map(|row| -> Result<(OrderId, Order), ApiServerStorageError> {
                 decode_order_from_row(&row, chain_config)
            })
            .collect()
    }

    pub async fn get_orders_by_destination(
        &self,
        destination: &Destination,
        before: Option<(BlockHeight, String)>,
        len: u32,
        chain_config: &ChainConfig,
    ) -> Result<Vec<(OrderId, Order)>, ApiServerStorageError> {
        // An empty page from a database for a different chain is not evidence
        // that this owner has no orders.
        let genesis: Vec<u8> = self
            .tx
            .query_one("SELECT block_id FROM ml.genesis", &[])
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?
            .get(0);
        if genesis != chain_config.genesis_block_id().encode() {
            return Err(ApiServerStorageError::InvalidInitializedState(
                "Order index genesis mismatch".into(),
            ));
        }
        // Seek in the partial owner index before fetching the full order rows.
        // The cache uses C collation, matching the in-memory address byte order.
        let (height, id) = match before {
            Some((h, id)) => (Self::block_height_to_postgres_friendly(h)?, id),
            None => (i64::MAX, "~".to_owned()), // above every encoded order id
        };
        self.tx
            .query(
                r#"SELECT o.* FROM (
                SELECT order_id, block_height, creation_block_height
                FROM ml.latest_orders_cache
                WHERE conclude_destination = $1 AND NOT concluded
                  AND (creation_block_height, order_id) < ($2, $3)
                ORDER BY creation_block_height DESC, order_id DESC LIMIT $4
            ) c LEFT JOIN ml.orders o ON o.order_id = c.order_id COLLATE "default"
                AND o.block_height = c.block_height
            ORDER BY c.creation_block_height DESC, c.order_id DESC"#,
                &[&destination.encode(), &height, &id, &i64::from(len)],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?
            .into_iter()
            .map(|row| {
                // Never silently shorten a page if the cache and history diverge.
                let (id, order) = decode_order_from_row(&row, chain_config)?;
                if order.is_concluded || &order.conclude_destination != destination {
                    return Err(ApiServerStorageError::InvalidInitializedState(
                        "Inconsistent owner index".into(),
                    ));
                }
                Ok((id, order))
            })
            .collect()
    }

    pub async fn get_orders_for_trading_pair(
        &self,
        pair: (CoinOrTokenId, CoinOrTokenId),
        len: u32,
        offset: u64,
        chain_config: &ChainConfig,
    ) -> Result<Vec<(OrderId, Order)>, ApiServerStorageError> {
        let len = len as i64;
        let Some(offset) = Self::offset_to_bigint(offset) else {
            return Ok(Vec::new());
        };
        self.tx
            .query(
                r#"
                SELECT order_id, initially_asked, ask_balance, ask_currency, initially_given, give_balance, give_currency, conclude_destination, next_nonce, creation_block_height, frozen, concluded
                FROM (
                    SELECT *, ROW_NUMBER() OVER(PARTITION BY order_id ORDER BY block_height DESC) as newest
                    FROM ml.orders
                ) AS sub
                WHERE newest = 1 AND ((ask_currency = $1 AND give_currency = $2) OR (ask_currency = $2 AND give_currency = $1))
                ORDER BY creation_block_height DESC
                OFFSET $3
                LIMIT $4;
            "#,
                &[&pair.0.encode(), &pair.1.encode(), &offset, &len],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?
            .into_iter()
            .map(|row| -> Result<(OrderId, Order), ApiServerStorageError> {
                 decode_order_from_row(&row, chain_config)
            })
            .collect()
    }

    pub async fn append_stream_event(
        &mut self,
        event: &StreamEvent,
    ) -> Result<StreamEventId, ApiServerStorageError> {
        let kind = event.event_name();
        let payload = serde_json::to_string(event).map_err(|e| {
            ApiServerStorageError::LowLevelStorageError(format!(
                "Stream event serialization failed: {e}"
            ))
        })?;

        let row = self
            .tx
            .query_one(
                // Note: the payload is bound as text and cast to jsonb, because the string types
                // of the postgres driver do not serialize into the jsonb type directly.
                "INSERT INTO ml.emitted_events (kind, payload) VALUES ($1, ($2::text)::jsonb)
                    RETURNING id;",
                &[&kind, &payload],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(row.get(0))
    }

    pub async fn read_stream_events_after(
        &self,
        last_seen_id: StreamEventId,
    ) -> Result<Vec<(StreamEventId, StreamEvent)>, StreamEventReadError> {
        let rows = self
            .tx
            .query(
                // Note: the reads are batched to keep the memory use of the event pump bounded
                // regardless of the backlog size.
                "SELECT id, payload::text FROM ml.emitted_events WHERE id > $1
                    ORDER BY id ASC LIMIT $2;",
                &[&last_seen_id, &STREAM_EVENTS_READ_BATCH_SIZE],
            )
            .await
            .map_err(|e| StreamEventReadError::Other(e.to_string()))?;

        // Note: a row that cannot be decoded is surfaced to the pump as a dedicated error (so
        // that the pump can skip the event loudly instead of being permanently stalled by it):
        // the event has been durably committed alongside the data it refers to, so silently
        // dropping it would hide e.g. a reorg from the clients.
        let mut events = Vec::with_capacity(rows.len());
        for row in rows {
            let id: i64 = row.get(0);
            let payload: String = row.get(1);
            match serde_json::from_str(&payload) {
                Ok(event) => events.push((id, event)),
                Err(err) => {
                    logging::log::error!(
                        "Undecodable stream event #{id}: {err} (payload: {payload})"
                    );
                    return Err(StreamEventReadError::UndecodableEvent {
                        id,
                        error: err.to_string(),
                    });
                }
            }
        }

        Ok(events)
    }

    /// Delete the stream events that fell out of the retention window, returning the number of
    /// deleted rows.
    ///
    /// Note: the pruning is based on the consumption progress recorded by the event pump (see
    /// `update_stream_events_pump_cursor`), so that events that have not been pumped (and thus
    /// broadcast) yet are never deleted. To bound the growth of the event log before any
    /// progress has been recorded (no web server) or during a pump outage, everything below a
    /// hard limit of `STREAM_EVENTS_RETENTION_HARD_LIMIT_FACTOR * STREAM_EVENTS_RETENTION_COUNT`
    /// events is deleted regardless of the progress, with an error being logged in that case.
    pub async fn prune_stream_events(&mut self) -> Result<u64, ApiServerStorageError> {
        let row = self
            .tx
            .query_one("SELECT COALESCE(max(id), 0) FROM ml.emitted_events;", &[])
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;
        let max_id: i64 = row.get(0);

        let pump_cursor = self.stream_events_pump_cursor().await?;

        // Note: without a recorded cursor, only the hard limit bounds the log: pruning below the
        // plain retention window before the pump has recorded any progress could delete events
        // that have not been consumed yet (e.g. in a scanner-only deployment, or in the window
        // between the scanner's first commits and the pump's first cursor write).
        let retention_cutoff = max_id - STREAM_EVENTS_RETENTION_COUNT;
        let hard_cutoff =
            max_id - STREAM_EVENTS_RETENTION_COUNT * STREAM_EVENTS_RETENTION_HARD_LIMIT_FACTOR;
        let cutoff = match pump_cursor {
            Some(pump_cursor) => std::cmp::max(retention_cutoff.min(pump_cursor), hard_cutoff),
            None => hard_cutoff,
        };

        if cutoff < 0 {
            return Ok(0);
        }

        if let Some(pump_cursor) = pump_cursor
            && cutoff > pump_cursor
        {
            logging::log::error!(
                "The stream event pump is lagging behind: pruning stream events up to \
                #{cutoff} while the pump has only consumed up to #{pump_cursor}; connected \
                clients will miss the pruned events"
            );
        }

        let deleted = self
            .tx
            .execute("DELETE FROM ml.emitted_events WHERE id <= $1;", &[&cutoff])
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(deleted)
    }

    /// The stream event consumption progress recorded by the event pump, if any.
    async fn stream_events_pump_cursor(&mut self) -> Result<Option<i64>, ApiServerStorageError> {
        let row = self
            .tx
            .query_opt(
                "SELECT value FROM ml.misc_data WHERE name = $1;",
                &[&STREAM_EVENTS_PUMP_CURSOR_KEY],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        match row.map(|row| row.get::<_, Vec<u8>>(0)) {
            Some(bytes) => {
                let bytes: [u8; 8] = bytes.try_into().map_err(|_| {
                    ApiServerStorageError::DeserializationError(
                        "Invalid stream event pump cursor stored in the database".to_owned(),
                    )
                })?;
                Ok(Some(i64::from_be_bytes(bytes)))
            }
            None => Ok(None),
        }
    }

    /// The id of the most recently committed stream event, if any.
    pub async fn latest_stream_event_id(
        &mut self,
    ) -> Result<Option<StreamEventId>, ApiServerStorageError> {
        let row = self
            .tx
            .query_opt("SELECT max(id) FROM ml.emitted_events;", &[])
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(row.and_then(|row| row.get(0)))
    }

    pub async fn notify_new_stream_events(
        &mut self,
        last_event_id: StreamEventId,
    ) -> Result<(), ApiServerStorageError> {
        // Note: the notification is sent within the transaction that appends the events, so
        // Postgres delivers it only if/when that transaction commits.
        self.tx
            .execute(
                "SELECT pg_notify($1, $2::text);",
                &[&STREAM_EVENTS_NOTIFY_CHANNEL, &last_event_id.to_string()],
            )
            .await
            .map_err(|e| ApiServerStorageError::LowLevelStorageError(e.to_string()))?;

        Ok(())
    }
}

fn decode_order_from_row(
    data: &tokio_postgres::Row,
    chain_config: &ChainConfig,
) -> Result<(OrderId, Order), ApiServerStorageError> {
    let order_id: String = data
        .try_get("order_id")
        .map_err(|e| ApiServerStorageError::DeserializationError(e.to_string()))?;
    let initially_asked: String = data.get("initially_asked");
    let ask_balance: String = data.get("ask_balance");
    let ask_currency: Vec<u8> = data.get("ask_currency");
    let initially_given: String = data.get("initially_given");
    let give_balance: String = data.get("give_balance");
    let give_currency: Vec<u8> = data.get("give_currency");
    let conclude_destination: Vec<u8> = data.get("conclude_destination");
    let next_nonce: Vec<u8> = data.get("next_nonce");
    let creation_block_height: i64 = data.get("creation_block_height");
    let is_frozen: bool = data.get("frozen");

    let order_id = Address::<OrderId>::from_string(chain_config, &order_id)
        .map_err(|e| {
            ApiServerStorageError::DeserializationError(format!(
                "invalid addressable id {order_id}: {e}"
            ))
        })?
        .into_object();

    let initially_asked = Amount::from_fixedpoint_str(&initially_asked, 0).ok_or_else(|| {
            ApiServerStorageError::DeserializationError(format!(
                "Deserialization failed for order {order_id}: invalid initial ask balance {initially_asked}"
            ))
        })?;

    let ask_balance = Amount::from_fixedpoint_str(&ask_balance, 0).ok_or_else(|| {
        ApiServerStorageError::DeserializationError(format!(
            "Deserialization failed for order {order_id}: invalid ask balance {ask_balance}"
        ))
    })?;

    let ask_currency = CoinOrTokenId::decode_all(&mut ask_currency.as_slice()).map_err(|e| {
        ApiServerStorageError::DeserializationError(format!(
            "Deserialization failed for order {order_id}: {e}"
        ))
    })?;

    let initially_given = Amount::from_fixedpoint_str(&initially_given, 0).ok_or_else(|| {
            ApiServerStorageError::DeserializationError(format!(
                "Deserialization failed for order {order_id}: invalid initial give balance {initially_given}"
            ))
        })?;

    let give_balance = Amount::from_fixedpoint_str(&give_balance, 0).ok_or_else(|| {
        ApiServerStorageError::DeserializationError(format!(
            "Deserialization failed for order {order_id}: invalid give balance {give_balance}"
        ))
    })?;

    let give_currency = CoinOrTokenId::decode_all(&mut give_currency.as_slice()).map_err(|e| {
        ApiServerStorageError::DeserializationError(format!(
            "Deserialization failed for order {order_id}: {e}"
        ))
    })?;

    let conclude_destination = Destination::decode_all(&mut conclude_destination.as_slice())
        .map_err(|e| {
            ApiServerStorageError::DeserializationError(format!(
                "Deserialization failed for order {order_id}: {e}"
            ))
        })?;

    let next_nonce = AccountNonce::decode_all(&mut next_nonce.as_slice()).map_err(|e| {
        ApiServerStorageError::DeserializationError(format!(
            "Deserialization failed for order {order_id}: {e}"
        ))
    })?;

    let order = Order {
        creation_block_height: BlockHeight::new(creation_block_height as u64),
        conclude_destination,
        ask_balance,
        initially_asked,
        ask_currency,
        give_balance,
        give_currency,
        initially_given,
        is_frozen,
        is_concluded: data
            .try_get("concluded")
            .map_err(|e| ApiServerStorageError::DeserializationError(e.to_string()))?,
        next_nonce,
    };
    Ok((order_id, order))
}

fn amount_to_str(amount: Amount) -> String {
    let mut amount_str = amount.into_fixedpoint_str(0);
    let max_len = u128::MAX.to_string().len();
    if amount_str.len() < max_len {
        let zeros = "0".repeat(max_len - amount_str.len());
        amount_str = zeros + &amount_str;
    }
    amount_str
}

// Escapes a string for use in a SQL LIKE clause
fn escape_for_like(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '%' | '_' | '\\' => {
                escaped.push('\\');
                escaped.push(c);
            }
            _ => {
                escaped.push(c);
            }
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use crate::storage::storage_api::UtxoLock;
    use common::chain::timelock::OutputTimeLock;

    use super::*;

    /// Regression: a block height beyond the postgres bigint range must return a
    /// typed storage error instead of panicking, so a bad height can never abort
    /// the whole process.
    #[test]
    fn block_height_overflow_returns_typed_error() {
        let err =
            QueryFromConnection::block_height_to_postgres_friendly(BlockHeight::new(u64::MAX))
                .expect_err("an out-of-bigint-range height must be an error");
        assert_eq!(
            err,
            ApiServerStorageError::BlockHeightTooHigh(BlockHeight::new(u64::MAX))
        );
    }

    #[test]
    fn block_height_at_bigint_upper_bound_converts() {
        let height = QueryFromConnection::block_height_to_postgres_friendly(BlockHeight::new(
            i64::MAX as u64,
        ))
        .expect("i64::MAX is representable in postgres bigint");
        assert_eq!(height, i64::MAX);
    }

    /// Round trip: every expiry `UtxoLock::from_output_lock` produces for an
    /// unbounded consensus-valid lock must survive the postgres-friendly `i64`
    /// conversions; a rejected value would make `set_locked_utxo_at_height` fail
    /// for that block on every scanner restart.
    #[test]
    fn saturated_utxo_lock_expiries_round_trip_to_postgres() {
        fn assert_postgres_representable(lock: UtxoLock) {
            match lock.into_time_and_height() {
                (Some(time), None) => {
                    let stored = QueryFromConnection::block_time_to_postgres_friendly(time)
                        .expect("saturated timestamp must survive the i64 postgres conversion");
                    assert_eq!(stored, i64::MAX);
                }
                (None, Some(height)) => {
                    let stored = QueryFromConnection::block_height_to_postgres_friendly(height)
                        .expect("saturated height must survive the i64 postgres conversion");
                    assert_eq!(stored, i64::MAX);
                }
                _ => panic!("a utxo lock must carry exactly one expiry"),
            }
        }

        let one_second = BlockTimestamp::from_int_seconds(1);
        let genesis_height = BlockHeight::new(1);

        assert_postgres_representable(UtxoLock::from_output_lock(
            OutputTimeLock::ForSeconds(u64::MAX),
            one_second,
            genesis_height,
        ));
        assert_postgres_representable(UtxoLock::from_output_lock(
            OutputTimeLock::ForBlockCount(u64::MAX),
            one_second,
            genesis_height,
        ));
        assert_postgres_representable(UtxoLock::from_output_lock(
            OutputTimeLock::UntilTime(BlockTimestamp::from_int_seconds(u64::MAX)),
            one_second,
            genesis_height,
        ));
        assert_postgres_representable(UtxoLock::from_output_lock(
            OutputTimeLock::UntilHeight(BlockHeight::new(u64::MAX)),
            one_second,
            genesis_height,
        ));
    }
}
