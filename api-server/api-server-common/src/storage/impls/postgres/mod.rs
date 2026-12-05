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

pub mod listener;
pub mod transactional;

mod queries;

pub use queries::take_postgres_statement_cache_stats;
pub use queries::take_postgres_statement_count;

use std::future::poll_fn;
use std::sync::Arc;

use bb8_postgres::PostgresConnectionManager;
use bb8_postgres::bb8::Pool;
use bb8_postgres::bb8::PooledConnection;
use common::chain::ChainConfig;
use tokio_postgres::NoTls;

use crate::storage::storage_api::ApiServerStorageError;

use self::transactional::ApiServerPostgresTransactionalRo;
use self::transactional::ApiServerPostgresTransactionalRw;

pub use self::listener::{PostgresEventListener, PostgresStreamEventSource};

pub struct TransactionalApiServerPostgresStorage {
    pool: Pool<PostgresConnectionManager<NoTls>>,
    /// The connection configuration, used to create dedicated connections, e.g. for LISTEN/NOTIFY.
    connection_config: tokio_postgres::Config,
    /// This task is responsible for rolling back failed RW/RO transactions, since closing connections are pooled
    tx_dropper_joiner: tokio::task::JoinHandle<()>,
    /// This channel is used to send transactions that are not manually rolled back to the tx_dropper task to roll them back
    db_tx_conn_sender: tokio::sync::mpsc::UnboundedSender<
        PooledConnection<'static, PostgresConnectionManager<NoTls>>,
    >,
    chain_config: Arc<ChainConfig>,
}

/// The session-level advisory lock key serializing the scanner daemons that
/// write one indexer database. The value is arbitrary; it only has to be
/// stable across builds so that every daemon contends for the same lock.
const SCANNER_SINGLE_WRITER_LOCK_KEY: i64 = 0x6D_4C_53_57;

/// The guard holding the dedicated connection that owns the session-level
/// single-writer advisory lock. Dropping it (or the process exiting, or the
/// connection dying) closes the session and releases the lock server-side.
pub struct SingleWriterGuard {
    /// Note: the connection stays alive as long as the client is not dropped;
    /// the advisory lock dies with the session.
    _client: tokio_postgres::Client,
    /// The connection driver task; without it the client's queries would
    /// never be performed (see `new_event_listener` for the same pattern).
    _driver: tokio::task::JoinHandle<()>,
}

impl Drop for TransactionalApiServerPostgresStorage {
    fn drop(&mut self) {
        // Since the whole connection pool will be destroyed, we can safely abort all connections
        self.tx_dropper_joiner.abort();
    }
}

impl TransactionalApiServerPostgresStorage {
    pub async fn new(
        host: &str,
        port: u16,
        user: &str,
        password: Option<&str>,
        database: Option<&str>,
        max_connections: u32,
        chain_config: Arc<ChainConfig>,
    ) -> Result<Self, ApiServerStorageError> {
        // The configuration is built from the discrete fields instead of a connection
        // string, so the password never exists as a string that a parse error could echo.
        let database = match database {
            Some(d) => d.to_owned(),
            None => format!("mintlayer-{}", chain_config.chain_type().name()),
        };
        let password_part = match password {
            Some(_) => crate::REDACTED,
            None => crate::UNSET_SENTINEL,
        };
        logging::log::debug!(
            "Using postgres config: host={host} port={port} user={user} password={password_part} database={database}"
        );

        let mut config = tokio_postgres::Config::new();
        config.host(host).port(port).user(user).dbname(database);
        if let Some(password) = password {
            config.password(password);
        }
        // Bound every statement a pooled session can run: the pool is small by design, and
        // unauthenticated explorer endpoints feed it directly, so one pathological query must
        // not pin a connection indefinitely. The timeout is per statement; the scanner's
        // multi-statement batches are unaffected as long as each statement stays bounded.
        config.options("--statement_timeout=60000");

        let manager = PostgresConnectionManager::new(config.clone(), NoTls);
        let pool = Pool::builder().max_size(max_connections).build(manager).await.map_err(|e| {
            ApiServerStorageError::InitializationError(format!(
                "Postgres connection pool creation error: {}",
                e
            ))
        })?;

        let (conn_tx, conn_rx) = tokio::sync::mpsc::unbounded_channel::<
            PooledConnection<'static, PostgresConnectionManager<NoTls>>,
        >();

        let tx_dropper_joiner = tokio::task::spawn(async move {
            let mut conn_rx = conn_rx;
            while let Some(conn) = conn_rx.recv().await {
                conn.batch_execute("ROLLBACK").await.unwrap_or_else(|e| {
                    logging::log::error!(
                        "CRITICAL: failed to rollback failed postgres RW transaction: {e}"
                    )
                });
            }
        });

        let result = Self {
            pool,
            connection_config: config,
            tx_dropper_joiner,
            db_tx_conn_sender: conn_tx,
            chain_config,
        };

        Ok(result)
    }

    /// Takes a session-level postgres advisory lock for the lifetime of the
    /// returned guard, enforcing the single-writer assumption of the indexer:
    /// the scan batches are read-modify-write sequences under READ COMMITTED,
    /// so two scanner daemons writing one database would silently corrupt the
    /// accounting (double-applied deltas, last-writer-wins caches). A second
    /// daemon calling this while the first holds the guard fails fast with a
    /// loud error instead of interleaving its batches.
    ///
    /// The lock is a session-level one on a dedicated connection, so it is
    /// released when the guard (or the process) is dropped, or when the
    /// connection dies. Note that the latter also means a daemon whose
    /// connection drops mid-run releases the claim; the batch-level retry
    /// with a loud log is the safety net there, not this guard.
    pub async fn acquire_single_writer_lock(
        &self,
    ) -> Result<SingleWriterGuard, ApiServerStorageError> {
        let (client, mut connection) =
            self.connection_config.connect(NoTls).await.map_err(|e| {
                ApiServerStorageError::InitializationError(format!(
                    "single-writer lock connection failed: {e}"
                ))
            })?;

        // Note: the connection driver task must be spawned before issuing any
        // queries, because the client only queues the requests and the driver
        // is the one that performs them (see `new_event_listener`).
        let driver = tokio::spawn(async move {
            // Note: the stream of messages ends when the connection is closed,
            // e.g. when the client is dropped.
            while poll_fn(|cx| connection.poll_message(cx)).await.is_some() {}
        });

        // Note: try-locks return immediately, so a blocked second daemon
        // cannot hang the startup; it fails with the error below instead.
        let row = client
            .query_one(
                "SELECT pg_try_advisory_lock($1);",
                &[&SCANNER_SINGLE_WRITER_LOCK_KEY],
            )
            .await
            .map_err(|e| {
                ApiServerStorageError::InitializationError(format!(
                    "single-writer lock query failed: {e}"
                ))
            })?;
        if !row.get::<_, bool>(0) {
            return Err(ApiServerStorageError::InitializationError(
                "another blockchain scanner daemon holds the single-writer lock on this \
                 database; refusing to run a second writer"
                    .to_owned(),
            ));
        }

        logging::log::info!("Scanner single-writer advisory lock acquired");
        Ok(SingleWriterGuard {
            _client: client,
            _driver: driver,
        })
    }

    pub async fn begin_ro_transaction(
        &self,
    ) -> Result<ApiServerPostgresTransactionalRo<'_>, ApiServerStorageError> {
        let conn = self
            .pool
            .get_owned()
            .await
            .map_err(|e| ApiServerStorageError::AcquiringConnectionFailed(e.to_string()))?;
        ApiServerPostgresTransactionalRo::from_connection(
            conn,
            self.db_tx_conn_sender.clone(),
            self.chain_config.clone(),
        )
        .await
    }

    pub async fn begin_rw_transaction(
        &self,
    ) -> Result<ApiServerPostgresTransactionalRw<'_>, ApiServerStorageError> {
        let conn = self
            .pool
            .get_owned()
            .await
            .map_err(|e| ApiServerStorageError::AcquiringConnectionFailed(e.to_string()))?;
        ApiServerPostgresTransactionalRw::from_connection(
            conn,
            self.db_tx_conn_sender.clone(),
            self.chain_config.clone(),
        )
        .await
    }
}
