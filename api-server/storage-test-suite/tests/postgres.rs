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

mod containers;

use std::sync::Arc;

use api_server_backend_test_suite::podman::{Container, Podman};
use api_server_common::storage::{
    impls::postgres::TransactionalApiServerPostgresStorage,
    storage_api::{ApiServerStorage, ApiServerStorageError},
};
use common::chain::{ChainConfig, config::create_unit_test_config};
use containers::with_container::ApiServerStorageWithContainer;

#[must_use]
async fn make_postgres_storage(chain_config: Arc<ChainConfig>) -> impl ApiServerStorage {
    let container = Container::PostgresFromDockerHub;

    let mut podman = Podman::new("MintlayerPostgresTest", container)
        .with_env("POSTGRES_HOST_AUTH_METHOD", "trust")
        .with_env(
            "POSTGRES_DB",
            format!("mintlayer-{}", chain_config.chain_type().name()).as_str(),
        )
        .with_port_mapping(None, 5432);

    podman.run();

    let host_port = podman.get_port_mapping(5432).unwrap();

    let storage = TransactionalApiServerPostgresStorage::new(
        "127.0.0.1",
        host_port,
        "postgres",
        None,
        None,
        4,
        chain_config.clone(),
    )
    .await
    .unwrap();

    ApiServerStorageWithContainer::new(storage, podman)
}

utils::enable_rust_backtrace!();

/// The single-writer advisory lock regression check: against one postgres
/// container, a second storage must fail to acquire the lock while the first
/// holds it, and must succeed after the guard is released.
async fn single_writer_lock_check(chain_config: Arc<ChainConfig>) {
    let mut podman = Podman::new("MintlayerPostgresTest", Container::PostgresFromDockerHub)
        .with_env("POSTGRES_HOST_AUTH_METHOD", "trust")
        .with_env(
            "POSTGRES_DB",
            format!("mintlayer-{}", chain_config.chain_type().name()).as_str(),
        )
        .with_port_mapping(None, 5432);
    podman.run();

    let host_port = podman.get_port_mapping(5432).unwrap();
    // The container needs a moment to accept connections after start; retry
    // the first storage creation (which eagerly opens its pool) until it is
    // ready, like the production daemon does across its supervision loop.
    let mut first = None;
    for _ in 0..30 {
        match TransactionalApiServerPostgresStorage::new(
            "127.0.0.1",
            host_port,
            "postgres",
            None,
            None,
            4,
            chain_config.clone(),
        )
        .await
        {
            Ok(storage) => {
                first = Some(storage);
                break;
            }
            Err(err) => {
                logging::log::warn!("postgres container not ready yet: {err}");
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
    }
    let first = first.expect("the postgres container must become ready");

    // A freshly started container resets connections for a short window
    // while its database cluster is still initializing (the pool creation
    // above can already succeed through that window); retry the first lock
    // acquisition across it, like the daemon's supervision loop would.
    let mut guard = None;
    for attempt in 0..30 {
        match first.acquire_single_writer_lock().await {
            Ok(acquired) => {
                guard = Some(acquired);
                break;
            }
            Err(err) => {
                logging::log::warn!(
                    "postgres container not ready for the lock yet (attempt {attempt}): {err}"
                );
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
    }
    let guard = guard.expect("the postgres container must become ready for the lock");

    let second = TransactionalApiServerPostgresStorage::new(
        "127.0.0.1",
        host_port,
        "postgres",
        None,
        None,
        4,
        chain_config,
    )
    .await
    .unwrap();
    match second.acquire_single_writer_lock().await {
        Err(ApiServerStorageError::InitializationError(message))
            if message.contains("single-writer lock") => {}
        Err(err) => panic!("the second writer failed with an unexpected error: {err}"),
        Ok(_) => {
            panic!("the second scanner writer must be rejected while the first holds the lock")
        }
    }

    // Releasing the guard must make the lock available again.
    drop(guard);
    second.acquire_single_writer_lock().await.unwrap();

    podman.stop();
}

fn main() {
    // Only run the test if the env var is defined
    if std::env::var("ML_CONTAINERIZED_TESTS").is_err() {
        eprintln!("Warning: Skipping Postgres containerized tests");
        return;
    }

    let chain_config = Arc::new(create_unit_test_config());

    let storage_maker = || make_postgres_storage(Arc::new(create_unit_test_config()));
    let result = api_server_backend_test_suite::run(storage_maker);

    if !result.has_failed() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            single_writer_lock_check(chain_config).await;
        });
    }

    result.exit()
}
