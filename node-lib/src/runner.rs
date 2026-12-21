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

//! Node initialization routine.

use std::{
    fs::{File, OpenOptions},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, anyhow};
use file_rotate::{ContentLimit, FileRotate, compression::Compression, suffix::AppendCount};
use logging::Instrument as _;

use blockprod::rpc::BlockProductionRpcServer;
use chainstate::{ChainstateError, InitializationError, rpc::ChainstateRpcServer};
use chainstate_launcher::{ChainConfig, StorageBackendConfig};
use common::chain::config::{ChainType, assert_no_ignore_consensus_in_chain_config};

const RECKLESS_MODE_WARNING_BODY: &str = concat!(
    "a system crash while the initial block download is in progress can ",
    "corrupt the chainstate db (the corruption may not be detectable by the ",
    "db engine), in which case the db must be deleted and the node re-synced; ",
    "also note that the db stays unsynced for the whole duration of the ",
    "initial block download, so a slow or attacker-delayed sync extends the ",
    "at-risk window"
);
use logging::log;
use mempool::{MempoolInit, rpc::MempoolRpcServer};
use p2p::{error::P2pError, rpc::P2pRpcServer};
use rpc::rpc_creds::RpcCreds;
use test_rpc_functions::{
    empty::make_empty_rpc_test_functions, make_rpc_test_functions, rpc::RpcTestFunctionsRpcServer,
};

use crate::{
    LoggingOptions, RpcConfigFile,
    config_files::{DEFAULT_P2P_NETWORKING_ENABLED, DEFAULT_RPC_ENABLED, NodeConfigFile},
    mock_time::set_mock_time,
    node_controller::NodeController,
    options::{OptionsWithResolvedCommand, RunOptions, TopLevelOptions, default_data_dir},
};

const LOCK_FILE_NAME: &str = ".lock";
const DEFAULT_LOG_FILE_NAME: &str = "mintlayer.log";

pub enum NodeSetupResult {
    RunNode(Node),
    Bootstrap(Node, PathBuf),
    DataDirCleanedUp,
}

pub struct Node {
    manager: subsystem::Manager,
    controller: NodeController,
    lock_file: File,
}

impl Node {
    pub async fn main(self) {
        // The subsystems inherit the span that is current when the manager starts them, so the
        // manager itself has to run inside the enrichment root span. Entering the span on the
        // thread running the setup is not enough: this future may be polled on another thread,
        // depending on how the executable drives the setup future.
        self.manager.main().instrument(logging::root_span()).await;
        drop(self.lock_file);
    }

    pub fn controller(&self) -> &NodeController {
        &self.controller
    }
}

/// Initialize the node, giving caller the opportunity to add more subsystems before start.
async fn initialize(
    chain_config: ChainConfig,
    data_dir: &Path,
    node_config: NodeConfigFile,
) -> Result<(subsystem::Manager, NodeController)> {
    let chain_config = Arc::new(chain_config);

    assert_no_ignore_consensus_in_chain_config(&chain_config);

    // INITIALIZE SUBSYSTEMS

    let manager_config = subsystem::ManagerConfig::new("mintlayer").enable_signal_handlers();
    let mut manager = subsystem::Manager::new_with_config(manager_config);

    // Chainstate subsystem
    // (experimental) step 12: the node daemon enables reckless db mode
    // (no-sync commits during IBD, forced sync when IBD finishes) unless the
    // user configured it explicitly. The library default remains opt-in, so
    // this branch's behavior cannot leak through cherry-picked library code.
    let mut chainstate_config = node_config.chainstate.clone().unwrap_or_default();
    match chainstate_config.chainstate_config.enable_db_reckless_mode_in_ibd {
        None => {
            log::warn!(
                "db reckless mode is enabled by default during IBD (db sync disabled): {RECKLESS_MODE_WARNING_BODY}; \
                 set --enable-db-reckless-mode-in-ibd=false to opt out"
            );
            chainstate_config.chainstate_config.enable_db_reckless_mode_in_ibd = Some(true);
        }
        Some(true) => {
            log::warn!(
                "db reckless mode is explicitly enabled during IBD (db sync disabled): {RECKLESS_MODE_WARNING_BODY}"
            );
        }
        Some(false) => {}
    }
    let chainstate_maker = chainstate_launcher::create_chainstate_maker(
        data_dir,
        Arc::clone(&chain_config),
        chainstate_config.into(),
    )?;
    let chainstate = manager
        .add_custom_subsystem("chainstate", async move |_, shutdown_initiated_rx| {
            chainstate_maker(Some(shutdown_initiated_rx))
        });

    // Mempool subsystem
    let mempool_init = MempoolInit::new(
        Arc::clone(&chain_config),
        node_config.mempool.unwrap_or_default().into(),
        subsystem::Handle::clone(&chainstate),
        Default::default(),
    )?;
    let mempool = manager.add_custom_subsystem("mempool", |handle, _| mempool_init.init(handle));

    // P2P subsystem
    let peerdb_storage = {
        use p2p::peer_manager::peerdb::open_storage;

        let peerdb_data_dir = data_dir.join("peerdb-lmdb");
        let open_storage_backend = |data_dir| {
            // TODO: Replace Lmdb with Sqlite backend when it's ready
            storage_lmdb::Lmdb::new(
                data_dir,
                Default::default(),
                Default::default(),
                Default::default(),
            )
        };

        match open_storage(open_storage_backend(peerdb_data_dir.clone())) {
            Ok(storage) => Ok(storage),
            Err(err) => match err {
                P2pError::PeerDbStorageVersionMismatch {
                    expected_version,
                    actual_version,
                } => {
                    log::warn!(
                        "Peer db storage version mismatch, expected {}, got {}; removing the db.",
                        expected_version,
                        actual_version
                    );
                    // TODO: implement a mechanism of upgrading the db, so that the previously collected
                    // addresses are not lost.
                    std::fs::remove_dir_all(&peerdb_data_dir)?;
                    open_storage(open_storage_backend(peerdb_data_dir))
                }
                P2pError::NetworkingError(_)
                | P2pError::ProtocolError(_)
                | P2pError::DialError(_)
                | P2pError::ChannelClosed
                | P2pError::PeerError(_)
                | P2pError::SubsystemFailure
                | P2pError::ChainstateError(_)
                | P2pError::StorageFailure(_)
                | P2pError::NoiseHandshakeError(_)
                | P2pError::InvalidConfigurationValue(_)
                | P2pError::InvalidStorageState(_)
                | P2pError::MempoolError(_)
                | P2pError::ConnectionValidationFailed(_)
                | P2pError::SyncError(_) => Err(err),
            },
        }
    }?;
    let p2p_config_file = node_config.p2p.unwrap_or_default();
    let p2p = p2p::make_p2p(
        p2p_config_file.networking_enabled.unwrap_or(DEFAULT_P2P_NETWORKING_ENABLED),
        Arc::clone(&chain_config),
        Arc::new(p2p_config_file.into()),
        subsystem::Handle::clone(&chainstate),
        subsystem::Handle::clone(&mempool),
        Default::default(),
        Default::default(),
        peerdb_storage,
    )?
    .add_to_manager("p2p", &mut manager);

    // Block production
    let block_prod = manager.add_subsystem(
        "blockprod",
        blockprod::make_blockproduction(
            Arc::clone(&chain_config),
            Arc::new(node_config.blockprod.unwrap_or_default().into()),
            subsystem::Handle::clone(&chainstate),
            subsystem::Handle::clone(&mempool),
            subsystem::Handle::clone(&p2p),
            Default::default(),
        )?,
    );

    // RPC Functions for tests
    let rpc_test_functions = if chain_config.chain_type() == &ChainType::Regtest {
        // We add the test rpc functions only if we are in regtest mode
        manager.add_direct_subsystem(
            "rpc_test_functions",
            make_rpc_test_functions(Arc::clone(&chain_config)),
        )
    } else {
        // Otherwise we add empty rpc functions
        manager.add_direct_subsystem("rpc_test_functions", make_empty_rpc_test_functions())
    };

    // RPC subsystem
    let rpc_config = node_config.rpc.unwrap_or_default();
    if rpc_config.rpc_enabled.unwrap_or(DEFAULT_RPC_ENABLED) {
        let rpc = create_rpc_builder(&rpc_config, &chain_config, data_dir)?
            .with_method_list("node_list_methods")
            .register(crate::rpc::init(
                manager.make_shutdown_trigger(),
                chain_config,
            ))
            .register(block_prod.clone().into_rpc())
            .register(chainstate.clone().into_rpc())
            .register(mempool.clone().into_rpc())
            .register(p2p.clone().into_rpc())
            .register(rpc_test_functions.into_rpc())
            .build();

        let rpc = rpc.await?;
        let _rpc = manager.add_subsystem("rpc", rpc);
    };

    let controller = NodeController {
        shutdown_trigger: manager.make_shutdown_trigger(),
        chainstate: chainstate.clone(),
        block_prod: block_prod.clone(),
        mempool: mempool.clone(),
        p2p: p2p.clone(),
    };

    Ok((manager, controller))
}

fn create_rpc_builder(
    config: &RpcConfigFile,
    chain_config: &ChainConfig,
    data_dir: &Path,
) -> Result<rpc::Builder> {
    let bind_address = config
        .bind_address
        .unwrap_or_else(|| RpcConfigFile::default_bind_address(chain_config));
    let local_scanner_catch_up = config.local_scanner_catch_up.unwrap_or(false);
    // Reject an invalid bind before creating or replacing the RPC cookie file.
    let loopback = bind_address.ip().is_loopback();
    anyhow::ensure!(
        !local_scanner_catch_up || loopback,
        "Local scanner catch-up requires an authenticated loopback RPC listener"
    );
    let raises_budget = config.http_rate_limit.is_some_and(rpc::RateLimitConfig::is_above_default)
        || config.method_rate_limit.is_some_and(rpc::RateLimitConfig::is_above_default);
    anyhow::ensure!(
        !raises_budget || loopback,
        "Raised rate limits require an authenticated loopback RPC listener"
    );
    let creds = RpcCreds::new(
        data_dir,
        config.username.as_ref().map(|value| value.as_ref().as_str()),
        config.password.as_ref().map(|value| value.as_ref().as_str()),
        config.cookie_file.as_deref(),
    )?;
    Ok(rpc::Builder::new(bind_address, Some(creds))
        .with_local_scanner_catch_up(local_scanner_catch_up)
        .with_rate_limits(config.http_rate_limit, config.method_rate_limit))
}

/// Restricts the permissions of log files left by earlier versions (which may hold
/// material dumped from the command line) to owner-only. Returns per-file failures and
/// the skipped non-regular entries so the caller can report everything once logging is
/// initialized. Unix only: Windows keeps its own ACL model, so no equivalent
/// restriction is applied there.
#[cfg(unix)]
fn collect_log_permission_fix_errors(
    data_dir: &std::path::Path,
    log_file_name: &str,
) -> (
    Vec<(std::path::PathBuf, std::io::Error)>,
    Vec<std::path::PathBuf>,
) {
    use std::os::unix::fs::PermissionsExt;
    // A rotated log file carries the base name plus a dot and a numeric suffix.
    fn is_rotated_log_name(log_file_name: &str, name: &str) -> bool {
        name.strip_prefix(log_file_name).is_some_and(|suffix| {
            suffix
                .strip_prefix('.')
                .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
        })
    }
    let mut permission_fix_errors: Vec<(std::path::PathBuf, std::io::Error)> = Vec::new();
    #[cfg(unix)]
    let mut skipped_entries: Vec<std::path::PathBuf> = Vec::new();
    match std::fs::read_dir(data_dir.join("logs")) {
        // The first run has no logs directory yet.
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => permission_fix_errors.push((data_dir.join("logs"), err)),
        Ok(entries) => {
            // A failing entry yields only an io::Error without its path, so the failure
            // is reported once against the directory; later repeats add no information.
            let mut directory_read_error_reported = false;
            let mut suppressed_read_errors: usize = 0;
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(err) => {
                        if !directory_read_error_reported {
                            permission_fix_errors.push((data_dir.join("logs"), err));
                            directory_read_error_reported = true;
                        } else {
                            suppressed_read_errors += 1;
                        }
                        continue;
                    }
                };
                // Skip entries that are not regular files so the mode is normally never
                // applied through a link or to anything but a regular file; a matching
                // name left as a directory, symlink, or special file is reported below
                // instead of being silently ignored.
                let name = entry.file_name().to_string_lossy().into_owned();
                let is_matching_log_name =
                    name == log_file_name || is_rotated_log_name(log_file_name, &name);
                let is_regular_file = match entry.file_type() {
                    Ok(file_type) => file_type.is_file(),
                    Err(err) => {
                        if is_matching_log_name {
                            permission_fix_errors.push((entry.path(), err));
                        }
                        continue;
                    }
                };
                if !is_regular_file {
                    if is_matching_log_name {
                        skipped_entries.push(entry.path());
                    }
                    continue;
                }
                // Only touch the log file of this executable and its rotated variants.
                if is_matching_log_name {
                    // Anchor the identity in the directory entry itself: the inode comes
                    // from the readdir buffer, so it reflects the listing rather than the
                    // current state of the path.
                    use std::os::unix::fs::DirEntryExt;
                    let listed_ino = entry.ino();
                    // Change the mode through the path rather than an open file: chmod
                    // never blocks, while opening a path swapped in for a FIFO would wait
                    // for a writer. The pre-checks above do not follow links, but chmod
                    // itself does, so a path swapped in between the listing and this call
                    // still redirects the mode change to whatever it now references; the
                    // identity comparison below then reports the swap. Fully closing the
                    // window would need platform-specific open flags (no-follow, or
                    // non-blocking to keep the FIFO case non-blocking), which would add a
                    // platform dependency this workspace does not carry.
                    if let Err(err) = std::fs::set_permissions(
                        entry.path(),
                        std::fs::Permissions::from_mode(0o600),
                    )
                    .and_then(|()| {
                        use std::os::unix::fs::MetadataExt;
                        let current = std::fs::symlink_metadata(entry.path())?;
                        if listed_ino != current.ino() {
                            return Err(std::io::Error::other("log file changed while scanning"));
                        }
                        Ok(())
                    }) {
                        permission_fix_errors.push((entry.path(), err));
                    }
                }
            }
            if suppressed_read_errors > 0 {
                permission_fix_errors.push((
                    data_dir.join("logs"),
                    std::io::Error::other(format!(
                        "{suppressed_read_errors} further directory read failures suppressed"
                    )),
                ));
            }
        }
    }
    (permission_fix_errors, skipped_entries)
}

/// Processes options and potentially runs the node.
///
/// `default_log_filter` is the stderr filter that applies when `RUST_LOG` is not set;
/// `default_log_to_file` is whether the node logs to a file when neither the command line
/// nor the config file says.
pub async fn setup(
    options: OptionsWithResolvedCommand,
    default_log_filter: &str,
    default_log_to_file: bool,
) -> Result<NodeSetupResult> {
    let chain_config = options.command.create_chain_config()?;

    // Prepare data dir
    let data_dir = utils::default_data_dir::prepare_data_dir(
        || default_data_dir(*chain_config.chain_type()),
        options.top_level.data_dir.as_ref(),
        options.top_level.create_data_dir_if_missing,
    )
    .context("Failed to prepare data directory")?;

    // Lock data dir
    let lock_file = lock_data_dir(&data_dir)?;

    let mut options = options;

    // Bootstrapping runs with networking disabled, whatever the options and the config file say.
    // This has to happen before the config file is merged into the run options below.
    if options.top_level.import_bootstrap_file.is_some() {
        options.command.run_options_mut().p2p_networking_enabled = Some(false);
    }

    // Read the config file before initializing logging, since its `[logging]` section
    // configures the log sinks. A `--clean-data` run wipes the directory instead of starting
    // the node, so it does not need the config file (which is deleted with the rest anyway).
    let config_path = options.top_level.config_path(*chain_config.chain_type());
    let run_options = options.command.run_options();
    let mut node_config = if options.clean_data_option_set() {
        NodeConfigFile::new()?
    } else {
        NodeConfigFile::read(&chain_config, &config_path, run_options)
            .context("Failed to initialize config")?
    };

    // Init logging
    let logging_options = LoggingOptions::resolve_with_default(
        &options.top_level,
        std::mem::take(&mut node_config.logging).unwrap_or_default(),
        default_log_to_file,
    )?;
    let log_file_name = default_log_file_name();
    // Log files written by earlier versions may have wider permissions; restrict them too.
    // This best-effort hardening runs even when this invocation does not write logs to a
    // file. The scan and the mode change are separate steps, so a path swapped in between
    // is skipped or reported. Failures are reported once logging is initialized below.
    // A --clean-data-dir run deletes the whole directory, so the scan is skipped there.
    // The scan is a synchronous one-shot during startup, before the runtime serves any
    // request, so blocking the async context here is acceptable.
    #[cfg(unix)]
    let (permission_fix_errors, skipped_log_entries) = if options.clean_data_option_set() {
        (Vec::new(), Vec::new())
    } else {
        collect_log_permission_fix_errors(&data_dir, &log_file_name)
    };
    init_logging(
        &data_dir,
        default_log_filter,
        &logging_options,
        &log_file_name,
    )?;
    // The enrichment span is entered once the sinks exist and before any subsystem starts.
    logging::enter_root_span(
        utils::app_version_with_git_info!().to_semver_string(),
        chain_config.chain_type().name(),
        std::process::id(),
        logging_options.log_fields,
    );
    #[cfg(unix)]
    for (path, err) in &permission_fix_errors {
        logging::log::warn!(
            "Failed to restrict permissions of log file {}: {}",
            path.display(),
            err
        );
    }
    #[cfg(unix)]
    for path in &skipped_log_entries {
        logging::log::info!(
            "Skipping log entry that is not a regular file: {}",
            path.display()
        );
    }

    // Clean data dir if needed
    if options.clean_data_option_set() {
        clean_data_dir(
            &data_dir,
            std::slice::from_ref(&data_dir.join(LOCK_FILE_NAME).as_path()),
        )?;

        return Ok(NodeSetupResult::DataDirCleanedUp);
    }

    // The full command line contains secrets (RPC credentials, staking keys), so only a
    // curated subset of options that cannot hold secrets is logged. Destructuring the
    // top-level options exhaustively forces a decision about what the line includes
    // whenever a new option is added.
    // The logging options are not repeated here: they configure the sinks this very line
    // is written to and are applied when logging is initialized above. The resolved
    // `log to file` is the exception, since it tells whether there is a file to look at.
    let TopLevelOptions {
        data_dir: _,
        create_data_dir_if_missing,
        log_to_file: _,
        log_file_path: _,
        log_file_format: _,
        log_format: _,
        log_file_max_size_bytes: _,
        log_file_max_files: _,
        log_fields: _,
        log_source_location: _,
        log_thread_info: _,
        clean_data: _,
        import_bootstrap_file: _,
    } = &options.top_level;
    logging::log::info!(
        "Command line options (secrets omitted): network: {}, data directory: {:?}, \
         create data dir if missing: {:?}, log to file: {}",
        options.command.chain_type().name(),
        data_dir,
        create_data_dir_if_missing,
        logging_options.log_to_file,
    );

    if options.top_level.import_bootstrap_file.is_some() {
        logging::log::info!("Disabling p2p networking due to bootstrapping");
    }

    let (manager, controller) = start(&data_dir, run_options, node_config, chain_config).await?;

    let node = Node {
        manager,
        controller,
        lock_file,
    };

    if let Some(file_path) = &options.top_level.import_bootstrap_file {
        Ok(NodeSetupResult::Bootstrap(node, file_path.clone()))
    } else {
        Ok(NodeSetupResult::RunNode(node))
    }
}

/// The name of the default log file, derived from the executable name.
fn default_log_file_name() -> String {
    std::env::current_exe().map_or_else(
        |_| DEFAULT_LOG_FILE_NAME.to_owned(),
        |exe| {
            exe.as_path().file_stem().and_then(|stem| stem.to_str()).map_or_else(
                || DEFAULT_LOG_FILE_NAME.to_owned(),
                |s| format!("{}.log", s.to_owned()),
            )
        },
    )
}

/// Initializes logging: the stderr sink always, plus the file sink when it is enabled.
///
/// The sinks are configured by `logging_options`; `default_log_filter` is the filter of the
/// stderr sink that applies when `RUST_LOG` is not set. An unusable log file path is an
/// error at startup, as a best-effort check only: the rotating writer reopens the file by
/// path and ignores open errors, so a path that becomes unusable later (or is swapped between
/// the check and a reopen) still silently drops the file output.
fn init_logging(
    data_dir: &Path,
    default_log_filter: &str,
    logging_options: &LoggingOptions,
    default_log_file_name: &str,
) -> Result<()> {
    let default_settings = logging::default_writer_settings(default_log_filter.to_owned());
    let main_writer_settings = logging::WriterSettings {
        // An explicitly requested format wins over the ML_LOG_STYLE env variable; without
        // one the env variable (and its text default) keeps applying.
        log_style: match logging_options.log_format {
            Some(format) => {
                logging::ValueOrEnvVar::Value(format.to_log_style(logging::TextColoring::Auto))
            }
            None => default_settings.log_style,
        },
        source_location: logging_options.log_source_location,
        thread_info: logging_options.log_thread_info,
        ..default_settings
    };
    let file_writer_settings = logging_options
        .log_to_file
        .then(|| file_writer_settings(data_dir, logging_options, default_log_file_name))
        .transpose()?;

    logging::init_logging_generic(main_writer_settings, file_writer_settings);
    Ok(())
}

/// Builds the settings of the file sink (see [`init_logging`]).
fn file_writer_settings(
    data_dir: &Path,
    logging_options: &LoggingOptions,
    default_log_file_name: &str,
) -> Result<logging::WriterSettings<impl for<'a> logging::MakeWriter<'a> + Send + Sync + 'static>> {
    let log_file_path = logging_options.log_file_path(data_dir, default_log_file_name);
    let parent_dir = log_file_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .with_context(|| format!("Log file path {:?} has no parent directory", log_file_path))?;

    // `FileRotate` creates the parent directory and opens the file itself, but it panics on
    // the former and ignores the errors of the latter, which would silently drop the file
    // output. Both are done here first to turn an unusable path into a startup error.
    std::fs::create_dir_all(parent_dir)
        .with_context(|| format!("Failed to create the log file directory {:?}", parent_dir))?;
    // Only a regular file is written to, and the check does not follow links: a symbolic
    // link would send the logs, and the renames of the rotation, wherever it points, and a
    // special file such as a FIFO would block every logging thread once its buffer is full.
    match std::fs::symlink_metadata(&log_file_path) {
        Ok(metadata) if !metadata.is_file() => {
            return Err(anyhow!(
                "Refusing to use {log_file_path:?} as the log file: it is not a regular file"
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err)
                .with_context(|| format!("Failed to inspect the log file {log_file_path:?}"));
        }
    }
    let mut open_options = OpenOptions::new();
    open_options.read(true).create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // Logs can contain sensitive information, so they are only readable by the owner,
        // like the RPC cookie file. The mode only applies to a file created here; a file
        // that exists already is restricted below, since the scan of the default logs
        // directory does not cover a custom path.
        open_options.mode(0o600);
    }
    // The pre-open validates the path and applies the mode at creation. The rotating writer
    // reopens the file by path (applying the mode again at creation, and at every rotation),
    // so a path swapped in between redirects the stream: accepted, because swapping requires
    // write access to the operator-controlled log directory.
    // Two processes writing to the same path would also race the rotation (each renaming and
    // recreating the file independently), so the path is claimed with a cross-process lock
    // before the file is opened; a contested path fails the startup instead of corrupting
    // the output of both writers.
    let log_lock = lock_log_file(&log_file_path)?;
    // The lock has to live as long as the process writes to the file, and the rotating writer
    // is kept alive by the logging subscriber, which is never torn down, so the lock file
    // handle is leaked to match that lifetime (a single descriptor, like the span guard in
    // `logging::enrichment`). A `--clean-data` run unlinks the lock file together with the
    // logs directory while it is held, which is safe: the lock stays with the unlinked inode,
    // and such a run excludes concurrent instances through the data-dir lock anyway.
    std::mem::forget(log_lock);
    let log_file = open_options
        .open(&log_file_path)
        .with_context(|| format!("Failed to open the log file {:?}", log_file_path))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // The change goes through the open file, so a path swapped in after the check above
        // cannot redirect it to another file. Only the permission bits are compared, the
        // file type bits of `st_mode` would always differ. A file owned by another user
        // fails the change and fails the startup with it: the node does not run with logs
        // it cannot restrict to the owner.
        if log_file.metadata()?.permissions().mode() & 0o7777 != 0o600 {
            log_file
                .set_permissions(std::fs::Permissions::from_mode(0o600))
                .with_context(|| {
                    format!("Failed to restrict the log file {log_file_path:?} to owner-only permissions")
                })?;
        }
    }
    // The handle is only used for the owner-only restriction on unix: the rotating writer
    // reopens the file by path. Dropping it here also counts as a use of the binding on
    // platforms without the restriction, where nothing reads it.
    drop(log_file);

    let max_size_bytes = usize::try_from(logging_options.log_file_max_size_bytes)
        .context("log_file_max_size_bytes does not fit in the platform's size type")?;
    // The current file counts as one of the kept files; the rest are the rotated ones.
    let rotated_files_count = usize::try_from(logging_options.log_file_max_files - 1)
        .context("log_file_max_files does not fit in the platform's size type")?;
    let log_file = FileRotate::new(
        log_file_path,
        AppendCount::new(rotated_files_count),
        // Rotate once a write has pushed the size past the limit, rather than in the middle
        // of the write that crosses it, so that no line is ever split between two files and
        // every line of the json file stays a complete object.
        ContentLimit::BytesSurpassed(max_size_bytes),
        Compression::None,
        #[cfg(unix)]
        Some(0o600),
    );

    Ok(logging::WriterSettings {
        make_writer: logging::write_to_make_writer(log_file),
        is_terminal: false,
        // The file sink always logs at the info level: it does not follow RUST_LOG, so that
        // the file keeps being useful whatever the stderr filter is.
        filter: logging::ValueOrEnvVarWithDefault::Value("info".into()),
        log_style: logging::ValueOrEnvVar::Value(
            logging_options.log_file_format.to_log_style(logging::TextColoring::Off),
        ),
        source_location: logging_options.log_source_location,
        thread_info: logging_options.log_thread_info,
    })
}

/// Creates an exclusive lock file in the specified directory.
/// Fails if the lock file cannot be created or is already locked.
fn lock_data_dir(data_dir: &PathBuf) -> Result<std::fs::File> {
    let lock = std::fs::File::create(data_dir.join(LOCK_FILE_NAME))
        .map_err(|e| anyhow!("Cannot create lock file in {data_dir:?}: {e}"))?;
    fs4::fs_std::FileExt::try_lock_exclusive(&lock)
        .map_err(|e| anyhow!("Cannot lock directory {data_dir:?}: {e}"))?;
    Ok(lock)
}

/// Creates and exclusively locks the lock file of the log file `log_file_path`.
///
/// The data-dir lock cannot keep two processes from sharing a log file: a custom log file
/// path may be used by processes with different data directories, and the rotating writer
/// renames and recreates the file independently in each process, racing the rotation and
/// interleaving the writes. The lock file lives next to the log file (`<log file>.lock`),
/// so the contention happens on the shared path itself. Same advisory locking as the
/// data-dir lock ([`fs4`]); the lock is granted at most once at a time, whether the
/// contenders are in the same or in different processes.
fn lock_log_file(log_file_path: &Path) -> Result<File> {
    let mut lock_path = log_file_path.to_path_buf().into_os_string();
    lock_path.push(".lock");
    let lock_path = PathBuf::from(lock_path);

    let mut open_options = OpenOptions::new();
    open_options.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // The mode only applies to a file created here; the lock file holds no data,
        // so an existing file is left as it is.
        open_options.mode(0o600);
    }
    let lock = open_options
        .open(&lock_path)
        .with_context(|| format!("Failed to create the log lock file {lock_path:?}"))?;
    fs4::fs_std::FileExt::try_lock_exclusive(&lock).map_err(|e| {
        anyhow!(
            "Cannot lock the log file {log_file_path:?}: another process is already using it ({e})"
        )
    })?;
    Ok(lock)
}

fn clean_data_dir(data_dir: &Path, exclude: &[&Path]) -> Result<()> {
    for entry in std::fs::read_dir(data_dir)? {
        let entry_path = entry?.path();

        if exclude
            .iter()
            .map(|e| e.file_name())
            .all(|exclude| entry_path.file_name() != exclude)
        {
            if entry_path.is_dir() {
                std::fs::remove_dir_all(entry_path)?;
            } else {
                std::fs::remove_file(entry_path)?;
            }
        }
    }
    Ok(())
}

async fn start(
    datadir_path: &Path,
    run_options: &RunOptions,
    node_config: NodeConfigFile,
    chain_config: ChainConfig,
) -> Result<(subsystem::Manager, NodeController)> {
    run_options.force_allow_run_as_root_outer.ensure_not_running_as_root_user()?;

    if let Some(mock_time) = run_options.mock_time {
        set_mock_time(*chain_config.chain_type(), mock_time)?;
    }

    log::info!(
        "Starting mintlayer-core version {}",
        chain_config.software_version()
    );

    log::info!("Starting with the following config:\n {node_config:#?}");

    let (manager, controller) = match initialize(
        chain_config.clone(),
        datadir_path,
        node_config.clone(),
    )
    .await
    {
        Ok((manager, controller)) => (manager, controller),
        Err(error) => match error.downcast_ref::<ChainstateError>() {
            Some(ChainstateError::FailedToInitializeChainstate(
                InitializationError::StorageCompatibilityCheckError(e),
            )) => {
                log::warn!(
                    "Failed to init chainstate: {e} \n Cleaning up current db and trying from scratch."
                );

                let storage_config: StorageBackendConfig =
                    node_config.chainstate.clone().unwrap_or_default().storage_backend.into();

                // cleanup storage directory and retry initialization
                if let Some(storage_subdir_name) = storage_config.subdirectory_name() {
                    let path = datadir_path.join(storage_subdir_name);
                    if path.exists() {
                        std::fs::remove_dir_all(path).context(
                            "Failed to remove incompatible chainstate storage directory",
                        )?;
                    }
                }

                initialize(chain_config, datadir_path, node_config).await?
            }
            _ => return Err(error),
        },
    };

    Ok((manager, controller))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejected_scanner_catch_up_preserves_existing_cookie() {
        let dir = tempfile::TempDir::new().unwrap();
        let cookie_path = dir.path().join("existing.cookie");
        let original = b"existing-cookie-fixture";
        std::fs::write(&cookie_path, original).unwrap();
        let rpc_config = RpcConfigFile {
            bind_address: Some("0.0.0.0:0".parse().unwrap()),
            local_scanner_catch_up: Some(true),
            cookie_file: Some(cookie_path.to_str().unwrap().to_owned()),
            ..Default::default()
        };
        let chain = common::chain::config::create_mainnet();
        let err = create_rpc_builder(&rpc_config, &chain, dir.path()).err().unwrap();
        assert!(err.to_string().contains("loopback RPC listener"));
        assert_eq!(std::fs::read(cookie_path).unwrap(), original);
    }

    #[test]
    fn rpc_rate_limits_require_loopback_only_when_raised() {
        let dir = tempfile::TempDir::new().unwrap();
        let chain = common::chain::config::create_mainnet();
        let cookie_path = dir.path().join("existing.cookie");
        std::fs::write(&cookie_path, b"existing-cookie-fixture").unwrap();

        for (bind, burst, rate, accepted) in [
            ("0.0.0.0:0", 513, 128, false),
            ("0.0.0.0:0", 512, 129, false),
            ("0.0.0.0:0", 256, 64, true),
            ("127.0.0.1:0", 1024, 256, true),
        ] {
            for bucket in ["http_rate_limit", "method_rate_limit"] {
                let config: RpcConfigFile = toml::from_str(&format!(
                    "bind_address = '{bind}'\n[{bucket}]\nburst = {burst}\nrefill_per_second = {rate}"
                ))
                .unwrap();
                let config = RpcConfigFile {
                    cookie_file: Some(cookie_path.to_str().unwrap().to_owned()),
                    ..config
                };
                let config =
                    RpcConfigFile::with_run_options(&chain, config, &RunOptions::default());
                let result = create_rpc_builder(&config, &chain, dir.path());
                if accepted {
                    assert!(result.is_ok(), "{bucket} on {bind}");
                } else {
                    assert!(result.err().unwrap().to_string().contains("loopback RPC listener"));
                    assert_eq!(
                        std::fs::read(&cookie_path).unwrap(),
                        b"existing-cookie-fixture"
                    );
                }
            }
        }
        assert!(
            toml::from_str::<RpcConfigFile>(
                "[http_rate_limit]\nburst = 0\nrefill_per_second = 128"
            )
            .is_err()
        );
    }

    // The guard of [`file_writer_settings`]: a log file claimed by one instance must not
    // be claimable by a second one, and the claim must be released with the handle.
    #[test]
    fn log_file_lock_is_exclusive_and_released_with_the_handle() {
        let log_dir = tempfile::TempDir::new().unwrap();
        let log_path = log_dir.path().join("logs").join("node.log");
        std::fs::create_dir_all(log_path.parent().unwrap()).unwrap();

        let first = lock_log_file(&log_path).unwrap();
        assert!(
            lock_log_file(&log_path).is_err(),
            "a second lock on the same log file path must fail while the first one is held"
        );

        drop(first);
        let second = lock_log_file(&log_path).unwrap();
        drop(second);
    }
}
