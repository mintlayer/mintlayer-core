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

//! The node command line options.

use std::{
    ffi::OsString,
    fmt,
    net::{IpAddr, SocketAddr},
    num::NonZeroU64,
    path::{Path, PathBuf},
    str::FromStr,
};

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};

use chainstate_launcher::ChainConfig;
use common::{
    chain::{
        self,
        config::{
            ChainType,
            regtest_options::{ChainConfigOptions, regtest_chain_config_builder},
        },
    },
    primitives::semver::SemVer,
};
use utils::{
    app_version_with_git_info, clap_utils, default_data_dir::default_data_dir_for_chain,
    root_user::ForceRunAsRootOptions,
};
use utils_networking::IpOrSocketAddress;

use crate::{
    checkpoints_from_file::read_checkpoints_from_csv_file,
    config_files::{NodeTypeConfigFile, StorageBackendConfigFile},
};

use logging::LogFormat;

const CONFIG_NAME: &str = "config.toml";

pub const CLEAN_DATA_OPTION_LONG_NAME: &str = "clean-data";
pub const IMPORT_BOOTSTRAP_FILE_OPTION_LONG_NAME: &str = "import-bootstrap-file";
pub const IMPORT_BOOTSTRAP_FILE_OPTION_ID: &str = "import_bootstrap_file";

/// Mintlayer node executable
#[derive(Parser, Debug, Clone)]
#[clap(mut_args(clap_utils::env_adder("NODE")))]
#[clap(author, version(app_version_with_git_info!().to_pretty_string()), about)]
pub struct Options {
    #[clap(flatten)]
    pub top_level: TopLevelOptions,

    #[clap(subcommand)]
    pub command: Option<Command>,
}

impl Options {
    /// Constructs an instance by parsing the given arguments.
    pub fn from_args<A: Into<OsString> + Clone>(args: impl IntoIterator<Item = A>) -> Self {
        let mut cmd = <Self as CommandFactory>::command();

        let mut matches = cmd.try_get_matches_from_mut(args).unwrap_or_else(|err| err.exit());

        <Self as FromArgMatches>::from_arg_matches_mut(&mut matches)
            .unwrap_or_else(|err| err.format(&mut cmd).exit())
    }

    /// Returns a different representation of `self`, where `command` is no longer optional.
    pub fn with_resolved_command(self) -> OptionsWithResolvedCommand {
        OptionsWithResolvedCommand {
            top_level: self.top_level,
            command: self.command.unwrap_or(Command::Mainnet(RunOptions::default())),
        }
    }
}

/// Same as `Options`, but with non-optional `command`.
#[derive(Debug, Clone)]
pub struct OptionsWithResolvedCommand {
    pub top_level: TopLevelOptions,
    pub command: Command,
}

impl OptionsWithResolvedCommand {
    pub fn clean_data_option_set(&self) -> bool {
        self.top_level.clean_data
    }

    pub fn log_to_file_option_set(&self) -> bool {
        self.top_level.log_to_file.is_some_and(|log_to_file| log_to_file)
    }
}

/// The top-level options
#[derive(Parser, Debug, Clone)]
pub struct TopLevelOptions {
    /// The path to the data directory.
    #[clap(short, long = "datadir")]
    pub data_dir: Option<PathBuf>,

    /// Create the data directory if it is missing; the default value depends on whether
    /// a custom data directory is used (false for a custom directory, true for the default one).
    #[clap(long = "create-datadir-if-missing", value_name = "true|false", action = clap::ArgAction::Set)]
    pub create_data_dir_if_missing: Option<bool>,

    /// Log to a file.
    ///
    /// If enabled, application logs will also be written to a file inside the "logs" subdirectory
    /// of the data directory (see `--log-file-path` for a custom location).
    /// The file will be rotated based on size.
    /// The log level used in this case doesn't depend on the RUST_LOG env variable and is always INFO.
    ///
    /// By default, the option is disabled.
    ///
    /// Config file equivalent: `[logging] log_to_file`.
    #[clap(long, value_name = "true|false", action = clap::ArgAction::Set)]
    pub log_to_file: Option<bool>,

    /// Path of the log file used when `--log-to-file` is enabled.
    ///
    /// A relative path is resolved against the data directory. If unset, the file is
    /// `<data dir>/logs/<executable name>.log`. Setting the path does not enable logging
    /// to a file: `--log-to-file` is still required.
    ///
    /// Config file equivalent: `[logging] log_file_path`.
    #[clap(long, value_name = "PATH")]
    pub log_file_path: Option<PathBuf>,

    /// Format of the log file used when `--log-to-file` is enabled.
    ///
    /// Defaults to `text`.
    ///
    /// Config file equivalent: `[logging] log_file_format`.
    #[clap(long, value_name = "text|json")]
    pub log_file_format: Option<LogFormat>,

    /// Format of the log output written to stderr.
    ///
    /// If unset, the `ML_LOG_STYLE` env variable applies (plain text by default).
    ///
    /// Config file equivalent: `[logging] log_format`.
    #[clap(long, value_name = "text|json")]
    pub log_format: Option<LogFormat>,

    /// Size of the log file at which it is rotated, in bytes.
    ///
    /// Defaults to 10000000. Must be at least 1.
    ///
    /// Config file equivalent: `[logging] log_file_max_size_bytes`.
    #[clap(long, value_name = "BYTES", value_parser = clap::value_parser!(u64).range(1..))]
    pub log_file_max_size_bytes: Option<u64>,

    /// Number of rotated log files to keep, including the one being written to.
    ///
    /// Defaults to 14. Must be at least 1.
    ///
    /// Config file equivalent: `[logging] log_file_max_files`.
    #[clap(long, value_name = "COUNT", value_parser = clap::value_parser!(u64).range(1..))]
    pub log_file_max_files: Option<u64>,

    /// Extra fields added to every log line, for example `--log-fields role=seed,dc=eu`.
    ///
    /// Each entry is a `key=value` pair; entries are separated by commas. In the json
    /// output the fields appear in the `node` span, in the text output in the `node{...}` prefix.
    ///
    /// Config file equivalent: `[logging] log_fields` (a list of `"key=value"` strings).
    #[clap(
        long,
        value_name = "KEY=VALUE[,KEY=VALUE...]",
        value_delimiter = ',',
        value_parser = parse_log_field
    )]
    pub log_fields: Option<Vec<(String, String)>>,

    /// Whether to include the source file name and line number of every log line.
    ///
    /// Defaults to `false`.
    ///
    /// Config file equivalent: `[logging] log_source_location`.
    #[clap(long, value_name = "true|false", action = clap::ArgAction::Set)]
    pub log_source_location: Option<bool>,

    /// Whether to include the thread id and thread name of every log line.
    ///
    /// Defaults to `false`.
    ///
    /// Config file equivalent: `[logging] log_thread_info`.
    #[clap(long, value_name = "true|false", action = clap::ArgAction::Set)]
    pub log_thread_info: Option<bool>,

    /// If specified, the application will clean the data directory and exit immediately.
    #[clap(
        long = CLEAN_DATA_OPTION_LONG_NAME,
        short,
        action = clap::ArgAction::SetTrue,
        default_value_t = false
    )]
    pub clean_data: bool,

    /// Start the node with networking disabled, import blocks from the specified bootstrap file
    /// and exit.
    #[clap(
        long = IMPORT_BOOTSTRAP_FILE_OPTION_LONG_NAME,
        id = IMPORT_BOOTSTRAP_FILE_OPTION_ID,
        value_name = "FILE",
        conflicts_with("clean_data")
    )]
    pub import_bootstrap_file: Option<PathBuf>,
}

impl TopLevelOptions {
    /// Returns a path to the config file
    pub fn config_path(&self, chain_type: ChainType) -> PathBuf {
        self.data_dir
            .clone()
            .unwrap_or_else(|| default_data_dir(chain_type))
            .join(CONFIG_NAME)
    }
}

/// Parses one `key=value` entry of `--log-fields` and of `[logging] log_fields` (see
/// [`TopLevelOptions::log_fields`]).
pub(crate) fn parse_log_field(entry: &str) -> Result<(String, String), String> {
    let entry = entry.trim();
    match entry.split_once('=') {
        Some((key, value)) if !key.trim().is_empty() => {
            Ok((key.trim().to_owned(), value.to_owned()))
        }
        _ => Err(format!("expected `key=value`, got `{entry}`")),
    }
}

// Options whose values can hold a secret: RPC credentials and the genesis staking
// settings, which carry staking and VRF private keys. Their environment-sourced values
// are hidden from the help output (see the `mut_args` attributes and the guard test).
// For chain-genesis-staking-settings this hides the help rendering only; the options
// dump that debug-printed the staking keys was removed rather than redacted, so debug
// output stays secret-safe only as long as no full-options debug formatting returns.
const SECRET_OPTIONS: &[&str] = &["rpc-username", "rpc-password", "chain-genesis-staking-settings"];

#[derive(Subcommand, Clone, Debug)]
pub enum Command {
    /// Run the mainnet node.
    #[clap(mut_args(clap_utils::env_adder_hiding_env_values("MAINNET_NODE", SECRET_OPTIONS)))]
    Mainnet(RunOptions),
    /// Run the testnet node.
    #[clap(mut_args(clap_utils::env_adder_hiding_env_values("TESTNET_NODE", SECRET_OPTIONS)))]
    Testnet(RunOptions),
    /// Run the regtest node.
    #[clap(mut_args(clap_utils::env_adder_hiding_env_values("REGTEST_NODE", SECRET_OPTIONS)))]
    Regtest(Box<RegtestOptions>),
}

impl Command {
    pub fn run_options(&self) -> &RunOptions {
        match self {
            Command::Mainnet(run_options) | Command::Testnet(run_options) => run_options,
            Command::Regtest(regtest_options) => &regtest_options.run_options,
        }
    }

    pub fn run_options_mut(&mut self) -> &mut RunOptions {
        match self {
            Command::Mainnet(run_options) | Command::Testnet(run_options) => run_options,
            Command::Regtest(regtest_options) => &mut regtest_options.run_options,
        }
    }

    pub fn create_chain_config(&self) -> anyhow::Result<ChainConfig> {
        let (mut chain_config_builder, run_options) = match self {
            Command::Mainnet(run_options) => {
                (chain::config::Builder::new(ChainType::Mainnet), run_options)
            }
            Command::Testnet(run_options) => {
                (chain::config::Builder::new(ChainType::Testnet), run_options)
            }
            Command::Regtest(regtest_options) => (
                regtest_chain_config_builder(&regtest_options.chain_config)?,
                &regtest_options.run_options,
            ),
        };

        if let Some(csv_file) = &run_options.custom_checkpoints_csv_file {
            let checkpoints = read_checkpoints_from_csv_file(Path::new(csv_file))?;
            chain_config_builder = chain_config_builder.checkpoints(checkpoints);
        }

        Ok(chain_config_builder.build())
    }

    pub fn chain_type(&self) -> ChainType {
        match self {
            Command::Mainnet(_) => ChainType::Mainnet,
            Command::Testnet(_) => ChainType::Testnet,
            Command::Regtest(_) => ChainType::Regtest,
        }
    }
}

#[derive(Args, Clone, Debug, Default)]
pub struct RegtestOptions {
    #[clap(flatten)]
    pub run_options: RunOptions,
    #[clap(flatten)]
    pub chain_config: ChainConfigOptions,
}

/// A value that must never appear in debug output, meant for command line options holding
/// credentials so that any debug formatting of the containing struct stays secret-safe.
///
/// Note: redaction covers debug output only — values passed on the command line remain
/// visible in process listings and shell history.
///
/// Note: serialization is intentionally not supported so that configuration dumps cannot
/// emit credentials; the type is only deserialized when reading a configuration file.
///
/// Note: equality comparison is intentionally not derived; a derived comparison invites
/// non-constant-time checks on secret values in future authentication decisions.
///
/// Note: the inner value is zeroized when the value is dropped, so the memory holding
/// the credential is wiped instead of lingering in freed memory (for zeroizable types).
/// This covers this wrapper's copy only: copies a consumer makes out of the value (e.g.
/// [`std::string::String`]s inside an RPC server) are ordinary values with ordinary
/// lifetimes and are not scrubbed.
#[derive(Clone, Default)]
pub struct Redacted<T: zeroize::Zeroize>(T);

impl<T: zeroize::Zeroize> Drop for Redacted<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<T: zeroize::Zeroize> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl<T: zeroize::Zeroize> From<T> for Redacted<T> {
    fn from(value: T) -> Self {
        Self(value)
    }
}

impl<T: FromStr + zeroize::Zeroize> FromStr for Redacted<T> {
    type Err = T::Err;

    // Note that the intermediate `String` handed over by the command line parser and
    // the parser's own argument copies are not zeroized, so the wipe only covers the
    // value inside this wrapper.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        T::from_str(s).map(Self)
    }
}

impl<T: zeroize::Zeroize> AsRef<T> for Redacted<T> {
    fn as_ref(&self) -> &T {
        &self.0
    }
}

// Serialization is intentionally not supported so that configuration dumps cannot emit
// credentials; only deserialization (reading a configuration file) is provided.
// Consuming access is intentionally not provided either: `into_inner` would move the
// value out of a type with a `Drop` impl, and dropped values are zeroized, not handed
// out. Read access goes through `AsRef`.
impl<'de, T> serde::Deserialize<'de> for Redacted<T>
where
    T: serde::Deserialize<'de> + zeroize::Zeroize,
{
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        T::deserialize(deserializer).map(Self)
    }
}

#[derive(Args, Clone, Debug, Default)]
pub struct RunOptions {
    /// Minimum number of connected peers to enable block production.
    #[clap(long, value_name = "COUNT")]
    pub blockprod_min_peers_to_produce_blocks: Option<usize>,

    /// Skip the initial block download check for block production.
    ///
    /// When a node starts, it checks if it has the latest block. If
    /// not, it downloads the missing blocks from its peers. This is
    /// called the initial block download (IBD).
    ///
    /// If this flag is set, the node will skip the IBD
    /// check and start producing blocks immediately. This option
    /// should only be used once, when the node is starting from
    /// Genesis. If used on a node that is not starting from Genesis,
    /// the node may produce blocks from the past, which will lead
    /// to being banned by the network.
    #[clap(long, action = clap::ArgAction::Set, value_name = "true|false")]
    pub blockprod_skip_ibd_check: Option<bool>,

    /// If true, blocks with non-PoS consensus types will always be created with timestamps
    /// bigger than or equal to the current time.
    #[clap(long, action = clap::ArgAction::Set, value_name = "true|false")]
    #[arg(hide = true)]
    pub blockprod_use_current_time_if_non_pos: Option<bool>,

    /// Storage backend to use.
    ///
    /// Possible values: `lmdb`, `inmemory`. Defaults to `lmdb`.
    #[clap(long)]
    pub storage_backend: Option<StorageBackendConfigFile>,

    /// The node type.
    ///
    /// Possible values: `full-node`, `blocks-only-node`. Defaults to `full-node`.
    #[clap(long)]
    pub node_type: Option<NodeTypeConfigFile>,

    /// Mock time used to initialize the node time at startup, in seconds (valid only for regtest).
    #[clap(long)]
    #[arg(hide = true)]
    pub mock_time: Option<u64>,

    /// The number of maximum attempts to process a block.
    #[clap(long, value_name = "COUNT")]
    pub max_db_commit_attempts: Option<usize>,

    /// Whether to switch to the "reckless" mode during the initial block download or bootstrapping.
    ///
    /// In the "reckless" mode the chainstate db contents is not synced to disk on each commit, which
    /// increases performance at the cost of potential db corruption on a system crash.
    ///
    /// Once the initial block download or bootstrapping is complete, the node will automatically
    /// switch to the normal mode of operation.
    ///
    /// Note: if a system crash does occur during syncing in the reckless mode and the chainstate
    /// db gets corrupted, you will need to delete it manually and re-sync again.
    /// Additionally, the corruption may not be detectable by the db engine, in which case you'll
    /// end up having a malfunctioning node. Therefore, if you are using the reckless mode and
    /// the system crashes in the process, always delete the db and re-sync, just in case.
    ///
    /// Note: the risk window is the whole duration of the initial block download, because the
    /// db stays unsynced until it completes. The download can be slowed down or stalled by the
    /// peers it downloads from, so the window can be extended from the outside (e.g. by an
    /// attacker feeding a slow or bogus sync); consider the reliability of your storage and the
    /// power stability of the machine when leaving this enabled.
    ///
    /// Note: the value must be explicit (`true`/`false`) because the node daemon enables the
    /// reckless mode by default when this option is not set anywhere; a value-less boolean
    /// flag would make the flag's absence look like an explicit opt-out.
    // Implementation note: an explicit `ArgAction::Set` is what makes the absence of the
    // flag yield `None`. clap's `SetTrue` action on an `Option<bool>` materializes `Some(false)`
    // for an absent flag, which would look like an explicit `false` to the code below and
    // would defeat the daemon's default-on behavior as well as config-file values.
    #[clap(long, action = clap::ArgAction::Set, value_name = "true|false")]
    pub enable_db_reckless_mode_in_ibd: Option<bool>,

    /// The maximum capacity of the orphan blocks pool in blocks.
    #[clap(long, value_name = "COUNT")]
    pub max_orphan_blocks: Option<usize>,

    /// The maximum number of transactions that a single mempool transaction cluster may have.
    #[clap(long, value_name = "COUNT")]
    pub mempool_max_cluster_transaction_count: Option<usize>,

    /// The maximum size in bytes that a single mempool transaction cluster may have.
    #[clap(long, value_name = "SIZE")]
    pub mempool_max_cluster_size_bytes: Option<usize>,

    /// Whether p2p networking should be enabled.
    #[clap(long, value_name = "true|false", action = clap::ArgAction::Set)]
    pub p2p_networking_enabled: Option<bool>,

    /// Addresses to bind P2P to.
    /// Can be specified multiple times and/or be a comma-separated list.
    #[clap(long, value_name = "ADDR", value_delimiter(','))]
    pub p2p_bind_addresses: Option<Vec<SocketAddr>>,

    /// Connect through SOCKS5 proxy.
    #[clap(long, value_name = "PROXY")]
    pub p2p_socks5_proxy: Option<String>,

    /// Disable p2p encryption (for tests only).
    #[clap(long, action = clap::ArgAction::Set, value_name = "true|false")]
    #[arg(hide = true)]
    pub p2p_disable_noise: Option<bool>,

    /// Optional list of boot node addresses to connect.
    /// Can be specified multiple times and/or be a comma-separated list.
    #[clap(long, value_name = "ADDR", value_delimiter(','))]
    pub p2p_boot_nodes: Option<Vec<IpOrSocketAddress>>,

    /// Optional list of reserved node addresses to connect.
    /// Can be specified multiple times and/or be a comma-separated list.
    #[clap(long, value_name = "ADDR", value_delimiter(','))]
    pub p2p_reserved_nodes: Option<Vec<IpOrSocketAddress>>,

    /// Optional list of whitelisted addresses.
    /// Can be specified multiple times and/or be a comma-separated list.
    #[clap(long, value_name = "ADDR", value_delimiter(','))]
    pub p2p_whitelist_addr: Option<Vec<IpAddr>>,

    /// Maximum allowed number of inbound connections.
    #[clap(long, value_name = "COUNT")]
    pub p2p_max_inbound_connections: Option<usize>,

    /// The p2p score threshold after which a peer is discouraged.
    #[clap(long, value_name = "THRESHOLD")]
    pub p2p_discouragement_threshold: Option<u32>,

    /// The p2p discouragement duration in seconds.
    #[clap(long, value_name = "DURATION")]
    pub p2p_discouragement_duration: Option<u64>,

    /// The p2p timeout value in seconds.
    #[clap(long, value_name = "TIMEOUT")]
    pub p2p_outbound_connection_timeout: Option<NonZeroU64>,

    /// How often send ping requests to peers (in seconds).
    /// Set to 0 to disable sending ping requests.
    #[clap(long, value_name = "PERIOD")]
    pub p2p_ping_check_period: Option<u64>,

    /// After what time a peer is detected as dead and is disconnected (in seconds).
    #[clap(long, value_name = "TIMEOUT")]
    pub p2p_ping_timeout: Option<NonZeroU64>,

    /// A timeout after which a peer is disconnected.
    #[clap(long, value_name = "TIMEOUT")]
    pub p2p_sync_stalling_timeout: Option<NonZeroU64>,

    /// Maximum acceptable time difference between this node and the remote peer (in seconds).
    /// If a large difference is detected, the peer will be disconnected.
    #[clap(long, value_name = "DIFF")]
    pub p2p_max_clock_diff: Option<u64>,

    // TODO: this option and the corresponding field of PeerManagerConfig are no longer used,
    // remove them.
    /// If true, the node will perform an early dns query if the peer db doesn't contain
    /// any global addresses at startup.
    #[clap(long, action = clap::ArgAction::Set, value_name = "true|false")]
    #[arg(hide = true)]
    pub p2p_force_dns_query_if_no_global_addresses_known: Option<bool>,

    /// If specified, this text will be sent to banned peers as part of the DisconnectionReason.
    #[clap(long, hide = true)]
    pub p2p_custom_disconnection_reason_for_banning: Option<String>,

    /// If the peer's user agent is MintlayerCore (which is always true at the moment),
    /// the connection will be rejected and the peer discouraged if the peer's software version
    /// is less than the one specified.
    #[clap(long, hide = true)]
    pub p2p_min_peer_software_version: Option<SemVer>,

    /// A maximum tip age in seconds.
    ///
    /// The initial block download is finished if the difference between the current time and the
    /// tip time is less than this value.
    #[clap(long, value_name = "AGE")]
    pub max_tip_age: Option<u64>,

    /// Address to bind RPC to.
    ///
    /// Defaults to `127.0.0.1` with the chain's default RPC port.
    #[clap(long, value_name = "ADDR")]
    pub rpc_bind_address: Option<SocketAddr>,

    /// Enable/Disable http RPC.
    ///
    /// Defaults to `true`.
    #[clap(long, value_name = "true|false", action = clap::ArgAction::Set)]
    pub rpc_enabled: Option<bool>,

    /// Raise the method-call budget for a local scanner rebuilding its index.
    /// Requires an authenticated loopback RPC listener dedicated to trusted local clients.
    /// Off by default; disable after catch-up. Does not change the HTTP rate limit.
    #[clap(long, value_name = "true|false", action = clap::ArgAction::Set)]
    pub rpc_local_scanner_catch_up: Option<bool>,

    /// Username for RPC server basic authorization.
    /// If not set, the cookie file is created.
    #[clap(long, value_name = "USERNAME")]
    pub rpc_username: Option<Redacted<String>>,

    /// Password for RPC server basic authorization.
    /// If not set, the RPC cookie file is created.
    #[clap(long, value_name = "PASSWORD")]
    pub rpc_password: Option<Redacted<String>>,

    /// Custom file path for the RPC cookie file.
    /// If not set, the cookie file is created in the data dir.
    #[clap(long, value_name = "PATH")]
    pub rpc_cookie_file: Option<String>,

    /// Minimum transaction relay fee rate (in atoms per 1000 bytes).
    #[clap(long, value_name = "VAL")]
    pub min_tx_relay_fee_rate: Option<u64>,

    #[clap(flatten)]
    pub force_allow_run_as_root_outer: ForceRunAsRootOptions,

    /// If true, additional computationally-expensive consistency checks will be performed by the chainstate.
    /// Defaults to true for regtest and false in other cases.
    #[clap(long, value_name = "true|false", action = clap::ArgAction::Set)]
    pub enable_chainstate_heavy_checks: Option<bool>,

    /// If true, blocks and block headers will not be rejected if checkpoints mismatch is detected.
    #[clap(long, action = clap::ArgAction::Set, value_name = "true|false", hide = true)]
    pub allow_checkpoints_mismatch: Option<bool>,

    /// Path to a CSV file with custom checkpoints that must be used instead of the predefined ones.
    #[clap(long, hide = true)]
    pub custom_checkpoints_csv_file: Option<PathBuf>,
}

pub fn default_data_dir(chain_type: ChainType) -> PathBuf {
    default_data_dir_for_chain(chain_type.name())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use rstest::rstest;

    use common::{
        chain::config::Checkpoints,
        primitives::{BlockHeight, H256, Id, Idable as _},
    };
    use utils::concatln;

    /// Pins the secret option list against the derived command: a renamed field would
    /// silently stop matching the hiding list in the `mut_args` attributes and leak its
    /// environment value into `--help`.
    #[test]
    fn secret_options_env_values_are_hidden() {
        utils::clap_utils::assert_secret_options_hidden(
            &<Options as clap::CommandFactory>::command(),
            SECRET_OPTIONS,
        );
    }

    use super::*;

    #[rstest]
    fn checkpoints_from_csv(
        #[values(ChainType::Mainnet, ChainType::Testnet, ChainType::Regtest)] chain_type: ChainType,
    ) {
        let (genesis_id, default_checkpoints) = {
            let default_chain_config = chain::config::Builder::new(chain_type).build();

            (
                default_chain_config.genesis_block().get_id(),
                default_chain_config.height_checkpoints().clone(),
            )
        };

        let make_run_options = |custom_checkpoints_csv_file: Option<PathBuf>| RunOptions {
            blockprod_min_peers_to_produce_blocks: Default::default(),
            blockprod_skip_ibd_check: Default::default(),
            blockprod_use_current_time_if_non_pos: Default::default(),
            storage_backend: Default::default(),
            node_type: Default::default(),
            mock_time: Default::default(),
            max_db_commit_attempts: Default::default(),
            enable_db_reckless_mode_in_ibd: Default::default(),
            max_orphan_blocks: Default::default(),
            mempool_max_cluster_transaction_count: Default::default(),
            mempool_max_cluster_size_bytes: Default::default(),
            p2p_networking_enabled: Default::default(),
            p2p_bind_addresses: Default::default(),
            p2p_socks5_proxy: Default::default(),
            p2p_disable_noise: Default::default(),
            p2p_boot_nodes: Default::default(),
            p2p_reserved_nodes: Default::default(),
            p2p_whitelist_addr: Default::default(),
            p2p_max_inbound_connections: Default::default(),
            p2p_discouragement_threshold: Default::default(),
            p2p_discouragement_duration: Default::default(),
            p2p_outbound_connection_timeout: Default::default(),
            p2p_ping_check_period: Default::default(),
            p2p_ping_timeout: Default::default(),
            p2p_sync_stalling_timeout: Default::default(),
            p2p_max_clock_diff: Default::default(),
            p2p_force_dns_query_if_no_global_addresses_known: Default::default(),
            p2p_custom_disconnection_reason_for_banning: Default::default(),
            p2p_min_peer_software_version: Default::default(),
            max_tip_age: Default::default(),
            rpc_bind_address: Default::default(),
            rpc_enabled: Default::default(),
            rpc_local_scanner_catch_up: Default::default(),
            rpc_username: Default::default(),
            rpc_password: Default::default(),
            rpc_cookie_file: Default::default(),
            min_tx_relay_fee_rate: Default::default(),
            force_allow_run_as_root_outer: Default::default(),
            enable_chainstate_heavy_checks: Default::default(),
            allow_checkpoints_mismatch: Default::default(),
            custom_checkpoints_csv_file,
        };
        let make_cmd = |run_options| match chain_type {
            ChainType::Mainnet => Command::Mainnet(run_options),
            ChainType::Testnet => Command::Testnet(run_options),
            ChainType::Regtest => Command::Regtest(Box::new(RegtestOptions {
                run_options,
                chain_config: Default::default(),
            })),
            ChainType::Signet => panic!("Signet is not among possible chain types for this test"),
        };

        // Loaded checkpoints
        {
            let mk_id = |id_str| Id::new(H256::from_str(id_str).unwrap());
            let data = concatln!(
                "111, AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "222, BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                "333, CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
            );

            let expected_loaded_checkpoints = Checkpoints::new(
                BTreeMap::from([
                    (
                        BlockHeight::new(111),
                        mk_id("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
                    ),
                    (
                        BlockHeight::new(222),
                        mk_id("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"),
                    ),
                    (
                        BlockHeight::new(333),
                        mk_id("CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"),
                    ),
                ]),
                genesis_id,
            )
            .unwrap();

            let temp_file = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(temp_file.path(), data.as_bytes()).unwrap();

            let run_options = make_run_options(Some(temp_file.path().to_path_buf()));
            let cmd = make_cmd(run_options);
            let chain_config = cmd.create_chain_config().unwrap();
            assert_eq!(
                chain_config.height_checkpoints(),
                &expected_loaded_checkpoints
            );
        }

        // Default checkpoints
        {
            let cmd = make_cmd(make_run_options(None));
            let chain_config = cmd.create_chain_config().unwrap();
            assert_eq!(chain_config.height_checkpoints(), &default_checkpoints);
        }
    }
}

#[cfg(test)]
mod reckless_mode_option_tests {
    use super::*;

    const RECKLESS_MODE_ENV_VAR: &str = "ML_MAINNET_NODE_ENABLE_DB_RECKLESS_MODE_IN_IBD";

    /// Clears the variable on construction (so an ambient environment cannot interfere
    /// with a test) and on drop (so a failing assertion cannot leak it into sibling
    /// tests). Must only be used from `#[serial_test::serial]`-serialized tests.
    struct EnvVarGuard(&'static str);

    impl EnvVarGuard {
        fn cleared(name: &'static str) -> Self {
            // SAFETY: the tests using this guard are `#[serial_test::serial]`-serialized.
            unsafe { std::env::remove_var(name) };
            Self(name)
        }

        fn set(&self, value: &str) {
            // SAFETY: see `cleared`.
            unsafe { std::env::set_var(self.0, value) };
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            // SAFETY: see `cleared`.
            unsafe { std::env::remove_var(self.0) };
        }
    }

    fn parse_mainnet_run_options(args: &[&str]) -> RunOptions {
        let full_args = std::iter::once("mintlayerd").chain(args.iter().copied());
        let options = <Options as clap::Parser>::try_parse_from(full_args)
            .unwrap_or_else(|err| panic!("arguments must parse: {err}"));
        match options.with_resolved_command().command {
            Command::Mainnet(run_options) => run_options,
            _ => panic!("expected the mainnet subcommand"),
        }
    }

    #[test]
    #[serial_test::serial]
    fn local_scanner_catch_up_is_opt_in_and_explicit_cli_overrides_config() {
        let _env_guard = EnvVarGuard::cleared("ML_MAINNET_NODE_RPC_LOCAL_SCANNER_CATCH_UP");
        let chain = common::chain::config::create_mainnet();
        let default_args = parse_mainnet_run_options(&["mainnet"]);
        let default_config = crate::RpcConfigFile::with_run_options(
            &chain,
            crate::RpcConfigFile::default(),
            &default_args,
        );
        assert_eq!(default_config.local_scanner_catch_up, None);

        let configured = toml::from_str("local_scanner_catch_up = true").unwrap();
        let config = crate::RpcConfigFile::with_run_options(&chain, configured, &default_args);
        assert_eq!(config.local_scanner_catch_up, Some(true));

        let cli_off =
            parse_mainnet_run_options(&["mainnet", "--rpc-local-scanner-catch-up", "false"]);
        let config = crate::RpcConfigFile::with_run_options(&chain, config, &cli_off);
        assert_eq!(config.local_scanner_catch_up, Some(false));
    }

    // Regression: `--enable-db-reckless-mode-in-ibd` used to be a value-less flag
    // (`ArgAction::SetTrue`), so not passing it produced `Some(false)`, which the node
    // runner treats as an explicit opt-out from the reckless-mode-by-default IBD
    // behavior. The flag now requires an explicit value, so its absence must yield
    // `None` for the default to kick in.
    // These tests parse arguments, and parsing reads `ML_*` environment variables, so
    // they must not run concurrently with the tests that set those variables.
    #[test]
    #[serial_test::serial]
    fn reckless_mode_flag_absent_yields_none() {
        let _env_guard = EnvVarGuard::cleared(RECKLESS_MODE_ENV_VAR);
        let run_options = parse_mainnet_run_options(&["mainnet"]);
        assert_eq!(run_options.enable_db_reckless_mode_in_ibd, None);
        // The other boolean options use the same explicit-value pattern; their absence must
        // also yield `None` so that a value from the configuration file can take precedence.
        assert_eq!(run_options.blockprod_skip_ibd_check, None);
        assert_eq!(run_options.blockprod_use_current_time_if_non_pos, None);
        assert_eq!(run_options.p2p_disable_noise, None);
        assert_eq!(
            run_options.p2p_force_dns_query_if_no_global_addresses_known,
            None
        );
        assert_eq!(run_options.allow_checkpoints_mismatch, None);
    }

    #[test]
    #[serial_test::serial]
    fn reckless_mode_flag_accepts_explicit_values() {
        let _env_guard = EnvVarGuard::cleared(RECKLESS_MODE_ENV_VAR);
        let run_options =
            parse_mainnet_run_options(&["mainnet", "--enable-db-reckless-mode-in-ibd", "true"]);
        assert_eq!(run_options.enable_db_reckless_mode_in_ibd, Some(true));

        let run_options =
            parse_mainnet_run_options(&["mainnet", "--enable-db-reckless-mode-in-ibd", "false"]);
        assert_eq!(run_options.enable_db_reckless_mode_in_ibd, Some(false));
    }

    #[test]
    #[serial_test::serial]
    fn reckless_mode_flag_without_a_value_is_rejected() {
        let _env_guard = EnvVarGuard::cleared(RECKLESS_MODE_ENV_VAR);
        let full_args = ["mintlayerd", "mainnet", "--enable-db-reckless-mode-in-ibd"];
        assert!(<Options as clap::Parser>::try_parse_from(full_args).is_err());
    }

    #[test]
    #[serial_test::serial]
    fn reckless_mode_env_var_value_reaches_parsing() {
        // The env var name is derived from the long option name by
        // `clap_utils::env_adder`; the env layer of the precedence chain must keep
        // working: an env var with a valid value wins when the CLI flag is absent,
        // and an invalid value must be rejected.
        let env_guard = EnvVarGuard::cleared(RECKLESS_MODE_ENV_VAR);

        env_guard.set("true");
        let run_options = parse_mainnet_run_options(&["mainnet"]);
        assert_eq!(run_options.enable_db_reckless_mode_in_ibd, Some(true));

        env_guard.set("false");
        let run_options = parse_mainnet_run_options(&["mainnet"]);
        assert_eq!(run_options.enable_db_reckless_mode_in_ibd, Some(false));
    }

    #[test]
    #[serial_test::serial]
    fn reckless_mode_env_var_with_invalid_value_is_rejected() {
        let env_guard = EnvVarGuard::cleared(RECKLESS_MODE_ENV_VAR);

        env_guard.set("not-a-bool");
        let result = <Options as clap::Parser>::try_parse_from(["mintlayerd", "mainnet"]);
        assert!(result.is_err());
    }
}

/// Test support for the logging options, shared by the option tests and the tests of the
/// resolved logging settings.
#[cfg(test)]
pub(crate) mod logging_options_test_support {
    use super::*;

    /// The environment variables bound to the logging options by `clap_utils::env_adder`.
    /// Parsing reads them, so they are cleared to keep an ambient environment out of the
    /// tests. Removal is only safe in `#[serial_test::serial]`-serialized tests.
    const LOGGING_ENV_VARS: &[&str] = &[
        "ML_NODE_LOG_TO_FILE",
        "ML_NODE_LOG_FILE_PATH",
        "ML_NODE_LOG_FILE_FORMAT",
        "ML_NODE_LOG_FORMAT",
        "ML_NODE_LOG_FILE_MAX_SIZE_BYTES",
        "ML_NODE_LOG_FILE_MAX_FILES",
        "ML_NODE_LOG_FIELDS",
        "ML_NODE_LOG_SOURCE_LOCATION",
        "ML_NODE_LOG_THREAD_INFO",
    ];

    pub(crate) fn clear_logging_env_vars() {
        // SAFETY: the tests using this are `#[serial_test::serial]`-serialized.
        for var in LOGGING_ENV_VARS {
            unsafe { std::env::remove_var(var) };
        }
    }

    /// `clap_utils::env_adder` binds `ML_NODE_<LONG NAME IN UPPER SNAKE>` to every option,
    /// so this list must grow and shrink with the logging options themselves: a new or
    /// renamed logging option whose variable is missing here leaks the ambient environment
    /// into the tests and silently breaks the env layer of the precedence chain.
    #[test]
    fn logging_env_var_list_covers_the_logging_options() {
        let command = <TopLevelOptions as clap::CommandFactory>::command();
        let mut expected: Vec<String> = command
            .get_arguments()
            .filter_map(|argument| argument.get_long())
            .filter(|long_name| long_name.starts_with("log"))
            .map(|long_name| format!("ML_NODE_{}", long_name.to_uppercase().replace('-', "_")))
            .collect();
        expected.sort();
        expected.dedup();

        let mut declared = LOGGING_ENV_VARS.to_vec();
        declared.sort();

        assert_eq!(
            declared, expected,
            "the ML_NODE_LOG_* list drifted from the logging options"
        );
    }

    /// Parses `mintlayerd <args...> mainnet` and returns the top-level options.
    pub(crate) fn try_parse_top_level_options(
        args: &[&str],
    ) -> Result<TopLevelOptions, clap::Error> {
        let full_args = std::iter::once("mintlayerd")
            .chain(args.iter().copied())
            .chain(std::iter::once("mainnet"));
        <Options as clap::Parser>::try_parse_from(full_args).map(|options| options.top_level)
    }

    pub(crate) fn parse_top_level_options(args: &[&str]) -> TopLevelOptions {
        try_parse_top_level_options(args)
            .unwrap_or_else(|err| panic!("arguments must parse: {err}"))
    }
}

#[cfg(test)]
mod logging_cli_options_tests {
    use super::logging_options_test_support::*;
    use super::*;

    #[test]
    #[serial_test::serial]
    fn logging_options_absent_yield_none() {
        clear_logging_env_vars();
        let top_level = parse_top_level_options(&[]);

        assert_eq!(top_level.log_to_file, None);
        assert_eq!(top_level.log_file_path, None);
        assert_eq!(top_level.log_file_format, None);
        assert_eq!(top_level.log_format, None);
        assert_eq!(top_level.log_file_max_size_bytes, None);
        assert_eq!(top_level.log_file_max_files, None);
        assert_eq!(top_level.log_fields, None);
        assert_eq!(top_level.log_source_location, None);
        assert_eq!(top_level.log_thread_info, None);
    }

    #[test]
    #[serial_test::serial]
    fn logging_options_round_trip() {
        clear_logging_env_vars();
        let top_level = parse_top_level_options(&[
            "--log-to-file",
            "true",
            "--log-file-path",
            "logs/node.jsonl",
            "--log-file-format",
            "json",
            "--log-format",
            "text",
            "--log-file-max-size-bytes",
            "1234",
            "--log-file-max-files",
            "3",
            "--log-fields",
            "role=seed,dc=eu",
            "--log-fields",
            "extra=1",
            "--log-source-location",
            "true",
            "--log-thread-info",
            "false",
        ]);

        assert_eq!(top_level.log_to_file, Some(true));
        assert_eq!(
            top_level.log_file_path.as_deref(),
            Some(Path::new("logs/node.jsonl"))
        );
        assert_eq!(top_level.log_file_format, Some(LogFormat::Json));
        assert_eq!(top_level.log_format, Some(LogFormat::Text));
        assert_eq!(top_level.log_file_max_size_bytes, Some(1234));
        assert_eq!(top_level.log_file_max_files, Some(3));
        assert_eq!(
            top_level.log_fields,
            Some(vec![
                ("role".to_owned(), "seed".to_owned()),
                ("dc".to_owned(), "eu".to_owned()),
                ("extra".to_owned(), "1".to_owned()),
            ])
        );
        assert_eq!(top_level.log_source_location, Some(true));
        assert_eq!(top_level.log_thread_info, Some(false));
    }

    #[test]
    #[serial_test::serial]
    fn logging_options_reject_bad_values() {
        clear_logging_env_vars();

        let bad_values: &[&[&str]] = &[
            &["--log-to-file", "maybe"],
            &["--log-file-format", "text-colored"],
            &["--log-file-format", "jsn"],
            &["--log-format", "xml"],
            &["--log-file-max-size-bytes", "ten"],
            &["--log-file-max-size-bytes", "0"],
            &["--log-file-max-files", "0"],
            &["--log-fields", "no-equals-sign"],
            &["--log-fields", "=value"],
            &["--log-fields", "role=seed,malformed"],
            &["--log-source-location", "yes"],
            &["--log-thread-info", "no"],
        ];
        for args in bad_values {
            let err = try_parse_top_level_options(args)
                .expect_err("arguments must be rejected")
                .to_string();
            assert!(
                err.contains(&format!("--{}", args[0].trim_start_matches('-'))),
                "{err}"
            );
        }
    }

    #[test]
    fn log_field_entries_are_trimmed() {
        // Spaces around an entry or a key are tolerated; the value is taken verbatim.
        assert_eq!(
            parse_log_field(" role = seed"),
            Ok(("role".to_owned(), " seed".to_owned()))
        );
        assert_eq!(
            parse_log_field(" role=seed "),
            Ok(("role".to_owned(), "seed".to_owned()))
        );
        assert_eq!(
            parse_log_field("empty="),
            Ok(("empty".to_owned(), String::new()))
        );
        assert_eq!(
            parse_log_field("a=b=c"),
            Ok(("a".to_owned(), "b=c".to_owned()))
        );
    }
}

#[cfg(test)]
mod redacted_tests {
    use super::*;

    #[test]
    fn run_options_debug_omits_rpc_credentials() {
        let options = RunOptions {
            rpc_username: Some("rpc_user_name".to_owned().into()),
            rpc_password: Some("rpc_pass_word".to_owned().into()),
            ..Default::default()
        };

        let debug_output = format!("{options:?}");
        assert!(debug_output.contains("<redacted>"), "{debug_output}");
        assert!(!debug_output.contains("rpc_user_name"), "{debug_output}");
        assert!(!debug_output.contains("rpc_pass_word"), "{debug_output}");
    }

    #[test]
    fn rpc_config_file_debug_omits_rpc_credentials() {
        let options = RunOptions {
            rpc_username: Some("rpc_user_name".to_owned().into()),
            rpc_password: Some("rpc_pass_word".to_owned().into()),
            ..Default::default()
        };

        let config = crate::RpcConfigFile::with_run_options(
            &common::chain::config::create_testnet(),
            crate::RpcConfigFile::default(),
            &options,
        );

        let debug_output = format!("{config:#?}");
        assert!(debug_output.contains("<redacted>"), "{debug_output}");
        assert!(!debug_output.contains("rpc_user_name"), "{debug_output}");
        assert!(!debug_output.contains("rpc_pass_word"), "{debug_output}");
    }
}
