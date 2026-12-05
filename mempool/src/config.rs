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

use std::{str::FromStr, time::Duration};

use common::primitives::{Amount, BlockDistance};
use rpc::description::HasValueHint;
use utils::{ensure, make_config_setting};

use crate::FeeRate;

/// Mempool size configuration
#[derive(Debug, Eq, PartialEq, PartialOrd, Ord, Clone, Copy)]
pub struct MempoolMaxSize(usize);

impl MempoolMaxSize {
    pub fn from_bytes(n: usize) -> Self {
        Self(n)
    }

    pub fn as_bytes(&self) -> usize {
        self.0
    }
}

impl Default for MempoolMaxSize {
    fn default() -> Self {
        Self::from_bytes(MAX_MEMPOOL_SIZE_BYTES)
    }
}

impl std::fmt::Display for MempoolMaxSize {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}B", self.0)
    }
}

impl serde::Serialize for MempoolMaxSize {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(self.0 as u64)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
enum StringOrUint {
    String(String),
    UInt(u64),
}

impl<'de> serde::Deserialize<'de> for MempoolMaxSize {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;

        match StringOrUint::deserialize(deserializer)? {
            StringOrUint::String(s) => {
                let bytes: byte_unit::Byte = rpc::handle_result(byte_unit::Byte::from_str(&s))
                    .map_err(|e| {
                        D::Error::custom(format!(
                            "Conversion to integer from data size failed: {e}"
                        ))
                    })?;

                let bytes: usize = bytes.as_u64().try_into().map_err(|_| {
                    D::Error::custom(format!("Integer {} is too large to fit", bytes))
                })?;

                let max_size = MempoolMaxSize::from_bytes(bytes);

                Ok(max_size)
            }
            StringOrUint::UInt(bytes) => {
                let bytes: usize = bytes.try_into().map_err(|_| {
                    D::Error::custom(format!("Integer {} is too large to fit", bytes))
                })?;

                let max_size = MempoolMaxSize::from_bytes(bytes);

                Ok(max_size)
            }
        }
    }
}

impl HasValueHint for MempoolMaxSize {
    const HINT_SER: rpc_description::ValueHint =
        rpc_description::ValueHint::Prim("number in bytes");
    const HINT_DE: rpc_description::ValueHint = rpc_description::ValueHint::Prim(
        "String with units, such as MB/KB/GB, or integer for bytes",
    );
}

pub const ENABLE_RBF: bool = false;

// Number of times we try to add transaction if the tip moves during validation
pub const MAX_TX_ADDITION_ATTEMPTS: usize = 3;

pub const ROLLING_FEE_BASE_HALFLIFE: Duration = Duration::new(60 * 60 * 12, 1);

pub const MAX_BIP125_REPLACEMENT_CANDIDATES: usize = 100;

pub const MAX_MEMPOOL_SIZE_BYTES: usize = 300_000_000;

pub const DEFAULT_MEMPOOL_EXPIRY: Duration = Duration::new(336 * 60 * 60, 0);

pub const ROLLING_FEE_DECAY_INTERVAL: Duration = Duration::new(10, 0);

/// Upper bound for the wall-clock span honored in a single rolling-fee decay event.
/// A large forward wall-clock step (NTP correction, VM pause/resume) is clamped to
/// this window, so one decay event reduces the rolling minimum fee rate by at most
/// one base half-life instead of collapsing it to zero.
pub const ROLLING_FEE_MAX_DECAY_WINDOW: Duration = ROLLING_FEE_BASE_HALFLIFE;

pub const DEFAULT_ORPHAN_POOL_CAPACITY: usize = 100;

/// A separate, smaller cap for local-origin orphans, so that they cannot starve remote peers'
/// orphans out of the main orphan pool when `AllowLocalOrphans` is enabled.
pub const DEFAULT_LOCAL_ORPHAN_POOL_CAPACITY: usize = 25;

/// A per-address cap for inbound remote-origin orphans: all inbound connections from one
/// IP address share one reservation, so no single host can fill the shared orphan pool
/// and starve other peers' transactions out of it by opening fresh connections.
pub const DEFAULT_REMOTE_ORPHAN_POOL_CAPACITY_PER_PEER: usize = 10;

/// A larger per-peer cap for orphans submitted by outbound (node-selected) peers. Outbound
/// peers carry the node's main transaction feed, so they get a bigger share of the shared
/// orphan pool than inbound peers. Unlike the inbound cap, this one stays keyed by the
/// peer's connection identity, since outbound peers are node-selected.
pub const DEFAULT_OUTBOUND_REMOTE_ORPHAN_POOL_CAPACITY_PER_PEER: usize = 40;

pub const DEFAULT_ORPHAN_TX_EXPIRY_INTERVAL: Duration = Duration::from_secs(5 * 10);

pub const MAX_ORPHAN_TX_SIZE: usize = 20_000;

pub const MAX_ORPHAN_ACCOUNT_GAP: u64 = 2;

pub const FUTURE_TIMELOCK_TOLERANCE: Duration = Duration::from_secs(5 * 60);

pub const FUTURE_TIMELOCK_TOLERANCE_BLOCKS: BlockDistance = BlockDistance::new(5);

pub const INCREMENTAL_RELAY_FEE_RATE: FeeRate =
    FeeRate::from_amount_per_kb(Amount::from_atoms(1000));

pub const INCREMENTAL_RELAY_THRESHOLD: FeeRate =
    FeeRate::from_amount_per_kb(Amount::from_atoms(500));

make_config_setting!(
    MinTxRelayFeeRate,
    FeeRate,
    FeeRate::from_amount_per_kb(Amount::from_atoms(100_000_000_000))
);

make_config_setting!(MaxClusterTxCount, usize, 64);
make_config_setting!(MaxClusterSizeBytes, usize, 100_000);

// Separate cap for local-origin orphans, so that they cannot starve remote peers'
// orphans out of the main orphan pool when `AllowLocalOrphans` is enabled.
make_config_setting!(
    LocalOrphanPoolCapacity,
    usize,
    DEFAULT_LOCAL_ORPHAN_POOL_CAPACITY
);

// Per-address cap for inbound remote-origin orphans (one reservation per remote IP
// address, shared by all of that address's connections), so that no single host can fill
// the shared orphan pool and starve other peers' transactions out of it.
make_config_setting!(
    RemoteOrphanPoolCapacityPerPeer,
    usize,
    DEFAULT_REMOTE_ORPHAN_POOL_CAPACITY_PER_PEER
);

// Larger per-peer cap for orphans submitted by outbound (node-selected) peers.
make_config_setting!(
    OutboundRemoteOrphanPoolCapacityPerPeer,
    usize,
    DEFAULT_OUTBOUND_REMOTE_ORPHAN_POOL_CAPACITY_PER_PEER
);

// When disabled (the default), transactions submitted locally whose inputs are not yet known are
// rejected outright. When enabled, they are parked in the orphan pool instead and re-processed
// once their parents arrive (or are mined), same as remote transactions.
make_config_setting!(AllowLocalOrphans, bool, false);

#[derive(Debug, Clone, Default)]
pub struct MempoolConfig {
    /// Minimum transaction relay fee rate (in atoms per 1000 bytes).
    pub min_tx_relay_fee_rate: MinTxRelayFeeRate,

    /// Maximum number of transactions that a single cluster can contain.
    pub max_cluster_tx_count: MaxClusterTxCount,

    /// Maximum total size of transactions that is allowed in a single cluster.
    pub max_cluster_size_bytes: MaxClusterSizeBytes,

    /// Whether to park local-origin transactions with unknown inputs in the orphan pool.
    pub allow_local_orphans: AllowLocalOrphans,

    /// Capacity for local-origin orphans within the orphan pool.
    pub local_orphan_pool_capacity: LocalOrphanPoolCapacity,

    /// Capacity per remote endpoint for inbound remote-origin orphans within the orphan
    /// pool: inbound connections from one IP address share it. Outbound peers are capped
    /// individually by `outbound_remote_orphan_pool_capacity_per_peer`.
    pub remote_orphan_pool_capacity_per_peer: RemoteOrphanPoolCapacityPerPeer,

    /// Per-peer capacity for orphans submitted by outbound (node-selected) peers.
    pub outbound_remote_orphan_pool_capacity_per_peer: OutboundRemoteOrphanPoolCapacityPerPeer,
}

impl MempoolConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn to_rpc_type(&self) -> RpcMempoolConfig {
        let MempoolConfig {
            min_tx_relay_fee_rate,
            max_cluster_tx_count,
            max_cluster_size_bytes,
            allow_local_orphans,
            local_orphan_pool_capacity,
            remote_orphan_pool_capacity_per_peer,
            outbound_remote_orphan_pool_capacity_per_peer,
        } = self;

        RpcMempoolConfig {
            min_tx_relay_fee_rate: **min_tx_relay_fee_rate,
            max_cluster_tx_count: **max_cluster_tx_count,
            max_cluster_size_bytes: **max_cluster_size_bytes,
            allow_local_orphans: **allow_local_orphans,
            local_orphan_pool_capacity: **local_orphan_pool_capacity,
            remote_orphan_pool_capacity_per_peer: **remote_orphan_pool_capacity_per_peer,
            outbound_remote_orphan_pool_capacity_per_peer:
                **outbound_remote_orphan_pool_capacity_per_peer,
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        // Note: setting these values to 0 makes no sense (unless the goal is to prevent
        // any tx from entering the mempool). Also, `max_cluster_tx_count=0` will behave
        // the same way as `max_cluster_tx_count=1`, because parentless txs currently
        // skip the cluster tx count check. So we just forbid passing zeros here.
        ensure!(
            *self.max_cluster_tx_count > 0,
            ConfigError::MaxClusterTxCountCannotBeZero
        );
        ensure!(
            *self.max_cluster_size_bytes > 0,
            ConfigError::MaxClusterSizeBytesCannotBeZero
        );
        // Note: a value of 0 combined with `allow_local_orphans = true` would
        // silently disable local orphan parking, so we forbid it like the
        // other zero-valued limits. Also note there is no upper bound relative
        // to the overall orphan pool capacity
        // (`config::DEFAULT_ORPHAN_POOL_CAPACITY`): a value above it makes the
        // separate local cap non-binding, since the total pool limit evicts
        // without regard to origin.
        ensure!(
            *self.local_orphan_pool_capacity > 0,
            ConfigError::LocalOrphanPoolCapacityCannotBeZero
        );
        // Note: as with the local cap, there is no upper bound relative to the overall orphan
        // pool capacity (`config::DEFAULT_ORPHAN_POOL_CAPACITY`). If the sum of the per-endpoint
        // caps exceeds the overall capacity, the overall capacity is what binds; once it is
        // exhausted by peers that are each within their own cap, further admissions are
        // rejected as `Full` until space frees up (expiry, promotion, or peer teardown)
        // instead of displacing other peers' parked orphans.
        ensure!(
            *self.remote_orphan_pool_capacity_per_peer > 0,
            ConfigError::RemoteOrphanPoolCapacityPerPeerCannotBeZero
        );
        ensure!(
            *self.outbound_remote_orphan_pool_capacity_per_peer > 0,
            ConfigError::OutboundRemoteOrphanPoolCapacityPerPeerCannotBeZero
        );
        // The outbound tier is documented as the larger per-peer share; an inverted
        // configuration would silently contradict that policy.
        ensure!(
            *self.outbound_remote_orphan_pool_capacity_per_peer
                >= *self.remote_orphan_pool_capacity_per_peer,
            ConfigError::OutboundOrphanCapacityBelowInboundCapacity
        );
        Ok(())
    }
}

impl From<RpcMempoolConfig> for MempoolConfig {
    fn from(value: RpcMempoolConfig) -> Self {
        let RpcMempoolConfig {
            min_tx_relay_fee_rate,
            max_cluster_tx_count,
            max_cluster_size_bytes,
            allow_local_orphans,
            local_orphan_pool_capacity,
            remote_orphan_pool_capacity_per_peer,
            outbound_remote_orphan_pool_capacity_per_peer,
        } = value;

        Self {
            min_tx_relay_fee_rate: min_tx_relay_fee_rate.into(),
            max_cluster_tx_count: max_cluster_tx_count.into(),
            max_cluster_size_bytes: max_cluster_size_bytes.into(),
            allow_local_orphans: allow_local_orphans.into(),
            local_orphan_pool_capacity: local_orphan_pool_capacity.into(),
            remote_orphan_pool_capacity_per_peer: remote_orphan_pool_capacity_per_peer.into(),
            outbound_remote_orphan_pool_capacity_per_peer:
                outbound_remote_orphan_pool_capacity_per_peer.into(),
        }
    }
}

/// Same as MempoolConfig but for usage in RPC.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, rpc::description::HasValueHint)]
pub struct RpcMempoolConfig {
    pub min_tx_relay_fee_rate: FeeRate,
    pub max_cluster_tx_count: usize,
    pub max_cluster_size_bytes: usize,
    pub allow_local_orphans: bool,
    pub local_orphan_pool_capacity: usize,
    pub remote_orphan_pool_capacity_per_peer: usize,
    pub outbound_remote_orphan_pool_capacity_per_peer: usize,
}

/// Mempool configuration errors.
// The variant names intentionally share the `CannotBeZero` suffix: they all
// describe zero-values that make no sense for the corresponding limit.
#[allow(clippy::enum_variant_names)]
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("Maximum cluster transaction count cannot be zero")]
    MaxClusterTxCountCannotBeZero,

    #[error("Local orphan pool capacity cannot be zero")]
    LocalOrphanPoolCapacityCannotBeZero,

    #[error("Remote orphan pool capacity per peer cannot be zero")]
    RemoteOrphanPoolCapacityPerPeerCannotBeZero,

    #[error("Outbound remote orphan pool capacity per peer cannot be zero")]
    OutboundRemoteOrphanPoolCapacityPerPeerCannotBeZero,

    #[error(
        "Outbound remote orphan pool capacity per peer cannot be below the inbound per-peer capacity"
    )]
    OutboundOrphanCapacityBelowInboundCapacity,

    #[error("Maximum cluster size in bytes cannot be zero")]
    MaxClusterSizeBytesCannotBeZero,
}
