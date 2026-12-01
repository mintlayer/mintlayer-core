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

use std::time::Duration;

use common::chain::{ChainConfig, config::ChainType};
use logging::log;
use utils::make_config_setting;

make_config_setting!(MaxDbCommitAttempts, usize, 10);
make_config_setting!(MaxOrphanBlocks, usize, 512);
make_config_setting!(MaxTipAge, Duration, Duration::from_secs(60 * 60 * 24));
make_config_setting!(PosSealDuplicationTracking, bool, true);

/// The chainstate subsystem configuration.
#[derive(Debug, Clone, Default)]
pub struct ChainstateConfig {
    /// The number of maximum attempts to process a block.
    pub max_db_commit_attempts: MaxDbCommitAttempts,

    /// Whether to use the "reckless" mode during the initial block download or bootstrapping.
    ///
    /// In "reckless" mode the db contents is not synced to disk on each commit, which increases
    /// performance at the cost of a potential db corruption if the system crashes.
    pub enable_db_reckless_mode_in_ibd: Option<bool>,

    /// The maximum capacity of the orphan blocks pool.
    pub max_orphan_blocks: MaxOrphanBlocks,

    /// The initial block download is finished if the difference between the current time and the
    /// tip time is less than this value.
    pub max_tip_age: MaxTipAge,

    /// If true, additional computationally-expensive consistency checks will be performed by
    /// the chainstate. The default value depends on the chain type.
    pub enable_heavy_checks: Option<bool>,

    /// If true, blocks and block headers will not be rejected if checkpoints mismatch is detected.
    ///
    /// This setting affects which blocks the node accepts; a startup warning is logged when
    /// it is enabled (see [warn_on_consensus_affecting_overrides]).
    pub allow_checkpoints_mismatch: Option<bool>,

    /// If true, the seals (stake pool id + VRF output) of the processed PoS blocks will be
    /// indexed and the evidence of a seal seen on more than one block will be recorded.
    /// Disabling it weakens duplicate-seal detection and is warned about at startup (see
    /// [warn_on_consensus_affecting_overrides]).
    pub pos_seal_duplication_tracking: PosSealDuplicationTracking,

    /// If true, a chain whose newly activated segment consists entirely of blocks whose
    /// PoS consensus proofs are duplicates of already-known proofs will not be activated.
    /// The gate requires at least one fresh proof per activated segment; it does not
    /// discount the trust of duplicate-seal blocks within a mixed segment. The reorgs of
    /// the user-initiated block invalidation path are the only activations that are never
    /// gated. Requires `pos_seal_duplication_tracking`, which maintains the index this
    /// gate classifies against (enabling the gate without the tracking is rejected at
    /// chainstate initialization). `None` means the default for the chain type applies:
    /// enabled on the testnet, disabled elsewhere.
    ///
    /// Note: nodes that differ in the effective value of this setting can follow
    /// different best chains while a refused branch carries no block with a fresh
    /// seal: the refused chain stays stored and relayable, and the divergence heals
    /// as soon as the branch gains such a block, whose activation re-runs the
    /// classification on every node. Keep the setting uniform across the nodes of a
    /// network unless the divergence is understood and wanted.
    pub pos_seal_activation_gate: Option<bool>,
}

impl ChainstateConfig {
    /// Creates a new chainstate configuration instance.
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_max_db_commit_attempts(mut self, max_db_commit_attempts: usize) -> Self {
        self.max_db_commit_attempts = max_db_commit_attempts.into();
        self
    }

    pub fn with_max_orphan_blocks(mut self, max_orphan_blocks: usize) -> Self {
        self.max_orphan_blocks = max_orphan_blocks.into();
        self
    }

    pub fn with_heavy_checks_enabled(mut self, enable: bool) -> Self {
        self.enable_heavy_checks = Some(enable);
        self
    }

    pub fn pos_seal_duplication_tracking_enabled(&self) -> bool {
        *self.pos_seal_duplication_tracking
    }

    pub fn pos_seal_activation_gate_enabled(&self, chain_config: &ChainConfig) -> bool {
        if let Some(pos_seal_activation_gate) = self.pos_seal_activation_gate {
            return pos_seal_activation_gate;
        }

        match chain_config.chain_type() {
            ChainType::Testnet => true,
            ChainType::Mainnet | ChainType::Signet | ChainType::Regtest => false,
        }
    }

    pub fn db_reckless_mode_in_ibd_enabled(&self) -> bool {
        // The library default stays identical to master (opt-in): the experimental
        // default-on behavior lives at the node-daemon layer (node-lib/src/runner.rs),
        // so cherry-picked library code cannot silently change durability semantics.
        self.enable_db_reckless_mode_in_ibd.unwrap_or(false)
    }

    pub fn heavy_checks_enabled(&self, chain_config: &ChainConfig) -> bool {
        if let Some(enable_heavy_checks) = self.enable_heavy_checks {
            return enable_heavy_checks;
        }

        match chain_config.chain_type() {
            ChainType::Mainnet | ChainType::Testnet | ChainType::Signet => false,
            ChainType::Regtest => true,
        }
    }

    pub fn checkpoints_mismatch_allowed(&self) -> bool {
        self.allow_checkpoints_mismatch.unwrap_or(false)
    }
}

/// Log a warning when consensus-affecting chainstate settings deviate from the defaults for
/// the chain type ("seal-gate style" switches).
///
/// These settings can make a node accept blocks or follow best chains that nodes running
/// the defaults do not (or vice versa), so a misconfigured minority can silently fork off
/// the network. The defaults themselves are left untouched; this is a configuration
/// hygiene guardrail only.
pub fn warn_on_consensus_affecting_overrides(
    chain_config: &ChainConfig,
    chainstate_config: &ChainstateConfig,
) {
    let chain_type = chain_config.chain_type();

    // The PoS seal activation gate is consensus-affecting: nodes that differ in its
    // effective value can follow different best chains (see the field documentation).
    let gate_default = match chain_type {
        ChainType::Testnet => true,
        ChainType::Mainnet | ChainType::Signet | ChainType::Regtest => false,
    };
    if let Some(gate) = chainstate_config.pos_seal_activation_gate {
        if gate != gate_default {
            log::warn!(
                "pos_seal_activation_gate is explicitly set to {gate}, deviating from the default ({gate_default}) for chain type {chain_type:?}. Nodes with different effective values of this setting can follow different best chains; keep it uniform across the nodes of a network"
            );
        }
    }

    if chainstate_config.allow_checkpoints_mismatch == Some(true) {
        log::warn!(
            "allow_checkpoints_mismatch is enabled: blocks and headers that mismatch the configured checkpoints will be accepted where default nodes reject them"
        );
    }

    if !chainstate_config.pos_seal_duplication_tracking_enabled() {
        log::warn!(
            "pos_seal_duplication_tracking is disabled: duplicate PoS seal evidence will not be recorded, weakening duplicate-seal detection"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::chain::Destination;
    use common::chain::NetUpgrades;
    use common::chain::config::Builder as ConfigBuilder;
    use std::collections::BTreeMap;

    fn chain_config_for(chain_type: ChainType) -> common::chain::config::ChainConfig {
        ConfigBuilder::new(chain_type)
            .consensus_upgrades(NetUpgrades::unit_tests())
            .genesis_unittest(Destination::AnyoneCanSpend)
            .checkpoints(BTreeMap::new())
            .build()
    }

    #[test]
    fn seal_gate_default_depends_on_chain_type() {
        let config = ChainstateConfig::default();

        assert!(config.pos_seal_activation_gate_enabled(&chain_config_for(ChainType::Testnet)));
        assert!(!config.pos_seal_activation_gate_enabled(&chain_config_for(ChainType::Mainnet)));
        assert!(!config.pos_seal_activation_gate_enabled(&chain_config_for(ChainType::Signet)));
        assert!(!config.pos_seal_activation_gate_enabled(&chain_config_for(ChainType::Regtest)));
    }

    #[test]
    fn seal_gate_explicit_setting_overrides_the_default() {
        let enabled = ChainstateConfig {
            pos_seal_activation_gate: Some(true),
            ..Default::default()
        };
        assert!(enabled.pos_seal_activation_gate_enabled(&chain_config_for(ChainType::Mainnet)));

        let disabled = ChainstateConfig {
            pos_seal_activation_gate: Some(false),
            ..Default::default()
        };
        assert!(!disabled.pos_seal_activation_gate_enabled(&chain_config_for(ChainType::Testnet)));
    }

    #[test]
    fn consensus_affecting_override_warning_is_lossless() {
        // The warning helper must not mutate anything and must accept default and
        // overridden configurations for every chain type.
        for chain_type in
            [ChainType::Mainnet, ChainType::Testnet, ChainType::Signet, ChainType::Regtest]
        {
            let chain_config = chain_config_for(chain_type);
            warn_on_consensus_affecting_overrides(&chain_config, &ChainstateConfig::default());

            warn_on_consensus_affecting_overrides(
                &chain_config,
                &ChainstateConfig {
                    pos_seal_activation_gate: Some(true),
                    allow_checkpoints_mismatch: Some(true),
                    pos_seal_duplication_tracking: PosSealDuplicationTracking::new(false),
                    ..Default::default()
                },
            );
        }
    }
}
