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

use clap::Args;

use crate::{
    Uint256,
    chain::{
        ChainstateUpgradeBuilder, ChainstateUpgradesBuilder, ConsensusUpgrade, Destination,
        NetUpgrades, OrdersVersion, PoSChainConfig, PoSConsensusVersion,
        config::{
            Builder, ChainType, EmissionScheduleTabular, MagicBytes,
            builder::default_regtest_chainstate_upgrade_at_genesis,
            regtest::{create_regtest_pos_genesis, create_regtest_pow_genesis},
        },
        pos::{DEFAULT_BLOCK_COUNT_TO_AVERAGE, DEFAULT_MATURITY_BLOCK_COUNT_V0},
        pos_initial_difficulty,
    },
    primitives::{self, BlockHeight, per_thousand::PerThousand, semver::SemVer},
};

use super::{ChainConfig, regtest::GenesisStakingSettings};

use anyhow::{Result, anyhow, ensure};
use paste::paste;

#[derive(Args, Clone, Debug, Default)]
pub struct ChainConfigOptions {
    /// Magic bytes.
    #[clap(long)]
    pub chain_magic_bytes: Option<String>,

    /// The maximum future block offset in seconds.
    #[clap(long)]
    pub chain_max_future_block_time_offset: Option<u64>,

    /// The software version (major.minor.path).
    #[clap(long)]
    pub software_version: Option<String>,

    /// Target block spacing in seconds.
    #[clap(long)]
    pub chain_target_block_spacing: Option<u64>,

    /// Coin decimals.
    #[clap(long)]
    pub chain_coin_decimals: Option<u8>,

    /// Emission schedule (`<initial_supply>+<initial_subsidy>[, <height>+<subsidy>]`).
    pub chain_emission_schedule: Option<String>,

    /// The maximum block header size in bytes.
    #[clap(long)]
    pub chain_max_block_header_size: Option<usize>,

    /// The maximum transactions size in block in bytes.
    #[clap(long)]
    pub chain_max_block_size_with_standard_txs: Option<usize>,

    /// The maximum smart contracts size ib block in bytes.
    #[clap(long)]
    pub chain_max_block_size_with_smart_contracts: Option<usize>,

    /// Initial difficulty for the chain in Compact representation.
    #[clap(long)]
    pub chain_initial_difficulty: Option<u32>,

    /// If set, the consensus type will be switched to PoS at the specified height.
    #[clap(long, conflicts_with_all(["chain_pos_netupgrades_v0_to_v1"]))]
    pub chain_pos_netupgrades: Option<u64>,

    /// PoS NetUpgrade override after Genesis with upgrade of consensus version from V0 to V1
    /// at specific height.
    #[clap(long)]
    pub chain_pos_netupgrades_v0_to_v1: Option<u64>,

    /// Genesis block timestamp in seconds since UNIX epoch.
    #[clap(long)]
    pub chain_genesis_block_timestamp: Option<u64>,

    /// PoS Genesis staking settings
    #[clap(long, default_value_t)]
    pub chain_genesis_staking_settings: GenesisStakingSettings,

    /// If set, chainstate will upgrade from orders v0 to v1 at the specified height
    /// (if not specified, the latest orders version will be used from height 0).
    #[clap(long)]
    pub chain_chainstate_orders_v1_upgrade_height: Option<u64>,
}

pub fn regtest_chain_config_builder(options: &ChainConfigOptions) -> Result<Builder> {
    let ChainConfigOptions {
        chain_magic_bytes,
        chain_max_future_block_time_offset,
        software_version: chain_software_version,
        chain_target_block_spacing,
        chain_coin_decimals,
        chain_emission_schedule,
        chain_max_block_header_size,
        chain_max_block_size_with_standard_txs,
        chain_max_block_size_with_smart_contracts,
        chain_pos_netupgrades,
        chain_pos_netupgrades_v0_to_v1,
        chain_initial_difficulty,
        chain_genesis_block_timestamp,
        chain_genesis_staking_settings,
        chain_chainstate_orders_v1_upgrade_height,
    } = options;

    let mut builder = Builder::new(ChainType::Regtest);

    macro_rules! update_builder {
        ($field: ident) => {
            update_builder!($field, std::convert::identity)
        };
        ($field: ident, $converter: stmt) => {
            paste! {
                if let Some(val) = [<chain_ $field>] {
                    builder = builder.$field($converter(val.to_owned()));
                }
            }
        };
        ($field: ident, $converter: stmt, map_err) => {
            paste! {
                if let Some(val) = [<chain_ $field>] {
                    builder = builder.$field($converter(val.to_owned()).map_err(|e| anyhow!(e))?);
                }
            }
        };
    }

    let magic_bytes_from_string = |magic_string: String| -> Result<MagicBytes> {
        ensure!(magic_string.len() == 4, "Invalid size of magic_bytes");
        let mut result: [u8; 4] = [0; 4];
        for (i, byte) in magic_string.bytes().enumerate() {
            result[i] = byte;
        }
        Ok(MagicBytes::new(result))
    };
    update_builder!(magic_bytes, magic_bytes_from_string, map_err);
    if let Some(chain_max_future_block_time_offset) = chain_max_future_block_time_offset {
        builder = builder.max_future_block_time_offset(Some(Duration::from_secs(
            *chain_max_future_block_time_offset,
        )));
    }
    update_builder!(software_version, SemVer::try_from, map_err);
    if let Some(spacing) = chain_target_block_spacing {
        ensure!(
            *spacing > 0,
            "Target block spacing must be greater than 0 seconds"
        );
        builder = builder.target_block_spacing(Duration::from_secs(*spacing));
    }
    update_builder!(coin_decimals);
    if let Some(val) = chain_emission_schedule {
        let table = EmissionScheduleTabular::from_str(val.as_str())?;
        table.validate()?;
        builder = builder.emission_schedule_tabular(table);
    }
    update_builder!(max_block_header_size);
    update_builder!(max_block_size_with_standard_txs);
    update_builder!(max_block_size_with_smart_contracts);

    let chain_initial_difficulty = chain_initial_difficulty.map_or(
        pos_initial_difficulty(ChainType::Regtest).into(),
        primitives::Compact,
    );

    if let Some(upgrade_height) = chain_pos_netupgrades {
        ensure!(
            *upgrade_height > 0,
            "PoS netupgrades height must be greater than 0"
        );
        builder = builder
            .consensus_upgrades(NetUpgrades::regtest_with_pos_generic(
                BlockHeight::new(*upgrade_height),
                chain_initial_difficulty,
            ))
            .genesis_custom(create_regtest_pos_genesis(
                chain_genesis_staking_settings.clone(),
                *chain_genesis_block_timestamp,
                Destination::AnyoneCanSpend,
            ));
    } else {
        builder = builder.genesis_custom(create_regtest_pow_genesis(
            *chain_genesis_block_timestamp,
            Destination::AnyoneCanSpend,
        ));
    }

    if let Some(upgrade_height) = chain_pos_netupgrades_v0_to_v1 {
        ensure!(
            *upgrade_height > 1,
            "PoS v0-to-v1 netupgrades height must be greater than 1"
        );
        let target_block_time = super::DEFAULT_TARGET_BLOCK_SPACING.as_secs();
        let target_limit = (Uint256::MAX / Uint256::from_u64(target_block_time))
            .expect("Target block time cannot be zero as per NonZeroU64");

        builder = builder
            .consensus_upgrades(
                NetUpgrades::initialize(vec![
                    (BlockHeight::zero(), ConsensusUpgrade::IgnoreConsensus),
                    (
                        BlockHeight::new(1),
                        ConsensusUpgrade::PoS {
                            initial_difficulty: Some(chain_initial_difficulty),
                            config: PoSChainConfig::new(
                                target_limit,
                                DEFAULT_MATURITY_BLOCK_COUNT_V0,
                                DEFAULT_BLOCK_COUNT_TO_AVERAGE,
                                PerThousand::new(1).expect("must be valid"),
                                PoSConsensusVersion::V0,
                            ),
                        },
                    ),
                    (
                        (*upgrade_height).into(),
                        ConsensusUpgrade::PoS {
                            initial_difficulty: None,
                            config: PoSChainConfig::new(
                                target_limit,
                                DEFAULT_MATURITY_BLOCK_COUNT_V0,
                                DEFAULT_BLOCK_COUNT_TO_AVERAGE,
                                PerThousand::new(1).expect("must be valid"),
                                PoSConsensusVersion::V1,
                            ),
                        },
                    ),
                ])
                .expect("NetUpgrades init cannot fail"),
            )
            .genesis_custom(create_regtest_pos_genesis(
                chain_genesis_staking_settings.clone(),
                *chain_genesis_block_timestamp,
                Destination::AnyoneCanSpend,
            ));
    }

    if let Some(chain_chainstate_orders_v1_upgrade_height) =
        chain_chainstate_orders_v1_upgrade_height
    {
        ensure!(
            *chain_chainstate_orders_v1_upgrade_height > 0,
            "Orders v1 upgrade height must be greater than 0"
        );
        builder = builder.chainstate_upgrades(
            ChainstateUpgradesBuilder::new(
                ChainstateUpgradeBuilder::new(default_regtest_chainstate_upgrade_at_genesis())
                    .orders_version(OrdersVersion::V0)
                    .build(),
            )
            .then(
                BlockHeight::new(*chain_chainstate_orders_v1_upgrade_height),
                |builder| builder.orders_version(OrdersVersion::V1),
            )
            .build(),
        );
    }

    Ok(builder)
}

pub fn regtest_chain_config(options: &ChainConfigOptions) -> Result<ChainConfig> {
    regtest_chain_config_builder(options).map(Builder::build)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_regtest_options_return_errors() {
        let opts = ChainConfigOptions {
            chain_target_block_spacing: Some(0),
            ..Default::default()
        };
        assert!(regtest_chain_config(&opts).is_err());

        let opts = ChainConfigOptions {
            chain_pos_netupgrades: Some(0),
            ..Default::default()
        };
        assert!(regtest_chain_config(&opts).is_err());

        let opts = ChainConfigOptions {
            chain_pos_netupgrades_v0_to_v1: Some(1),
            ..Default::default()
        };
        assert!(regtest_chain_config(&opts).is_err());

        let opts = ChainConfigOptions {
            chain_chainstate_orders_v1_upgrade_height: Some(0),
            ..Default::default()
        };
        assert!(regtest_chain_config(&opts).is_err());
    }
}
