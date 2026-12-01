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

use serde::{Deserialize, Serialize};

use chainstate::ChainstateConfig;

/// The chainstate subsystem configuration.
///
/// Unknown keys are rejected so that a typo in the config file fails loudly
/// instead of silently leaving the setting at its default.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct ChainstateConfigFile {
    /// The number of maximum attempts to process a block.
    pub max_db_commit_attempts: Option<usize>,

    /// Whether to use the "reckless" mode during the initial block download or bootstrapping.
    ///
    /// In "reckless" mode the db contents is not synced to disk on each commit, which increases
    /// performance at the cost of a potential db corruption if the system crashes.
    ///
    /// Note: the risk window is the whole duration of the initial block download, because the db
    /// stays unsynced until it completes, and the download can be slowed down or stalled by the
    /// peers it downloads from, extending the window from the outside. If the system crashes
    /// while the mode is active, the db may get corrupted in a way that is not detectable by
    /// the db engine, in which case it must be deleted and the node re-synced.
    pub enable_db_reckless_mode_in_ibd: Option<bool>,

    /// The maximum capacity of the orphan blocks pool.
    pub max_orphan_blocks: Option<usize>,

    /// A maximum tip age in seconds.
    ///
    /// The initial block download is finished if the difference between the current time and the
    /// tip time is less than this value.
    pub max_tip_age: Option<u64>,

    /// If true, additional computationally-expensive consistency checks will be performed by the chainstate.
    pub enable_heavy_checks: Option<bool>,

    /// If true, blocks and block headers will not be rejected if checkpoints mismatch is detected.
    pub allow_checkpoints_mismatch: Option<bool>,

    /// If true, the seals (stake pool id + VRF output) of the processed PoS blocks will be
    /// indexed and the evidence of a seal seen on more than one block will be recorded.
    /// Defaults to true.
    pub pos_seal_duplication_tracking: Option<bool>,

    /// If true, a chain whose newly activated segment consists entirely of blocks whose
    /// PoS consensus proofs are duplicates of already-known proofs will not be activated.
    /// The gate requires at least one fresh proof per activated segment; it does not
    /// discount the trust of duplicate-seal blocks within a mixed segment. The reorgs of
    /// the user-initiated block invalidation path are the only activations that are never
    /// gated. Requires `pos_seal_duplication_tracking`, which must stay enabled: enabling
    /// the gate without the tracking is rejected at chainstate initialization. An absent
    /// value means the chain-type default applies: enabled on the testnet, disabled
    /// elsewhere; an explicit value always overrides the default.
    pub pos_seal_activation_gate: Option<bool>,
}

impl From<ChainstateConfigFile> for ChainstateConfig {
    fn from(config_file: ChainstateConfigFile) -> Self {
        let ChainstateConfigFile {
            max_db_commit_attempts,
            enable_db_reckless_mode_in_ibd,
            max_orphan_blocks,
            max_tip_age,
            enable_heavy_checks,
            allow_checkpoints_mismatch,
            pos_seal_duplication_tracking,
            pos_seal_activation_gate,
        } = config_file;

        ChainstateConfig {
            max_db_commit_attempts: max_db_commit_attempts.into(),
            enable_db_reckless_mode_in_ibd,
            max_orphan_blocks: max_orphan_blocks.into(),
            max_tip_age: max_tip_age.map(Duration::from_secs).into(),
            enable_heavy_checks,
            allow_checkpoints_mismatch,
            pos_seal_duplication_tracking: pos_seal_duplication_tracking.into(),
            pos_seal_activation_gate,
        }
    }
}
