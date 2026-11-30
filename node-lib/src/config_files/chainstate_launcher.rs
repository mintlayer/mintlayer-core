// Copyright (c) 2021-2022 RBB S.r.l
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

//! Chainstate launcher configuration

use chainstate_launcher::{ChainstateLauncherConfig, StorageBackendConfig};
use serde::{Deserialize, Deserializer, Serialize};

use super::chainstate::ChainstateConfigFile;

/// Storage type to use
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub enum StorageBackendConfigFile {
    #[serde(rename = "lmdb")]
    #[default]
    Lmdb,
    #[serde(rename = "inmemory", alias = "in-memory")]
    InMemory,
}

impl From<StorageBackendConfigFile> for StorageBackendConfig {
    fn from(c: StorageBackendConfigFile) -> Self {
        match c {
            StorageBackendConfigFile::Lmdb => StorageBackendConfig::Lmdb,
            StorageBackendConfigFile::InMemory => StorageBackendConfig::InMemory,
        }
    }
}

impl std::str::FromStr for StorageBackendConfigFile {
    type Err = serde::de::value::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let de = serde::de::value::StrDeserializer::new(s);
        Deserialize::deserialize(de)
    }
}

/// Storage configuration
///
/// The chainstate settings are flattened into this section of the config
/// file, and `serde(deny_unknown_fields)` cannot be derived on a struct that
/// uses `serde(flatten)` (the derived check silently drops keys it cannot
/// attribute). Deserialization is therefore implemented manually, so that a
/// typo'd key in the `[chainstate]` section is an error instead of being
/// silently ignored.
#[must_use]
#[derive(Serialize, Debug, Default, Clone)]
pub struct ChainstateLauncherConfigFile {
    /// Storage backend to use
    #[serde(default)]
    pub storage_backend: StorageBackendConfigFile,

    /// Chainstate configuration
    #[serde(flatten)]
    pub chainstate_config: ChainstateConfigFile,
}

impl<'de> Deserialize<'de> for ChainstateLauncherConfigFile {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        /// The `[chainstate]` section fields, unflattened, so that
        /// `deny_unknown_fields` is enforceable. Kept in sync with
        /// `ChainstateConfigFile` and `StorageBackendConfigFile` by the
        /// complete struct literals below: a missing field there is a
        /// compile error.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ChainstateSectionFields {
            storage_backend: Option<StorageBackendConfigFile>,
            max_db_commit_attempts: Option<usize>,
            enable_db_reckless_mode_in_ibd: Option<bool>,
            max_orphan_blocks: Option<usize>,
            max_tip_age: Option<u64>,
            enable_heavy_checks: Option<bool>,
            allow_checkpoints_mismatch: Option<bool>,
            pos_seal_duplication_tracking: Option<bool>,
            pos_seal_activation_gate: Option<bool>,
        }

        let ChainstateSectionFields {
            storage_backend,
            max_db_commit_attempts,
            enable_db_reckless_mode_in_ibd,
            max_orphan_blocks,
            max_tip_age,
            enable_heavy_checks,
            allow_checkpoints_mismatch,
            pos_seal_duplication_tracking,
            pos_seal_activation_gate,
        } = ChainstateSectionFields::deserialize(deserializer)?;

        Ok(Self {
            storage_backend: storage_backend.unwrap_or_default(),
            chainstate_config: ChainstateConfigFile {
                max_db_commit_attempts,
                enable_db_reckless_mode_in_ibd,
                max_orphan_blocks,
                max_tip_age,
                enable_heavy_checks,
                allow_checkpoints_mismatch,
                pos_seal_duplication_tracking,
                pos_seal_activation_gate,
            },
        })
    }
}

impl ChainstateLauncherConfigFile {
    pub fn new() -> Self {
        Self::default()
    }
}

impl From<ChainstateLauncherConfigFile> for ChainstateLauncherConfig {
    fn from(config_file: ChainstateLauncherConfigFile) -> Self {
        let ChainstateLauncherConfigFile {
            storage_backend,
            chainstate_config,
        } = config_file;

        ChainstateLauncherConfig {
            storage_backend: storage_backend.into(),
            chainstate_config: chainstate_config.into(),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn backend_from_str() {
        assert_eq!("lmdb".parse(), Ok(StorageBackendConfigFile::Lmdb));
        assert_eq!("in-memory".parse(), Ok(StorageBackendConfigFile::InMemory));
        assert_eq!("inmemory".parse(), Ok(StorageBackendConfigFile::InMemory));
        assert!("meh".parse::<StorageBackendConfigFile>().is_err());
        assert!("".parse::<StorageBackendConfigFile>().is_err());
    }
}
