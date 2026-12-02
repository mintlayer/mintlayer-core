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

use wallet_types::seed_phrase::SerializableSeedPhrase;

#[derive(Clone, serde::Serialize, serde::Deserialize, rpc_description::HasValueHint)]
pub struct SeedWithPassPhrase {
    pub seed_phrase: Vec<String>,
    pub passphrase: Option<String>,
}

impl std::fmt::Debug for SeedWithPassPhrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Keep the mnemonic and passphrase out of the formatted output; this type can end up
        // in log lines through derived Debug impls of larger structures.
        f.write_str("SeedWithPassPhrase(<redacted>)")
    }
}

impl SeedWithPassPhrase {
    pub fn from_serializable_seed_phrase(serializable_seed_phrase: SerializableSeedPhrase) -> Self {
        match serializable_seed_phrase {
            wallet_types::seed_phrase::SerializableSeedPhrase::V0(_, words) => Self {
                seed_phrase: words.mnemonic().to_vec(),
                passphrase: None,
            },
            wallet_types::seed_phrase::SerializableSeedPhrase::V1(_, words, passphrase) => Self {
                seed_phrase: words.mnemonic().to_vec(),
                passphrase: passphrase.take(),
            },
        }
    }
}

#[cfg(test)]
mod seed_with_pass_phrase_debug_tests {
    use super::SeedWithPassPhrase;

    #[test]
    fn debug_output_is_redacted() {
        let seed = SeedWithPassPhrase {
            seed_phrase: vec!["abandon".to_owned(), "ability".to_owned(), "able".to_owned()],
            passphrase: Some("hunter2".to_owned()),
        };
        let formatted = format!("{seed:?}");
        assert!(formatted.contains("<redacted>"), "got: {formatted}");
        assert!(!formatted.contains("abandon"), "got: {formatted}");
        assert!(!formatted.contains("hunter2"), "got: {formatted}");
    }
}
