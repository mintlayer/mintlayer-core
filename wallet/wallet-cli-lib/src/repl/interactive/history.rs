// Copyright (c) 2026 RBB S.r.l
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

use std::{path::PathBuf, sync::Arc};

use clap::{ArgMatches, Command, parser::ValueSource};
use reedline::{
    FileBackedHistory, History, HistoryItem, HistoryItemId, HistorySessionId, SearchQuery,
};

pub(super) struct WalletHistory {
    inner: FileBackedHistory,
    grammar: Arc<Command>,
}

impl WalletHistory {
    pub(super) fn with_file(
        capacity: usize,
        file: PathBuf,
        grammar: Arc<Command>,
    ) -> reedline::Result<Self> {
        Ok(Self {
            inner: FileBackedHistory::with_file(capacity, file)?,
            grammar,
        })
    }
}

fn safe_to_save(line: &str, grammar: &Command) -> bool {
    // Reedline saves before returning the line to the caller. Classify it here,
    // with the REPL grammar, so aliases and quoted arguments follow the parser.
    // Do not persist failed parses, which may be mistyped secret-bearing commands.
    shlex::split(line)
        .and_then(|args| grammar.clone().try_get_matches_from(args).ok())
        .is_some_and(|matches| !contains_secret_arg(&matches))
}

fn contains_secret_arg(matches: &ArgMatches) -> bool {
    matches.ids().any(|id| {
        matches!(
            id.as_str(),
            "mnemonic"
                | "mnemonic_flag"
                | "passphrase"
                | "password"
                | "password_file"
                | "encryption_password"
                | "hex_private_key"
                | "htlc_secret"
        ) && matches.value_source(id.as_str()) == Some(ValueSource::CommandLine)
    }) || matches.subcommand().is_some_and(|(_, sub)| contains_secret_arg(sub))
}

impl History for WalletHistory {
    fn save(&mut self, item: HistoryItem) -> reedline::Result<HistoryItem> {
        if safe_to_save(&item.command_line, &self.grammar) {
            self.inner.save(item)
        } else {
            Ok(item)
        }
    }

    fn load(&self, id: HistoryItemId) -> reedline::Result<HistoryItem> {
        self.inner.load(id)
    }

    fn count(&self, query: SearchQuery) -> reedline::Result<i64> {
        self.inner.count(query)
    }

    fn search(&self, query: SearchQuery) -> reedline::Result<Vec<HistoryItem>> {
        self.inner.search(query)
    }

    fn update(
        &mut self,
        id: HistoryItemId,
        updater: &dyn Fn(HistoryItem) -> HistoryItem,
    ) -> reedline::Result<()> {
        self.inner.update(id, &|previous| {
            let updated = updater(previous.clone());
            if safe_to_save(&updated.command_line, &self.grammar) {
                updated
            } else {
                previous
            }
        })
    }

    fn clear(&mut self) -> reedline::Result<()> {
        self.inner.clear()
    }

    fn delete(&mut self, id: HistoryItemId) -> reedline::Result<()> {
        self.inner.delete(id)
    }

    fn sync(&mut self) -> std::io::Result<()> {
        self.inner.sync()
    }

    fn session(&self) -> Option<HistorySessionId> {
        self.inner.session()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_history_only_persists_non_secret_commands() {
        wallet_cli_commands::run_with_large_stack(check_file_history);
    }

    fn check_file_history() {
        let root = test_utils::test_dir::TestRoot::create(std::env::temp_dir()).unwrap();
        let path = root.fresh_test_dir("wallet_history").as_ref().join("history");
        let mut history = WalletHistory::with_file(
            100,
            path.clone(),
            Arc::new(wallet_cli_commands::build_repl_command(false, true)),
        )
        .unwrap();
        history.save(HistoryItem::from_command_line("wallet-info")).unwrap();
        for command in [
            "wallet-open software wallet.db synthetic-open-password",
            "wallet-encrypt-private-keys 'secret password'",
            "wallet-unlock-private-keys another-secret",
            "wallet create software test.db --passphrase=secret-test-value",
            "wallet recover software test.db --mnemonic 'synthetic recovery phrase'",
            "address standalone add-private-key 000000000000000000000000000000000000000000000000000000000000000001",
            "standalone-add-private-key-from-hex 000000000000000000000000000000000000000000000000000000000000000001",
        ] {
            let args = shlex::split(command).unwrap();
            let matches = history.grammar.as_ref().clone().try_get_matches_from(args).unwrap();
            assert!(contains_secret_arg(&matches), "{command}");
            history.save(HistoryItem::from_command_line(command)).unwrap();
        }
        history
            .save(HistoryItem::from_command_line(
                "wallet recover software test.db --mnemonic 'unterminated secret",
            ))
            .unwrap();
        history.sync().unwrap();
        assert_eq!(
            std::fs::read_to_string(path).unwrap().lines().collect::<Vec<_>>(),
            ["wallet-info"]
        );
        drop(history);
        root.delete();
    }
}
