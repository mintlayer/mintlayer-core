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

fn history_line(line: &str, grammar: &Command) -> Option<String> {
    // Reedline saves before returning the line to the caller. Use the REPL
    // grammar, then persist only the tokens we classified, never the original
    // buffer: text discarded by the shell lexer can contain secrets too.
    let args = shlex::split(line)?;
    let tokens = || args.iter().map(String::as_str);
    let matches = grammar.clone().try_get_matches_from(tokens()).ok()?;
    if contains_secret_arg(&matches) {
        return None;
    }
    shlex::try_join(tokens()).ok()
}

fn contains_secret_arg(matches: &ArgMatches) -> bool {
    let seed_in_path = matches
        .try_get_one::<PathBuf>("wallet_path")
        .ok()
        .flatten()
        .is_some_and(|path| wallet_cli_commands::is_mnemonic_looking_path(path));
    seed_in_path
        || matches.ids().any(|id| {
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
                    | "secret"
                    // Opaque transactions and blocks can include unpublished preimages.
                    | "transaction"
                    | "transactions"
                    | "block"
            ) && matches.value_source(id.as_str()) == Some(ValueSource::CommandLine)
        })
        || matches.subcommand().is_some_and(|(_, sub)| contains_secret_arg(sub))
}

impl History for WalletHistory {
    fn save(&mut self, mut item: HistoryItem) -> reedline::Result<HistoryItem> {
        if let Some(line) = history_line(&item.command_line, &self.grammar) {
            item.command_line = line;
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
            let mut updated = updater(previous.clone());
            if let Some(line) = history_line(&updated.command_line, &self.grammar) {
                updated.command_line = line;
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
    use common::{
        address::pubkeyhash::PublicKeyHash,
        chain::{
            Block, Destination, GenBlock, SignedTransaction, Transaction, TxInput, TxOutput,
            UtxoOutPoint,
            block::{BlockReward, ConsensusData, timestamp::BlockTimestamp},
            htlc::{HashedTimelockContract, HtlcSecret},
            output_value::OutputValue,
            signature::inputsig::InputWitness,
            timelock::OutputTimeLock,
        },
        primitives::{Amount, H256, Id},
    };
    use serialization::Encode as _;
    use wallet_types::partially_signed_transaction::{
        PartiallySignedTransaction, PartiallySignedTransactionWalletExt as _, PtxAdditionalInfo,
    };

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
        for command in [
            "wallet-info",
            "wallet create software 'normal wallet.db'",
            "wallet-open software wallet.db #synthetic-unquoted-password",
        ] {
            history.save(HistoryItem::from_command_line(command)).unwrap();
        }
        for command in [
            "wallet-open software wallet.db synthetic-open-password",
            "wallet create software 'one two three four five six seven eight nine ten eleven twelve'",
            "htlc calc-secret-hash synthetic-preimage",
            "htlc-calc-secret-hash synthetic-preimage",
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
        let input = TxInput::Utxo(UtxoOutPoint::new(
            Id::<Transaction>::new(H256::zero()).into(),
            0,
        ));
        let tx = Transaction::new(0, vec![input], vec![]).unwrap();
        let signed =
            SignedTransaction::new(tx.clone(), vec![InputWitness::NoSignature(None)]).unwrap();
        let signed_hex = hex::encode(signed.encode());
        let block = Block::new(
            vec![signed],
            Id::<GenBlock>::new(H256::zero()),
            BlockTimestamp::from_int_seconds(0),
            ConsensusData::None,
            BlockReward::new(vec![]),
        )
        .unwrap();
        let block_hex = hex::encode(block.encode());
        let secret = HtlcSecret::new([1; 32]);
        let destination = Destination::PublicKeyHash(PublicKeyHash::from([2; 20]));
        let utxo = TxOutput::Htlc(
            OutputValue::Coin(Amount::from_atoms(1)),
            Box::new(HashedTimelockContract {
                secret_hash: secret.hash(),
                spend_key: destination.clone(),
                refund_timelock: OutputTimeLock::ForBlockCount(1),
                refund_key: destination.clone(),
            }),
        );
        let partial = PartiallySignedTransaction::new_for_wallet(
            tx,
            vec![None],
            vec![Some(utxo)],
            vec![Some(destination)],
            Some(vec![Some(secret)]),
            PtxAdditionalInfo::new(),
        )
        .unwrap();
        let encoded = hex::encode(partial.encode());
        for (spelling, payload) in [
            ("transaction sign", &encoded),
            ("account-sign-raw-transaction", &encoded),
            ("transaction inspect", &encoded),
            ("transaction-inspect", &encoded),
            ("node generate-block", &signed_hex),
            ("node-generate-block", &signed_hex),
            ("node submit-block", &block_hex),
            ("node-submit-block", &block_hex),
        ] {
            let command = format!("{spelling} {payload}");
            let matches = history
                .grammar
                .as_ref()
                .clone()
                .try_get_matches_from(shlex::split(&command).unwrap())
                .unwrap();
            assert!(contains_secret_arg(&matches), "{spelling}");
            history.save(HistoryItem::from_command_line(&command)).unwrap();
        }
        history.sync().unwrap();
        assert_eq!(
            std::fs::read_to_string(path).unwrap().lines().collect::<Vec<_>>(),
            [
                "wallet-info",
                "wallet create software 'normal wallet.db'",
                "wallet-open software wallet.db",
            ]
        );
        drop(history);
        root.delete();
    }
}
