// Copyright (c) 2025 RBB S.r.l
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

use rstest::rstest;

use strum::IntoEnumIterator as _;

use chainstate_test_framework::{TransactionBuilder, empty_witness};
use common::{
    address::pubkeyhash::PublicKeyHash,
    chain::{
        AccountOutPoint, ChainstateUpgradeBuilder, OrderData, TokenIdGenerationVersion,
        config::{create_unit_test_config, create_unit_test_config_builder},
        make_token_id_with_version,
        signature::inputsig::InputWitness,
        timelock::OutputTimeLock,
        tokens::TokenIssuanceV1,
    },
};
use randomness::{Rng, RngExt as _, seq::IteratorRandom as _};
use test_utils::random::{Seed, make_seedable_rng};
use wallet_types::wallet_tx::TxStateTag;

use crate::account::output_cache;

use super::*;

// Create a diamond shape dependant unconfirmed txs:
//
//  /-->B-->\
// A         D
//  \-->C-->/
//
// Check the cache.
// Remove A from unconfirmed descendants. Check the result.
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn diamond_unconfirmed_descendants(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let chain_config = create_unit_test_config();
    let best_block_height = BlockHeight::new(rng.random());
    let mut output_cache = OutputCache::empty();

    // A
    let genesis_tx_id = Id::<Transaction>::random_using(&mut rng);
    let tx_a = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(genesis_tx_id.into(), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_a_id = tx_a.transaction().get_id();
    output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_a_id.into(),
            WalletTx::Tx(TxData::new(tx_a, TxState::Inactive(0))),
        )
        .unwrap();

    // B
    let tx_b = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(tx_a_id.into(), 0),
            empty_witness(&mut rng),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_b_id = tx_b.transaction().get_id();
    output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_b_id.into(),
            WalletTx::Tx(TxData::new(tx_b, TxState::Inactive(0))),
        )
        .unwrap();

    // C
    let tx_c = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(tx_a_id.into(), 1),
            empty_witness(&mut rng),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_c_id = tx_c.transaction().get_id();
    output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_c_id.into(),
            WalletTx::Tx(TxData::new(tx_c, TxState::Inactive(0))),
        )
        .unwrap();

    // D
    let tx_d = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(tx_b_id.into(), 0),
            empty_witness(&mut rng),
        )
        .add_input(
            TxInput::from_utxo(tx_c_id.into(), 0),
            empty_witness(&mut rng),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_d_id = tx_d.transaction().get_id();
    output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_d_id.into(),
            WalletTx::Tx(TxData::new(tx_d, TxState::Inactive(0))),
        )
        .unwrap();

    let expected_unconfirmed_descendants = BTreeMap::from_iter([
        (
            tx_a_id.into(),
            BTreeSet::from_iter([tx_b_id.into(), tx_c_id.into()]),
        ),
        (tx_b_id.into(), BTreeSet::from_iter([tx_d_id.into()])),
        (tx_c_id.into(), BTreeSet::from_iter([tx_d_id.into()])),
        (tx_d_id.into(), BTreeSet::new()),
    ]);
    assert_eq!(
        expected_unconfirmed_descendants,
        output_cache.unconfirmed_descendants
    );

    let result = output_cache.remove_from_unconfirmed_descendants(tx_a_id);
    assert!(
        (result == vec![tx_a_id, tx_b_id, tx_c_id, tx_d_id])
            || (result == vec![tx_a_id, tx_c_id, tx_b_id, tx_d_id])
    );
    assert!(output_cache.unconfirmed_descendants.is_empty());
}

// Create 2 unconfirmed txs B and C that spend tokens:
//
//  /-->B-->C
// A
//  \-->D
//
// Freeze the token in D.
// Check that both B and C got marked as conflicted.
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn update_conflicting_txs_parent_and_child(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let chain_config = create_unit_test_config();
    let best_block_height = BlockHeight::new(rng.random());
    let mut output_cache = OutputCache::empty();
    let token_id = TokenId::random_using(&mut rng);

    // A
    let genesis_tx_id = Id::<Transaction>::random_using(&mut rng);
    let tx_a = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(genesis_tx_id.into(), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::TokenV1(token_id, Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_a_id = tx_a.transaction().get_id();
    output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_a_id.into(),
            WalletTx::Tx(TxData::new(
                tx_a,
                TxState::Confirmed(
                    BlockHeight::new(rng.random()),
                    BlockTimestamp::from_int_seconds(0),
                    0,
                ),
            )),
        )
        .unwrap();

    // B
    let tx_b = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(tx_a_id.into(), 0),
            empty_witness(&mut rng),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::TokenV1(token_id, Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_b_id = tx_b.transaction().get_id();
    output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_b_id.into(),
            WalletTx::Tx(TxData::new(tx_b.clone(), TxState::Inactive(0))),
        )
        .unwrap();

    // C
    let tx_c = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(tx_b_id.into(), 0),
            empty_witness(&mut rng),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::TokenV1(token_id, Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_c_id = tx_c.transaction().get_id();
    output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_c_id.into(),
            WalletTx::Tx(TxData::new(tx_c.clone(), TxState::Inactive(0))),
        )
        .unwrap();

    // D
    let tx_d = TransactionBuilder::new()
        .add_input(
            TxInput::AccountCommand(
                AccountNonce::new(0),
                AccountCommand::FreezeToken(token_id, IsTokenUnfreezable::No),
            ),
            empty_witness(&mut rng),
        )
        .build();

    let block_id = Id::random_using(&mut rng);
    let result = output_cache
        .update_conflicting_txs(&chain_config, tx_d.transaction(), block_id)
        .unwrap();
    assert_eq!(
        result,
        vec![
            (
                tx_c_id,
                WalletTx::Tx(TxData::new(tx_c, TxState::Conflicted(block_id)))
            ),
            (
                tx_b_id,
                WalletTx::Tx(TxData::new(tx_b, TxState::Conflicted(block_id)))
            ),
        ]
    );
}

// Create unconfirmed txs Bi that use a token in their outputs only:
// a) by transferring zero amount of the token (a legit situation which doesn't require the token
// to be present in the inputs);
// b) creating an order that asks for the token.
//
//  /-->Bi
// A
//  \-->C
//
// Freeze the token in C.
// Check that Bi got marked as conflicted.
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn update_conflicting_txs_frozen_token_only_in_outputs(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let chain_config = create_unit_test_config();
    let best_block_height = BlockHeight::new(rng.random());
    let mut output_cache = OutputCache::empty();
    let token_id = TokenId::random_using(&mut rng);

    let genesis_tx_id = Id::<Transaction>::random_using(&mut rng);
    let tx_a = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(genesis_tx_id.into(), 0),
            InputWitness::NoSignature(None),
        )
        // Note: only coin outputs here
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_a_id = tx_a.transaction().get_id();
    output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_a_id.into(),
            WalletTx::Tx(TxData::new(
                tx_a,
                TxState::Confirmed(
                    BlockHeight::new(rng.random()),
                    BlockTimestamp::from_int_seconds(0),
                    0,
                ),
            )),
        )
        .unwrap();

    // Transfer zero amount
    let tx_b1 = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(tx_a_id.into(), 0),
            empty_witness(&mut rng),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::TokenV1(token_id, Amount::ZERO),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_b1_id = tx_b1.transaction().get_id();
    output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_b1_id.into(),
            WalletTx::Tx(TxData::new(tx_b1.clone(), TxState::Inactive(0))),
        )
        .unwrap();

    // LockThenTransfer zero amount
    let tx_b2 = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(tx_a_id.into(), 1),
            empty_witness(&mut rng),
        )
        .add_output(TxOutput::LockThenTransfer(
            OutputValue::TokenV1(token_id, Amount::ZERO),
            Destination::AnyoneCanSpend,
            OutputTimeLock::ForBlockCount(1),
        ))
        .build();
    let tx_b2_id = tx_b2.transaction().get_id();
    output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_b2_id.into(),
            WalletTx::Tx(TxData::new(tx_b2.clone(), TxState::Inactive(0))),
        )
        .unwrap();

    let tx_b3 = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(tx_a_id.into(), 2),
            empty_witness(&mut rng),
        )
        .add_output(TxOutput::CreateOrder(Box::new(OrderData::new(
            Destination::AnyoneCanSpend,
            OutputValue::TokenV1(token_id, Amount::from_atoms(rng.random())),
            OutputValue::Coin(Amount::from_atoms(rng.random())),
        ))))
        .build();
    let tx_b3_id = tx_b3.transaction().get_id();
    output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_b3_id.into(),
            WalletTx::Tx(TxData::new(tx_b3.clone(), TxState::Inactive(0))),
        )
        .unwrap();

    let tx_d = TransactionBuilder::new()
        .add_input(
            TxInput::AccountCommand(
                AccountNonce::new(0),
                AccountCommand::FreezeToken(token_id, IsTokenUnfreezable::No),
            ),
            empty_witness(&mut rng),
        )
        .build();

    let block_id = Id::random_using(&mut rng);
    let result = output_cache
        .update_conflicting_txs(&chain_config, tx_d.transaction(), block_id)
        .unwrap()
        .into_iter()
        .collect::<BTreeMap<_, _>>();

    assert_eq!(
        result,
        BTreeMap::from([
            (
                tx_b1_id,
                WalletTx::Tx(TxData::new(tx_b1, TxState::Conflicted(block_id)))
            ),
            (
                tx_b2_id,
                WalletTx::Tx(TxData::new(tx_b2, TxState::Conflicted(block_id)))
            ),
            (
                tx_b3_id,
                WalletTx::Tx(TxData::new(tx_b3, TxState::Conflicted(block_id)))
            ),
        ])
    );
}

// A remote node can provide a tx spending an outpoint with an output index beyond the
// outputs of the cached source tx. The frozen token conflict check must not panic on
// such a tx: the impossible input is treated as not using the frozen token.
//
// A (unconfirmed, single output) <-- B (spends non-existent output #1 of A)
//
// Freeze an unrelated token and check that B is not marked as conflicted and nothing panics.
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn update_conflicting_txs_frozen_token_out_of_range_output_index(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let chain_config = create_unit_test_config();
    let best_block_height = BlockHeight::new(rng.random());
    let mut output_cache = OutputCache::empty();
    let token_id = TokenId::random_using(&mut rng);

    // A
    let genesis_tx_id = Id::<Transaction>::random_using(&mut rng);
    let tx_a = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(genesis_tx_id.into(), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_a_id = tx_a.transaction().get_id();
    output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_a_id.into(),
            WalletTx::Tx(TxData::new(tx_a, TxState::Inactive(0))),
        )
        .unwrap();

    // B: out-of-range output index 1, while A has a single output
    let tx_b = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(tx_a_id.into(), 1),
            empty_witness(&mut rng),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_b_id = tx_b.transaction().get_id();
    output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_b_id.into(),
            WalletTx::Tx(TxData::new(tx_b, TxState::Inactive(0))),
        )
        .unwrap();

    // Freeze an unrelated token: the conflict check covers all unconfirmed txs, including B.
    let tx_c = TransactionBuilder::new()
        .add_input(
            TxInput::AccountCommand(
                AccountNonce::new(0),
                AccountCommand::FreezeToken(token_id, IsTokenUnfreezable::No),
            ),
            empty_witness(&mut rng),
        )
        .build();

    let block_id = Id::random_using(&mut rng);
    let result = output_cache
        .update_conflicting_txs(&chain_config, tx_c.transaction(), block_id)
        .unwrap();

    assert!(result.is_empty());
}

// An input spending an out-of-range output of a cached source tx is impossible and must be
// skipped at add_tx admission time: it must not be marked as consumed and must not create an
// unconfirmed descendant link. Inputs of txs unknown to the cache are still processed.
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn add_tx_skips_impossible_utxo_inputs(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let chain_config = create_unit_test_config();
    let best_block_height = BlockHeight::new(rng.random());
    let mut output_cache = OutputCache::empty();

    // A: unconfirmed tx with two coin outputs
    let genesis_tx_id = Id::<Transaction>::random_using(&mut rng);
    let tx_a = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(genesis_tx_id.into(), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_a_id = tx_a.transaction().get_id();
    output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_a_id.into(),
            WalletTx::Tx(TxData::new(tx_a, TxState::Inactive(0))),
        )
        .unwrap();

    // B: impossible input (out-of-range output index 999 of A) followed by a valid one
    let tx_b = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(tx_a_id.into(), 999),
            empty_witness(&mut rng),
        )
        .add_input(
            TxInput::from_utxo(tx_a_id.into(), 0),
            empty_witness(&mut rng),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_b_id = tx_b.transaction().get_id();
    let tx_changed = output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_b_id.into(),
            WalletTx::Tx(TxData::new(tx_b, TxState::Inactive(0))),
        )
        .unwrap();
    assert_eq!(tx_changed, TxChanged::Yes);

    // B is still cached, but only its valid input is marked as consumed and linked.
    assert!(output_cache.txs.contains_key(&tx_b_id.into()));
    assert_eq!(
        output_cache.consumed.get(&UtxoOutPoint::new(tx_a_id.into(), 0)),
        Some(&TxState::Inactive(0))
    );
    assert!(!output_cache.consumed.contains_key(&UtxoOutPoint::new(tx_a_id.into(), 999)));
    assert_eq!(
        output_cache.unconfirmed_descendants.get(&tx_a_id.into()),
        Some(&BTreeSet::from_iter([tx_b_id.into()]))
    );

    // Inputs of txs unknown to the cache are still processed as before.
    let uncached_tx_id = Id::<Transaction>::random_using(&mut rng);
    let tx_c = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(uncached_tx_id.into(), 0),
            empty_witness(&mut rng),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_c_id = tx_c.transaction().get_id();
    output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_c_id.into(),
            WalletTx::Tx(TxData::new(tx_c, TxState::Inactive(0))),
        )
        .unwrap();
    assert_eq!(
        output_cache.consumed.get(&UtxoOutPoint::new(uncached_tx_id.into(), 0)),
        Some(&TxState::Inactive(0))
    );
}

// Check that when add_tx is called for a tx with an `IssueFungibleToken` output, the token
// id is generated based on the tx block height if the tx is in a block and on best block height
// plus one if it's not.
// Also call `rollback_tx_data` for the same tx and check that the token is no longer in the cache
// after that.
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn token_id_in_add_tx(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let fork_height = BlockHeight::new(rng.random_range(1000..1_000_000));
    let chain_config = create_unit_test_config_builder()
        .chainstate_upgrades(
            common::chain::NetUpgrades::initialize(vec![
                (
                    BlockHeight::zero(),
                    ChainstateUpgradeBuilder::latest()
                        .token_id_generation_version(TokenIdGenerationVersion::V0)
                        .build(),
                ),
                (
                    fork_height,
                    ChainstateUpgradeBuilder::latest()
                        .token_id_generation_version(TokenIdGenerationVersion::V1)
                        .build(),
                ),
            ])
            .unwrap(),
        )
        .build();

    let genesis_tx_id = Id::<Transaction>::random_using(&mut rng);
    let tx = TransactionBuilder::new()
        .add_input(
            TxInput::Account(AccountOutPoint::new(
                AccountNonce::new(rng.random()),
                AccountSpending::DelegationBalance(
                    Id::random_using(&mut rng),
                    Amount::from_atoms(rng.random()),
                ),
            )),
            InputWitness::NoSignature(None),
        )
        .add_input(
            TxInput::from_utxo(genesis_tx_id.into(), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::IssueFungibleToken(Box::new(TokenIssuance::V1(
            TokenIssuanceV1 {
                token_ticker: "XXXX".as_bytes().to_vec(),
                number_of_decimals: rng.random_range(1..18),
                metadata_uri: "http://uri".as_bytes().to_vec(),
                total_supply: common::chain::tokens::TokenTotalSupply::Unlimited,
                authority: Destination::AnyoneCanSpend,
                is_freezable: common::chain::tokens::IsTokenFreezable::No,
            },
        ))))
        .build();
    let tx_id = tx.transaction().get_id();

    // The tx is from a block.
    // Tx block height is before the fork, best block height is after the fork.
    // Expecting V0 token id.
    {
        let tx_block_height = BlockHeight::new(rng.random_range(0..fork_height.into_int()));
        let best_block_height =
            BlockHeight::new(rng.random_range(fork_height.into_int()..fork_height.into_int() * 2));
        let mut output_cache = OutputCache::empty();

        let wallet_tx = WalletTx::Tx(TxData::new(
            tx.clone(),
            TxState::Confirmed(tx_block_height, BlockTimestamp::from_int_seconds(0), 0),
        ));
        output_cache
            .add_tx(
                &chain_config,
                best_block_height,
                tx_id.into(),
                wallet_tx.clone(),
            )
            .unwrap();

        let correct_token_id =
            make_token_id_with_version(TokenIdGenerationVersion::V0, tx.inputs()).unwrap();
        let wrong_token_id =
            make_token_id_with_version(TokenIdGenerationVersion::V1, tx.inputs()).unwrap();

        assert!(output_cache.token_issuance.contains_key(&correct_token_id));
        assert!(!output_cache.token_issuance.contains_key(&wrong_token_id));

        output_cache.rollback_tx_data(&chain_config, &wallet_tx).unwrap();

        assert!(!output_cache.token_issuance.contains_key(&correct_token_id));
        assert!(!output_cache.token_issuance.contains_key(&wrong_token_id));
    }

    // The tx is from a block.
    // Tx block height is after the fork, best block height is before the fork (note that this
    // situation shouldn't really be possible, we just want to make sure that the token id
    // is based on the tx block height and not the best block height).
    // Expecting V1 token id.
    {
        let tx_block_height =
            BlockHeight::new(rng.random_range(fork_height.into_int()..fork_height.into_int() * 2));
        let best_block_height = BlockHeight::new(rng.random_range(0..fork_height.into_int()));
        let mut output_cache = OutputCache::empty();

        let wallet_tx = WalletTx::Tx(TxData::new(
            tx.clone(),
            TxState::Confirmed(tx_block_height, BlockTimestamp::from_int_seconds(0), 0),
        ));
        output_cache
            .add_tx(
                &chain_config,
                best_block_height,
                tx_id.into(),
                wallet_tx.clone(),
            )
            .unwrap();

        let correct_token_id =
            make_token_id_with_version(TokenIdGenerationVersion::V1, tx.inputs()).unwrap();
        let wrong_token_id =
            make_token_id_with_version(TokenIdGenerationVersion::V0, tx.inputs()).unwrap();

        assert!(output_cache.token_issuance.contains_key(&correct_token_id));
        assert!(!output_cache.token_issuance.contains_key(&wrong_token_id));

        output_cache.rollback_tx_data(&chain_config, &wallet_tx).unwrap();

        assert!(!output_cache.token_issuance.contains_key(&correct_token_id));
        assert!(!output_cache.token_issuance.contains_key(&wrong_token_id));
    }

    // The tx is not from a block.
    // Best block height is the fork height minus 2 or less.
    // Expecting V0 token id.
    {
        let best_block_height = if rng.random_bool(0.5) {
            fork_height.prev_height().unwrap().prev_height().unwrap()
        } else {
            BlockHeight::new(rng.random_range(0..fork_height.into_int() - 2))
        };
        let mut output_cache = OutputCache::empty();

        let wallet_tx = WalletTx::Tx(TxData::new(tx.clone(), TxState::Inactive(rng.random())));
        output_cache
            .add_tx(
                &chain_config,
                best_block_height,
                tx_id.into(),
                wallet_tx.clone(),
            )
            .unwrap();

        let correct_token_id =
            make_token_id_with_version(TokenIdGenerationVersion::V0, tx.inputs()).unwrap();
        let wrong_token_id =
            make_token_id_with_version(TokenIdGenerationVersion::V1, tx.inputs()).unwrap();

        assert!(output_cache.token_issuance.contains_key(&correct_token_id));
        assert!(!output_cache.token_issuance.contains_key(&wrong_token_id));

        output_cache.rollback_tx_data(&chain_config, &wallet_tx).unwrap();

        assert!(!output_cache.token_issuance.contains_key(&correct_token_id));
        assert!(!output_cache.token_issuance.contains_key(&wrong_token_id));
    }

    // The tx is not from a block.
    // Best block height is the fork height minus 1 or bigger.
    // Expecting V0 token id.
    {
        let best_block_height = if rng.random_bool(0.5) {
            fork_height.prev_height().unwrap()
        } else {
            BlockHeight::new(rng.random_range(fork_height.into_int()..fork_height.into_int() * 2))
        };
        let mut output_cache = OutputCache::empty();

        let wallet_tx = WalletTx::Tx(TxData::new(tx.clone(), TxState::Inactive(rng.random())));
        output_cache
            .add_tx(
                &chain_config,
                best_block_height,
                tx_id.into(),
                wallet_tx.clone(),
            )
            .unwrap();

        let correct_token_id =
            make_token_id_with_version(TokenIdGenerationVersion::V1, tx.inputs()).unwrap();
        let wrong_token_id =
            make_token_id_with_version(TokenIdGenerationVersion::V0, tx.inputs()).unwrap();

        assert!(output_cache.token_issuance.contains_key(&correct_token_id));
        assert!(!output_cache.token_issuance.contains_key(&wrong_token_id));

        output_cache.rollback_tx_data(&chain_config, &wallet_tx).unwrap();

        assert!(!output_cache.token_issuance.contains_key(&correct_token_id));
        assert!(!output_cache.token_issuance.contains_key(&wrong_token_id));
    }
}

// Having transactions "A->B->C", where B is Inactive and C is Conflicted,
// abandon B and check that both B and C get into the "Abandoned" state.
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn abandon_transaction(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let chain_config = create_unit_test_config();
    let best_block_height = BlockHeight::new(rng.random());
    let mut output_cache = OutputCache::empty();

    let genesis_tx_id = Id::<Transaction>::random_using(&mut rng);
    let tx_a = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(genesis_tx_id.into(), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_a_id = tx_a.transaction().get_id();

    output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_a_id.into(),
            WalletTx::Tx(TxData::new(tx_a, TxState::Inactive(0))),
        )
        .unwrap();

    let tx_b = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(tx_a_id.into(), 0),
            empty_witness(&mut rng),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_b_id = tx_b.transaction().get_id();

    output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_b_id.into(),
            WalletTx::Tx(TxData::new(tx_b.clone(), TxState::Inactive(0))),
        )
        .unwrap();

    let tx_c = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(tx_b_id.into(), 0),
            empty_witness(&mut rng),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_c_id = tx_c.transaction().get_id();

    let block_id = Id::random_using(&mut rng);
    output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_c_id.into(),
            WalletTx::Tx(TxData::new(tx_c.clone(), TxState::Conflicted(block_id))),
        )
        .unwrap();

    let result = output_cache
        .abandon_transaction(&chain_config, tx_b_id)
        .unwrap()
        .into_iter()
        .collect::<BTreeMap<_, _>>();

    assert_eq!(
        result,
        BTreeMap::from([
            (tx_b_id, WalletTx::Tx(TxData::new(tx_b, TxState::Abandoned))),
            (tx_c_id, WalletTx::Tx(TxData::new(tx_c, TxState::Abandoned))),
        ])
    );
}

// Having transactions "A->B", where A is InMempool and B is Inactive,
// Trying to abandon A should fail and unconfirmed_descendants should remain unchanged
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn abandon_transaction_in_mempool_fail(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let chain_config = create_unit_test_config();
    let best_block_height = BlockHeight::new(rng.random());
    let mut output_cache = OutputCache::empty();

    let genesis_tx_id = Id::<Transaction>::random_using(&mut rng);
    let tx_a = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(genesis_tx_id.into(), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_a_id = tx_a.transaction().get_id();

    // Add A to cache as InMempool
    output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_a_id.into(),
            WalletTx::Tx(TxData::new(tx_a, TxState::InMempool(0))),
        )
        .unwrap();

    // Create Transaction B (spends A)
    let tx_b = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(tx_a_id.into(), 0),
            empty_witness(&mut rng),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_b_id = tx_b.transaction().get_id();

    output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_b_id.into(),
            WalletTx::Tx(TxData::new(tx_b, TxState::Inactive(0))),
        )
        .unwrap();

    let unconfirmed_descendants = output_cache.unconfirmed_descendants.clone();

    // Try to abandon transaction A (InMempool) -> Should fail
    let err = output_cache.abandon_transaction(&chain_config, tx_a_id).unwrap_err();

    assert_eq!(
        err,
        WalletError::CannotChangeTransactionState(TxState::InMempool(0), TxState::Abandoned,)
    );

    assert_eq!(
        unconfirmed_descendants,
        output_cache.unconfirmed_descendants
    );
}

// Create a transaction A and transition its state to verify `unconfirmed_descendants` tracking:
// 1. Add as Inactive -> should be present in unconfirmed_descendants.
// 2. Add as Confirmed -> should be removed from unconfirmed_descendants.
// 3. Try to add as InMempool -> should be ignored because the transaction is already Confirmed,
//    so it remains absent from unconfirmed_descendants.
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn test_add_tx_state_transitions_logic(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let chain_config = create_unit_test_config();
    let best_block_height = BlockHeight::new(rng.random());
    let mut output_cache = OutputCache::empty();

    let genesis_tx_id = Id::<Transaction>::random_using(&mut rng);
    let tx_a = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(genesis_tx_id.into(), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_a_id = tx_a.transaction().get_id();
    let tx_a_source_id: OutPointSourceId = tx_a_id.into();

    // Add A as Inactive
    let result = output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_a_source_id.clone(),
            WalletTx::Tx(TxData::new(tx_a.clone(), TxState::Inactive(0))),
        )
        .unwrap();
    assert_eq!(result, TxChanged::Yes);

    assert!(
        output_cache.unconfirmed_descendants.contains_key(&tx_a_source_id),
        "Tx A (Inactive) should be in unconfirmed_descendants"
    );

    // Add A as Confirmed
    let confirmed_state =
        TxState::Confirmed(BlockHeight::new(1), BlockTimestamp::from_int_seconds(0), 0);
    let result = output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_a_source_id.clone(),
            WalletTx::Tx(TxData::new(tx_a.clone(), confirmed_state)),
        )
        .unwrap();
    assert_eq!(result, TxChanged::Yes);

    assert!(
        !output_cache.unconfirmed_descendants.contains_key(&tx_a_source_id),
        "Tx A (Confirmed) should NOT be in unconfirmed_descendants"
    );

    // Add A as InMempool
    // Because existing state is Confirmed, existing_tx_already_confirmed_or_same
    // returns true. The state remains Confirmed (and not unconfirmed).
    let result = output_cache
        .add_tx(
            &chain_config,
            best_block_height,
            tx_a_source_id.clone(),
            WalletTx::Tx(TxData::new(tx_a, TxState::InMempool(0))),
        )
        .unwrap();

    assert_eq!(result, TxChanged::No);

    assert!(
        !output_cache.unconfirmed_descendants.contains_key(&tx_a_source_id),
        "Tx A should still NOT be in unconfirmed_descendants because the update to InMempool was ignored"
    );

    // Verify the state actually remained Confirmed
    let stored_tx = output_cache.txs.get(&tx_a_source_id).unwrap();
    assert_eq!(stored_tx.state(), confirmed_state);
}

// Create, fill, freeze and conclude 2 orders, checking the contents of the `orders` map
// inside the cache.
// The txs related to the 1st order are Confirmed, and those related to the 2nd one are Inactive.
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn orders_state_update(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let chain_config = create_unit_test_config();

    let token_id = TokenId::random_using(&mut rng);

    let conclude_key1 = Destination::PublicKeyHash(PublicKeyHash::random_using(&mut rng));
    let conclude_key2 = Destination::PublicKeyHash(PublicKeyHash::random_using(&mut rng));
    let coins1 = OutputValue::Coin(Amount::from_atoms(rng.random_range(1000..100_1000)));
    let coins2 = OutputValue::Coin(Amount::from_atoms(rng.random_range(1000..100_1000)));
    let tokens1 = OutputValue::TokenV1(
        token_id,
        Amount::from_atoms(rng.random_range(1000..100_1000)),
    );
    let tokens2 = OutputValue::TokenV1(
        token_id,
        Amount::from_atoms(rng.random_range(1000..100_1000)),
    );

    let parent_tx_1_id = Id::<Transaction>::random_using(&mut rng);
    let order1_creation_tx = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(parent_tx_1_id.into(), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::CreateOrder(Box::new(OrderData::new(
            conclude_key1.clone(),
            coins1.clone(),
            tokens1.clone(),
        ))))
        .build();
    let order1_creation_tx_id = order1_creation_tx.transaction().get_id();
    let order1_creation_timestamp = BlockTimestamp::from_int_seconds(rng.random_range(0..10));
    let order1_id = make_order_id(order1_creation_tx.inputs()).unwrap();
    let order1_creation_tx_confirmation_height = BlockHeight::new(rng.random_range(0..10));

    let mut output_cache = OutputCache::empty();

    // Create order 1

    if rng.random_bool(0.5) {
        add_random_transfer_tx(&mut output_cache, &chain_config, &mut rng);
    }

    output_cache
        .add_tx(
            &chain_config,
            BlockHeight::new(10),
            order1_creation_tx_id.into(),
            WalletTx::Tx(TxData::new(
                order1_creation_tx,
                TxState::Confirmed(
                    order1_creation_tx_confirmation_height,
                    order1_creation_timestamp,
                    rng.random_range(0..10),
                ),
            )),
        )
        .unwrap();

    if rng.random_bool(0.5) {
        add_random_transfer_tx(&mut output_cache, &chain_config, &mut rng);
    }

    let mut expected_cached_order1_data = output_cache::OrderData {
        conclude_key: conclude_key1.clone(),
        initially_asked: RpcOutputValue::from_output_value(&coins1).unwrap(),
        initially_given: RpcOutputValue::from_output_value(&tokens1).unwrap(),
        creation_timestamp: Some(order1_creation_timestamp),
        last_nonce: None,
        last_parent: None,
        is_concluded: false,
        is_frozen: false,
    };

    assert_eq!(
        output_cache.orders,
        BTreeMap::from_iter([(order1_id, expected_cached_order1_data.clone())])
    );

    // Create order 2

    let parent_tx_2_id = Id::<Transaction>::random_using(&mut rng);
    let order2_creation_tx = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(parent_tx_2_id.into(), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::CreateOrder(Box::new(OrderData::new(
            conclude_key2.clone(),
            tokens2.clone(),
            coins2.clone(),
        ))))
        .build();
    let order2_creation_tx_id = order2_creation_tx.transaction().get_id();
    let order2_id = make_order_id(order2_creation_tx.inputs()).unwrap();

    output_cache
        .add_tx(
            &chain_config,
            BlockHeight::new(20),
            order2_creation_tx_id.into(),
            WalletTx::Tx(TxData::new(
                order2_creation_tx,
                TxState::Inactive(rng.random()),
            )),
        )
        .unwrap();

    if rng.random_bool(0.5) {
        add_random_transfer_tx(&mut output_cache, &chain_config, &mut rng);
    }

    let mut expected_cached_order2_data = output_cache::OrderData {
        conclude_key: conclude_key2,
        initially_asked: RpcOutputValue::from_output_value(&tokens2).unwrap(),
        initially_given: RpcOutputValue::from_output_value(&coins2).unwrap(),
        creation_timestamp: None,
        last_nonce: None,
        last_parent: None,
        is_concluded: false,
        is_frozen: false,
    };

    assert_eq!(
        output_cache.orders,
        BTreeMap::from_iter([
            (order1_id, expected_cached_order1_data.clone()),
            (order2_id, expected_cached_order2_data.clone())
        ])
    );

    // Fill order 1

    let order1_fill_tx = TransactionBuilder::new()
        .add_input(
            TxInput::OrderAccountCommand(OrderAccountCommand::FillOrder(
                order1_id,
                Amount::from_atoms(rng.random_range(100..200)),
            )),
            InputWitness::NoSignature(None),
        )
        .build();
    let order1_fill_tx_id = order1_fill_tx.transaction().get_id();

    output_cache
        .add_tx(
            &chain_config,
            BlockHeight::new(30),
            order1_fill_tx_id.into(),
            WalletTx::Tx(TxData::new(
                order1_fill_tx,
                TxState::Confirmed(
                    BlockHeight::new(rng.random_range(20..30)),
                    BlockTimestamp::from_int_seconds(rng.random_range(20..30)),
                    rng.random_range(0..10),
                ),
            )),
        )
        .unwrap();

    if rng.random_bool(0.5) {
        add_random_transfer_tx(&mut output_cache, &chain_config, &mut rng);
    }

    expected_cached_order1_data.last_parent = Some(order1_fill_tx_id.into());
    assert_eq!(
        output_cache.orders,
        BTreeMap::from_iter([
            (order1_id, expected_cached_order1_data.clone()),
            (order2_id, expected_cached_order2_data.clone())
        ])
    );

    // Fill order 2

    let order2_fill_tx = TransactionBuilder::new()
        .add_input(
            TxInput::OrderAccountCommand(OrderAccountCommand::FillOrder(
                order2_id,
                Amount::from_atoms(rng.random_range(100..200)),
            )),
            InputWitness::NoSignature(None),
        )
        .build();
    let order2_fill_tx_id = order2_fill_tx.transaction().get_id();

    output_cache
        .add_tx(
            &chain_config,
            BlockHeight::new(40),
            order2_fill_tx_id.into(),
            WalletTx::Tx(TxData::new(order2_fill_tx, TxState::Inactive(rng.random()))),
        )
        .unwrap();

    if rng.random_bool(0.5) {
        add_random_transfer_tx(&mut output_cache, &chain_config, &mut rng);
    }

    expected_cached_order2_data.last_parent = Some(order2_fill_tx_id.into());
    assert_eq!(
        output_cache.orders,
        BTreeMap::from_iter([
            (order1_id, expected_cached_order1_data.clone()),
            (order2_id, expected_cached_order2_data.clone())
        ])
    );

    // Freeze order 1

    let order1_freeze_tx = TransactionBuilder::new()
        .add_input(
            TxInput::OrderAccountCommand(OrderAccountCommand::FreezeOrder(order1_id)),
            InputWitness::NoSignature(None),
        )
        .build();
    let order1_freeze_tx_id = order1_freeze_tx.transaction().get_id();

    output_cache
        .add_tx(
            &chain_config,
            BlockHeight::new(50),
            order1_freeze_tx_id.into(),
            WalletTx::Tx(TxData::new(
                order1_freeze_tx,
                TxState::Confirmed(
                    BlockHeight::new(rng.random_range(40..50)),
                    BlockTimestamp::from_int_seconds(rng.random_range(40..50)),
                    rng.random_range(0..10),
                ),
            )),
        )
        .unwrap();

    if rng.random_bool(0.5) {
        add_random_transfer_tx(&mut output_cache, &chain_config, &mut rng);
    }

    expected_cached_order1_data.last_parent = Some(order1_freeze_tx_id.into());
    expected_cached_order1_data.is_frozen = true;
    assert_eq!(
        output_cache.orders,
        BTreeMap::from_iter([
            (order1_id, expected_cached_order1_data.clone()),
            (order2_id, expected_cached_order2_data.clone())
        ])
    );

    // Freeze order 2

    let order2_freeze_tx = TransactionBuilder::new()
        .add_input(
            TxInput::OrderAccountCommand(OrderAccountCommand::FreezeOrder(order2_id)),
            InputWitness::NoSignature(None),
        )
        .build();
    let order2_freeze_tx_id = order2_freeze_tx.transaction().get_id();

    output_cache
        .add_tx(
            &chain_config,
            BlockHeight::new(60),
            order2_freeze_tx_id.into(),
            WalletTx::Tx(TxData::new(
                order2_freeze_tx,
                TxState::Inactive(rng.random()),
            )),
        )
        .unwrap();

    if rng.random_bool(0.5) {
        add_random_transfer_tx(&mut output_cache, &chain_config, &mut rng);
    }

    expected_cached_order2_data.last_parent = Some(order2_freeze_tx_id.into());
    expected_cached_order2_data.is_frozen = true;
    assert_eq!(
        output_cache.orders,
        BTreeMap::from_iter([
            (order1_id, expected_cached_order1_data.clone()),
            (order2_id, expected_cached_order2_data.clone())
        ])
    );

    // Conclude order 1

    let order1_conclude_tx = TransactionBuilder::new()
        .add_input(
            TxInput::OrderAccountCommand(OrderAccountCommand::ConcludeOrder(order1_id)),
            InputWitness::NoSignature(None),
        )
        .build();
    let order1_conclude_tx_id = order1_conclude_tx.transaction().get_id();

    output_cache
        .add_tx(
            &chain_config,
            BlockHeight::new(70),
            order1_conclude_tx_id.into(),
            WalletTx::Tx(TxData::new(
                order1_conclude_tx,
                TxState::Confirmed(
                    BlockHeight::new(rng.random_range(60..70)),
                    BlockTimestamp::from_int_seconds(rng.random_range(60..70)),
                    rng.random_range(0..10),
                ),
            )),
        )
        .unwrap();

    if rng.random_bool(0.5) {
        add_random_transfer_tx(&mut output_cache, &chain_config, &mut rng);
    }

    expected_cached_order1_data.last_parent = Some(order1_conclude_tx_id.into());
    expected_cached_order1_data.is_concluded = true;
    assert_eq!(
        output_cache.orders,
        BTreeMap::from_iter([
            (order1_id, expected_cached_order1_data.clone()),
            (order2_id, expected_cached_order2_data.clone())
        ])
    );

    // Conclude order 2

    let order2_conclude_tx = TransactionBuilder::new()
        .add_input(
            TxInput::OrderAccountCommand(OrderAccountCommand::ConcludeOrder(order2_id)),
            InputWitness::NoSignature(None),
        )
        .build();
    let order2_conclude_tx_id = order2_conclude_tx.transaction().get_id();

    output_cache
        .add_tx(
            &chain_config,
            BlockHeight::new(80),
            order2_conclude_tx_id.into(),
            WalletTx::Tx(TxData::new(
                order2_conclude_tx,
                TxState::Inactive(rng.random()),
            )),
        )
        .unwrap();

    if rng.random_bool(0.5) {
        add_random_transfer_tx(&mut output_cache, &chain_config, &mut rng);
    }

    expected_cached_order2_data.last_parent = Some(order2_conclude_tx_id.into());
    expected_cached_order2_data.is_concluded = true;
    assert_eq!(
        output_cache.orders,
        BTreeMap::from_iter([
            (order1_id, expected_cached_order1_data.clone()),
            (order2_id, expected_cached_order2_data.clone())
        ])
    );
}

// Regression test: when a confirmed V1 ConcludeOrder arrives and an unconfirmed ConcludeOrder,
// FreezeOrder or FillOrder for the same order is already in the cache,
// the unconfirmed one must be marked Conflicted and the confirmed one must be accepted without error.
// Previously, update_conflicting_txs returned None for OrderAccountCommand, so the unconfirmed
// conclude was never rolled back, causing add_tx to fail with OrderAlreadyConcluded.
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn update_conflicting_txs_order_v1_conclude(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let chain_config = create_unit_test_config();
    let mut output_cache = OutputCache::empty();

    // Create the order (confirmed).
    let parent_tx_id = Id::<Transaction>::random_using(&mut rng);
    let creation_tx = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(parent_tx_id.into(), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::CreateOrder(Box::new(OrderData::new(
            Destination::AnyoneCanSpend,
            OutputValue::Coin(Amount::from_atoms(1000)),
            OutputValue::Coin(Amount::from_atoms(2000)),
        ))))
        .build();
    let order_id = make_order_id(creation_tx.inputs()).unwrap();
    let creation_tx_id = creation_tx.transaction().get_id();

    output_cache
        .add_tx(
            &chain_config,
            BlockHeight::new(1),
            creation_tx_id.into(),
            WalletTx::Tx(TxData::new(
                creation_tx,
                TxState::Confirmed(BlockHeight::new(1), BlockTimestamp::from_int_seconds(1), 0),
            )),
        )
        .unwrap();

    // Add an unconfirmed fill order tx
    let unconfirmed_fill_tx = TransactionBuilder::new()
        .add_input(
            TxInput::OrderAccountCommand(OrderAccountCommand::FillOrder(
                order_id,
                Amount::from_atoms(rng.random_range(100..200)),
            )),
            InputWitness::NoSignature(None),
        )
        .build();
    let unconfirmed_fill_tx_id = unconfirmed_fill_tx.transaction().get_id();

    output_cache
        .add_tx(
            &chain_config,
            BlockHeight::new(2),
            unconfirmed_fill_tx_id.into(),
            WalletTx::Tx(TxData::new(
                unconfirmed_fill_tx.clone(),
                TxState::InMempool(1),
            )),
        )
        .unwrap();

    // Add an unconfirmed freeze tx — sets is_frozen = true.
    let unconfirmed_freeze_tx = TransactionBuilder::new()
        .add_input(
            TxInput::OrderAccountCommand(OrderAccountCommand::FreezeOrder(order_id)),
            InputWitness::NoSignature(None),
        )
        .build();
    let unconfirmed_freeze_tx_id = unconfirmed_freeze_tx.transaction().get_id();

    output_cache
        .add_tx(
            &chain_config,
            BlockHeight::new(2),
            unconfirmed_freeze_tx_id.into(),
            WalletTx::Tx(TxData::new(
                unconfirmed_freeze_tx.clone(),
                TxState::InMempool(1),
            )),
        )
        .unwrap();

    assert!(output_cache.orders[&order_id].is_frozen);

    // Add an unconfirmed conclude tx — sets is_concluded = true.
    let unconfirmed_conclude_tx = TransactionBuilder::new()
        .add_input(
            TxInput::OrderAccountCommand(OrderAccountCommand::ConcludeOrder(order_id)),
            InputWitness::NoSignature(None),
        )
        .build();
    let unconfirmed_conclude_tx_id = unconfirmed_conclude_tx.transaction().get_id();

    output_cache
        .add_tx(
            &chain_config,
            BlockHeight::new(2),
            unconfirmed_conclude_tx_id.into(),
            WalletTx::Tx(TxData::new(
                unconfirmed_conclude_tx.clone(),
                TxState::InMempool(2),
            )),
        )
        .unwrap();

    assert!(output_cache.orders[&order_id].is_concluded);

    // A *different* confirmed conclude tx for the same order arrives.
    // update_conflicting_txs must mark the unconfirmed ones as Conflicted.
    let confirmed_conclude_tx = TransactionBuilder::new()
        .add_input(
            TxInput::OrderAccountCommand(OrderAccountCommand::ConcludeOrder(order_id)),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(1)),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let confirmed_conclude_tx_id = confirmed_conclude_tx.transaction().get_id();
    assert_ne!(confirmed_conclude_tx_id, unconfirmed_conclude_tx_id);

    let block_id = Id::<GenBlock>::random_using(&mut rng);
    let mut conflicted = output_cache
        .update_conflicting_txs(&chain_config, confirmed_conclude_tx.transaction(), block_id)
        .unwrap();

    // sort conflicted by tx id
    conflicted.sort_by_key(|(tx_id, _)| *tx_id);

    let mut expected_conflicted = vec![
        (
            unconfirmed_fill_tx_id,
            WalletTx::Tx(TxData::new(
                unconfirmed_fill_tx,
                TxState::Conflicted(block_id),
            )),
        ),
        (
            unconfirmed_freeze_tx_id,
            WalletTx::Tx(TxData::new(
                unconfirmed_freeze_tx,
                TxState::Conflicted(block_id),
            )),
        ),
        (
            unconfirmed_conclude_tx_id,
            WalletTx::Tx(TxData::new(
                unconfirmed_conclude_tx,
                TxState::Conflicted(block_id),
            )),
        ),
    ];
    expected_conflicted.sort_by_key(|(tx_id, _)| *tx_id);

    assert_eq!(conflicted, expected_conflicted);

    // is_concluded and is_frozen must be rolled back after the conflict.
    assert!(!output_cache.orders[&order_id].is_concluded);
    assert!(!output_cache.orders[&order_id].is_frozen);

    // The confirmed conclude tx must now be addable without error.
    output_cache
        .add_tx(
            &chain_config,
            BlockHeight::new(2),
            confirmed_conclude_tx_id.into(),
            WalletTx::Tx(TxData::new(
                confirmed_conclude_tx,
                TxState::Confirmed(BlockHeight::new(2), BlockTimestamp::from_int_seconds(2), 0),
            )),
        )
        .unwrap();

    assert!(output_cache.orders[&order_id].is_concluded);
    assert!(!output_cache.orders[&order_id].is_frozen);
}

// Regression test: same as above but for FreezeOrder.
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn update_conflicting_txs_order_v1_freeze(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let chain_config = create_unit_test_config();
    let mut output_cache = OutputCache::empty();

    // Create the order (confirmed).
    let parent_tx_id = Id::<Transaction>::random_using(&mut rng);
    let creation_tx = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(parent_tx_id.into(), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::CreateOrder(Box::new(OrderData::new(
            Destination::AnyoneCanSpend,
            OutputValue::Coin(Amount::from_atoms(1000)),
            OutputValue::Coin(Amount::from_atoms(2000)),
        ))))
        .build();
    let order_id = make_order_id(creation_tx.inputs()).unwrap();
    let creation_tx_id = creation_tx.transaction().get_id();

    output_cache
        .add_tx(
            &chain_config,
            BlockHeight::new(1),
            creation_tx_id.into(),
            WalletTx::Tx(TxData::new(
                creation_tx,
                TxState::Confirmed(BlockHeight::new(1), BlockTimestamp::from_int_seconds(1), 0),
            )),
        )
        .unwrap();

    // Add an unconfirmed fill order tx
    let unconfirmed_fill_tx = TransactionBuilder::new()
        .add_input(
            TxInput::OrderAccountCommand(OrderAccountCommand::FillOrder(
                order_id,
                Amount::from_atoms(rng.random_range(100..200)),
            )),
            InputWitness::NoSignature(None),
        )
        .build();
    let unconfirmed_fill_tx_id = unconfirmed_fill_tx.transaction().get_id();

    output_cache
        .add_tx(
            &chain_config,
            BlockHeight::new(2),
            unconfirmed_fill_tx_id.into(),
            WalletTx::Tx(TxData::new(
                unconfirmed_fill_tx.clone(),
                TxState::InMempool(0),
            )),
        )
        .unwrap();

    // Add an unconfirmed freeze tx — sets is_frozen = true.
    let unconfirmed_freeze_tx = TransactionBuilder::new()
        .add_input(
            TxInput::OrderAccountCommand(OrderAccountCommand::FreezeOrder(order_id)),
            InputWitness::NoSignature(None),
        )
        .build();
    let unconfirmed_freeze_tx_id = unconfirmed_freeze_tx.transaction().get_id();

    output_cache
        .add_tx(
            &chain_config,
            BlockHeight::new(2),
            unconfirmed_freeze_tx_id.into(),
            WalletTx::Tx(TxData::new(
                unconfirmed_freeze_tx.clone(),
                TxState::InMempool(1),
            )),
        )
        .unwrap();

    assert!(output_cache.orders[&order_id].is_frozen);
    // concluded is still false
    assert!(!output_cache.orders[&order_id].is_concluded);

    // A *different* confirmed freeze tx for the same order arrives.
    // update_conflicting_txs must mark the unconfirmed one as Conflicted.
    let confirmed_freeze_tx = TransactionBuilder::new()
        .add_input(
            TxInput::OrderAccountCommand(OrderAccountCommand::FreezeOrder(order_id)),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(1)),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let confirmed_freeze_tx_id = confirmed_freeze_tx.transaction().get_id();
    assert_ne!(confirmed_freeze_tx_id, unconfirmed_freeze_tx_id);

    let block_id = Id::<GenBlock>::random_using(&mut rng);
    let mut conflicted = output_cache
        .update_conflicting_txs(&chain_config, confirmed_freeze_tx.transaction(), block_id)
        .unwrap();

    let mut expected_conflicted = vec![
        (
            unconfirmed_fill_tx_id,
            WalletTx::Tx(TxData::new(
                unconfirmed_fill_tx,
                TxState::Conflicted(block_id),
            )),
        ),
        (
            unconfirmed_freeze_tx_id,
            WalletTx::Tx(TxData::new(
                unconfirmed_freeze_tx,
                TxState::Conflicted(block_id),
            )),
        ),
    ];

    // Sort by tx id
    conflicted.sort_by_key(|(tx_id, _)| *tx_id);
    expected_conflicted.sort_by_key(|(tx_id, _)| *tx_id);

    assert_eq!(conflicted, expected_conflicted);

    // is_frozen must be rolled back after the conflict.
    assert!(!output_cache.orders[&order_id].is_frozen);
    assert!(!output_cache.orders[&order_id].is_concluded);

    // The confirmed freeze tx must now be addable without error.
    output_cache
        .add_tx(
            &chain_config,
            BlockHeight::new(2),
            confirmed_freeze_tx_id.into(),
            WalletTx::Tx(TxData::new(
                confirmed_freeze_tx,
                TxState::Confirmed(BlockHeight::new(2), BlockTimestamp::from_int_seconds(2), 0),
            )),
        )
        .unwrap();

    assert!(output_cache.orders[&order_id].is_frozen);
    assert!(!output_cache.orders[&order_id].is_concluded);
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn reset_inmempool_txs_to_inactive(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let chain_config = create_unit_test_config();
    let mut output_cache = OutputCache::empty();

    // add 10 random txs
    for _ in 0..10 {
        add_random_transfer_tx_with_state(
            &mut output_cache,
            &chain_config,
            TxStateTag::InMempool,
            &mut rng,
        );
    }

    // Sanity check - the `consumed` collection is not empty and all the tx states are InMempool.
    assert_eq!(output_cache.consumed.len(), 10);
    for tx_state in output_cache.consumed.values() {
        assert!(matches!(tx_state, TxState::InMempool(_)));
    }

    let all_tx_ids = output_cache.txs.values().map(|tx| tx.id()).collect::<BTreeSet<_>>();

    // Reset
    let reset_tx_ids = output_cache
        .reset_inmempool_txs_to_inactive()
        .map(|tx| tx.id())
        .collect::<BTreeSet<_>>();

    assert_eq!(reset_tx_ids, all_tx_ids);

    // Check that all txs are now Inactive
    for tx in output_cache.txs.values() {
        assert!(matches!(tx.state(), TxState::Inactive(_)));
    }

    // Check that inside `consumed` the state of the consuming tx has been updated as well.
    assert_eq!(output_cache.consumed.len(), 10);
    for tx_state in output_cache.consumed.values() {
        assert!(matches!(tx_state, TxState::Inactive(_)));
    }
}

fn add_random_transfer_tx(
    output_cache: &mut OutputCache,
    chain_config: &ChainConfig,
    mut rng: impl Rng,
) {
    let state_tag = TxStateTag::iter().choose(&mut rng).unwrap();
    add_random_transfer_tx_with_state(output_cache, chain_config, state_tag, rng);
}

fn add_random_transfer_tx_with_state(
    output_cache: &mut OutputCache,
    chain_config: &ChainConfig,
    state_tag: TxStateTag,
    mut rng: impl Rng,
) {
    let random_tx_id = Id::<Transaction>::random_using(&mut rng);
    let random_block_id = Id::<GenBlock>::random_using(&mut rng);
    let tx = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(random_tx_id.into(), rng.random()),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::PublicKeyHash(PublicKeyHash::random_using(&mut rng)),
        ))
        .build();
    let tx_id = tx.transaction().get_id();

    let tx_state = match state_tag {
        TxStateTag::Confirmed => TxState::Confirmed(
            BlockHeight::new(rng.random_range(0..100)),
            BlockTimestamp::from_int_seconds(rng.random_range(0..100)),
            rng.random_range(0..100),
        ),
        TxStateTag::InMempool => TxState::InMempool(rng.random()),
        TxStateTag::Conflicted => TxState::Conflicted(random_block_id),
        TxStateTag::Inactive => TxState::Inactive(rng.random()),
        TxStateTag::Abandoned => TxState::Abandoned,
    };

    output_cache
        .add_tx(
            chain_config,
            BlockHeight::new(rng.random_range(0..100)),
            tx_id.into(),
            WalletTx::Tx(TxData::new(tx, tx_state)),
        )
        .unwrap();
}

// Pruning a stale-in-mempool chain: the parent and its in-mempool descendant are
// marked Abandoned and the parent's inputs are made spendable again.
#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn prune_dead_transaction_stale_inmempool_chain(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let chain_config = create_unit_test_config();
    let best_block_height = BlockHeight::new(rng.random());
    let mut output_cache = OutputCache::empty();

    let genesis_tx_id = Id::<Transaction>::random_using(&mut rng);
    let tx_a = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(genesis_tx_id.into(), 0),
            empty_witness(&mut rng),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_a_id = tx_a.transaction().get_id();

    let tx_b = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(tx_a_id.into(), 0),
            empty_witness(&mut rng),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_b_id = tx_b.transaction().get_id();

    // Both are cached as in-mempool, but the node tells us they are not there anymore
    for tx in [(&tx_a, tx_a_id), (&tx_b, tx_b_id)] {
        output_cache
            .add_tx(
                &chain_config,
                best_block_height,
                tx.1.into(),
                WalletTx::Tx(TxData::new(tx.0.clone(), TxState::InMempool(0))),
            )
            .unwrap();
    }

    // Plain abandon still rejects the stale in-mempool state (regression guard)
    let res = output_cache.abandon_transaction(&chain_config, tx_a_id);
    assert_eq!(
        res.unwrap_err(),
        WalletError::CannotChangeTransactionState(TxState::InMempool(0), TxState::Abandoned)
    );

    // Pruning tolerates it and cascades to the in-mempool descendant
    let pruned = output_cache.prune_dead_transaction(&chain_config, tx_a_id).unwrap();
    let pruned_ids: BTreeSet<_> = pruned.into_iter().map(|(id, _)| id).collect();
    assert_eq!(pruned_ids, BTreeSet::from([tx_a_id, tx_b_id]));

    assert_eq!(
        output_cache.get_transaction(tx_a_id).unwrap().state(),
        &TxState::Abandoned
    );
    assert_eq!(
        output_cache.get_transaction(tx_b_id).unwrap().state(),
        &TxState::Abandoned
    );

    // The rollback made the inputs spendable again, i.e. the chain is no longer
    // tracked as unconfirmed.
    assert!(output_cache.unconfirmed_descendants.is_empty());
}

// Pruning still refuses confirmed and already-abandoned transactions.
fn make_cache_tx_with_state(
    rng: &mut impl Rng,
    chain_config: &ChainConfig,
    best_block_height: BlockHeight,
    output_cache: &mut OutputCache,
    state: TxState,
) -> Id<Transaction> {
    let genesis_tx_id = Id::<Transaction>::random_using(rng);
    let tx = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(genesis_tx_id.into(), 0),
            empty_witness(rng),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(rng.random())),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_id = tx.transaction().get_id();
    output_cache
        .add_tx(
            chain_config,
            best_block_height,
            tx_id.into(),
            WalletTx::Tx(TxData::new(tx, state)),
        )
        .unwrap();
    tx_id
}

#[rstest]
#[trace]
#[case(Seed::from_entropy())]
fn prune_dead_transaction_rejects_terminal_states(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let chain_config = create_unit_test_config();
    let best_block_height = BlockHeight::new(rng.random());
    let mut output_cache = OutputCache::empty();

    let confirmed_tx_id = make_cache_tx_with_state(
        &mut rng,
        &chain_config,
        best_block_height,
        &mut output_cache,
        TxState::Confirmed(best_block_height, BlockTimestamp::from_int_seconds(0), 0),
    );
    let abandoned_tx_id = make_cache_tx_with_state(
        &mut rng,
        &chain_config,
        best_block_height,
        &mut output_cache,
        TxState::Abandoned,
    );

    assert!(matches!(
        output_cache.prune_dead_transaction(&chain_config, confirmed_tx_id).unwrap_err(),
        WalletError::CannotChangeTransactionState(TxState::Confirmed(_, _, _), TxState::Abandoned)
    ));
    assert!(matches!(
        output_cache.prune_dead_transaction(&chain_config, abandoned_tx_id).unwrap_err(),
        WalletError::CannotChangeTransactionState(TxState::Abandoned, TxState::Abandoned)
    ));
    assert_eq!(
        output_cache.get_transaction(confirmed_tx_id).unwrap().state(),
        &TxState::Confirmed(best_block_height, BlockTimestamp::from_int_seconds(0), 0)
    );
    assert_eq!(
        output_cache.get_transaction(abandoned_tx_id).unwrap().state(),
        &TxState::Abandoned
    );
}
