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

use super::*;
use common::chain::{Block, ChainConfig, UtxoOutPoint};

/// One more distinct order height than fits in the first upgrade batch.
pub(super) fn order_history() -> (Arc<ChainConfig>, Vec<Block>) {
    let mut rng = make_seedable_rng(Seed::from_u64(129));
    let cfg = create_unit_test_config();
    let mut tf = TestFramework::builder(&mut rng).with_chain_config(cfg.clone()).build();
    let minted =
        helpers::issue_and_mint_tokens_from_genesis(Amount::from_atoms(130), &mut rng, &mut tf);
    let mut blocks = vec![minted.issue_block, minted.mint_block];
    let mut input = minted.tokens_outpoint;
    let one = Amount::from_atoms(1);
    let mut left = minted.minted_tokens;
    for _ in 0..129 {
        left = (left - one).unwrap();
        let tx = TransactionBuilder::new()
            .add_input(TxInput::Utxo(input), InputWitness::NoSignature(None))
            .add_output(TxOutput::CreateOrder(Box::new(OrderData::new(
                Destination::AnyoneCanSpend,
                OutputValue::Coin(one),
                OutputValue::TokenV1(minted.token_id, one),
            ))))
            .add_output(TxOutput::Transfer(
                OutputValue::TokenV1(minted.token_id, left),
                Destination::AnyoneCanSpend,
            ))
            .build();
        input = UtxoOutPoint::new(tx.transaction().get_id().into(), 1);
        let block = tf.make_block_builder().add_transaction(tx).build(&mut rng);
        tf.process_block(block.clone(), BlockSource::Local).unwrap();
        blocks.push(block);
    }
    (Arc::new(cfg), blocks)
}
