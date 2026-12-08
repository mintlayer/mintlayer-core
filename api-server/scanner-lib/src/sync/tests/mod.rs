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

mod simulation;

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    sync::{Arc, Mutex},
    time::Duration,
};

use rstest::rstest;
use tokio::sync::mpsc;

use api_server_common::storage::{
    impls::in_memory::transactional::TransactionalApiServerInMemoryStorage,
    storage_api::{
        ApiServerStorageRead, ApiServerStorageWrite, ApiServerTransactionRw, CoinOrTokenStatistic,
        Transactional,
    },
};
use chainstate::{BlockSource, ChainInfo};
use chainstate_test_framework::{TestFramework, TransactionBuilder};
use common::{
    address::{Address, pubkeyhash::PublicKeyHash},
    chain::{
        AccountCommand, AccountNonce, AccountOutPoint, AccountSpending, BlockTxFees,
        ChainstateUpgradeBuilder, CoinUnit, Destination, Genesis, NetUpgrades, OrderAccountCommand,
        OrderData, OrderId, OrdersVersion, OutPointSourceId, PoolId, SignedTransaction,
        Transaction, TxInput, TxOutput, UtxoOutPoint,
        block::timestamp::BlockTimestamp,
        config::create_unit_test_config_builder,
        htlc::{HashedTimelockContract, HtlcSecret},
        make_delegation_id, make_order_id, make_token_id,
        output_value::OutputValue,
        signature::inputsig::authorize_hashed_timelock_contract_spend::AuthorizedHashedTimelockContractSpend,
        signature::{
            inputsig::{
                InputWitness, authorize_pubkey_spend::sign_public_key_spending,
                standard_signature::StandardInputSignature,
            },
            sighash::{
                input_commitments::{
                    OrderInfo, PoolInfo, SighashInputCommitment, TrivialUtxoProvider,
                    make_sighash_input_commitments_for_transaction_inputs_at_height,
                },
                sighashtype::SigHashType,
                signature_hash,
            },
        },
        stakelock::StakePoolData,
        timelock::OutputTimeLock,
        tokens::{IsTokenUnfreezable, NftIssuance, TokenId, TokenIssuance},
    },
    primitives::{Amount, CoinOrTokenId, H256, Idable, per_thousand::PerThousand},
};
use crypto::{
    key::{KeyKind, PrivateKey, PublicKey},
    vrf::{VRFKeyKind, VRFPrivateKey, VRFPublicKey},
};
use logging::log;
use mempool::FeeRate;
use randomness::{CryptoRng, RngExt as _, seq::IteratorRandom};
use serialization::Encode;
use test_utils::random::{Seed, make_seedable_rng};

use crate::blockchain_state::BlockchainState;

use super::*;

#[ctor::ctor]
fn init() {
    logging::init_logging();
}

struct MockLocalState {
    genesis_id: Id<GenBlock>,
    blocks: Vec<Id<Block>>,
    new_tip_tx: mpsc::UnboundedSender<Id<Block>>,
}

impl MockLocalState {
    fn new(chain_config: &ChainConfig, new_tip_tx: mpsc::UnboundedSender<Id<Block>>) -> Self {
        Self {
            genesis_id: chain_config.genesis_block_id(),
            blocks: Vec::new(),
            new_tip_tx,
        }
    }

    fn get_best_block_id(&self) -> Id<GenBlock> {
        self.blocks.last().cloned().map_or(self.genesis_id, Into::into)
    }

    fn get_block_height(&self) -> BlockHeight {
        BlockHeight::from(self.blocks.len() as u64)
    }
}

#[async_trait::async_trait]
impl LocalBlockchainState for MockLocalState {
    type Error = Infallible;

    async fn best_block(&self) -> Result<(BlockHeight, Id<GenBlock>), Self::Error> {
        Ok((self.get_block_height(), self.get_best_block_id()))
    }

    async fn scan_blocks(
        &mut self,
        common_block_height: BlockHeight,
        blocks: Vec<Block>,
    ) -> Result<(), Self::Error> {
        assert!(
            common_block_height <= self.get_block_height(),
            "Invalid common block height: {common_block_height}, max: {}",
            self.get_block_height()
        );

        self.blocks.truncate(common_block_height.into_int() as usize);
        for block in blocks {
            assert_eq!(*block.header().prev_block_id(), self.get_best_block_id());
            self.blocks.push(block.header().block_id());
            let _ = self.new_tip_tx.send(block.header().block_id());
        }

        log::debug!(
            "new block added to local state: {}, block height: {}",
            self.get_best_block_id(),
            self.get_block_height()
        );

        Ok(())
    }
}

#[derive(Clone)]
struct MockRemoteNode {
    tf: Arc<Mutex<TestFramework>>,
}

impl MockRemoteNode {
    fn new(rng: &mut impl CryptoRng) -> Self {
        let tf = Arc::new(Mutex::new(TestFramework::builder(rng).build()));
        Self { tf }
    }
}

#[async_trait::async_trait]
impl RemoteNode for MockRemoteNode {
    type Error = Infallible;

    async fn chainstate(&self) -> Result<ChainInfo, Self::Error> {
        Ok(self.tf.lock().unwrap().chainstate.info().unwrap())
    }
    async fn last_common_ancestor(
        &self,
        first_block: Id<GenBlock>,
        second_block: Id<GenBlock>,
    ) -> Result<Option<(Id<GenBlock>, BlockHeight)>, Self::Error> {
        Ok(self
            .tf
            .lock()
            .unwrap()
            .chainstate
            .last_common_ancestor_by_id(&first_block, &second_block)
            .unwrap())
    }

    async fn block_tx_fees(
        &self,
        _block_id: Id<Block>,
    ) -> Result<Option<BlockTxFees>, Self::Error> {
        Ok(None)
    }

    async fn mainchain_blocks(
        &self,
        from: BlockHeight,
        max_count: usize,
    ) -> Result<Vec<Block>, Self::Error> {
        Ok(self
            .tf
            .lock()
            .unwrap()
            .chainstate
            .get_mainchain_blocks(from, max_count)
            .unwrap())
    }

    async fn mempool_feerate_points(&self) -> Result<Vec<(usize, FeeRate)>, Self::Error> {
        Ok(vec![(
            1,
            FeeRate::from_amount_per_kb(Amount::from_atoms(1)),
        )])
    }

    fn is_connection_error(_error: &Self::Error) -> bool {
        // The mock never produces errors (its error type is `Infallible`); the classification
        // is irrelevant, but the implementor must decide explicitly.
        false
    }
}

fn create_chain(node: &MockRemoteNode, rng: &mut impl CryptoRng, parent: u64, count: usize) {
    let mut tf = node.tf.lock().unwrap();
    let parent_id = tf.chainstate.get_block_id_from_height(parent.into()).unwrap().unwrap();
    tf.create_chain(&parent_id, count, rng).unwrap();
}

async fn wait_new_tip(node: &MockRemoteNode, new_tip_tx: &mut mpsc::UnboundedReceiver<Id<Block>>) {
    let expected_block_id = node.tf.lock().unwrap().best_block_id();
    let wait_fut = async move { while new_tip_tx.recv().await.unwrap() != expected_block_id {} };
    tokio::time::timeout(Duration::from_secs(60), wait_fut).await.unwrap();
}

fn run_sync(chain_config: Arc<ChainConfig>, node: MockRemoteNode, mut local_state: MockLocalState) {
    tokio::spawn(async move {
        loop {
            let _ = sync_once(&chain_config, &node, &mut local_state).await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
}

#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn sync_rolls_back_to_a_known_ancestor(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let node = MockRemoteNode::new(&mut rng);
    let chain_config = Arc::clone(node.tf.lock().unwrap().chainstate.get_chain_config());
    let (tx, _rx) = mpsc::unbounded_channel();
    let mut local = MockLocalState::new(&chain_config, tx);
    create_chain(&node, &mut rng, 0, 2);
    sync_once(&chain_config, &node, &mut local).await.unwrap();
    let (height, tip) = local.best_block().await.unwrap();
    {
        let mut tf = node.tf.lock().unwrap();
        let tip = tf.to_chain_block_id(&tip);
        tf.chainstate.invalidate_block(&tip).unwrap();
    }

    let mut info = node.chainstate().await.unwrap();
    info.is_initial_block_download = true;
    assert!(matches!(
        super::fetch_and_sync(info.clone(), tip, height, &chain_config, &node, &mut local).await,
        Err(super::SyncError::NotEnoughBlockHeight)
    ));
    info.is_initial_block_download = false;
    super::fetch_and_sync(info.clone(), tip, height, &chain_config, &node, &mut local)
        .await
        .unwrap();
    assert_eq!(
        local.best_block().await.unwrap(),
        (info.best_block_height, info.best_block_id)
    );
}

#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn basic_sync(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let node = MockRemoteNode::new(&mut rng);
    let chain_config = Arc::clone(node.tf.lock().unwrap().chainstate.get_chain_config());
    let (new_tip_tx, mut new_tip_rx) = mpsc::unbounded_channel();
    let local_state = MockLocalState::new(&chain_config, new_tip_tx);

    run_sync(Arc::clone(&chain_config), node.clone(), local_state);

    // Build blocks
    for height in 1..10 {
        create_chain(&node, &mut rng, height - 1, 1);
        wait_new_tip(&node, &mut new_tip_rx).await;
    }

    // Reorgs
    for height in 10..20 {
        create_chain(&node, &mut rng, height - 5, 5);
        wait_new_tip(&node, &mut new_tip_rx).await;
    }

    // More blocks
    for height in 20..30 {
        create_chain(&node, &mut rng, height - 1, 1);
        wait_new_tip(&node, &mut new_tip_rx).await;
    }

    // More reorgs
    for height in 30..40 {
        create_chain(&node, &mut rng, height - 5, 5);
        wait_new_tip(&node, &mut new_tip_rx).await;
    }
}

#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn restart_from_genesis(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let node = MockRemoteNode::new(&mut rng);
    let chain_config = Arc::clone(node.tf.lock().unwrap().chainstate.get_chain_config());
    let (new_tip_tx, mut new_tip_rx) = mpsc::unbounded_channel();
    let local_state = MockLocalState::new(&chain_config, new_tip_tx);

    run_sync(Arc::clone(&chain_config), node.clone(), local_state);

    create_chain(&node, &mut rng, 0, 10);
    wait_new_tip(&node, &mut new_tip_rx).await;

    *node.tf.lock().unwrap() = TestFramework::builder(&mut rng).build();

    create_chain(&node, &mut rng, 0, 10);
    wait_new_tip(&node, &mut new_tip_rx).await;
}

#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn randomized(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let node = MockRemoteNode::new(&mut rng);
    let chain_config = Arc::clone(node.tf.lock().unwrap().chainstate.get_chain_config());
    let (new_tip_tx, mut new_tip_rx) = mpsc::unbounded_channel();
    let local_state = MockLocalState::new(&chain_config, new_tip_tx);

    run_sync(Arc::clone(&chain_config), node.clone(), local_state);

    create_chain(&node, &mut rng, 0, 1);
    wait_new_tip(&node, &mut new_tip_rx).await;

    for _ in 0..100 {
        let new_tip = {
            let mut tf = node.tf.lock().unwrap();
            let old_best_block = tf.best_block_id();
            // Select a random block from the 5 latest to build a new chain
            let parent =
                *tf.block_indexes.iter().rev().take(5).choose(&mut rng).unwrap().block_id();
            tf.create_chain(&parent.into(), 1, &mut rng).unwrap();
            old_best_block != tf.best_block_id()
        };

        if new_tip {
            wait_new_tip(&node, &mut new_tip_rx).await;
        }
    }
}

#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn compare_pool_rewards_with_chainstate_real_state(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let initial_pledge = 40_000 * CoinUnit::ATOMS_PER_COIN + rng.random_range(10000..100000);
    let (staking_sk, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let (vrf_sk, vrf_pk) = VRFPrivateKey::new_from_rng(&mut rng, VRFKeyKind::Schnorrkel);
    let staking_key = Destination::PublicKey(pk.clone());
    let pool_data = StakePoolData::new(
        Amount::from_atoms(initial_pledge),
        staking_key.clone(),
        vrf_pk,
        staking_key.clone(),
        PerThousand::new_from_rng(&mut rng),
        Amount::from_atoms(rng.random_range(0..100)),
    );
    let pool_id = PoolId::new(H256::random_using(&mut rng));

    let chain_config = chainstate_test_framework::create_chain_config_with_staking_pool(
        &mut rng,
        Amount::from_atoms(initial_pledge * 2),
        pool_id,
        pool_data,
    )
    .build();
    let mut tf = TestFramework::builder(&mut rng).with_chain_config(chain_config).build();

    let chain_config = Arc::clone(tf.chainstate.get_chain_config());
    let storage = {
        let mut storage = TransactionalApiServerInMemoryStorage::new(&chain_config);

        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx.reinitialize_storage(&chain_config).await.unwrap();
        db_tx.commit().await.unwrap();

        storage
    };
    let mut local_state = BlockchainState::new(chain_config.clone(), storage);
    local_state.scan_genesis(chain_config.genesis_block().as_ref()).await.unwrap();

    let remaining_coins = initial_pledge;
    eprintln!("coins: {remaining_coins}");
    let transaction = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(
                OutPointSourceId::BlockReward(chain_config.genesis_block_id()),
                0,
            ),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(remaining_coins)),
            Destination::AnyoneCanSpend,
        ))
        .build();

    let prev_block_hash = chain_config.genesis_block_id();
    let prev_tx_id = transaction.transaction().get_id();
    let target_block_time = chain_config.target_block_spacing();
    let block = create_block(
        &mut rng,
        &mut tf,
        target_block_time,
        prev_block_hash,
        staking_sk.clone(),
        vrf_sk.clone(),
        pool_id,
        vec![transaction],
    );

    let prev_block_hash = block.get_id();
    sync_and_compare(&mut tf, block, &mut local_state, pool_id).await;

    let remaining_coins = remaining_coins - rng.random_range(0..10);
    eprintln!("coins: {remaining_coins}");
    let transaction = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(prev_tx_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(remaining_coins)),
            Destination::AnyoneCanSpend,
        ))
        .build();

    let prev_tx_id = transaction.transaction().get_id();
    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block = create_block(
        &mut rng,
        &mut tf,
        target_block_time,
        prev_block_hash.into(),
        staking_sk.clone(),
        vrf_sk.clone(),
        pool_id,
        vec![transaction],
    );

    let prev_block_hash = block.get_id();
    sync_and_compare(&mut tf, block, &mut local_state, pool_id).await;

    let remaining_coins = remaining_coins - rng.random_range(0..10);
    eprintln!("coins: {remaining_coins}");
    let (_, deleg_pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let transaction = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(prev_tx_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(remaining_coins)),
            Destination::AnyoneCanSpend,
        ))
        .add_output(TxOutput::CreateDelegationId(
            Destination::PublicKeyHash((&deleg_pk).into()),
            pool_id,
        ))
        .build();
    let delegation_id = make_delegation_id(transaction.inputs()).unwrap();
    let prev_tx_id = transaction.transaction().get_id();

    let amount_to_stake = rng.random_range(100..1000);
    let remaining_coins = remaining_coins - amount_to_stake - rng.random_range(0..10);
    eprintln!("coins: {remaining_coins} {amount_to_stake}");
    let stake_transaction = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(prev_tx_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(remaining_coins)),
            Destination::AnyoneCanSpend,
        ))
        .add_output(TxOutput::DelegateStaking(
            Amount::from_atoms(amount_to_stake),
            delegation_id,
        ))
        .build();
    let prev_tx_id = stake_transaction.transaction().get_id();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block = create_block(
        &mut rng,
        &mut tf,
        target_block_time,
        prev_block_hash.into(),
        staking_sk.clone(),
        vrf_sk.clone(),
        pool_id,
        vec![transaction, stake_transaction],
    );

    let prev_block_hash = block.get_id();
    sync_and_compare(&mut tf, block, &mut local_state, pool_id).await;

    let remaining_coins = remaining_coins - rng.random_range(0..10);
    eprintln!("coins: {remaining_coins}");
    let transaction = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(prev_tx_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(remaining_coins)),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let prev_tx_id = transaction.transaction().get_id();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block = create_block(
        &mut rng,
        &mut tf,
        target_block_time,
        prev_block_hash.into(),
        staking_sk.clone(),
        vrf_sk.clone(),
        pool_id,
        vec![transaction],
    );

    let prev_block_hash = block.get_id();
    sync_and_compare(&mut tf, block, &mut local_state, pool_id).await;

    let initial_pledge = 40_000 * CoinUnit::ATOMS_PER_COIN
        + rng.random_range(
            0..remaining_coins - chain_config.min_stake_pool_pledge().into_atoms() - 100,
        );
    let (new_staking_sk, new_pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let (new_vrf_sk, vrf_pk) = VRFPrivateKey::new_from_rng(&mut rng, VRFKeyKind::Schnorrkel);
    let staking_key = Destination::PublicKey(new_pk);
    let pool_data = StakePoolData::new(
        Amount::from_atoms(initial_pledge),
        staking_key.clone(),
        vrf_pk,
        staking_key.clone(),
        PerThousand::new_from_rng(&mut rng),
        Amount::from_atoms(rng.random_range(0..100)),
    );
    let new_pool_id = PoolId::from_utxo(&UtxoOutPoint::new(
        OutPointSourceId::Transaction(prev_tx_id),
        0,
    ));

    eprintln!("coins {remaining_coins}, {initial_pledge}");
    let remaining_coins = remaining_coins - initial_pledge - rng.random_range(0..10);
    let transaction = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(prev_tx_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(remaining_coins)),
            Destination::AnyoneCanSpend,
        ))
        .add_output(TxOutput::CreateStakePool(new_pool_id, Box::new(pool_data)))
        .build();
    let prev_tx_id = transaction.transaction().get_id();
    let new_pool_tx_id = prev_tx_id;
    let coin_tx_out = transaction.transaction().outputs()[0].clone();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block = create_block(
        &mut rng,
        &mut tf,
        target_block_time,
        prev_block_hash.into(),
        staking_sk.clone(),
        vrf_sk.clone(),
        pool_id,
        vec![transaction],
    );
    let from_block_output = block.block_reward().outputs()[0].clone();

    let prev_block_hash = block.get_id();
    sync_and_compare(&mut tf, block, &mut local_state, pool_id).await;

    let remaining_coins = remaining_coins - rng.random_range(0..10);
    let input1 = TxInput::from_utxo(OutPointSourceId::Transaction(prev_tx_id), 0);
    let input2 = TxInput::from_utxo(OutPointSourceId::BlockReward(prev_block_hash.into()), 0);
    let transaction = TransactionBuilder::new()
        .add_input(input1.clone(), InputWitness::NoSignature(None))
        .add_input(input2.clone(), InputWitness::NoSignature(None))
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(remaining_coins)),
            Destination::AnyoneCanSpend,
        ))
        .build();

    let utxos = [Some(coin_tx_out), Some(from_block_output)];
    let decommissioned_pool_staker_balance = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_pool_data(pool_id)
        .await
        .unwrap()
        .unwrap()
        .staker_balance()
        .unwrap();
    let input_commitments = make_sighash_input_commitments_for_transaction_inputs_at_height(
        &[input1, input2],
        &TrivialUtxoProvider(&utxos),
        &BTreeMap::<PoolId, PoolInfo>::from([(
            pool_id,
            PoolInfo {
                staker_balance: decommissioned_pool_staker_balance,
            },
        )]),
        &BTreeMap::<OrderId, OrderInfo>::new(),
        &chain_config,
        tf.next_block_height(),
    )
    .unwrap();
    let sighash = signature_hash(
        SigHashType::default(),
        transaction.transaction(),
        &input_commitments,
        1,
    )
    .unwrap();

    let signature = sign_public_key_spending(&staking_sk, &pk, &sighash, &mut rng).unwrap();

    let input_witness = InputWitness::Standard(StandardInputSignature::new(
        SigHashType::default(),
        signature.encode(),
    ));

    let transaction = SignedTransaction::new(
        transaction.transaction().clone(),
        vec![InputWitness::NoSignature(None), input_witness],
    )
    .unwrap();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block = tf
        .make_pos_block_builder()
        .with_parent(prev_block_hash.into())
        .with_stake_spending_key(new_staking_sk)
        .with_vrf_key(new_vrf_sk.clone())
        .with_stake_pool_id(new_pool_id)
        .with_kernel_input(UtxoOutPoint::new(
            OutPointSourceId::Transaction(new_pool_tx_id),
            1,
        ))
        .with_transactions(vec![transaction])
        .build(&mut rng);

    sync_and_compare(&mut tf, block, &mut local_state, new_pool_id).await;
    let decommissioned_pool = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_pool_data(pool_id)
        .await
        .unwrap()
        .unwrap();

    // after decommission the staker balance is 0
    assert_eq!(decommissioned_pool.staker_balance().unwrap(), Amount::ZERO);
}

/// Reads the `Staked` statistic from the scanner state.
#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn spending_the_genesis_premint_debits_the_address(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let initial_pledge = 40_000 * CoinUnit::ATOMS_PER_COIN + rng.random_range(10000..100000);
    let (staking_sk, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let (vrf_sk, vrf_pk) = VRFPrivateKey::new_from_rng(&mut rng, VRFKeyKind::Schnorrkel);
    let staking_key = Destination::PublicKey(pk.clone());
    let pool_data = StakePoolData::new(
        Amount::from_atoms(initial_pledge),
        staking_key.clone(),
        vrf_pk,
        staking_key.clone(),
        PerThousand::new_from_rng(&mut rng),
        Amount::from_atoms(rng.random_range(0..100)),
    );
    let pool_id = PoolId::new(H256::random_using(&mut rng));

    let chain_config = chainstate_test_framework::create_chain_config_with_staking_pool(
        &mut rng,
        Amount::from_atoms(initial_pledge * 2),
        pool_id,
        pool_data,
    )
    .build();
    let mut tf = TestFramework::builder(&mut rng).with_chain_config(chain_config).build();

    let chain_config = Arc::clone(tf.chainstate.get_chain_config());
    let storage = {
        let mut storage = TransactionalApiServerInMemoryStorage::new(&chain_config);

        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx.reinitialize_storage(&chain_config).await.unwrap();
        db_tx.commit().await.unwrap();

        storage
    };
    let mut local_state = BlockchainState::new(chain_config.clone(), storage);
    local_state.scan_genesis(chain_config.genesis_block().as_ref()).await.unwrap();

    // the genesis premint (a Transfer output of the genesis block reward) is credited to
    // its destination at genesis
    let (premint_amount, premint_destination) = match &chain_config.genesis_block().utxos()[0] {
        TxOutput::Transfer(OutputValue::Coin(amount), destination) => {
            (*amount, destination.clone())
        }
        other => panic!("unexpected genesis output 0: {other:?}"),
    };
    let premint_address = Address::<Destination>::new(&chain_config, premint_destination)
        .expect("Unable to encode destination");

    {
        let db_tx = local_state.storage().transaction_ro().await.unwrap();
        let genesis_balance = db_tx
            .get_address_balance(premint_address.as_str(), CoinOrTokenId::Coin)
            .await
            .unwrap()
            .expect("the genesis premint is credited to its destination");
        assert_eq!(genesis_balance, premint_amount);
    }

    // spend the whole premint output to a different destination, so the premint
    // address does not get re-credited within the same block
    let (_, spend_pub_key) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let spend_destination = Destination::PublicKey(spend_pub_key);
    let target_block_time = chain_config.target_block_spacing();
    let transaction = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(
                OutPointSourceId::BlockReward(chain_config.genesis_block_id()),
                0,
            ),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(premint_amount),
            spend_destination.clone(),
        ))
        .build();
    let spend_tx_id = transaction.transaction().get_id();

    let block = create_block(
        &mut rng,
        &mut tf,
        target_block_time,
        chain_config.genesis_block_id(),
        staking_sk,
        vrf_sk,
        pool_id,
        vec![transaction],
    );
    sync_and_compare(&mut tf, block, &mut local_state, pool_id).await;

    // the spent premint no longer shows on the premint address: no phantom top holder
    // (issue #2158), and the receiving address holds exactly what was paid to it
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    let balance = db_tx
        .get_address_balance(premint_address.as_str(), CoinOrTokenId::Coin)
        .await
        .unwrap();
    assert!(
        balance.is_none_or(|amount| amount == Amount::from_atoms(0)),
        "the spent genesis premint is still counted on the address balance: {balance:?}"
    );
    let spend_address = Address::<Destination>::new(&chain_config, spend_destination)
        .expect("Unable to encode destination");
    let spend_balance = db_tx
        .get_address_balance(spend_address.as_str(), CoinOrTokenId::Coin)
        .await
        .unwrap()
        .expect("the spending transaction credits its destination");
    assert_eq!(spend_balance, premint_amount);

    // both sides of the spend carry the transaction in their address history
    let premint_history = db_tx
        .get_address_transactions(premint_address.as_str(), u32::MAX)
        .await
        .unwrap();
    assert!(
        premint_history.contains(&spend_tx_id),
        "the spend is missing from the premint address history: {premint_history:?}"
    );
    let spend_history =
        db_tx.get_address_transactions(spend_address.as_str(), u32::MAX).await.unwrap();
    assert!(
        spend_history.contains(&spend_tx_id),
        "the spend is missing from the recipient address history: {spend_history:?}"
    );
    let holders = db_tx
        .get_top_address_amounts(CoinOrTokenId::Coin, u32::MAX, None)
        .await
        .unwrap();
    assert!(
        holders.iter().all(|(holder, amount)| holder != premint_address.as_str()
            || *amount == Amount::from_atoms(0)),
        "the spent genesis premint is still listed as a holder: {holders:?}"
    );
}

async fn staked_statistic(
    local_state: &BlockchainState<TransactionalApiServerInMemoryStorage>,
) -> Amount {
    let stats = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_all_statistic(CoinOrTokenId::Coin)
        .await
        .unwrap();
    statistic_value(&stats, CoinOrTokenStatistic::Staked)
}

fn pool_staker_balance(tf: &TestFramework, pool_id: PoolId) -> Amount {
    tf.chainstate
        .get_stake_pool_data(&pool_id)
        .unwrap()
        .expect("pool must exist")
        .staker_balance()
        .unwrap()
}

/// The pledge and staker balance of a decommissioned pool's record must be zeroed.
/// (Other fields, notably `delegations_balance`, legitimately survive decommissioning;
/// see `PoolDataWithExtraInfo::decommission_pool`.)
async fn assert_pool_record_zeroed(
    local_state: &BlockchainState<TransactionalApiServerInMemoryStorage>,
    pool_id: PoolId,
    expected_delegations_balance: Amount,
) {
    let pool_data = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_pool_data(pool_id)
        .await
        .unwrap()
        .expect("decommissioned pool record must still exist");
    assert_eq!(pool_data.pledge_amount(), Amount::ZERO);
    assert_eq!(pool_data.staker_balance().unwrap(), Amount::ZERO);
    // delegations legitimately survive decommissioning; assert they are intact
    assert_eq!(pool_data.delegations_balance, expected_delegations_balance);
}

fn new_pool_data(
    rng: &mut impl CryptoRng,
    staking_key: &Destination,
    vrf_pk: VRFPublicKey,
    pledge_amount: Amount,
) -> StakePoolData {
    // the test framework produces blocks with a single shared VRF key, so every
    // pool must be registered with that same key
    StakePoolData::new(
        pledge_amount,
        staking_key.clone(),
        vrf_pk,
        staking_key.clone(),
        PerThousand::new_from_rng(rng),
        Amount::ZERO,
    )
}

/// Signs the single stake-spend input of a decommissioning transaction.
#[allow(clippy::too_many_arguments)]
// The builder output carries placeholder `NoSignature` witnesses; input 0 is
// signed here.
fn sign_pool_spend_transaction(
    tf: &TestFramework,
    tx: SignedTransaction,
    spent_output: TxOutput,
    pool_id: PoolId,
    staker_balance: Amount,
    chain_config: &ChainConfig,
    next_height: BlockHeight,
    staking_sk: &PrivateKey,
    staking_pk: &PublicKey,
    rng: &mut impl CryptoRng,
) -> SignedTransaction {
    // The sighash of a `ProduceBlockFromStake` spend commits the pool's live
    // staker balance, so refuse to sign over anything but the live value.
    assert_eq!(
        staker_balance,
        pool_staker_balance(tf, pool_id),
        "the signed staker balance must equal the pool's live staker balance, otherwise the sighash commitment would be stale",
    );
    assert_eq!(
        tx.transaction().inputs().len(),
        1,
        "this helper only signs the single stake-spend input of a decommissioning transaction"
    );
    let transaction = tx.take_transaction();
    let input = std::slice::from_ref(&transaction.inputs()[0]);
    let spent_utxos = [Some(spent_output)];
    let input_commitments = make_sighash_input_commitments_for_transaction_inputs_at_height(
        input,
        &TrivialUtxoProvider(&spent_utxos),
        &BTreeMap::<PoolId, PoolInfo>::from([(pool_id, PoolInfo { staker_balance })]),
        &BTreeMap::<OrderId, OrderInfo>::new(),
        chain_config,
        next_height,
    )
    .unwrap();
    let sighash =
        signature_hash(SigHashType::default(), &transaction, &input_commitments, 0).unwrap();
    let signature = sign_public_key_spending(staking_sk, staking_pk, &sighash, rng).unwrap();
    let mut witnesses = vec![InputWitness::NoSignature(None); transaction.inputs().len()];
    witnesses[0] = InputWitness::Standard(StandardInputSignature::new(
        SigHashType::default(),
        signature.encode(),
    ));
    SignedTransaction::new(transaction, witnesses).unwrap()
}

/// The payout of every stake-spend: the whole balance, locked for the
/// stake-spend maturity so the value-accumulator's constraint check passes.
fn stake_spend_payout_output(
    chain_config: &ChainConfig,
    tf: &TestFramework,
    payout: Amount,
) -> TxOutput {
    let maturity = chain_config
        .staking_pool_spend_maturity_block_count(tf.next_block_height())
        .to_int();
    TxOutput::LockThenTransfer(
        OutputValue::Coin(payout),
        Destination::AnyoneCanSpend,
        OutputTimeLock::ForBlockCount(maturity),
    )
}

/// Builds and signs a decommissioning transaction that spends a pool output and
/// pays out to `AnyoneCanSpend` under the stake-spend maturity lock.
#[allow(clippy::too_many_arguments)]
fn decommission_spend_transaction(
    chain_config: &ChainConfig,
    tf: &TestFramework,
    input_source: OutPointSourceId,
    input_index: u32,
    spent_output: TxOutput,
    pool_id: PoolId,
    payout: Amount,
    staking_sk: &PrivateKey,
    staking_pk: &PublicKey,
    rng: &mut impl CryptoRng,
) -> SignedTransaction {
    // `payout` doubles as the sighash `PoolInfo.staker_balance` when
    // `spent_output` is a `ProduceBlockFromStake` (a `CreateStakePool` spend
    // commits just the UTXO); `sign_pool_spend_transaction` asserts that it
    // equals the pool's live balance.
    let transaction = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(input_source, input_index),
            InputWitness::NoSignature(None),
        )
        .add_output(stake_spend_payout_output(chain_config, tf, payout))
        .build();
    sign_pool_spend_transaction(
        tf,
        transaction,
        spent_output,
        pool_id,
        payout,
        chain_config,
        tf.next_block_height(),
        staking_sk,
        staking_pk,
        rng,
    )
}

// Decommissioning a pool must decrement the `Staked` statistic by the pool's full
// stake balance (pledge plus accumulated staker rewards) whichever output type is
// spent, and a delegation spend must keep decrementing the statistic after the pool
// it belongs to is gone.
#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn decommission_and_delegation_spends_update_staked_statistic(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let pledge = 40_000 * CoinUnit::ATOMS_PER_COIN;
    // enough supply to fund three more pools above the 40_000 COIN minimum pledge
    let mint = 400_000 * CoinUnit::ATOMS_PER_COIN;
    let (staking_sk, staking_pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let staking_key = Destination::PublicKey(staking_pk.clone());
    let (vrf_sk, vrf_pk) = VRFPrivateKey::new_from_rng(&mut rng, VRFKeyKind::Schnorrkel);
    let pool_data = new_pool_data(
        &mut rng,
        &staking_key,
        vrf_pk.clone(),
        Amount::from_atoms(pledge),
    );
    let pool_id = PoolId::new(H256::random_using(&mut rng));

    let chain_config = chainstate_test_framework::create_chain_config_with_staking_pool(
        &mut rng,
        Amount::from_atoms(mint),
        pool_id,
        pool_data,
    )
    .build();
    let mut tf = TestFramework::builder(&mut rng).with_chain_config(chain_config).build();

    let chain_config = Arc::clone(tf.chainstate.get_chain_config());
    let storage = {
        let mut storage = TransactionalApiServerInMemoryStorage::new(&chain_config);

        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx.reinitialize_storage(&chain_config).await.unwrap();
        db_tx.commit().await.unwrap();

        storage
    };
    let mut local_state = BlockchainState::new(chain_config.clone(), storage);
    local_state.scan_genesis(chain_config.genesis_block().as_ref()).await.unwrap();

    let target_block_time = chain_config.target_block_spacing();

    // Genesis: the pool pledge is the entire staked supply. Each checkpoint below
    // reassigns this from the pool balances and the pledges and delegations that
    // are alive at that point.
    let mut expected_staked = Amount::from_atoms(pledge);
    assert_eq!(staked_statistic(&local_state).await, expected_staked);

    // Block 1: the pool produces a block whose transaction pays a fee, so the pool
    // earns staker rewards on top of its pledge.
    let fee = Amount::from_atoms(100 * CoinUnit::ATOMS_PER_COIN);
    let transaction = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(
                OutPointSourceId::BlockReward(chain_config.genesis_block_id()),
                0,
            ),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(
                (Amount::from_atoms(mint) - fee).expect("no underflow in test amounts"),
            ),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx1_id = transaction.transaction().get_id();
    let block = create_block(
        &mut rng,
        &mut tf,
        target_block_time,
        chain_config.genesis_block_id(),
        staking_sk.clone(),
        vrf_sk.clone(),
        pool_id,
        vec![transaction],
    );
    let block1_id = block.get_id();
    sync_and_compare(&mut tf, block, &mut local_state, pool_id).await;

    let pool_id_balance = pool_staker_balance(&tf, pool_id);
    assert!(
        pool_id_balance > Amount::from_atoms(pledge),
        "the pool must have earned staker rewards for this test to be meaningful"
    );
    expected_staked = pool_id_balance;
    assert_eq!(staked_statistic(&local_state).await, expected_staked);

    // Blocks 2 to 4: three fresh pools are created, one transaction per block (a
    // pool id is derived from the transaction input that pays for its creation).
    // The pools are created one per block because value constraints are checked per
    // block as a whole, so a chain of transactions inside a single block would count
    // the intermediate outputs twice.
    let pledge2 = 45_000 * CoinUnit::ATOMS_PER_COIN;
    let pledge3 = 42_000 * CoinUnit::ATOMS_PER_COIN;
    let pledge4 = 43_000 * CoinUnit::ATOMS_PER_COIN;
    let amount2 = Amount::from_atoms(pledge2);
    let amount3 = Amount::from_atoms(pledge3);
    let amount4 = Amount::from_atoms(pledge4);

    let pool2_id = PoolId::from_utxo(&UtxoOutPoint::new(OutPointSourceId::Transaction(tx1_id), 0));
    let rest2 = (Amount::from_atoms(mint) - fee).expect("no underflow in test amounts");
    let rest2 = (rest2 - amount2).expect("no underflow in test amounts");
    let tx2a = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx1_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(rest2),
            Destination::AnyoneCanSpend,
        ))
        .add_output(TxOutput::CreateStakePool(
            pool2_id,
            Box::new(new_pool_data(
                &mut rng,
                &staking_key,
                vrf_pk.clone(),
                amount2,
            )),
        ))
        .build();
    let tx2a_id = tx2a.transaction().get_id();
    let pool2_creation_output = tx2a.transaction().outputs()[1].clone();

    let block = create_block(
        &mut rng,
        &mut tf,
        target_block_time,
        block1_id.into(),
        staking_sk.clone(),
        vrf_sk.clone(),
        pool_id,
        vec![tx2a],
    );
    let block2_id = block.get_id();
    sync_and_compare(&mut tf, block, &mut local_state, pool_id).await;

    let pool_id_balance = pool_staker_balance(&tf, pool_id);
    expected_staked = (pool_id_balance + amount2).expect("no overflow in test amounts");
    assert_eq!(staked_statistic(&local_state).await, expected_staked);

    // Block 3: pool 3 is created.
    let pool3_id = PoolId::from_utxo(&UtxoOutPoint::new(
        OutPointSourceId::Transaction(tx2a_id),
        0,
    ));
    let rest3 = (rest2 - amount3).expect("no underflow in test amounts");
    let tx2b = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx2a_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(rest3),
            Destination::AnyoneCanSpend,
        ))
        .add_output(TxOutput::CreateStakePool(
            pool3_id,
            Box::new(new_pool_data(
                &mut rng,
                &staking_key,
                vrf_pk.clone(),
                amount3,
            )),
        ))
        .build();
    let tx2b_id = tx2b.transaction().get_id();
    let pool3_creation_output = tx2b.transaction().outputs()[1].clone();

    let block = create_block(
        &mut rng,
        &mut tf,
        target_block_time,
        block2_id.into(),
        staking_sk.clone(),
        vrf_sk.clone(),
        pool_id,
        vec![tx2b],
    );
    let block3_id = block.get_id();
    sync_and_compare(&mut tf, block, &mut local_state, pool_id).await;

    let pool_id_balance = pool_staker_balance(&tf, pool_id);
    expected_staked = ((pool_id_balance + amount2).expect("no overflow in test amounts") + amount3)
        .expect("no overflow in test amounts");
    assert_eq!(staked_statistic(&local_state).await, expected_staked);

    // Block 4: pool 4 is created.
    let pool4_id = PoolId::from_utxo(&UtxoOutPoint::new(
        OutPointSourceId::Transaction(tx2b_id),
        0,
    ));
    let rest4 = (rest3 - amount4).expect("no underflow in test amounts");
    let tx2c = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx2b_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(rest4),
            Destination::AnyoneCanSpend,
        ))
        .add_output(TxOutput::CreateStakePool(
            pool4_id,
            Box::new(new_pool_data(
                &mut rng,
                &staking_key,
                vrf_pk.clone(),
                amount4,
            )),
        ))
        .build();
    let tx2c_id = tx2c.transaction().get_id();

    let block = create_block(
        &mut rng,
        &mut tf,
        target_block_time,
        block3_id.into(),
        staking_sk.clone(),
        vrf_sk.clone(),
        pool_id,
        vec![tx2c],
    );
    let block4_id = block.get_id();
    sync_and_compare(&mut tf, block, &mut local_state, pool_id).await;

    let pool_id_balance = pool_staker_balance(&tf, pool_id);
    expected_staked = [pool_id_balance, amount2, amount3, amount4]
        .into_iter()
        .sum::<Option<Amount>>()
        .expect("no overflow in test amounts");
    assert_eq!(staked_statistic(&local_state).await, expected_staked);

    // Block 5: pool 2 is decommissioned by spending its creation output in a
    // transaction (the `OutPointSourceId::Transaction` path). The payout must stay
    // locked for the stake-spend maturity or the block violates timelock constraints.
    let transaction = decommission_spend_transaction(
        &chain_config,
        &tf,
        OutPointSourceId::Transaction(tx2a_id),
        1,
        pool2_creation_output,
        pool2_id,
        amount2,
        &staking_sk,
        &staking_pk,
        &mut rng,
    );
    let block = create_block(
        &mut rng,
        &mut tf,
        target_block_time,
        block4_id.into(),
        staking_sk.clone(),
        vrf_sk.clone(),
        pool_id,
        vec![transaction],
    );
    let block5_id = block.get_id();
    let block5_reward_out0 = block.block_reward().outputs()[0].clone();
    sync_and_compare(&mut tf, block, &mut local_state, pool_id).await;

    assert!(
        tf.chainstate.get_stake_pool_data(&pool2_id).unwrap().is_none(),
        "pool 2 must be gone from the chainstate"
    );
    assert_pool_record_zeroed(&local_state, pool2_id, Amount::ZERO).await;
    let pool_id_balance = pool_staker_balance(&tf, pool_id);
    expected_staked = ((pool_id_balance + amount3).expect("no overflow in test amounts") + amount4)
        .expect("no overflow in test amounts");
    assert_eq!(staked_statistic(&local_state).await, expected_staked);

    // Block 6: the first pool is decommissioned by spending the
    // `ProduceBlockFromStake` output of the block it last produced (the
    // `OutPointSourceId::BlockReward` path), which is worth its full stake balance.
    // Pool 4 produces this block because the spent output is the first pool's latest
    // block reward.
    let pool_id_balance = pool_staker_balance(&tf, pool_id);
    let transaction = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::BlockReward(block5_id.into()), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(stake_spend_payout_output(
            &chain_config,
            &tf,
            pool_id_balance,
        ))
        .build();
    let transaction = sign_pool_spend_transaction(
        &tf,
        transaction,
        block5_reward_out0,
        pool_id,
        pool_id_balance,
        &chain_config,
        tf.next_block_height(),
        &staking_sk,
        &staking_pk,
        &mut rng,
    );
    // The kernel outpoint is pinned to pool 4's creation output: the default
    // resolution would pick the parent block's reward output, which is the exact
    // output this block's transaction spends.
    let block = tf
        .make_pos_block_builder()
        .with_parent(block5_id.into())
        .with_stake_spending_key(staking_sk.clone())
        .with_vrf_key(vrf_sk.clone())
        .with_stake_pool_id(pool4_id)
        .with_kernel_input(UtxoOutPoint::new(OutPointSourceId::Transaction(tx2c_id), 1))
        .with_transactions(vec![transaction])
        .build(&mut rng);
    let block6_id = block.get_id();
    sync_and_compare(&mut tf, block, &mut local_state, pool4_id).await;

    assert!(
        tf.chainstate.get_stake_pool_data(&pool_id).unwrap().is_none(),
        "the first pool must be gone from the chainstate"
    );
    assert_pool_record_zeroed(&local_state, pool_id, Amount::ZERO).await;
    // pool 4's pledge is now part of its own staker balance: producing a block
    // moves the pledge from a standalone `CreateStakePool` output into the pool
    let pool4_balance = pool_staker_balance(&tf, pool4_id);
    expected_staked = (pool4_balance + amount3).expect("no overflow in test amounts");
    assert_eq!(staked_statistic(&local_state).await, expected_staked);

    // Block 7: part of the supply is delegated to pool 3.
    let delegated = Amount::from_atoms(500 * CoinUnit::ATOMS_PER_COIN);
    let tx5_input = TxInput::from_utxo(OutPointSourceId::Transaction(tx2c_id), 0);
    let delegation_id = make_delegation_id(std::slice::from_ref(&tx5_input)).unwrap();
    let transaction = TransactionBuilder::new()
        .add_input(tx5_input, InputWitness::NoSignature(None))
        .add_output(TxOutput::CreateDelegationId(
            Destination::AnyoneCanSpend,
            pool3_id,
        ))
        .add_output(TxOutput::DelegateStaking(delegated, delegation_id))
        .add_output(TxOutput::Transfer(
            OutputValue::Coin((rest4 - delegated).expect("no underflow in test amounts")),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let block = create_block(
        &mut rng,
        &mut tf,
        target_block_time,
        block6_id.into(),
        staking_sk.clone(),
        vrf_sk.clone(),
        pool4_id,
        vec![transaction],
    );
    let block7_id = block.get_id();
    sync_and_compare(&mut tf, block, &mut local_state, pool4_id).await;

    let pool4_balance = pool_staker_balance(&tf, pool4_id);
    expected_staked = ((pool4_balance + amount3).expect("no overflow in test amounts") + delegated)
        .expect("no overflow in test amounts");
    assert_eq!(staked_statistic(&local_state).await, expected_staked);

    // Block 8: pool 3 is decommissioned while the delegation to it is still active
    // (the same `OutPointSourceId::Transaction` path as in block 5).
    let transaction = decommission_spend_transaction(
        &chain_config,
        &tf,
        OutPointSourceId::Transaction(tx2b_id),
        1,
        pool3_creation_output,
        pool3_id,
        amount3,
        &staking_sk,
        &staking_pk,
        &mut rng,
    );
    let block = create_block(
        &mut rng,
        &mut tf,
        target_block_time,
        block7_id.into(),
        staking_sk.clone(),
        vrf_sk.clone(),
        pool4_id,
        vec![transaction],
    );
    let block8_id = block.get_id();
    sync_and_compare(&mut tf, block, &mut local_state, pool4_id).await;

    assert!(
        tf.chainstate.get_stake_pool_data(&pool3_id).unwrap().is_none(),
        "pool 3 must be gone from the chainstate"
    );
    assert_pool_record_zeroed(&local_state, pool3_id, delegated).await;
    let pool4_balance = pool_staker_balance(&tf, pool4_id);
    expected_staked = (pool4_balance + delegated).expect("no overflow in test amounts");
    assert_eq!(staked_statistic(&local_state).await, expected_staked);

    // Block 9: the delegation is spent even though pool 3 no longer exists, and the
    // statistic must be decremented by exactly the delegated amount.
    let transaction = TransactionBuilder::new()
        .add_input(
            TxInput::Account(AccountOutPoint::new(
                AccountNonce::new(0),
                AccountSpending::DelegationBalance(delegation_id, delegated),
            )),
            InputWitness::NoSignature(None),
        )
        .add_output(stake_spend_payout_output(&chain_config, &tf, delegated))
        .build();
    let block = create_block(
        &mut rng,
        &mut tf,
        target_block_time,
        block8_id.into(),
        staking_sk.clone(),
        vrf_sk.clone(),
        pool4_id,
        vec![transaction],
    );
    sync_and_compare(&mut tf, block, &mut local_state, pool4_id).await;

    expected_staked = pool_staker_balance(&tf, pool4_id);
    assert_eq!(staked_statistic(&local_state).await, expected_staked);
}

#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn reorg_locked_balance(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let mut tf = TestFramework::builder(&mut rng).build();

    let chain_config = Arc::clone(tf.chainstate.get_chain_config());
    let storage = {
        let mut storage = TransactionalApiServerInMemoryStorage::new(&chain_config);

        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx.reinitialize_storage(&chain_config).await.unwrap();
        db_tx.commit().await.unwrap();

        storage
    };
    let mut local_state = BlockchainState::new(chain_config.clone(), storage);
    local_state.scan_genesis(chain_config.genesis_block().as_ref()).await.unwrap();

    let target_block_time = chain_config.target_block_spacing();

    let (priv_key, pub_key) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);

    let destination = Destination::PublicKey(pub_key.clone());

    let lock_for_block_count = TxOutput::LockThenTransfer(
        OutputValue::Coin(Amount::from_atoms(1)),
        destination.clone(),
        OutputTimeLock::ForBlockCount(1),
    );
    let lock_until_height = TxOutput::LockThenTransfer(
        OutputValue::Coin(Amount::from_atoms(2)),
        destination.clone(),
        OutputTimeLock::UntilHeight(BlockHeight::new(2)),
    );
    let lock_for_sec = TxOutput::LockThenTransfer(
        OutputValue::Coin(Amount::from_atoms(3)),
        destination.clone(),
        OutputTimeLock::ForSeconds(rng.random_range(1..=target_block_time.as_secs())),
    );
    let lock_until_time = TxOutput::LockThenTransfer(
        OutputValue::Coin(Amount::from_atoms(4)),
        destination.clone(),
        OutputTimeLock::UntilTime(
            chain_config
                .genesis_block()
                .timestamp()
                .add_int_seconds(
                    target_block_time.as_secs() + rng.random_range(1..=target_block_time.as_secs()),
                )
                .unwrap(),
        ),
    );
    let transaction = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(
                OutPointSourceId::BlockReward(chain_config.genesis_block_id()),
                0,
            ),
            InputWitness::NoSignature(None),
        )
        // Add all different Time locks to unlock after the next block
        .add_output(lock_for_block_count.clone())
        .add_output(lock_until_height.clone())
        .add_output(lock_for_sec.clone())
        .add_output(lock_until_time.clone())
        // Add all different time locks but already unlocked
        .add_output(TxOutput::LockThenTransfer(
            OutputValue::Coin(Amount::from_atoms(10)),
            destination.clone(),
            OutputTimeLock::UntilHeight(BlockHeight::new(0)),
        ))
        .add_output(TxOutput::LockThenTransfer(
            OutputValue::Coin(Amount::from_atoms(20)),
            destination.clone(),
            OutputTimeLock::UntilTime(chain_config.genesis_block().timestamp()),
        ))
        .build();

    let already_unlocked_coins = 10 + 20;
    let already_unlocked_utxos = 2;

    let prev_block_hash = chain_config.genesis_block_id();
    let prev_tx_id = transaction.transaction().get_id();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block = tf
        .make_block_builder()
        .with_parent(prev_block_hash)
        .with_transactions(vec![transaction])
        .build(&mut rng);

    let prev_block_hash = block.get_id();
    tf.process_block(block.clone(), BlockSource::Local).unwrap();
    let block_height = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_best_block()
        .await
        .unwrap()
        .block_height();
    local_state.scan_blocks(block_height, vec![block]).await.unwrap();

    // Check all the outputs are locked and the locked balance is updated
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    let address = Address::new(&chain_config, destination.clone()).unwrap();
    let locked_amount = db_tx
        .get_address_locked_balance(address.as_str(), CoinOrTokenId::Coin)
        .await
        .unwrap();

    assert_eq!(locked_amount, Some(Amount::from_atoms(1 + 2 + 3 + 4)));

    let balance = db_tx.get_address_balance(address.as_str(), CoinOrTokenId::Coin).await.unwrap();
    assert_eq!(balance, Some(Amount::from_atoms(already_unlocked_coins)));
    // check there are only 2 available utxos
    let utxos = db_tx.get_address_available_utxos(address.as_str(), u32::MAX).await.unwrap();
    assert_eq!(utxos.len(), already_unlocked_utxos);
    drop(db_tx);

    // create an empty block
    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block = tf.make_block_builder().with_parent(prev_block_hash.into()).build(&mut rng);

    let prev_block_hash = block.get_id();
    tf.process_block(block.clone(), BlockSource::Local).unwrap();
    let block_height = block_height.next_height();
    local_state.scan_blocks(block_height, vec![block]).await.unwrap();

    // Check all the height outputs are unlocked, but the time based ones are still not
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    let address = Address::new(&chain_config, destination.clone()).unwrap();
    let locked_amount = db_tx
        .get_address_locked_balance(address.as_str(), CoinOrTokenId::Coin)
        .await
        .unwrap();

    assert_eq!(locked_amount, Some(Amount::from_atoms(3 + 4)));

    let balance = db_tx.get_address_balance(address.as_str(), CoinOrTokenId::Coin).await.unwrap();
    assert_eq!(
        balance,
        Some(Amount::from_atoms(1 + 2 + already_unlocked_coins))
    );
    // check all of the UTXOs are available
    let utxos = db_tx.get_address_available_utxos(address.as_str(), u32::MAX).await.unwrap();
    assert_eq!(utxos.len(), 2 + already_unlocked_utxos);
    drop(db_tx);

    // check we can spend all of the height locked utxos as they are unlocked
    let spend_transaction = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(prev_tx_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(prev_tx_id), 1),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(1)),
            Destination::AnyoneCanSpend,
        ))
        .build();

    let input_witnesses = (0..spend_transaction.inputs().len())
        .map(|idx| {
            let sighash = signature_hash(
                SigHashType::default(),
                spend_transaction.transaction(),
                &[
                    SighashInputCommitment::Utxo(Cow::Borrowed(&lock_for_block_count)),
                    SighashInputCommitment::Utxo(Cow::Borrowed(&lock_until_height)),
                ],
                idx,
            )
            .unwrap();
            let signature =
                sign_public_key_spending(&priv_key, &pub_key, &sighash, &mut rng).unwrap();
            InputWitness::Standard(StandardInputSignature::new(
                SigHashType::default(),
                signature.encode(),
            ))
        })
        .collect();

    let spend_transaction =
        SignedTransaction::new(spend_transaction.take_transaction(), input_witnesses).unwrap();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block = tf
        .make_block_builder()
        .with_parent(prev_block_hash.into())
        .with_transactions(vec![spend_transaction])
        .build(&mut rng);

    let _prev_block_hash = block.get_id();
    tf.process_block(block.clone(), BlockSource::Local).unwrap();
    let block_height = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_best_block()
        .await
        .unwrap()
        .block_height();
    local_state.scan_blocks(block_height, vec![block]).await.unwrap();

    // Check the time based ones are now unlocked as well
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    let address = Address::new(&chain_config, destination.clone()).unwrap();
    let locked_amount = db_tx
        .get_address_locked_balance(address.as_str(), CoinOrTokenId::Coin)
        .await
        .unwrap();

    assert_eq!(locked_amount, Some(Amount::ZERO));

    let balance = db_tx.get_address_balance(address.as_str(), CoinOrTokenId::Coin).await.unwrap();

    assert_eq!(
        balance,
        Some(Amount::from_atoms(3 + 4 + already_unlocked_coins))
    );
    // check all of the UTXOs are available
    let utxos = db_tx.get_address_available_utxos(address.as_str(), u32::MAX).await.unwrap();
    assert_eq!(utxos.len(), 2 + already_unlocked_utxos);
    drop(db_tx);

    // check we can spend all of the time locked utxos as they are unlocked
    let spend_time_locked = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(prev_tx_id), 2),
            InputWitness::NoSignature(None),
        )
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(prev_tx_id), 3),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(1)),
            Destination::AnyoneCanSpend,
        ))
        .build();

    let input_witnesses = (0..spend_time_locked.inputs().len())
        .map(|idx| {
            let sighash = signature_hash(
                SigHashType::default(),
                spend_time_locked.transaction(),
                &[
                    SighashInputCommitment::Utxo(Cow::Borrowed(&lock_for_sec)),
                    SighashInputCommitment::Utxo(Cow::Borrowed(&lock_until_time)),
                ],
                idx,
            )
            .unwrap();
            let signature =
                sign_public_key_spending(&priv_key, &pub_key, &sighash, &mut rng).unwrap();
            InputWitness::Standard(StandardInputSignature::new(
                SigHashType::default(),
                signature.encode(),
            ))
        })
        .collect();

    let spend_time_locked_signed =
        SignedTransaction::new(spend_time_locked.take_transaction(), input_witnesses).unwrap();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block = tf
        .make_block_builder()
        .with_parent(prev_block_hash.into())
        .with_transactions(vec![spend_time_locked_signed])
        .build(&mut rng);

    let _prev_block_hash = block.get_id();
    tf.process_block(block.clone(), BlockSource::Local).unwrap();
    let block_height = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_best_block()
        .await
        .unwrap()
        .block_height();
    local_state.scan_blocks(block_height, vec![block]).await.unwrap();

    // check there are no more available utxos, and both balance and locked balance are 0
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    let address = Address::new(&chain_config, destination.clone()).unwrap();
    let locked_amount = db_tx
        .get_address_locked_balance(address.as_str(), CoinOrTokenId::Coin)
        .await
        .unwrap();

    assert_eq!(locked_amount, Some(Amount::ZERO));

    let balance = db_tx.get_address_balance(address.as_str(), CoinOrTokenId::Coin).await.unwrap();

    assert_eq!(balance, Some(Amount::from_atoms(already_unlocked_coins)));
    // check there are no utxos as all are spent
    let utxos = db_tx.get_address_available_utxos(address.as_str(), u32::MAX).await.unwrap();
    assert_eq!(utxos.len(), already_unlocked_utxos);
    drop(db_tx);

    // delete last block
    local_state.scan_blocks(block_height, vec![]).await.unwrap();

    // we are back to 2 available utxos and balance is updated
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    let address = Address::new(&chain_config, destination.clone()).unwrap();
    let locked_amount = db_tx
        .get_address_locked_balance(address.as_str(), CoinOrTokenId::Coin)
        .await
        .unwrap();

    assert_eq!(locked_amount, Some(Amount::ZERO));

    let balance = db_tx.get_address_balance(address.as_str(), CoinOrTokenId::Coin).await.unwrap();
    assert_eq!(
        balance,
        Some(Amount::from_atoms(3 + 4 + already_unlocked_coins))
    );
    // check all of the UTXOs are available
    let utxos = db_tx.get_address_available_utxos(address.as_str(), u32::MAX).await.unwrap();
    assert_eq!(utxos.len(), 2 + already_unlocked_utxos);
    drop(db_tx);

    // delete one more block
    local_state
        .scan_blocks(block_height.prev_height().unwrap(), vec![])
        .await
        .unwrap();

    // Check all the height outputs are unlocked, but the time based ones now back to locked
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    let address = Address::new(&chain_config, destination.clone()).unwrap();
    let locked_amount = db_tx
        .get_address_locked_balance(address.as_str(), CoinOrTokenId::Coin)
        .await
        .unwrap();

    assert_eq!(locked_amount, Some(Amount::from_atoms(3 + 4)));

    let balance = db_tx.get_address_balance(address.as_str(), CoinOrTokenId::Coin).await.unwrap();

    assert_eq!(
        balance,
        Some(Amount::from_atoms(1 + 2 + already_unlocked_coins))
    );
    // check all of the UTXOs are available
    let utxos = db_tx.get_address_available_utxos(address.as_str(), u32::MAX).await.unwrap();
    assert_eq!(utxos.len(), 2 + already_unlocked_utxos);
    drop(db_tx);

    // delete one more block
    local_state
        .scan_blocks(
            block_height.prev_height().unwrap().prev_height().unwrap(),
            vec![],
        )
        .await
        .unwrap();

    // Check all the outputs are locked and the locked balance is updated
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    let address = Address::new(&chain_config, destination).unwrap();
    let locked_amount = db_tx
        .get_address_locked_balance(address.as_str(), CoinOrTokenId::Coin)
        .await
        .unwrap();

    assert_eq!(locked_amount, Some(Amount::from_atoms(1 + 2 + 3 + 4)));
    let balance = db_tx.get_address_balance(address.as_str(), CoinOrTokenId::Coin).await.unwrap();
    assert_eq!(balance, Some(Amount::from_atoms(already_unlocked_coins)));
    // check there are no available UTXOs as all are locked
    let utxos = db_tx.get_address_available_utxos(address.as_str(), u32::MAX).await.unwrap();
    assert_eq!(utxos.len(), already_unlocked_utxos);
    drop(db_tx);
}

// `get_all_statistic` omits statistics that were never written; absence means the
// reverted-to value, i.e. zero — e.g. after a reorg the burned amount is rolled back
// and the Burned key disappears entirely, which this helper must report as zero
fn statistic_value(
    stats: &BTreeMap<CoinOrTokenStatistic, Amount>,
    statistic: CoinOrTokenStatistic,
) -> Amount {
    stats.get(&statistic).copied().unwrap_or(Amount::ZERO)
}

#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn reorg_statistics(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let mut tf = TestFramework::builder(&mut rng).build();

    let chain_config = Arc::clone(tf.chainstate.get_chain_config());
    let storage = {
        let mut storage = TransactionalApiServerInMemoryStorage::new(&chain_config);

        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx.reinitialize_storage(&chain_config).await.unwrap();
        db_tx.commit().await.unwrap();

        storage
    };
    let mut local_state = BlockchainState::new(chain_config.clone(), storage);
    local_state.scan_genesis(chain_config.genesis_block().as_ref()).await.unwrap();

    let target_block_time = chain_config.target_block_spacing();

    let genesis_stats = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_all_statistic(CoinOrTokenId::Coin)
        .await
        .unwrap();
    let genesis_burned = statistic_value(&genesis_stats, CoinOrTokenStatistic::Burned);
    let genesis_circulating_supply =
        statistic_value(&genesis_stats, CoinOrTokenStatistic::CirculatingSupply);

    // a block with a coin burn, which increases the burned supply and decreases the
    // circulating supply
    let burned_amount = Amount::from_atoms(5);
    let transaction = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(
                OutPointSourceId::BlockReward(chain_config.genesis_block_id()),
                0,
            ),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Burn(OutputValue::Coin(burned_amount)))
        .build();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block = tf
        .make_block_builder()
        .with_parent(chain_config.genesis_block_id())
        .with_transactions(vec![transaction])
        .build(&mut rng);

    tf.process_block(block.clone(), BlockSource::Local).unwrap();
    let block_height = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_best_block()
        .await
        .unwrap()
        .block_height();
    local_state.scan_blocks(block_height, vec![block.clone()]).await.unwrap();

    let post_burn_stats = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_all_statistic(CoinOrTokenId::Coin)
        .await
        .unwrap();
    assert_eq!(
        statistic_value(&post_burn_stats, CoinOrTokenStatistic::Burned),
        (genesis_burned + burned_amount).expect("no overflow in test amounts")
    );
    assert_eq!(
        statistic_value(&post_burn_stats, CoinOrTokenStatistic::CirculatingSupply),
        (genesis_circulating_supply - burned_amount).expect("no underflow in test amounts")
    );

    // reorg away the block; the statistics must return to the genesis values
    local_state.scan_blocks(block_height, vec![]).await.unwrap();

    let rolled_back_stats = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_all_statistic(CoinOrTokenId::Coin)
        .await
        .unwrap();
    assert_eq!(
        statistic_value(&rolled_back_stats, CoinOrTokenStatistic::Burned),
        genesis_burned
    );
    assert_eq!(
        statistic_value(&rolled_back_stats, CoinOrTokenStatistic::CirculatingSupply),
        genesis_circulating_supply
    );

    // scan the block again; the statistics must be restored
    local_state.scan_blocks(block_height, vec![block]).await.unwrap();

    let restored_stats = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_all_statistic(CoinOrTokenId::Coin)
        .await
        .unwrap();
    assert_eq!(
        statistic_value(&restored_stats, CoinOrTokenStatistic::Burned),
        statistic_value(&post_burn_stats, CoinOrTokenStatistic::Burned)
    );
    assert_eq!(
        statistic_value(&restored_stats, CoinOrTokenStatistic::CirculatingSupply),
        statistic_value(&post_burn_stats, CoinOrTokenStatistic::CirculatingSupply)
    );
}

/// The exact list of the transaction ids the storage currently serves in its
/// listing, newest first.
async fn served_transaction_ids(
    local_state: &BlockchainState<TransactionalApiServerInMemoryStorage>,
) -> Vec<Id<Transaction>> {
    local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_transactions_with_block_info(u32::MAX, 0)
        .await
        .unwrap()
        .into_iter()
        .map(|tx| tx.tx_info.tx.transaction().get_id())
        .collect()
}

/// A reorged-out transaction must stop being served (this is what maps the
/// web-server transaction endpoint to its not-found path), and a fresh full
/// scan of the same chain must serve exactly the same listing as the original
/// scan: the two arms are compared per transaction and position-wise, not
/// merely as sets.
#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn reorged_out_transaction_is_not_served(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let mut tf = TestFramework::builder(&mut rng).build();

    let chain_config = Arc::clone(tf.chainstate.get_chain_config());
    let storage = {
        let mut storage = TransactionalApiServerInMemoryStorage::new(&chain_config);

        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx.reinitialize_storage(&chain_config).await.unwrap();
        db_tx.commit().await.unwrap();

        storage
    };
    let mut local_state = BlockchainState::new(chain_config.clone(), storage);
    local_state.scan_genesis(chain_config.genesis_block().as_ref()).await.unwrap();

    let target_block_time = chain_config.target_block_spacing();

    let transaction = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(
                OutPointSourceId::BlockReward(chain_config.genesis_block_id()),
                0,
            ),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(1)),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_id = transaction.transaction().get_id();

    let common_height = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_best_block()
        .await
        .unwrap()
        .block_height();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block = tf
        .make_block_builder()
        .with_parent(chain_config.genesis_block_id())
        .with_transactions(vec![transaction])
        .build(&mut rng);

    tf.process_block(block.clone(), BlockSource::Local).unwrap();
    local_state.scan_blocks(common_height, vec![block.clone()]).await.unwrap();

    // The input arm: the exact transaction listing served right after the scan.
    let served_before_reorg = served_transaction_ids(&local_state).await;
    assert_eq!(served_before_reorg, vec![tx_id]);

    // Reorg the block away.
    local_state.scan_blocks(common_height, vec![]).await.unwrap();

    {
        let db_tx = local_state.storage().transaction_ro().await.unwrap();
        // The reorged-out transaction is not served anymore.
        assert_eq!(db_tx.get_transaction_with_block(tx_id).await.unwrap(), None);
        assert_eq!(db_tx.get_transaction(tx_id).await.unwrap(), None);
        // And it disappeared from the listings.
        assert!(db_tx.get_transactions_with_block_info(10, 0).await.unwrap().is_empty());
        assert!(
            db_tx
                .get_transactions_with_block_info_before_tx_global_index(10, u64::MAX)
                .await
                .unwrap()
                .is_empty()
        );
    }

    // A fresh full scan of the same chain: the same block is connected again.
    local_state.scan_blocks(common_height, vec![block]).await.unwrap();

    // The output arm must reproduce the input arm exactly, element by element.
    let served_after_rescan = served_transaction_ids(&local_state).await;
    assert_eq!(served_after_rescan, served_before_reorg);
    assert_eq!(served_after_rescan, vec![tx_id]);

    {
        let db_tx = local_state.storage().transaction_ro().await.unwrap();
        let (_, tx_info) = db_tx.get_transaction_with_block(tx_id).await.unwrap().unwrap();
        assert_eq!(tx_info.tx.transaction().get_id(), tx_id);
    }
}

#[allow(clippy::too_many_arguments)]
fn create_block(
    rng: &mut impl CryptoRng,
    tf: &mut TestFramework,
    target_block_time: Duration,
    prev_block_hash: Id<GenBlock>,
    staking_sk: PrivateKey,
    vrf_sk: VRFPrivateKey,
    pool_id: PoolId,
    transactions: Vec<SignedTransaction>,
) -> Block {
    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    tf.make_pos_block_builder()
        .with_parent(prev_block_hash)
        .with_stake_spending_key(staking_sk)
        .with_vrf_key(vrf_sk.clone())
        .with_stake_pool_id(pool_id)
        .with_transactions(transactions)
        .build(&mut *rng)
}

async fn sync_and_compare(
    tf: &mut TestFramework,
    block: Block,
    local_state: &mut BlockchainState<TransactionalApiServerInMemoryStorage>,
    pool_id: PoolId,
) {
    tf.process_block(block.clone(), BlockSource::Local).unwrap();
    let block_height = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_best_block()
        .await
        .unwrap()
        .block_height();
    local_state.scan_blocks(block_height, vec![block]).await.unwrap();

    let node_data = tf.chainstate.get_stake_pool_data(&pool_id).unwrap().unwrap();

    let tx = local_state.storage().transaction_ro().await.unwrap();
    let scanner_data = tx.get_pool_data(pool_id).await.unwrap().unwrap();

    assert_eq!(node_data.staker_balance(), scanner_data.staker_balance());

    let address = Address::<Destination>::new(
        tf.chain_config(),
        scanner_data.decommission_destination().clone(),
    )
    .expect("Unable to encode destination");

    let balance = tx
        .get_address_balance(address.as_str(), CoinOrTokenId::Coin)
        .await
        .unwrap()
        .unwrap_or(Amount::ZERO);

    // address balance is not updated
    assert_eq!(balance, Amount::ZERO);

    let node_delegations = tf
        .chainstate
        .get_stake_pool_delegations_shares(&pool_id)
        .unwrap()
        .unwrap_or_default();

    let scanner_delegations = tx.get_pool_delegations(pool_id, u32::MAX).await.unwrap();

    assert_eq!(node_delegations.len(), scanner_delegations.len());

    for (id, share) in node_delegations {
        let scanner_delegation = scanner_delegations.get(&id).unwrap();
        assert_eq!(&share, scanner_delegation.balance());

        let address = Address::<Destination>::new(
            tf.chain_config(),
            scanner_delegation.spend_destination().clone(),
        )
        .expect("Unable to encode destination");

        let balance = tx
            .get_address_balance(address.as_str(), CoinOrTokenId::Coin)
            .await
            .unwrap()
            .unwrap_or(Amount::ZERO);

        // address balance is not updated
        assert_eq!(balance, Amount::ZERO);
    }
}

#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn check_all_destinations_are_tracked(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let mut tf = TestFramework::builder(&mut rng).build();

    let chain_config = Arc::clone(tf.chainstate.get_chain_config());
    let storage = {
        let mut storage = TransactionalApiServerInMemoryStorage::new(&chain_config);

        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx.reinitialize_storage(&chain_config).await.unwrap();
        db_tx.commit().await.unwrap();

        storage
    };
    let mut local_state = BlockchainState::new(chain_config.clone(), storage);
    local_state.scan_genesis(chain_config.genesis_block().as_ref()).await.unwrap();

    let target_block_time = chain_config.target_block_spacing();

    let (_priv_key, pub_key) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);

    let public_key_dest = Destination::PublicKey(pub_key.clone());
    let public_key_hash_dest = Destination::PublicKeyHash((&pub_key).into());
    let classic_multisig_dest = Destination::ClassicMultisig((&pub_key).into());
    let script_dest = Destination::ScriptHash(Id::new(H256::from_slice(&rng.random::<[u8; 32]>())));

    let with_public_key = TxOutput::Transfer(
        OutputValue::Coin(Amount::from_atoms(1)),
        public_key_dest.clone(),
    );
    let with_public_key_hash = TxOutput::Transfer(
        OutputValue::Coin(Amount::from_atoms(1)),
        public_key_hash_dest.clone(),
    );
    let with_multisig = TxOutput::Transfer(
        OutputValue::Coin(Amount::from_atoms(1)),
        classic_multisig_dest.clone(),
    );
    let with_script = TxOutput::Transfer(
        OutputValue::Coin(Amount::from_atoms(1)),
        script_dest.clone(),
    );

    let locked_with_public_key = TxOutput::LockThenTransfer(
        OutputValue::Coin(Amount::from_atoms(1)),
        public_key_dest.clone(),
        OutputTimeLock::ForBlockCount(1),
    );
    let locked_with_public_key_hash = TxOutput::LockThenTransfer(
        OutputValue::Coin(Amount::from_atoms(1)),
        public_key_hash_dest.clone(),
        OutputTimeLock::ForBlockCount(1),
    );
    let locked_with_multisig = TxOutput::LockThenTransfer(
        OutputValue::Coin(Amount::from_atoms(1)),
        classic_multisig_dest.clone(),
        OutputTimeLock::ForBlockCount(1),
    );
    let locked_with_script = TxOutput::LockThenTransfer(
        OutputValue::Coin(Amount::from_atoms(1)),
        script_dest.clone(),
        OutputTimeLock::ForBlockCount(1),
    );

    let transaction = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(
                OutPointSourceId::BlockReward(chain_config.genesis_block_id()),
                0,
            ),
            InputWitness::NoSignature(None),
        )
        // Add all different destinations
        .add_output(with_script.clone())
        .add_output(with_multisig.clone())
        .add_output(with_public_key.clone())
        .add_output(with_public_key_hash.clone())
        // Add all different destinations while locked
        .add_output(locked_with_script.clone())
        .add_output(locked_with_multisig.clone())
        .add_output(locked_with_public_key.clone())
        .add_output(locked_with_public_key_hash.clone())
        .build();

    let prev_block_hash = chain_config.genesis_block_id();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block = tf
        .make_block_builder()
        .with_parent(prev_block_hash)
        .with_transactions(vec![transaction])
        .build(&mut rng);

    tf.process_block(block.clone(), BlockSource::Local).unwrap();
    let block_height = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_best_block()
        .await
        .unwrap()
        .block_height();
    local_state.scan_blocks(block_height, vec![block]).await.unwrap();

    // Check all the utxos have been added in both locked and unlocked and balance has been updated
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    for dest in [script_dest, classic_multisig_dest, public_key_dest, public_key_hash_dest] {
        let address = Address::new(&chain_config, dest.clone()).unwrap();
        let amount =
            db_tx.get_address_balance(address.as_str(), CoinOrTokenId::Coin).await.unwrap();

        assert_eq!(amount, Some(Amount::from_atoms(1)));

        let locked_amount = db_tx
            .get_address_locked_balance(address.as_str(), CoinOrTokenId::Coin)
            .await
            .unwrap();

        assert_eq!(locked_amount, Some(Amount::from_atoms(1)));

        let utxos = db_tx.get_address_all_utxos(address.as_str(), u32::MAX).await.unwrap();
        // check we have 2 utxos one locked and one unlocked
        assert_eq!(utxos.len(), 2);
    }
}

#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn token_transactions_storage_check(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let mut tf = TestFramework::builder(&mut rng).build();
    let chain_config = Arc::clone(tf.chainstate.get_chain_config());

    let storage = {
        let mut storage = TransactionalApiServerInMemoryStorage::new(&chain_config);
        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx.reinitialize_storage(&chain_config).await.unwrap();
        db_tx.commit().await.unwrap();
        storage
    };
    let mut local_state = BlockchainState::new(chain_config.clone(), storage);
    local_state.scan_genesis(chain_config.genesis_block().as_ref()).await.unwrap();

    let target_block_time = chain_config.target_block_spacing();
    let genesis_id = chain_config.genesis_block_id();
    let mut coins_amount = Amount::from_atoms(100_000_000_000_000);

    // ------------------------------------------------------------------------
    // 1. Setup: Issue a Token and Mint it
    // ------------------------------------------------------------------------
    // 1a. Issue Token
    let tx_issue = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::BlockReward(genesis_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::IssueFungibleToken(Box::new(TokenIssuance::V1(
            common::chain::tokens::TokenIssuanceV1 {
                token_ticker: "TEST".as_bytes().to_vec(),
                number_of_decimals: 2,
                metadata_uri: "http://uri".as_bytes().to_vec(),
                total_supply: common::chain::tokens::TokenTotalSupply::Unlimited,
                authority: Destination::AnyoneCanSpend,
                is_freezable: common::chain::tokens::IsTokenFreezable::Yes,
            },
        ))))
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(coins_amount),
            Destination::AnyoneCanSpend,
        ))
        .build();

    let token_id = make_token_id(&chain_config, BlockHeight::one(), tx_issue.inputs()).unwrap();
    let tx_issue_id = tx_issue.transaction().get_id();

    let block1 = tf
        .make_block_builder()
        .with_parent(genesis_id)
        .with_transactions(vec![tx_issue.clone()])
        .build(&mut rng);
    tf.process_block(block1.clone(), BlockSource::Local).unwrap();
    local_state.scan_blocks(BlockHeight::new(1), vec![block1]).await.unwrap();

    // 1b. Mint Token (Account Command)
    // We mint to an address we control so we can spend it later as an input
    let nonce = AccountNonce::new(0);
    let mint_amount = Amount::from_atoms(1000);

    // Construct Mint Tx
    let token_supply_change_fee = chain_config.token_supply_change_fee(BlockHeight::one());
    eprintln!("amounts: {coins_amount:?} {token_supply_change_fee:?}");
    coins_amount = (coins_amount - token_supply_change_fee).unwrap();
    let tx_mint = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx_issue_id), 1),
            InputWitness::NoSignature(None),
        )
        .add_input(
            TxInput::AccountCommand(nonce, AccountCommand::MintTokens(token_id, mint_amount)),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(coins_amount),
            Destination::AnyoneCanSpend,
        ))
        .add_output(TxOutput::Transfer(
            OutputValue::TokenV1(token_id, mint_amount),
            Destination::AnyoneCanSpend,
        ))
        .build();

    let tx_mint_id = tx_mint.transaction().get_id();

    let best_block_id = tf.best_block_id();
    let block2 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_mint])
        .build(&mut rng);
    tf.process_block(block2.clone(), BlockSource::Local).unwrap();
    local_state.scan_blocks(BlockHeight::new(2), vec![block2]).await.unwrap();

    let mut token_txs = BTreeSet::new();
    token_txs.insert(tx_issue_id);
    token_txs.insert(tx_mint_id);

    // Check count: Issue(1) + Mint(1) = 2
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    let txs = db_tx
        .get_token_transactions(token_id, 100, 0)
        .await
        .unwrap()
        .into_iter()
        .map(|t| t.tx_id)
        .collect::<BTreeSet<_>>();
    assert_eq!(txs, token_txs);
    drop(db_tx);

    // ------------------------------------------------------------------------
    // 2. Token Authority Management Commands
    // ------------------------------------------------------------------------

    // Helper to create simple command txs

    let mut current_nonce = nonce.increment().unwrap();

    // 2a. Freeze Token
    let token_freeze_fee = chain_config.token_freeze_fee(BlockHeight::one());
    coins_amount = (coins_amount - token_freeze_fee).unwrap();
    let tx_freeze = create_command_tx(
        current_nonce,
        AccountCommand::FreezeToken(token_id, IsTokenUnfreezable::Yes),
        tx_mint_id,
        coins_amount,
    );
    let tx_freeze_id = tx_freeze.transaction().get_id();
    current_nonce = current_nonce.increment().unwrap();

    // 2b. Unfreeze Token
    coins_amount = (coins_amount - token_freeze_fee).unwrap();
    let tx_unfreeze = create_command_tx(
        current_nonce,
        AccountCommand::UnfreezeToken(token_id),
        tx_freeze_id,
        coins_amount,
    );
    let tx_unfreeze_id = tx_unfreeze.transaction().get_id();
    current_nonce = current_nonce.increment().unwrap();

    // 2c. Change Metadata
    let token_change_metadata_uri_fee = chain_config.token_change_metadata_uri_fee();
    coins_amount = (coins_amount - token_change_metadata_uri_fee).unwrap();
    let tx_metadata = create_command_tx(
        current_nonce,
        AccountCommand::ChangeTokenMetadataUri(token_id, "http://new-uri".as_bytes().to_vec()),
        tx_unfreeze_id,
        coins_amount,
    );
    let tx_metadata_id = tx_metadata.transaction().get_id();
    current_nonce = current_nonce.increment().unwrap();

    // 2d. Change Authority
    let token_change_authority_fee = chain_config.token_change_authority_fee(BlockHeight::new(3));
    coins_amount = (coins_amount - token_change_authority_fee).unwrap();
    let (_new_auth_sk, new_auth_pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let new_auth_dest = Destination::PublicKey(new_auth_pk);
    let tx_authority = create_command_tx(
        current_nonce,
        AccountCommand::ChangeTokenAuthority(token_id, new_auth_dest),
        tx_metadata_id,
        coins_amount,
    );
    let tx_authority_id = tx_authority.transaction().get_id();

    eprintln!(
        "{tx_mint_id:?}, {tx_freeze_id:?}, {tx_unfreeze_id:?}, {tx_metadata_id:?}, {tx_authority_id}"
    );
    // Process Block 3 with all management commands
    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block3 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![
            tx_freeze.clone(),
            tx_unfreeze.clone(),
            tx_metadata.clone(),
            tx_authority.clone(),
        ])
        .build(&mut rng);
    tf.process_block(block3.clone(), BlockSource::Local).unwrap();
    local_state.scan_blocks(BlockHeight::new(3), vec![block3]).await.unwrap();

    token_txs.insert(tx_freeze_id);
    token_txs.insert(tx_unfreeze_id);
    token_txs.insert(tx_metadata_id);
    token_txs.insert(tx_authority_id);

    // Verify Storage: 2 previous + 4 new = 6 transactions
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    let txs = db_tx
        .get_token_transactions(token_id, 100, 0)
        .await
        .unwrap()
        .into_iter()
        .map(|t| t.tx_id)
        .collect::<BTreeSet<_>>();
    assert_eq!(txs, token_txs);
    drop(db_tx);

    // ------------------------------------------------------------------------
    // 3. Input Spending (Using Token as Input)
    // ------------------------------------------------------------------------

    // We spend the output from Block 2 (Mint) which holds tokens.
    let tx_spend = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx_mint_id), 1),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::TokenV1(token_id, mint_amount),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_spend_id = tx_spend.transaction().get_id();

    // Process Block 4
    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block4 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_spend.clone()])
        .build(&mut rng);
    tf.process_block(block4.clone(), BlockSource::Local).unwrap();
    local_state.scan_blocks(BlockHeight::new(4), vec![block4]).await.unwrap();

    // Verify Storage: 6 previous + 1 spend = 7
    token_txs.insert(tx_spend_id);
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    let txs = db_tx
        .get_token_transactions(token_id, 100, 0)
        .await
        .unwrap()
        .into_iter()
        .map(|t| t.tx_id)
        .collect::<BTreeSet<_>>();
    assert_eq!(txs, token_txs);
    drop(db_tx);

    // ------------------------------------------------------------------------
    // 4. Orders (Create, Fill, Conclude)
    // ------------------------------------------------------------------------

    // 4a. Create Order
    // We want to sell our Tokens (Ask Coin, Give Token).

    // Order: Give 500 Token, Ask 500 Coins.
    let give_amount = Amount::from_atoms(500);
    let ask_amount = Amount::from_atoms(500);

    let order_data = OrderData::new(
        Destination::AnyoneCanSpend,
        OutputValue::Coin(ask_amount),
        OutputValue::TokenV1(token_id, give_amount),
    );

    // Note: The input has 1000 tokens. We give 500 to order, keep 500 change.
    let tx_create_order = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx_spend_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::CreateOrder(Box::new(order_data)))
        .add_output(TxOutput::Transfer(
            OutputValue::TokenV1(token_id, Amount::from_atoms(500)),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_create_order_id = tx_create_order.transaction().get_id();
    let order_id = make_order_id(tx_create_order.inputs()).unwrap();

    // Process Block 5
    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block5 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_create_order.clone()])
        .build(&mut rng);
    tf.process_block(block5.clone(), BlockSource::Local).unwrap();
    local_state.scan_blocks(BlockHeight::new(5), vec![block5]).await.unwrap();

    // Verify Storage: Order creation involves the token (in 'Give'), so it should be indexed.
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    let txs = db_tx
        .get_token_transactions(token_id, 100, 0)
        .await
        .unwrap()
        .into_iter()
        .map(|t| t.tx_id)
        .collect::<BTreeSet<_>>();
    // 7 prev + 1 creation = 8
    token_txs.insert(tx_create_order_id);
    assert_eq!(txs, token_txs);
    drop(db_tx);

    // 4b. Fill Order
    // Someone fills the order by paying Coins (Ask).
    // For the Token ID index, this transaction is relevant because the Order involves the Token.
    // The code `calculate_tx_fee_and_collect_token_info` and `update_tables_from_transaction_inputs`
    // checks `OrderAccountCommand::FillOrder`, loads the order, checks currencies, and adds the tx.

    let fill_amount = Amount::from_atoms(100); // Partial fill

    coins_amount = (coins_amount - fill_amount).unwrap();
    let tx_fill = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx_authority_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_input(
            TxInput::OrderAccountCommand(OrderAccountCommand::FillOrder(order_id, fill_amount)),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(coins_amount),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_fill_id = tx_fill.transaction().get_id();

    // Process Block 6
    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block6 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_fill.clone()])
        .build(&mut rng);
    tf.process_block(block6.clone(), BlockSource::Local).unwrap();
    local_state.scan_blocks(BlockHeight::new(6), vec![block6]).await.unwrap();

    // Verify Storage: Fill Order should be indexed for the token
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    let txs = db_tx
        .get_token_transactions(token_id, 100, 0)
        .await
        .unwrap()
        .into_iter()
        .map(|t| t.tx_id)
        .collect::<BTreeSet<_>>();
    // 8 prev + 1 fill = 9
    token_txs.insert(tx_fill_id);
    assert_eq!(txs, token_txs);
    drop(db_tx);

    // 4c. Freeze Order
    let tx_freeze = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx_fill_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_input(
            TxInput::OrderAccountCommand(OrderAccountCommand::FreezeOrder(order_id)),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(coins_amount),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_freeze_id = tx_freeze.transaction().get_id();

    // Process Block 7
    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block7 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_freeze.clone()])
        .build(&mut rng);
    tf.process_block(block7.clone(), BlockSource::Local).unwrap();
    local_state.scan_blocks(BlockHeight::new(7), vec![block7]).await.unwrap();

    // Verify Storage: Conclude Order should be indexed for the token
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    let txs = db_tx
        .get_token_transactions(token_id, 100, 0)
        .await
        .unwrap()
        .into_iter()
        .map(|t| t.tx_id)
        .collect::<BTreeSet<_>>();
    // 9 prev + 1 freeze = 10
    token_txs.insert(tx_freeze_id);
    assert_eq!(txs, token_txs);
    drop(db_tx);

    // 4d. Conclude Order
    let tx_conclude = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx_freeze_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_input(
            TxInput::OrderAccountCommand(OrderAccountCommand::ConcludeOrder(order_id)),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(80000)),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_conclude_id = tx_conclude.transaction().get_id();

    // Process Block 8
    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block8 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_conclude.clone()])
        .build(&mut rng);
    tf.process_block(block8.clone(), BlockSource::Local).unwrap();
    local_state.scan_blocks(BlockHeight::new(8), vec![block8]).await.unwrap();

    // Verify Storage: Conclude Order should be indexed for the token
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    let txs = db_tx
        .get_token_transactions(token_id, 100, 0)
        .await
        .unwrap()
        .into_iter()
        .map(|t| t.tx_id)
        .collect::<BTreeSet<_>>();
    // 10 prev + 1 conclude = 10
    token_txs.insert(tx_conclude_id);
    assert_eq!(txs, token_txs);
    drop(db_tx);
}

#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn htlc_addresses_storage_check(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let mut tf = TestFramework::builder(&mut rng).build();
    let chain_config = Arc::clone(tf.chainstate.get_chain_config());

    // Initialize Storage and BlockchainState
    let storage = {
        let mut storage = TransactionalApiServerInMemoryStorage::new(&chain_config);
        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx.reinitialize_storage(&chain_config).await.unwrap();
        db_tx.commit().await.unwrap();
        storage
    };
    let mut local_state = BlockchainState::new(chain_config.clone(), storage);
    local_state.scan_genesis(chain_config.genesis_block().as_ref()).await.unwrap();

    let target_block_time = chain_config.target_block_spacing();
    let genesis_id = chain_config.genesis_block_id();

    // Create Spend and Refund destinations
    let (spend_sk, spend_pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let spend_dest = Destination::PublicKey(spend_pk.clone());

    let (refund_sk, refund_pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let refund_dest = Destination::PublicKey(refund_pk.clone());

    // Construct HTLC Data
    let secret = HtlcSecret::new_from_rng(&mut rng);
    let secret_hash = secret.hash();

    let htlc_data = HashedTimelockContract {
        secret_hash,
        spend_key: spend_dest.clone(),
        refund_key: refund_dest.clone(),
        refund_timelock: OutputTimeLock::ForBlockCount(1),
    };

    // Create Transaction with 2 HTLC outputs
    let tx_fund = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::BlockReward(genesis_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Htlc(
            OutputValue::Coin(Amount::from_atoms(1000)),
            Box::new(htlc_data.clone()),
        ))
        .add_output(TxOutput::Htlc(
            OutputValue::Coin(Amount::from_atoms(1000)),
            Box::new(htlc_data),
        ))
        .build();

    let tx_fund_id = tx_fund.transaction().get_id();

    // Create and Process Block
    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block = tf
        .make_block_builder()
        .with_parent(genesis_id)
        .with_transactions(vec![tx_fund.clone()])
        .build(&mut rng);

    tf.process_block(block.clone(), BlockSource::Local).unwrap();
    local_state.scan_blocks(BlockHeight::new(1), vec![block]).await.unwrap();

    // Verify Storage
    let db_tx = local_state.storage().transaction_ro().await.unwrap();

    let expected_txs = BTreeSet::from([tx_fund_id]);

    // Check Spend Address Transactions
    let spend_address = Address::new(&chain_config, spend_dest).unwrap();
    let spend_txs = db_tx
        .get_address_transactions(spend_address.as_str(), u32::MAX)
        .await
        .unwrap()
        .into_iter()
        .collect::<BTreeSet<_>>();
    assert_eq!(spend_txs, expected_txs);

    // Check Refund Address Transactions
    let refund_address = Address::new(&chain_config, refund_dest).unwrap();
    let refund_txs = db_tx
        .get_address_transactions(refund_address.as_str(), u32::MAX)
        .await
        .unwrap()
        .into_iter()
        .collect::<BTreeSet<_>>();
    assert_eq!(refund_txs, expected_txs);

    let expected_utxso = BTreeSet::from([
        UtxoOutPoint::new(OutPointSourceId::Transaction(tx_fund_id), 0),
        UtxoOutPoint::new(OutPointSourceId::Transaction(tx_fund_id), 1),
    ]);

    let utxos = db_tx
        .get_address_available_utxos(spend_address.as_str(), u32::MAX)
        .await
        .unwrap()
        .into_iter()
        .map(|(outpoint, _)| outpoint)
        .collect::<BTreeSet<_>>();
    assert_eq!(utxos, expected_utxso);
    let utxos = db_tx
        .get_address_available_utxos(refund_address.as_str(), u32::MAX)
        .await
        .unwrap()
        .into_iter()
        .map(|(outpoint, _)| outpoint)
        .collect::<BTreeSet<_>>();
    assert_eq!(utxos, expected_utxso);
    drop(db_tx);

    // ------------------------------------------------------------------------
    // Block 2: Spend HTLC 1 (Using Secret)
    // ------------------------------------------------------------------------
    let input_htlc1 = TxInput::from_utxo(OutPointSourceId::Transaction(tx_fund_id), 0);

    let tx_spend_unsigned = Transaction::new(
        0,
        vec![input_htlc1.clone()],
        vec![TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(900)),
            Destination::AnyoneCanSpend,
        )],
    )
    .unwrap();

    // Construct Spend Witness
    // 1. Sign the tx
    let utxo1 = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_utxo(UtxoOutPoint::new(
            OutPointSourceId::Transaction(tx_fund_id),
            0,
        ))
        .await
        .unwrap()
        .unwrap();

    let sighash = signature_hash(
        SigHashType::try_from(SigHashType::ALL).unwrap(),
        &tx_spend_unsigned,
        &[SighashInputCommitment::Utxo(Cow::Owned(utxo1.output().clone()))],
        0,
    )
    .unwrap();
    let sig = sign_public_key_spending(&spend_sk, &spend_pk, &sighash, &mut rng).unwrap();

    let auth_spend = AuthorizedHashedTimelockContractSpend::Spend(secret, sig.encode());
    let witness = InputWitness::Standard(StandardInputSignature::new(
        SigHashType::try_from(SigHashType::ALL).unwrap(),
        auth_spend.encode(),
    ));

    let tx_spend = SignedTransaction::new(tx_spend_unsigned, vec![witness]).unwrap();
    let tx_spend_id = tx_spend.transaction().get_id();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block2 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_spend.clone()])
        .build(&mut rng);

    tf.process_block(block2.clone(), BlockSource::Local).unwrap();
    local_state.scan_blocks(BlockHeight::new(2), vec![block2]).await.unwrap();

    // ------------------------------------------------------------------------
    // Block 3 & 4: Refund HTLC 2 (Using Timeout)
    // ------------------------------------------------------------------------
    // Refund requires blocks to pass. Timeout is 1 block count.
    // Input created at Block 1.
    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block3 = tf.make_block_builder().with_parent(best_block_id).build(&mut rng);
    tf.process_block(block3.clone(), BlockSource::Local).unwrap();
    local_state.scan_blocks(BlockHeight::new(3), vec![block3]).await.unwrap();

    // Now construct Refund Tx
    let input_htlc2 = TxInput::from_utxo(OutPointSourceId::Transaction(tx_fund_id), 1);

    let tx_refund_unsigned = Transaction::new(
        0,
        vec![input_htlc2],
        vec![TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(900)),
            Destination::AnyoneCanSpend,
        )],
    )
    .unwrap();

    let utxo2 = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_utxo(UtxoOutPoint::new(
            OutPointSourceId::Transaction(tx_fund_id),
            1,
        ))
        .await
        .unwrap()
        .unwrap();

    let sighash = signature_hash(
        SigHashType::try_from(SigHashType::ALL).unwrap(),
        &tx_refund_unsigned,
        &[SighashInputCommitment::Utxo(Cow::Owned(utxo2.output().clone()))],
        0,
    )
    .unwrap();
    let sig = sign_public_key_spending(&refund_sk, &refund_pk, &sighash, &mut rng).unwrap();

    let auth_refund = AuthorizedHashedTimelockContractSpend::Refund(sig.encode());
    let witness = InputWitness::Standard(StandardInputSignature::new(
        SigHashType::try_from(SigHashType::ALL).unwrap(),
        auth_refund.encode(),
    ));

    let tx_refund = SignedTransaction::new(tx_refund_unsigned, vec![witness]).unwrap();
    let tx_refund_id = tx_refund.transaction().get_id();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block4 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_refund.clone()])
        .build(&mut rng);

    tf.process_block(block4.clone(), BlockSource::Local).unwrap();
    local_state.scan_blocks(BlockHeight::new(4), vec![block4]).await.unwrap();

    // ------------------------------------------------------------------------
    // Verify Storage
    // ------------------------------------------------------------------------
    let db_tx = local_state.storage().transaction_ro().await.unwrap();

    let mut expected_spend_address_txs = expected_txs.clone();
    // A. Check Spend Address Transactions
    // Should see Fund Tx (because it's the spend authority in the outputs)
    expected_spend_address_txs.insert(tx_fund_id);
    // Should see Spend Tx (because it spent the input using the key)
    expected_spend_address_txs.insert(tx_spend_id);

    let spend_txs = db_tx
        .get_address_transactions(spend_address.as_str(), u32::MAX)
        .await
        .unwrap()
        .into_iter()
        .collect::<BTreeSet<_>>();
    assert_eq!(spend_txs, expected_spend_address_txs);
    // Should NOT contain refund tx
    assert!(
        !spend_txs.contains(&tx_refund_id),
        "Spend address has refund tx"
    );

    let mut expected_refund_address_txs = expected_txs.clone();
    // B. Check Refund Address Transactions
    // Should see Fund Tx (because it's the refund authority in the outputs)
    expected_refund_address_txs.insert(tx_fund_id);
    // Should see Refund Tx (because it refunded the input using the key)
    expected_refund_address_txs.insert(tx_refund_id);
    let refund_txs = db_tx
        .get_address_transactions(refund_address.as_str(), u32::MAX)
        .await
        .unwrap()
        .into_iter()
        .collect::<BTreeSet<_>>();
    assert_eq!(refund_txs, expected_refund_address_txs);
    // Should NOT contain spend tx
    assert!(
        !refund_txs.contains(&tx_spend_id),
        "Refund address has spend tx"
    );

    let utxos = db_tx
        .get_address_available_utxos(spend_address.as_str(), u32::MAX)
        .await
        .unwrap();
    assert!(utxos.is_empty());
    let utxos = db_tx
        .get_address_available_utxos(refund_address.as_str(), u32::MAX)
        .await
        .unwrap();
    assert!(utxos.is_empty());
}

/// The `OpenHtlc` coin statistic of the scanner state: the value currently
/// credited to open HTLC outputs.
async fn open_htlc_statistic(
    local_state: &BlockchainState<TransactionalApiServerInMemoryStorage>,
) -> Amount {
    let stats = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_all_statistic(CoinOrTokenId::Coin)
        .await
        .unwrap();
    statistic_value(&stats, CoinOrTokenStatistic::OpenHtlc)
}

/// The coin reconciliation gap: circulating supply minus the sum of the
/// balance buckets the value can sit in (address balances, staked, open
/// HTLCs). This chain has no locked or staked balances, so a stable gap
/// across an HTLC lifecycle means every HTLC credit/debit kept the served
/// balances reconciled with the supply statistics. (The gap itself can be
/// negative on this chain: spending a block-reward-sourced input leaves the
/// pre-existing premint phantom, which is out of this change's scope; the
/// test only requires the HTLC flows to not move the gap.)
async fn coin_reconciliation_gap(
    local_state: &BlockchainState<TransactionalApiServerInMemoryStorage>,
) -> i128 {
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    let stats = db_tx.get_all_statistic(CoinOrTokenId::Coin).await.unwrap();
    let circulating_supply = statistic_value(&stats, CoinOrTokenStatistic::CirculatingSupply);
    let staked = statistic_value(&stats, CoinOrTokenStatistic::Staked);
    let open_htlc = statistic_value(&stats, CoinOrTokenStatistic::OpenHtlc);

    let mut address_balances = Amount::ZERO;
    for (_, amount) in
        db_tx.get_top_address_amounts(CoinOrTokenId::Coin, 10_000, None).await.unwrap()
    {
        address_balances = (address_balances + amount).unwrap();
    }

    i128::try_from(circulating_supply.into_atoms()).expect("no overflow in test amounts")
        - i128::try_from(address_balances.into_atoms()).expect("no overflow in test amounts")
        - i128::try_from(staked.into_atoms()).expect("no overflow in test amounts")
        - i128::try_from(open_htlc.into_atoms()).expect("no overflow in test amounts")
}

/// The `OpenOrder` statistic of the scanner state: the value currently
/// credited to open order accounts, in the given currency dimension.
async fn open_order_statistic(
    local_state: &BlockchainState<TransactionalApiServerInMemoryStorage>,
    coin_or_token: CoinOrTokenId,
) -> Amount {
    let stats = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_all_statistic(coin_or_token)
        .await
        .unwrap();
    statistic_value(&stats, CoinOrTokenStatistic::OpenOrder)
}

/// The reconciliation gap of `coin_or_token`: circulating supply minus the
/// sum of the balance buckets the value can sit in (address balances, staked,
/// open HTLCs and open orders). This chain has no locked balances, so a gap
/// that stays put across an order lifecycle means every order credit/debit
/// kept the served balances reconciled with the supply statistics. (Like
/// `coin_reconciliation_gap`, the gap itself can be non-zero from the
/// pre-existing block-reward-sourced premint phantom; the order steps must
/// not move it.)
async fn open_order_reconciliation_gap(
    local_state: &BlockchainState<TransactionalApiServerInMemoryStorage>,
    coin_or_token: CoinOrTokenId,
) -> i128 {
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    let stats = db_tx.get_all_statistic(coin_or_token).await.unwrap();
    let circulating_supply = statistic_value(&stats, CoinOrTokenStatistic::CirculatingSupply);
    let staked = statistic_value(&stats, CoinOrTokenStatistic::Staked);
    let open_htlc = statistic_value(&stats, CoinOrTokenStatistic::OpenHtlc);
    let open_order = statistic_value(&stats, CoinOrTokenStatistic::OpenOrder);

    let mut address_balances = Amount::ZERO;
    for (_, amount) in db_tx.get_top_address_amounts(coin_or_token, 10_000, None).await.unwrap() {
        address_balances = (address_balances + amount).unwrap();
    }

    i128::try_from(circulating_supply.into_atoms()).expect("no overflow in test amounts")
        - i128::try_from(address_balances.into_atoms()).expect("no overflow in test amounts")
        - i128::try_from(staked.into_atoms()).expect("no overflow in test amounts")
        - i128::try_from(open_htlc.into_atoms()).expect("no overflow in test amounts")
        - i128::try_from(open_order.into_atoms()).expect("no overflow in test amounts")
}

/// The open-HTLC statistic must exactly track the value of the open HTLC
/// outputs through their lifecycle (fund, spend, refund), keep the served
/// balances reconciled with the circulating supply, and roll back with a
/// reorg that spans both the spend and the refund.
#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn open_htlc_statistic_reconciles_and_rolls_back(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let mut tf = TestFramework::builder(&mut rng).build();
    let chain_config = Arc::clone(tf.chainstate.get_chain_config());

    // Initialize Storage and BlockchainState
    let storage = {
        let mut storage = TransactionalApiServerInMemoryStorage::new(&chain_config);
        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx.reinitialize_storage(&chain_config).await.unwrap();
        db_tx.commit().await.unwrap();
        storage
    };
    let mut local_state = BlockchainState::new(chain_config.clone(), storage);
    local_state.scan_genesis(chain_config.genesis_block().as_ref()).await.unwrap();

    let target_block_time = chain_config.target_block_spacing();
    let genesis_id = chain_config.genesis_block_id();

    let (funder_sk, funder_pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let funder_dest = Destination::PublicKey(funder_pk.clone());

    let gap_at_genesis = coin_reconciliation_gap(&local_state).await;

    let (spend_sk, spend_pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let spend_dest = Destination::PublicKey(spend_pk.clone());

    let (refund_sk, refund_pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let refund_dest = Destination::PublicKey(refund_pk.clone());

    let htlc_amount = Amount::from_atoms(2000);
    let htlc_data = |secret_hash| HashedTimelockContract {
        secret_hash,
        spend_key: spend_dest.clone(),
        refund_key: refund_dest.clone(),
        refund_timelock: OutputTimeLock::ForBlockCount(1),
    };

    // ------------------------------------------------------------------------
    // Block 1: move coins to the funder with a plain transfer, so the HTLC
    // funding input below is transaction-sourced (its balance debit is
    // symmetric with the HTLC output credit).
    // ------------------------------------------------------------------------
    let prep_amount = (htlc_amount * 2).unwrap();
    let tx_prep = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::BlockReward(genesis_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(prep_amount),
            funder_dest.clone(),
        ))
        .build();
    let tx_prep_id = tx_prep.transaction().get_id();
    let prep_output = tx_prep.transaction().outputs()[0].clone();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block1 = tf
        .make_block_builder()
        .with_parent(genesis_id)
        .with_transactions(vec![tx_prep])
        .build(&mut rng);
    tf.process_block(block1.clone(), BlockSource::Local).unwrap();
    local_state
        .scan_blocks(BlockHeight::new(1), vec![block1.clone()])
        .await
        .unwrap();

    assert_eq!(open_htlc_statistic(&local_state).await, Amount::ZERO);
    // The baseline after the prep block absorbs the pre-existing asymmetries
    // (the block-reward-sourced input); every HTLC step below must leave the
    // gap untouched.
    let gap_after_prep = coin_reconciliation_gap(&local_state).await;

    // ------------------------------------------------------------------------
    // Block 2: fund two HTLC outputs of 2000 atoms each.
    // ------------------------------------------------------------------------
    let secret = HtlcSecret::new_from_rng(&mut rng);
    let tx_fund_unsigned = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx_prep_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Htlc(
            OutputValue::Coin(htlc_amount),
            Box::new(htlc_data(secret.hash())),
        ))
        .add_output(TxOutput::Htlc(
            OutputValue::Coin(htlc_amount),
            Box::new(htlc_data(HtlcSecret::new_from_rng(&mut rng).hash())),
        ))
        .build();
    let fund_witness = InputWitness::Standard(
        StandardInputSignature::produce_uniparty_signature_for_input(
            &funder_sk,
            SigHashType::all(),
            funder_dest.clone(),
            &tx_fund_unsigned,
            &[SighashInputCommitment::Utxo(Cow::Borrowed(&prep_output))],
            0,
            &mut rng,
        )
        .unwrap(),
    );
    let tx_fund =
        SignedTransaction::new(tx_fund_unsigned.take_transaction(), vec![fund_witness]).unwrap();
    let tx_fund_id = tx_fund.transaction().get_id();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block2 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_fund.clone()])
        .build(&mut rng);
    tf.process_block(block2.clone(), BlockSource::Local).unwrap();
    local_state
        .scan_blocks(BlockHeight::new(2), vec![block2.clone()])
        .await
        .unwrap();

    // Both HTLC outputs are open: the bucket holds exactly their value and
    // the reconciliation identity still holds (the funder's debit matched
    // the HTLC credit).
    assert_eq!(
        open_htlc_statistic(&local_state).await,
        (htlc_amount * 2).unwrap()
    );
    assert_eq!(coin_reconciliation_gap(&local_state).await, gap_after_prep);

    // ------------------------------------------------------------------------
    // Block 3: spend HTLC 1 with the secret.
    // ------------------------------------------------------------------------
    let utxo1 = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_utxo(UtxoOutPoint::new(
            OutPointSourceId::Transaction(tx_fund_id),
            0,
        ))
        .await
        .unwrap()
        .unwrap();
    let tx_spend_unsigned = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx_fund_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(htlc_amount),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let sighash = signature_hash(
        SigHashType::try_from(SigHashType::ALL).unwrap(),
        &tx_spend_unsigned,
        &[SighashInputCommitment::Utxo(Cow::Owned(utxo1.output().clone()))],
        0,
    )
    .unwrap();
    let spend_sig = sign_public_key_spending(&spend_sk, &spend_pk, &sighash, &mut rng).unwrap();
    let spend_witness = InputWitness::Standard(StandardInputSignature::new(
        SigHashType::try_from(SigHashType::ALL).unwrap(),
        AuthorizedHashedTimelockContractSpend::Spend(secret, spend_sig.encode()).encode(),
    ));
    let tx_spend =
        SignedTransaction::new(tx_spend_unsigned.take_transaction(), vec![spend_witness]).unwrap();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block3 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_spend])
        .build(&mut rng);
    tf.process_block(block3.clone(), BlockSource::Local).unwrap();
    local_state
        .scan_blocks(BlockHeight::new(3), vec![block3.clone()])
        .await
        .unwrap();

    assert_eq!(open_htlc_statistic(&local_state).await, htlc_amount);
    assert_eq!(coin_reconciliation_gap(&local_state).await, gap_after_prep);

    // ------------------------------------------------------------------------
    // Block 4: refund HTLC 2 after the timelock.
    // ------------------------------------------------------------------------
    let utxo2 = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_utxo(UtxoOutPoint::new(
            OutPointSourceId::Transaction(tx_fund_id),
            1,
        ))
        .await
        .unwrap()
        .unwrap();
    let tx_refund_unsigned = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx_fund_id), 1),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(htlc_amount),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let sighash = signature_hash(
        SigHashType::try_from(SigHashType::ALL).unwrap(),
        &tx_refund_unsigned,
        &[SighashInputCommitment::Utxo(Cow::Owned(utxo2.output().clone()))],
        0,
    )
    .unwrap();
    let refund_sig = sign_public_key_spending(&refund_sk, &refund_pk, &sighash, &mut rng).unwrap();
    let refund_witness = InputWitness::Standard(StandardInputSignature::new(
        SigHashType::try_from(SigHashType::ALL).unwrap(),
        AuthorizedHashedTimelockContractSpend::Refund(refund_sig.encode()).encode(),
    ));
    let tx_refund =
        SignedTransaction::new(tx_refund_unsigned.take_transaction(), vec![refund_witness])
            .unwrap();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block4 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_refund])
        .build(&mut rng);
    tf.process_block(block4.clone(), BlockSource::Local).unwrap();
    local_state
        .scan_blocks(BlockHeight::new(4), vec![block4.clone()])
        .await
        .unwrap();

    // Both HTLCs closed: the bucket is empty and the identity is intact.
    assert_eq!(open_htlc_statistic(&local_state).await, Amount::ZERO);
    assert_eq!(coin_reconciliation_gap(&local_state).await, gap_after_prep);

    // ------------------------------------------------------------------------
    // Reorg across both the spend and the refund: the bucket must roll back
    // with the disconnected blocks and be restored by the re-scan.
    // ------------------------------------------------------------------------
    local_state.scan_blocks(BlockHeight::new(1), vec![]).await.unwrap();

    // Back at genesis: no HTLC output exists, the bucket is empty and the
    // state (including the block-reward-sourced input phantom, which lives
    // in the disconnected block) is exactly the genesis one.
    assert_eq!(open_htlc_statistic(&local_state).await, Amount::ZERO);
    assert_eq!(coin_reconciliation_gap(&local_state).await, gap_at_genesis);

    // Partial rollback across the refund only leaves the open HTLC credited.
    local_state
        .scan_blocks(BlockHeight::new(1), vec![block1.clone()])
        .await
        .unwrap();
    local_state
        .scan_blocks(BlockHeight::new(2), vec![block2.clone()])
        .await
        .unwrap();
    assert_eq!(
        open_htlc_statistic(&local_state).await,
        (htlc_amount * 2).unwrap()
    );
    assert_eq!(coin_reconciliation_gap(&local_state).await, gap_after_prep);

    // Re-scan the spend and the refund: the end state matches the pre-reorg
    // one (bucket empty, identity restored).
    local_state.scan_blocks(BlockHeight::new(3), vec![block3]).await.unwrap();
    local_state.scan_blocks(BlockHeight::new(4), vec![block4]).await.unwrap();

    assert_eq!(open_htlc_statistic(&local_state).await, Amount::ZERO);
    assert_eq!(coin_reconciliation_gap(&local_state).await, gap_after_prep);
}

/// The open-order statistic must exactly track the value locked in the open
/// order account through its lifecycle (create, partial fill, full fill,
/// conclusion) in both currency dimensions (the token give amount and the
/// coin ask payments of the takers), keep the served balances reconciled with
/// the circulating supply, and roll back with a reorg that spans the whole
/// lifecycle.
#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn open_order_statistic_reconciles_and_rolls_back(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let mut tf = TestFramework::builder(&mut rng).build();
    let chain_config = Arc::clone(tf.chainstate.get_chain_config());

    // Initialize Storage and BlockchainState
    let storage = {
        let mut storage = TransactionalApiServerInMemoryStorage::new(&chain_config);
        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx.reinitialize_storage(&chain_config).await.unwrap();
        db_tx.commit().await.unwrap();
        storage
    };
    let mut local_state = BlockchainState::new(chain_config.clone(), storage);
    local_state.scan_genesis(chain_config.genesis_block().as_ref()).await.unwrap();

    let target_block_time = chain_config.target_block_spacing();
    let genesis_id = chain_config.genesis_block_id();

    let gap_at_genesis = open_order_reconciliation_gap(&local_state, CoinOrTokenId::Coin).await;

    // ------------------------------------------------------------------------
    // Block 1: issue the token the order trades in.
    // ------------------------------------------------------------------------
    let tx_issue = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::BlockReward(genesis_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::IssueFungibleToken(Box::new(TokenIssuance::V1(
            common::chain::tokens::TokenIssuanceV1 {
                token_ticker: "TEST".as_bytes().to_vec(),
                number_of_decimals: 2,
                metadata_uri: "http://uri".as_bytes().to_vec(),
                total_supply: common::chain::tokens::TokenTotalSupply::Unlimited,
                authority: Destination::AnyoneCanSpend,
                is_freezable: common::chain::tokens::IsTokenFreezable::Yes,
            },
        ))))
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(100_000_000_000_000)),
            Destination::AnyoneCanSpend,
        ))
        .build();

    let token_id = make_token_id(&chain_config, BlockHeight::one(), tx_issue.inputs()).unwrap();
    let tx_issue_id = tx_issue.transaction().get_id();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block1 = tf
        .make_block_builder()
        .with_parent(genesis_id)
        .with_transactions(vec![tx_issue])
        .build(&mut rng);
    tf.process_block(block1.clone(), BlockSource::Local).unwrap();
    local_state
        .scan_blocks(BlockHeight::new(1), vec![block1.clone()])
        .await
        .unwrap();

    // ------------------------------------------------------------------------
    // Block 2: mint 500 tokens and move coins to the taker, so the order
    // funding input below is transaction-sourced (its balance debit is
    // symmetric with the order credit) and the fills are paid from
    // transaction-sourced inputs too.
    // ------------------------------------------------------------------------
    let token_amount = Amount::from_atoms(500);
    let taker_coins = Amount::from_atoms(90_000_000_000_000);
    let tx_mint = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx_issue_id), 1),
            InputWitness::NoSignature(None),
        )
        .add_input(
            TxInput::AccountCommand(
                AccountNonce::new(0),
                AccountCommand::MintTokens(token_id, token_amount),
            ),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(taker_coins),
            Destination::AnyoneCanSpend,
        ))
        .add_output(TxOutput::Transfer(
            OutputValue::TokenV1(token_id, token_amount),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_mint_id = tx_mint.transaction().get_id();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block2 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_mint])
        .build(&mut rng);
    tf.process_block(block2.clone(), BlockSource::Local).unwrap();
    local_state
        .scan_blocks(BlockHeight::new(2), vec![block2.clone()])
        .await
        .unwrap();

    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::Coin).await,
        Amount::ZERO
    );
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        Amount::ZERO
    );
    // The baselines after the prep blocks absorb the pre-existing asymmetries
    // (the block-reward-sourced inputs); every order step below must leave
    // both gaps untouched.
    let gap_after_prep = open_order_reconciliation_gap(&local_state, CoinOrTokenId::Coin).await;
    let token_gap_after_prep =
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::TokenId(token_id)).await;

    // ------------------------------------------------------------------------
    // Block 3: create the order giving 500 tokens for 500 coins; the maker
    // funds it with the minted tokens (only the give amount is locked).
    // ------------------------------------------------------------------------
    let ask_amount = Amount::from_atoms(500);
    let order_data = OrderData::new(
        Destination::AnyoneCanSpend,
        OutputValue::Coin(ask_amount),
        OutputValue::TokenV1(token_id, token_amount),
    );
    let tx_create_order = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx_mint_id), 1),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::CreateOrder(Box::new(order_data)))
        .build();
    let order_id = make_order_id(tx_create_order.inputs()).unwrap();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block3 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_create_order])
        .build(&mut rng);
    tf.process_block(block3.clone(), BlockSource::Local).unwrap();
    local_state
        .scan_blocks(BlockHeight::new(3), vec![block3.clone()])
        .await
        .unwrap();

    // The whole give amount is open; the identity holds (the maker's token
    // debit matched the order credit).
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        token_amount
    );
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::Coin).await,
        Amount::ZERO
    );
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::Coin).await,
        gap_after_prep
    );
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        token_gap_after_prep
    );

    // ------------------------------------------------------------------------
    // Block 4: partially fill the order with 100 coins; the fill pays out 100
    // tokens (the prices match) and locks the paid coins in the order.
    // ------------------------------------------------------------------------
    let first_fill = Amount::from_atoms(100);
    let tx_fill_1 = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx_mint_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_input(
            TxInput::OrderAccountCommand(OrderAccountCommand::FillOrder(order_id, first_fill)),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::TokenV1(token_id, first_fill),
            Destination::AnyoneCanSpend,
        ))
        .add_output(TxOutput::Transfer(
            OutputValue::Coin((taker_coins - first_fill).unwrap()),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_fill_1_id = tx_fill_1.transaction().get_id();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block4 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_fill_1])
        .build(&mut rng);
    tf.process_block(block4.clone(), BlockSource::Local).unwrap();
    local_state
        .scan_blocks(BlockHeight::new(4), vec![block4.clone()])
        .await
        .unwrap();

    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        (token_amount - first_fill).unwrap()
    );
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::Coin).await,
        first_fill
    );
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::Coin).await,
        gap_after_prep
    );
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        token_gap_after_prep
    );

    // ------------------------------------------------------------------------
    // Block 5: fill the remaining 400 coins of the ask.
    // ------------------------------------------------------------------------
    let second_fill = (ask_amount - first_fill).unwrap();
    let coins_after_first_fill = (taker_coins - first_fill).unwrap();
    let tx_fill_2 = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx_fill_1_id), 1),
            InputWitness::NoSignature(None),
        )
        .add_input(
            TxInput::OrderAccountCommand(OrderAccountCommand::FillOrder(order_id, second_fill)),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::TokenV1(token_id, second_fill),
            Destination::AnyoneCanSpend,
        ))
        .add_output(TxOutput::Transfer(
            OutputValue::Coin((coins_after_first_fill - second_fill).unwrap()),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_fill_2_id = tx_fill_2.transaction().get_id();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block5 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_fill_2])
        .build(&mut rng);
    tf.process_block(block5.clone(), BlockSource::Local).unwrap();
    local_state
        .scan_blocks(BlockHeight::new(5), vec![block5.clone()])
        .await
        .unwrap();

    // The order is fully filled: the give dimension is empty and the bucket
    // holds the takers' accumulated coin payments.
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        Amount::ZERO
    );
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::Coin).await,
        ask_amount
    );
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::Coin).await,
        gap_after_prep
    );
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        token_gap_after_prep
    );

    // ------------------------------------------------------------------------
    // Block 6: conclude the order; the maker withdraws the accumulated coin
    // payments (there is no give balance left).
    // ------------------------------------------------------------------------
    let coins_after_second_fill = (coins_after_first_fill - second_fill).unwrap();
    let tx_conclude = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx_fill_2_id), 1),
            InputWitness::NoSignature(None),
        )
        .add_input(
            TxInput::OrderAccountCommand(OrderAccountCommand::ConcludeOrder(order_id)),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin((coins_after_second_fill + ask_amount).unwrap()),
            Destination::AnyoneCanSpend,
        ))
        .build();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block6 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_conclude])
        .build(&mut rng);
    tf.process_block(block6.clone(), BlockSource::Local).unwrap();
    local_state
        .scan_blocks(BlockHeight::new(6), vec![block6.clone()])
        .await
        .unwrap();

    // The order is closed: the bucket is empty and both identities are intact.
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::Coin).await,
        Amount::ZERO
    );
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        Amount::ZERO
    );
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::Coin).await,
        gap_after_prep
    );
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        token_gap_after_prep
    );

    // ------------------------------------------------------------------------
    // Reorg across the whole lifecycle: the bucket must roll back with the
    // disconnected blocks and be restored by the re-scan.
    // ------------------------------------------------------------------------
    local_state.scan_blocks(BlockHeight::new(1), vec![]).await.unwrap();

    // Back at the post-issuance state: no order exists, the bucket is empty
    // and the state is exactly the pre-mint one.
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::Coin).await,
        Amount::ZERO
    );
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        Amount::ZERO
    );
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::Coin).await,
        gap_at_genesis
    );

    // Re-scan the prep blocks: the baselines return.
    local_state.scan_blocks(BlockHeight::new(1), vec![block1]).await.unwrap();
    local_state.scan_blocks(BlockHeight::new(2), vec![block2]).await.unwrap();
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::Coin).await,
        gap_after_prep
    );
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        token_gap_after_prep
    );

    // Re-scan the order lifecycle: the end state matches the pre-reorg one
    // (bucket empty, both identities restored).
    local_state.scan_blocks(BlockHeight::new(3), vec![block3]).await.unwrap();
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        token_amount
    );
    local_state.scan_blocks(BlockHeight::new(4), vec![block4]).await.unwrap();
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        (token_amount - first_fill).unwrap()
    );
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::Coin).await,
        first_fill
    );
    local_state.scan_blocks(BlockHeight::new(5), vec![block5]).await.unwrap();
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::Coin).await,
        ask_amount
    );
    local_state.scan_blocks(BlockHeight::new(6), vec![block6]).await.unwrap();
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::Coin).await,
        Amount::ZERO
    );
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        Amount::ZERO
    );
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::Coin).await,
        gap_after_prep
    );
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        token_gap_after_prep
    );
}

/// The open-order statistic must track the value locked in an open order
/// account through its lifecycle even when the fills and the conclusion come
/// in through the deprecated V0 order commands (`TxInput::AccountCommand`, the
/// only wiring live on pre-upgrade mainnet history): RandomTxMaker only ever
/// produces V1 `OrderAccountCommand`s, so without a V0 chain config these arms
/// would run on no test at all. (The V0 pricing runs on the remaining
/// balances; the ask and give amounts are equal here, so the expected values
/// coincide with the V1 lifecycle of
/// `open_order_statistic_reconciles_and_rolls_back`.)
#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn open_order_statistic_tracks_deprecated_v0_order_commands(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    // The unit-test config pins the orders V1 upgrade from genesis; replace
    // the chainstate upgrades with the identical V0 ones, so the deprecated
    // `AccountCommand` fill/conclude wiring is active at the test heights.
    let chain_config = create_unit_test_config_builder()
        .chainstate_upgrades(
            NetUpgrades::initialize(vec![(
                BlockHeight::zero(),
                ChainstateUpgradeBuilder::latest().orders_version(OrdersVersion::V0).build(),
            )])
            .expect("cannot fail"),
        )
        .build();
    let mut tf = TestFramework::builder(&mut rng).with_chain_config(chain_config).build();
    let chain_config = Arc::clone(tf.chainstate.get_chain_config());

    // Initialize Storage and BlockchainState
    let storage = {
        let mut storage = TransactionalApiServerInMemoryStorage::new(&chain_config);
        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx.reinitialize_storage(&chain_config).await.unwrap();
        db_tx.commit().await.unwrap();
        storage
    };
    let mut local_state = BlockchainState::new(chain_config.clone(), storage);
    local_state.scan_genesis(chain_config.genesis_block().as_ref()).await.unwrap();

    let target_block_time = chain_config.target_block_spacing();
    let genesis_id = chain_config.genesis_block_id();

    // ------------------------------------------------------------------------
    // Block 1: issue the token the order trades in.
    // ------------------------------------------------------------------------
    let tx_issue = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::BlockReward(genesis_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::IssueFungibleToken(Box::new(TokenIssuance::V1(
            common::chain::tokens::TokenIssuanceV1 {
                token_ticker: "TEST".as_bytes().to_vec(),
                number_of_decimals: 2,
                metadata_uri: "http://uri".as_bytes().to_vec(),
                total_supply: common::chain::tokens::TokenTotalSupply::Unlimited,
                authority: Destination::AnyoneCanSpend,
                is_freezable: common::chain::tokens::IsTokenFreezable::Yes,
            },
        ))))
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(100_000_000_000_000)),
            Destination::AnyoneCanSpend,
        ))
        .build();

    let token_id = make_token_id(&chain_config, BlockHeight::one(), tx_issue.inputs()).unwrap();
    let tx_issue_id = tx_issue.transaction().get_id();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block1 = tf
        .make_block_builder()
        .with_parent(genesis_id)
        .with_transactions(vec![tx_issue])
        .build(&mut rng);
    tf.process_block(block1.clone(), BlockSource::Local).unwrap();
    local_state
        .scan_blocks(BlockHeight::new(1), vec![block1.clone()])
        .await
        .unwrap();

    // ------------------------------------------------------------------------
    // Block 2: mint 500 tokens and move coins to the taker, so the order
    // funding input below is transaction-sourced and the fills are paid from
    // transaction-sourced inputs too.
    // ------------------------------------------------------------------------
    let token_amount = Amount::from_atoms(500);
    let taker_coins = Amount::from_atoms(90_000_000_000_000);
    let tx_mint = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx_issue_id), 1),
            InputWitness::NoSignature(None),
        )
        .add_input(
            TxInput::AccountCommand(
                AccountNonce::new(0),
                AccountCommand::MintTokens(token_id, token_amount),
            ),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(taker_coins),
            Destination::AnyoneCanSpend,
        ))
        .add_output(TxOutput::Transfer(
            OutputValue::TokenV1(token_id, token_amount),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_mint_id = tx_mint.transaction().get_id();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block2 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_mint])
        .build(&mut rng);
    tf.process_block(block2.clone(), BlockSource::Local).unwrap();
    local_state
        .scan_blocks(BlockHeight::new(2), vec![block2.clone()])
        .await
        .unwrap();

    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::Coin).await,
        Amount::ZERO
    );
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        Amount::ZERO
    );
    let gap_after_prep = open_order_reconciliation_gap(&local_state, CoinOrTokenId::Coin).await;
    let token_gap_after_prep =
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::TokenId(token_id)).await;

    // ------------------------------------------------------------------------
    // Block 3: create the order giving 500 tokens for 500 coins; the maker
    // funds it with the minted tokens (only the give amount is locked).
    // ------------------------------------------------------------------------
    let ask_amount = Amount::from_atoms(500);
    let order_data = OrderData::new(
        Destination::AnyoneCanSpend,
        OutputValue::Coin(ask_amount),
        OutputValue::TokenV1(token_id, token_amount),
    );
    let tx_create_order = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx_mint_id), 1),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::CreateOrder(Box::new(order_data)))
        .build();
    let order_id = make_order_id(tx_create_order.inputs()).unwrap();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block3 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_create_order])
        .build(&mut rng);
    tf.process_block(block3.clone(), BlockSource::Local).unwrap();
    local_state
        .scan_blocks(BlockHeight::new(3), vec![block3.clone()])
        .await
        .unwrap();

    // The whole give amount is open; the identity holds (the maker's token
    // debit matched the order credit).
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        token_amount
    );
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::Coin).await,
        Amount::ZERO
    );
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::Coin).await,
        gap_after_prep
    );
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        token_gap_after_prep
    );

    // ------------------------------------------------------------------------
    // Block 4: partially fill the order with 100 coins through the deprecated
    // V0 command; the fill pays out 100 tokens (the V0 pricing runs on the
    // remaining balances, which still match the initial ones) and locks the
    // paid coins in the order.
    // ------------------------------------------------------------------------
    let first_fill = Amount::from_atoms(100);
    let tx_fill_1 = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx_mint_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_input(
            TxInput::AccountCommand(
                AccountNonce::new(0),
                AccountCommand::FillOrder(order_id, first_fill, Destination::AnyoneCanSpend),
            ),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::TokenV1(token_id, first_fill),
            Destination::AnyoneCanSpend,
        ))
        .add_output(TxOutput::Transfer(
            OutputValue::Coin((taker_coins - first_fill).unwrap()),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_fill_1_id = tx_fill_1.transaction().get_id();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block4 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_fill_1])
        .build(&mut rng);
    tf.process_block(block4.clone(), BlockSource::Local).unwrap();
    local_state
        .scan_blocks(BlockHeight::new(4), vec![block4.clone()])
        .await
        .unwrap();

    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        (token_amount - first_fill).unwrap()
    );
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::Coin).await,
        first_fill
    );
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::Coin).await,
        gap_after_prep
    );
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        token_gap_after_prep
    );

    // ------------------------------------------------------------------------
    // Block 5: fill the remaining 400 coins of the ask through the V0 command
    // (the account nonce of the order account has moved to 1).
    // ------------------------------------------------------------------------
    let second_fill = (ask_amount - first_fill).unwrap();
    let coins_after_first_fill = (taker_coins - first_fill).unwrap();
    let tx_fill_2 = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx_fill_1_id), 1),
            InputWitness::NoSignature(None),
        )
        .add_input(
            TxInput::AccountCommand(
                AccountNonce::new(1),
                AccountCommand::FillOrder(order_id, second_fill, Destination::AnyoneCanSpend),
            ),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::TokenV1(token_id, second_fill),
            Destination::AnyoneCanSpend,
        ))
        .add_output(TxOutput::Transfer(
            OutputValue::Coin((coins_after_first_fill - second_fill).unwrap()),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let tx_fill_2_id = tx_fill_2.transaction().get_id();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block5 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_fill_2])
        .build(&mut rng);
    tf.process_block(block5.clone(), BlockSource::Local).unwrap();
    local_state
        .scan_blocks(BlockHeight::new(5), vec![block5.clone()])
        .await
        .unwrap();

    // The order is fully filled: the give dimension is empty and the bucket
    // holds the takers' accumulated coin payments.
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        Amount::ZERO
    );
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::Coin).await,
        ask_amount
    );
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::Coin).await,
        gap_after_prep
    );
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        token_gap_after_prep
    );

    // ------------------------------------------------------------------------
    // Block 6: conclude the order through the deprecated V0 command; the maker
    // withdraws the accumulated coin payments (there is no give balance left).
    // ------------------------------------------------------------------------
    let coins_after_second_fill = (coins_after_first_fill - second_fill).unwrap();
    let tx_conclude = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(tx_fill_2_id), 1),
            InputWitness::NoSignature(None),
        )
        .add_input(
            TxInput::AccountCommand(
                AccountNonce::new(2),
                AccountCommand::ConcludeOrder(order_id),
            ),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin((coins_after_second_fill + ask_amount).unwrap()),
            Destination::AnyoneCanSpend,
        ))
        .build();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let best_block_id = tf.best_block_id();
    let block6 = tf
        .make_block_builder()
        .with_parent(best_block_id)
        .with_transactions(vec![tx_conclude])
        .build(&mut rng);
    tf.process_block(block6.clone(), BlockSource::Local).unwrap();
    local_state
        .scan_blocks(BlockHeight::new(6), vec![block6.clone()])
        .await
        .unwrap();

    // The order is closed: the bucket is empty and both identities are intact.
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::Coin).await,
        Amount::ZERO
    );
    assert_eq!(
        open_order_statistic(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        Amount::ZERO
    );
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::Coin).await,
        gap_after_prep
    );
    assert_eq!(
        open_order_reconciliation_gap(&local_state, CoinOrTokenId::TokenId(token_id)).await,
        token_gap_after_prep
    );
}

/// A genesis Burn output must be counted in the Burned statistic (and removed
/// from the circulating supply) exactly like a transaction burn output, so
/// the supply statistics of a chain whose genesis burns value stay
/// reconciled with the served balances.
#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn genesis_burn_counts_in_burned_statistic(#[case] _seed: Seed) {
    let mint_amount = Amount::from_atoms(1_000_000);
    let burned_amount = Amount::from_atoms(5_000);
    let genesis = Genesis::new(
        String::new(),
        BlockTimestamp::from_int_seconds(1639975460),
        vec![
            TxOutput::Transfer(OutputValue::Coin(mint_amount), Destination::AnyoneCanSpend),
            TxOutput::Burn(OutputValue::Coin(burned_amount)),
        ],
    );
    let chain_config = Arc::new(create_unit_test_config_builder().genesis_custom(genesis).build());

    let storage = {
        let mut storage = TransactionalApiServerInMemoryStorage::new(&chain_config);
        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx.reinitialize_storage(&chain_config).await.unwrap();
        db_tx.commit().await.unwrap();
        storage
    };
    let mut local_state = BlockchainState::new(chain_config.clone(), storage);
    local_state.scan_genesis(chain_config.genesis_block().as_ref()).await.unwrap();

    let stats = local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_all_statistic(CoinOrTokenId::Coin)
        .await
        .unwrap();

    // The genesis burn is counted in the Burned statistic; it never entered
    // the circulating supply (nothing was credited for it), so the supply is
    // the premint alone and the total keeps reconciling as circulating plus
    // burned (which is also how chain_total_supply counts the mint).
    assert_eq!(
        statistic_value(&stats, CoinOrTokenStatistic::Burned),
        burned_amount
    );
    assert_eq!(
        statistic_value(&stats, CoinOrTokenStatistic::CirculatingSupply),
        mint_amount
    );

    // The burned output is not a spendable balance, so the served balances
    // (the premint only) still reconcile exactly with the circulating supply.
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    let premint_balance = db_tx
        .get_address_balance(
            Address::new(&chain_config, Destination::AnyoneCanSpend).unwrap().as_str(),
            CoinOrTokenId::Coin,
        )
        .await
        .unwrap()
        .expect("the premint destination must have a balance");
    drop(db_tx);
    assert_eq!(premint_balance, mint_amount);
    assert_eq!(coin_reconciliation_gap(&local_state).await, 0);
}

/// Spending an exotic genesis output (one of the output types the scan does
/// not index) must fail the batch with a typed error instead of panicking,
/// so the daemon skips and re-fetches the batch with a loud log rather than
/// dying and crash-looping on the same block.
#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn spending_unindexed_genesis_output_fails_the_batch_without_panicking(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);

    let (refund_sk, refund_pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let refund_dest = Destination::PublicKey(refund_pk.clone());

    // The genesis carries an HTLC output, which the scan does not index as a
    // spendable UTXO row (full genesis indexing is out of scope).
    let genesis = Genesis::new(
        String::new(),
        BlockTimestamp::from_int_seconds(1639975460),
        vec![
            TxOutput::Transfer(
                OutputValue::Coin(Amount::from_atoms(1_000_000)),
                Destination::AnyoneCanSpend,
            ),
            TxOutput::Htlc(
                OutputValue::Coin(Amount::from_atoms(7_000)),
                Box::new(HashedTimelockContract {
                    secret_hash: HtlcSecret::new_from_rng(&mut rng).hash(),
                    spend_key: Destination::AnyoneCanSpend,
                    refund_key: refund_dest.clone(),
                    refund_timelock: OutputTimeLock::ForBlockCount(1),
                }),
            ),
        ],
    );
    let chain_config = Arc::new(create_unit_test_config_builder().genesis_custom(genesis).build());
    let genesis_id = chain_config.genesis_block_id();

    let mut tf = TestFramework::builder(&mut rng)
        .with_chain_config((*chain_config).clone())
        .build();

    let storage = {
        let mut storage = TransactionalApiServerInMemoryStorage::new(&chain_config);
        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx.reinitialize_storage(&chain_config).await.unwrap();
        db_tx.commit().await.unwrap();
        storage
    };
    let mut local_state = BlockchainState::new(chain_config.clone(), storage);
    local_state.scan_genesis(chain_config.genesis_block().as_ref()).await.unwrap();

    // Build a transaction that refund-spends the unindexed genesis HTLC
    // output; the node accepts it (the chainstate indexed the genesis UTXO),
    // but the scanner has no UTXO row for it.
    let htlc_outpoint = UtxoOutPoint::new(OutPointSourceId::BlockReward(genesis_id), 1);
    let htlc_output = tf
        .chainstate
        .utxo(&htlc_outpoint)
        .unwrap()
        .expect("the chainstate must know the genesis output")
        .take_output();

    let tx_unsigned = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::BlockReward(genesis_id), 1),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(Amount::from_atoms(7_000)),
            Destination::AnyoneCanSpend,
        ))
        .build();
    let sighash = signature_hash(
        SigHashType::try_from(SigHashType::ALL).unwrap(),
        &tx_unsigned,
        &[SighashInputCommitment::Utxo(Cow::Owned(htlc_output))],
        0,
    )
    .unwrap();
    let refund_sig = sign_public_key_spending(&refund_sk, &refund_pk, &sighash, &mut rng).unwrap();
    let refund_witness = InputWitness::Standard(StandardInputSignature::new(
        SigHashType::try_from(SigHashType::ALL).unwrap(),
        AuthorizedHashedTimelockContractSpend::Refund(refund_sig.encode()).encode(),
    ));
    let tx = SignedTransaction::new(tx_unsigned.take_transaction(), vec![refund_witness]).unwrap();

    tf.progress_time_seconds_since_epoch(chain_config.target_block_spacing().as_secs());
    let block = tf
        .make_block_builder()
        .with_parent(genesis_id)
        .with_transactions(vec![tx])
        .build(&mut rng);
    tf.process_block(block.clone(), BlockSource::Local).unwrap();

    // The scan must surface a typed batch error (loudly logged and retried
    // with backoff by the daemon), not panic.
    let err = local_state.scan_blocks(BlockHeight::new(1), vec![block]).await.unwrap_err();
    let err = err.to_string();
    assert!(
        err.contains("missing from the storage"),
        "unexpected scan error: {err}"
    );
}

fn create_command_tx(
    nonce: AccountNonce,
    command: AccountCommand,
    last_tx_id: Id<Transaction>,
    coins_amount: Amount,
) -> SignedTransaction {
    TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(OutPointSourceId::Transaction(last_tx_id), 0),
            InputWitness::NoSignature(None),
        )
        .add_input(
            TxInput::AccountCommand(nonce, command),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::Coin(coins_amount),
            Destination::AnyoneCanSpend,
        ))
        .build()
}

/// Builds a signed single-input transfer of an NFT UTXO (output 0 of the
/// given source) to `destination`.
fn signed_nft_transfer(
    spent_source: OutPointSourceId,
    spent_output: &TxOutput,
    token_id: TokenId,
    destination: Destination,
    signing_sk: &PrivateKey,
    signing_destination: Destination,
    rng: &mut impl CryptoRng,
) -> SignedTransaction {
    let tx = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(spent_source, 0),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::Transfer(
            OutputValue::TokenV1(token_id, Amount::from_atoms(1)),
            destination,
        ))
        .build();
    let witness = InputWitness::Standard(
        StandardInputSignature::produce_uniparty_signature_for_input(
            signing_sk,
            SigHashType::all(),
            signing_destination,
            &tx,
            &[SighashInputCommitment::Utxo(Cow::Borrowed(spent_output))],
            0,
            rng,
        )
        .unwrap(),
    );
    SignedTransaction::new(tx.take_transaction(), vec![witness]).unwrap()
}

/// Generates a pubkey-hash destination whose address string sorts before
/// `before`, so the balance-flush aggregation order (address strings) is
/// deterministic in tests that assert on the flush-independent behavior.
fn pubkey_destination_sorting_before(
    rng: &mut impl CryptoRng,
    chain_config: &ChainConfig,
    before: &[Address<Destination>],
) -> (PrivateKey, Address<Destination>) {
    loop {
        let (sk, pk) = PrivateKey::new_from_rng(rng, KeyKind::Secp256k1Schnorr);
        let destination = Destination::PublicKeyHash(PublicKeyHash::from(&pk));
        let address = Address::new(chain_config, destination).unwrap();
        if before.iter().all(|other| address.as_str() < other.as_str()) {
            return (sk, address);
        }
    }
}

async fn scanner_state(
    tf: &TestFramework,
) -> BlockchainState<TransactionalApiServerInMemoryStorage> {
    let chain_config = Arc::clone(tf.chainstate.get_chain_config());
    let storage = {
        let mut storage = TransactionalApiServerInMemoryStorage::new(&chain_config);

        let mut db_tx = storage.transaction_rw().await.unwrap();
        db_tx.reinitialize_storage(&chain_config).await.unwrap();
        db_tx.commit().await.unwrap();

        storage
    };
    let mut local_state = BlockchainState::new(chain_config.clone(), storage);
    local_state.scan_genesis(chain_config.genesis_block().as_ref()).await.unwrap();
    local_state
}

async fn scanned_nft_owner(
    local_state: &BlockchainState<TransactionalApiServerInMemoryStorage>,
    token_id: TokenId,
) -> Option<Destination> {
    local_state
        .storage()
        .transaction_ro()
        .await
        .unwrap()
        .get_nft_token_issuance(token_id)
        .await
        .unwrap()
        .unwrap()
        .owner
}

/// The NFT owner must follow the transaction/output order, not the
/// address-sorted aggregation flush: a same-block transfer through two
/// addresses (issuance -> A -> B in one block) must serve B as the final
/// owner. Both transfer addresses deliberately sort before the issuer's so
/// that the old flush-derived owner (the last flushed balance write) would
/// have ended up NULL instead.
#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn nft_owner_tracks_same_block_transfer(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let mut tf = TestFramework::builder(&mut rng).build();
    let chain_config = Arc::clone(tf.chainstate.get_chain_config());
    let mut local_state = scanner_state(&tf).await;

    let target_block_time = chain_config.target_block_spacing();

    let (issuer_sk, issuer_pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let issuer_address = Address::new(
        &chain_config,
        Destination::PublicKeyHash(PublicKeyHash::from(&issuer_pk)),
    )
    .unwrap();
    let (a_sk, a_address) = pubkey_destination_sorting_before(
        &mut rng,
        &chain_config,
        std::slice::from_ref(&issuer_address),
    );
    let (_b_sk, b_address) = pubkey_destination_sorting_before(
        &mut rng,
        &chain_config,
        &[issuer_address.clone(), a_address.clone()],
    );

    // Block 1: issue the NFT to the issuer (the genesis premine funds the
    // issuance fee).
    let issue_input = TxInput::from_utxo(
        OutPointSourceId::BlockReward(chain_config.genesis_block_id()),
        0,
    );
    let token_id = make_token_id(
        &chain_config,
        tf.next_block_height(),
        std::slice::from_ref(&issue_input),
    )
    .unwrap();
    let nft = test_utils::token_utils::random_nft_issuance(&chain_config, &mut rng);
    let issue_tx = TransactionBuilder::new()
        .add_input(issue_input, InputWitness::NoSignature(None))
        .add_output(TxOutput::IssueNft(
            token_id,
            Box::new(NftIssuance::V0(nft)),
            issuer_address.as_object().clone(),
        ))
        .build();
    let issue_tx_id = issue_tx.transaction().get_id();
    let issue_output = issue_tx.transaction().outputs()[0].clone();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block1 = tf
        .make_block_builder()
        .with_parent(chain_config.genesis_block_id())
        .with_transactions(vec![issue_tx])
        .build(&mut rng);
    let block1_id = block1.get_id();
    tf.process_block(block1.clone(), BlockSource::Local).unwrap();
    local_state.scan_blocks(BlockHeight::new(0), vec![block1]).await.unwrap();

    assert_eq!(
        scanned_nft_owner(&local_state, token_id).await,
        Some(issuer_address.as_object().clone())
    );

    // Block 2: two transfers inside one block: issuer -> A -> B. The whole
    // point: the block's final NFT owner must be B, no matter how the
    // address balances happen to aggregate.
    let transfer_to_a = signed_nft_transfer(
        OutPointSourceId::Transaction(issue_tx_id),
        &issue_output,
        token_id,
        a_address.as_object().clone(),
        &issuer_sk,
        issuer_address.as_object().clone(),
        &mut rng,
    );
    let transfer_to_a_output = transfer_to_a.transaction().outputs()[0].clone();
    let transfer_a_to_b = signed_nft_transfer(
        OutPointSourceId::Transaction(transfer_to_a.transaction().get_id()),
        &transfer_to_a_output,
        token_id,
        b_address.as_object().clone(),
        &a_sk,
        a_address.as_object().clone(),
        &mut rng,
    );

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block2 = tf
        .make_block_builder()
        .with_parent(block1_id.into())
        .with_transactions(vec![transfer_to_a, transfer_a_to_b])
        .build(&mut rng);
    tf.process_block(block2.clone(), BlockSource::Local).unwrap();
    local_state.scan_blocks(BlockHeight::new(1), vec![block2]).await.unwrap();

    assert_eq!(
        scanned_nft_owner(&local_state, token_id).await,
        Some(b_address.as_object().clone())
    );

    // The final holder's token balance backs the ownership claim.
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    let balance = db_tx
        .get_address_balance(b_address.as_str(), CoinOrTokenId::TokenId(token_id))
        .await
        .unwrap();
    assert_eq!(balance, Some(Amount::from_atoms(1)));
}

/// An NFT received under a block-count lock keeps its owner through the
/// unlock: the expiry moves the locked balance to the available one, and
/// neither write may reset the owner recorded at the output site (the old
/// flush-derived owner always ended up NULL here because the locked-balance
/// write ran after the available-balance write).
#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn nft_owner_survives_timelock_expiry(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let mut tf = TestFramework::builder(&mut rng).build();
    let chain_config = Arc::clone(tf.chainstate.get_chain_config());
    let mut local_state = scanner_state(&tf).await;

    let target_block_time = chain_config.target_block_spacing();

    let (issuer_sk, issuer_pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let issuer_destination = Destination::PublicKeyHash(PublicKeyHash::from(&issuer_pk));
    let (_recipient_sk, recipient_pk) =
        PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let recipient_address = Address::new(
        &chain_config,
        Destination::PublicKeyHash(PublicKeyHash::from(&recipient_pk)),
    )
    .unwrap();

    // Block 1: issue the NFT and immediately hand it to the recipient under
    // a two-block lock.
    let issue_input = TxInput::from_utxo(
        OutPointSourceId::BlockReward(chain_config.genesis_block_id()),
        0,
    );
    let token_id = make_token_id(
        &chain_config,
        tf.next_block_height(),
        std::slice::from_ref(&issue_input),
    )
    .unwrap();
    let nft = test_utils::token_utils::random_nft_issuance(&chain_config, &mut rng);
    let issue_tx = TransactionBuilder::new()
        .add_input(issue_input, InputWitness::NoSignature(None))
        .add_output(TxOutput::IssueNft(
            token_id,
            Box::new(NftIssuance::V0(nft)),
            issuer_destination.clone(),
        ))
        .build();
    let issue_output = issue_tx.transaction().outputs()[0].clone();
    let lock_tx = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(
                OutPointSourceId::Transaction(issue_tx.transaction().get_id()),
                0,
            ),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::LockThenTransfer(
            OutputValue::TokenV1(token_id, Amount::from_atoms(1)),
            recipient_address.as_object().clone(),
            OutputTimeLock::ForBlockCount(2),
        ))
        .build();
    let lock_tx = {
        let witness = InputWitness::Standard(
            StandardInputSignature::produce_uniparty_signature_for_input(
                &issuer_sk,
                SigHashType::all(),
                issuer_destination.clone(),
                &lock_tx,
                &[SighashInputCommitment::Utxo(Cow::Borrowed(&issue_output))],
                0,
                &mut rng,
            )
            .unwrap(),
        );
        SignedTransaction::new(lock_tx.take_transaction(), vec![witness]).unwrap()
    };

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block1 = tf
        .make_block_builder()
        .with_parent(chain_config.genesis_block_id())
        .with_transactions(vec![issue_tx, lock_tx])
        .build(&mut rng);
    tf.process_block(block1.clone(), BlockSource::Local).unwrap();
    local_state.scan_blocks(BlockHeight::new(0), vec![block1]).await.unwrap();

    // The recipient owns the NFT even while it is locked.
    assert_eq!(
        scanned_nft_owner(&local_state, token_id).await,
        Some(recipient_address.as_object().clone())
    );
    {
        let db_tx = local_state.storage().transaction_ro().await.unwrap();
        let locked = db_tx
            .get_address_locked_balance(
                recipient_address.as_str(),
                CoinOrTokenId::TokenId(token_id),
            )
            .await
            .unwrap();
        assert_eq!(locked, Some(Amount::from_atoms(1)));
    }

    // Blocks 2 and 3: the lock (creation height 1 + 2) expires at height 3.
    let mut prev_block_id = tf.best_block_id();
    for height in 2..=3 {
        tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
        let block = tf.make_block_builder().with_parent(prev_block_id).build(&mut rng);
        prev_block_id = block.get_id().into();
        tf.process_block(block.clone(), BlockSource::Local).unwrap();
        local_state
            .scan_blocks(BlockHeight::new(height - 1), vec![block])
            .await
            .unwrap();
    }

    assert_eq!(
        scanned_nft_owner(&local_state, token_id).await,
        Some(recipient_address.as_object().clone())
    );
    let db_tx = local_state.storage().transaction_ro().await.unwrap();
    let balance = db_tx
        .get_address_balance(recipient_address.as_str(), CoinOrTokenId::TokenId(token_id))
        .await
        .unwrap();
    assert_eq!(balance, Some(Amount::from_atoms(1)));
    let locked = db_tx
        .get_address_locked_balance(recipient_address.as_str(), CoinOrTokenId::TokenId(token_id))
        .await
        .unwrap();
    assert_eq!(locked, Some(Amount::ZERO));
    // The unlocked NFT UTXO is now spendable by the owner.
    let utxos = db_tx
        .get_address_available_utxos(recipient_address.as_str(), u32::MAX)
        .await
        .unwrap();
    assert_eq!(utxos.len(), 1);
}

/// Expired locked UTXO rows are retained (never purged at expiry) because
/// they are the replay source for the unlock transition: this test reorgs
/// across the expiry height and proves the retained row re-drives the
/// unlock on reconnect. Purging the row at expiry would permanently lose the
/// unlock here (the balance would stay locked and the UTXO unservable).
#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn reorg_across_lock_expiry_replays_from_retained_locked_row(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let mut tf = TestFramework::builder(&mut rng).build();
    let chain_config = Arc::clone(tf.chainstate.get_chain_config());
    let mut local_state = scanner_state(&tf).await;

    let target_block_time = chain_config.target_block_spacing();

    let (_sk, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
    let destination = Destination::PublicKeyHash(PublicKeyHash::from(&pk));
    let address = Address::new(&chain_config, destination.clone()).unwrap();

    // Block 1 (height 1): a coin locked for one block, so it expires when
    // height 2 connects.
    let tx = TransactionBuilder::new()
        .add_input(
            TxInput::from_utxo(
                OutPointSourceId::BlockReward(chain_config.genesis_block_id()),
                0,
            ),
            InputWitness::NoSignature(None),
        )
        .add_output(TxOutput::LockThenTransfer(
            OutputValue::Coin(Amount::from_atoms(1_000)),
            destination,
            OutputTimeLock::ForBlockCount(1),
        ))
        .build();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block1 = tf
        .make_block_builder()
        .with_parent(chain_config.genesis_block_id())
        .with_transactions(vec![tx])
        .build(&mut rng);
    let block1_id = block1.get_id();
    tf.process_block(block1.clone(), BlockSource::Local).unwrap();
    local_state.scan_blocks(BlockHeight::new(0), vec![block1]).await.unwrap();

    tf.progress_time_seconds_since_epoch(target_block_time.as_secs());
    let block2 = tf.make_block_builder().with_parent(block1_id.into()).build(&mut rng);
    tf.process_block(block2.clone(), BlockSource::Local).unwrap();
    local_state
        .scan_blocks(BlockHeight::new(1), vec![block2.clone()])
        .await
        .unwrap();

    // The expiry applied: the balance is available and the expired row is
    // retained in the locked-utxo table.
    {
        let db_tx = local_state.storage().transaction_ro().await.unwrap();
        let balance =
            db_tx.get_address_balance(address.as_str(), CoinOrTokenId::Coin).await.unwrap();
        assert_eq!(balance, Some(Amount::from_atoms(1_000)));
        let locked = db_tx
            .get_address_locked_balance(address.as_str(), CoinOrTokenId::Coin)
            .await
            .unwrap();
        assert_eq!(locked, Some(Amount::ZERO));
        let genesis_timestamp = chain_config.genesis_block().timestamp();
        let expired_rows = db_tx
            .get_locked_utxos_until_now(BlockHeight::new(2), (genesis_timestamp, genesis_timestamp))
            .await
            .unwrap();
        assert_eq!(
            expired_rows.len(),
            1,
            "the expired locked row must be retained as the replay source"
        );
    }

    // Reorg the expiry block away: the lock is in force again.
    local_state.scan_blocks(BlockHeight::new(1), vec![]).await.unwrap();
    {
        let db_tx = local_state.storage().transaction_ro().await.unwrap();
        let balance =
            db_tx.get_address_balance(address.as_str(), CoinOrTokenId::Coin).await.unwrap();
        assert_eq!(balance, None, "the unlocked balance is rolled back");
        let locked = db_tx
            .get_address_locked_balance(address.as_str(), CoinOrTokenId::Coin)
            .await
            .unwrap();
        assert_eq!(locked, Some(Amount::from_atoms(1_000)));
        assert!(
            db_tx
                .get_address_available_utxos(address.as_str(), u32::MAX)
                .await
                .unwrap()
                .is_empty(),
            "the UTXO is locked again"
        );
    }

    // Reconnect the expiry block: the retained locked row re-drives the
    // unlock, restoring the balance and the spendable UTXO.
    local_state.scan_blocks(BlockHeight::new(1), vec![block2]).await.unwrap();
    {
        let db_tx = local_state.storage().transaction_ro().await.unwrap();
        let balance =
            db_tx.get_address_balance(address.as_str(), CoinOrTokenId::Coin).await.unwrap();
        assert_eq!(balance, Some(Amount::from_atoms(1_000)));
        let locked = db_tx
            .get_address_locked_balance(address.as_str(), CoinOrTokenId::Coin)
            .await
            .unwrap();
        assert_eq!(locked, Some(Amount::ZERO));
        let utxos = db_tx.get_address_available_utxos(address.as_str(), u32::MAX).await.unwrap();
        assert_eq!(utxos.len(), 1);
    }
}
