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

use std::{
    collections::BTreeSet,
    num::NonZeroUsize,
    sync::{Arc, Mutex},
    time::Duration,
};

use futures::executor::block_on;
use rstest::rstest;
use tokio::sync::mpsc;

use blockprod::TimestampSearchData;
use chainstate::ChainInfo;
use chainstate_test_framework::TestFramework;
use common::{
    chain::{
        BlockTxFees, Currency, DelegationId, Destination, OrderId, PoolId, RpcOrderInfo,
        SignedTransaction, Transaction,
        tokens::{RPCTokenInfo, TokenId},
    },
    primitives::{Amount, time::Time},
};
use consensus::GenerateBlockInputData;
use crypto::ephemeral_e2e::EndToEndPublicKey;
use logging::log;
use mempool::{FeeRate, MempoolConfig, tx_accumulator::PackingStrategy};
use mempool_types::tx_options::TxOptionsOverrides;
use node_comm::{
    node_traits::{ConnectedPeer, MempoolEvents, PeerId},
    rpc_client::NodeRpcError,
};
use p2p_types::{bannable_address::BannableAddress, socket_address::SocketAddress};
use randomness::{CryptoRng, RngExt as _, seq::IteratorRandom};
use test_utils::random::{Seed, make_seedable_rng};
use utils_networking::IpOrSocketAddress;
use wallet::wallet_events::WalletEventsNoOp;
use wallet_types::{account_info::DEFAULT_ACCOUNT_INDEX, wallet_type::WalletControllerMode};

use super::*;

/// Mirrors the chainstate RPC's server-side `get_mainchain_blocks` cap, which
/// the mock must imitate: a wallet syncing across a longer distance then gets
/// its blocks over several capped fetches, never in one request. The value is
/// scaled down for tests so the multi-fetch path runs on a small chain.
const GET_MAINCHAIN_BLOCKS_MAX_COUNT: usize = 100;

struct MockWallet {
    genesis_id: Id<GenBlock>,
    blocks: Vec<Id<Block>>,
    next_unused_blocks: Vec<Id<Block>>,
    new_tip_tx: mpsc::Sender<(AccountType, Id<Block>)>,
    latest_median_time: BlockTimestamp,
}

impl MockWallet {
    fn new(chain_config: &ChainConfig, new_tip_tx: mpsc::Sender<(AccountType, Id<Block>)>) -> Self {
        Self {
            genesis_id: chain_config.genesis_block_id(),
            blocks: Vec::new(),
            next_unused_blocks: Vec::new(),
            new_tip_tx,
            latest_median_time: chain_config.genesis_block().timestamp(),
        }
    }

    fn get_best_block_id(&self) -> Id<GenBlock> {
        self.blocks.last().cloned().map_or(self.genesis_id, Into::into)
    }

    fn get_block_height(&self) -> BlockHeight {
        BlockHeight::from(self.blocks.len() as u64)
    }

    fn get_unused_acc_best_block_id(&self) -> Id<GenBlock> {
        self.next_unused_blocks.last().cloned().map_or(self.genesis_id, Into::into)
    }

    fn get_unused_acc_block_height(&self) -> BlockHeight {
        BlockHeight::from(self.next_unused_blocks.len() as u64)
    }

    pub fn reset_unused_account_to_height(&mut self, height: usize) {
        self.next_unused_blocks.truncate(height);
    }
}

#[async_trait::async_trait]
impl SyncingWallet for MockWallet {
    fn syncing_state(&self) -> WalletSyncingState {
        WalletSyncingState {
            account_best_blocks: BTreeMap::from([(
                DEFAULT_ACCOUNT_INDEX,
                (self.get_best_block_id(), self.get_block_height()),
            )]),
            unused_account_best_block: (
                self.get_unused_acc_best_block_id(),
                self.get_unused_acc_block_height(),
            ),
        }
    }

    fn scan_blocks(
        &mut self,
        account: U31,
        common_block_height: BlockHeight,
        blocks: Vec<Block>,
        _wallet_events: &impl WalletEvents,
    ) -> WalletResult<()> {
        assert!(account == DEFAULT_ACCOUNT_INDEX);
        assert!(!blocks.is_empty());
        assert!(
            common_block_height <= self.get_block_height(),
            "Invalid common block height: {common_block_height}, max: {}",
            self.get_block_height()
        );

        self.blocks.truncate(common_block_height.into_int() as usize);
        for block in blocks {
            assert_eq!(*block.header().prev_block_id(), self.get_best_block_id());
            self.blocks.push(block.header().block_id());
            block_on(async {
                self.new_tip_tx
                    .send((
                        AccountType::Account(DEFAULT_ACCOUNT_INDEX),
                        block.header().block_id(),
                    ))
                    .await
            })
            .unwrap()
        }

        log::debug!(
            "new block added to wallet: {}, block height: {}",
            self.get_best_block_id(),
            self.get_block_height()
        );

        Ok(())
    }

    async fn scan_blocks_for_unused_account(
        &mut self,
        common_block_height: BlockHeight,
        blocks: Vec<Block>,
        _wallet_events: &impl WalletEvents,
    ) -> WalletResult<()> {
        assert!(!blocks.is_empty());
        assert!(
            common_block_height <= self.get_unused_acc_block_height(),
            "Invalid common block height: {common_block_height}, max: {}",
            self.get_unused_acc_block_height()
        );

        self.next_unused_blocks.truncate(common_block_height.into_int() as usize);
        for block in blocks {
            assert_eq!(
                *block.header().prev_block_id(),
                self.get_unused_acc_best_block_id()
            );
            self.next_unused_blocks.push(block.header().block_id());
            self.new_tip_tx
                .send((AccountType::UnusedAccount, block.header().block_id()))
                .await
                .unwrap()
        }

        log::debug!(
            "new block added to wallet: {}, block height: {}",
            self.get_unused_acc_best_block_id(),
            self.get_unused_acc_block_height(),
        );

        Ok(())
    }

    fn update_median_time(&mut self, median_time: BlockTimestamp) -> WalletResult<()> {
        self.latest_median_time = median_time;
        Ok(())
    }
}

type CommonAncestorOverride = Arc<Mutex<Option<(Id<GenBlock>, BlockHeight)>>>;

#[derive(Clone)]
struct MockNode {
    tf: Arc<Mutex<TestFramework>>,
    // When set, `get_last_common_ancestor` returns this value instead of the honest one,
    // imitating a misbehaving remote node.
    common_ancestor_override: CommonAncestorOverride,
    disconnect_on_ancestry: bool,
    disconnected: Arc<std::sync::atomic::AtomicBool>,
    // Per-outpoint UTXO payloads returned by `get_utxo`; an outpoint absent from
    // the map is reported as unknown (None).
    utxos: Arc<Mutex<BTreeMap<common::chain::UtxoOutPoint, Option<common::chain::TxOutput>>>>,
}

impl MockNode {
    fn new(rng: &mut impl CryptoRng) -> Self {
        let tf = Arc::new(Mutex::new(TestFramework::builder(rng).build()));
        Self {
            tf,
            common_ancestor_override: Arc::new(Mutex::new(None)),
            disconnect_on_ancestry: false,
            disconnected: Default::default(),
            utxos: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    fn set_common_ancestor_override(&self, value: Option<(Id<GenBlock>, BlockHeight)>) {
        *self.common_ancestor_override.lock().unwrap() = value;
    }
}

#[async_trait::async_trait]
impl NodeInterface for MockNode {
    type Error = NodeRpcError;

    fn connection_generation(&self) -> Option<u64> {
        (!self.disconnected.load(std::sync::atomic::Ordering::SeqCst)).then_some(0)
    }

    async fn is_cold_wallet_node(&self) -> WalletControllerMode {
        WalletControllerMode::Hot
    }

    async fn chainstate_info(&self) -> Result<ChainInfo, Self::Error> {
        Ok(self.tf.lock().unwrap().chainstate.info().unwrap())
    }
    async fn get_best_block_id(&self) -> Result<Id<GenBlock>, Self::Error> {
        unreachable!()
    }
    async fn get_block(&self, block_id: Id<Block>) -> Result<Option<Block>, Self::Error> {
        Ok(self.tf.lock().unwrap().chainstate.get_block(&block_id).unwrap())
    }
    async fn get_block_tx_fees(
        &self,
        _block_id: Id<Block>,
    ) -> Result<Option<BlockTxFees>, Self::Error> {
        unreachable!()
    }
    async fn get_mainchain_blocks(
        &self,
        from: BlockHeight,
        max_count: usize,
    ) -> Result<Vec<Block>, Self::Error> {
        // The chainstate RPC caps the per-request block count
        // (GET_MAINCHAIN_BLOCKS_MAX_COUNT), so the wallet can never assume a
        // single fetch covers the whole distance it asked for.
        let max_count = max_count.min(GET_MAINCHAIN_BLOCKS_MAX_COUNT);
        Ok(self
            .tf
            .lock()
            .unwrap()
            .chainstate
            .get_mainchain_blocks(from, max_count)
            .unwrap())
    }
    async fn get_block_ids_as_checkpoints(
        &self,
        start_height: BlockHeight,
        end_height: BlockHeight,
        step: NonZeroUsize,
    ) -> Result<Vec<(BlockHeight, Id<GenBlock>)>, Self::Error> {
        Ok(self
            .tf
            .lock()
            .unwrap()
            .chainstate
            .get_block_ids_as_checkpoints(start_height, end_height, step)
            .unwrap())
    }
    async fn get_best_block_height(&self) -> Result<BlockHeight, Self::Error> {
        unreachable!()
    }
    async fn get_block_id_at_height(
        &self,
        height: BlockHeight,
    ) -> Result<Option<Id<GenBlock>>, Self::Error> {
        Ok(self.tf.lock().unwrap().chainstate.get_block_id_from_height(height).unwrap())
    }
    async fn get_last_common_ancestor(
        &self,
        first_block: Id<GenBlock>,
        second_block: Id<GenBlock>,
    ) -> Result<Option<(Id<GenBlock>, BlockHeight)>, Self::Error> {
        if self.disconnect_on_ancestry {
            self.disconnected.store(true, std::sync::atomic::Ordering::SeqCst);
            return Ok(None);
        }
        if let Some(ancestor) = *self.common_ancestor_override.lock().unwrap() {
            return Ok(Some(ancestor));
        }
        Ok(self
            .tf
            .lock()
            .unwrap()
            .chainstate
            .last_common_ancestor_by_id(&first_block, &second_block)
            .unwrap())
    }
    async fn get_stake_pool_balance(
        &self,
        _pool_id: PoolId,
    ) -> Result<Option<Amount>, Self::Error> {
        unreachable!()
    }

    async fn get_staker_balance(&self, _pool_id: PoolId) -> Result<Option<Amount>, Self::Error> {
        unreachable!()
    }

    async fn get_pool_decommission_destination(
        &self,
        _pool_id: PoolId,
    ) -> Result<Option<Destination>, Self::Error> {
        unreachable!()
    }

    async fn get_delegation_share(
        &self,
        _pool_id: PoolId,
        _delegation_id: DelegationId,
    ) -> Result<Option<Amount>, Self::Error> {
        unreachable!()
    }

    async fn get_token_info(
        &self,
        _token_id: TokenId,
    ) -> Result<Option<RPCTokenInfo>, Self::Error> {
        unreachable!()
    }

    async fn get_tokens_info(
        &self,
        _token_ids: BTreeSet<TokenId>,
    ) -> Result<Vec<RPCTokenInfo>, Self::Error> {
        unreachable!()
    }

    async fn get_order_info(
        &self,
        _order_id: OrderId,
    ) -> Result<Option<RpcOrderInfo>, Self::Error> {
        unreachable!()
    }

    async fn get_orders_info_by_currencies(
        &self,
        _ask_currency: Option<Currency>,
        _give_currency: Option<Currency>,
    ) -> Result<BTreeMap<OrderId, RpcOrderInfo>, Self::Error> {
        unreachable!()
    }

    async fn generate_block_e2e(
        &self,
        _encrypted_input_data: Vec<u8>,
        _public_key: EndToEndPublicKey,
        _transactions: Vec<SignedTransaction>,
        _transaction_ids: Vec<Id<Transaction>>,
        _packing_strategy: PackingStrategy,
    ) -> Result<Block, Self::Error> {
        unreachable!()
    }

    async fn collect_timestamp_search_data(
        &self,
        _pool_id: PoolId,
        _min_height: BlockHeight,
        _max_height: Option<BlockHeight>,
        _seconds_to_check_for_height: u64,
        _all_timestamps_between_blocks: bool,
    ) -> Result<TimestampSearchData, Self::Error> {
        unreachable!()
    }

    async fn blockprod_e2e_public_key(&self) -> Result<EndToEndPublicKey, Self::Error> {
        unreachable!()
    }

    async fn get_utxo(
        &self,
        outpoint: common::chain::UtxoOutPoint,
    ) -> Result<Option<common::chain::TxOutput>, Self::Error> {
        Ok(self.utxos.lock().unwrap().get(&outpoint).cloned().flatten())
    }

    async fn generate_block(
        &self,
        _input_data: GenerateBlockInputData,
        _transactions_hex: Vec<SignedTransaction>,
        _transaction_ids: Vec<Id<Transaction>>,
        _packing_strategy: PackingStrategy,
    ) -> Result<Block, Self::Error> {
        unreachable!()
    }
    async fn submit_block(&self, _block: Block) -> Result<(), Self::Error> {
        unreachable!()
    }
    async fn submit_transaction(
        &self,
        _tx: SignedTransaction,
        _options: TxOptionsOverrides,
    ) -> Result<(), Self::Error> {
        unreachable!()
    }

    async fn node_shutdown(&self) -> Result<(), Self::Error> {
        unreachable!()
    }
    async fn node_enable_networking(&self, _enable: bool) -> Result<(), Self::Error> {
        unreachable!()
    }
    async fn node_version(&self) -> Result<String, Self::Error> {
        unreachable!()
    }

    async fn p2p_connect(&self, _address: IpOrSocketAddress) -> Result<(), Self::Error> {
        unreachable!()
    }
    async fn p2p_disconnect(&self, _peer_id: PeerId) -> Result<(), Self::Error> {
        unreachable!()
    }
    async fn p2p_list_banned(&self) -> Result<Vec<(BannableAddress, Time)>, Self::Error> {
        unreachable!()
    }
    async fn p2p_ban(
        &self,
        _address: BannableAddress,
        _duration: Duration,
    ) -> Result<(), Self::Error> {
        unreachable!()
    }
    async fn p2p_unban(&self, _address: BannableAddress) -> Result<(), Self::Error> {
        unreachable!()
    }
    async fn p2p_list_discouraged(&self) -> Result<Vec<(BannableAddress, Time)>, Self::Error> {
        unreachable!()
    }
    async fn p2p_undiscourage(&self, _address: BannableAddress) -> Result<(), Self::Error> {
        unreachable!()
    }
    async fn p2p_get_peer_count(&self) -> Result<usize, Self::Error> {
        unreachable!()
    }
    async fn p2p_get_connected_peers(&self) -> Result<Vec<ConnectedPeer>, Self::Error> {
        unreachable!()
    }
    async fn p2p_get_reserved_nodes(&self) -> Result<Vec<SocketAddress>, Self::Error> {
        unreachable!()
    }
    async fn p2p_add_reserved_node(&self, _address: IpOrSocketAddress) -> Result<(), Self::Error> {
        unreachable!()
    }
    async fn p2p_remove_reserved_node(
        &self,
        _address: IpOrSocketAddress,
    ) -> Result<(), Self::Error> {
        unreachable!()
    }

    async fn mempool_get_fee_rate(&self, _in_top_x_mb: usize) -> Result<FeeRate, Self::Error> {
        Ok(FeeRate::from_amount_per_kb(Amount::ZERO))
    }

    async fn mempool_get_fee_rate_points(&self) -> Result<Vec<(usize, FeeRate)>, Self::Error> {
        Ok(vec![(
            1,
            FeeRate::from_amount_per_kb(Amount::from_atoms(1)),
        )])
    }

    async fn mempool_get_transaction(
        &self,
        _tx_id: Id<Transaction>,
    ) -> Result<Option<SignedTransaction>, Self::Error> {
        unreachable!()
    }

    async fn mempool_get_transactions(&self) -> Result<Vec<SignedTransaction>, Self::Error> {
        unreachable!()
    }

    async fn mempool_get_config(&self) -> Result<Option<MempoolConfig>, Self::Error> {
        unreachable!()
    }

    async fn mempool_subscribe_to_events(&self) -> Result<MempoolEvents, Self::Error> {
        unreachable!()
    }
}

fn create_chain(node: &MockNode, rng: &mut impl CryptoRng, parent: u64, count: usize) {
    let mut tf = node.tf.lock().unwrap();
    let parent_id = tf.chainstate.get_block_id_from_height(parent.into()).unwrap().unwrap();
    tf.create_chain(&parent_id, count, rng).unwrap();
}

async fn wait_new_tip(node: &MockNode, new_tip_tx: &mut mpsc::Receiver<(AccountType, Id<Block>)>) {
    let expected_block_id = node.tf.lock().unwrap().best_block_id();
    let mut reached = BTreeMap::<AccountType, Option<Id<Block>>>::new();
    reached.insert(AccountType::Account(DEFAULT_ACCOUNT_INDEX), None);
    reached.insert(AccountType::UnusedAccount, None);

    let wait_fut = async move {
        while !reached
            .values()
            .all(|block| block.is_some_and(|block| block == expected_block_id))
        {
            let (acc, block_id) = new_tip_tx.recv().await.unwrap();
            reached.entry(acc).or_default().replace(block_id);
        }
    };
    tokio::time::timeout(Duration::from_secs(60), wait_fut).await.unwrap();
}

async fn sync_once(
    cfg: &ChainConfig,
    node: &MockNode,
    wallet: &mut MockWallet,
    events: &WalletEventsNoOp,
) -> Result<InSync, ControllerError<MockNode>> {
    super::sync_once(cfg, &Session::new(node.clone(), None), wallet, events).await
}

#[tokio::test]
async fn pending_recovery_read_yields_to_a_command() {
    let mut rng = make_seedable_rng(Seed::from_u64(505));
    let interrupt = tokio::sync::Notify::new();
    let session = Session::new(MockNode::new(&mut rng), Some(&interrupt));
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        session.read(async {
            interrupt.notify_one();
            std::future::pending::<()>().await
        }),
    )
    .await
    .unwrap();
    assert!(matches!(result, Err(ControllerError::SyncInterrupted)));
}

fn run_sync(chain_config: Arc<ChainConfig>, node: MockNode, mut wallet: MockWallet) {
    tokio::spawn(async move {
        loop {
            let _ = sync_once(&chain_config, &node, &mut wallet, &WalletEventsNoOp).await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
}

#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn basic_sync(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let node = MockNode::new(&mut rng);
    let chain_config = Arc::clone(node.tf.lock().unwrap().chainstate.get_chain_config());
    let (new_tip_tx, mut new_tip_rx) = mpsc::channel(100);
    let wallet = MockWallet::new(&chain_config, new_tip_tx);

    run_sync(Arc::clone(&chain_config), node.clone(), wallet);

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
    let node = MockNode::new(&mut rng);
    let chain_config = Arc::clone(node.tf.lock().unwrap().chainstate.get_chain_config());
    let (new_tip_tx, mut new_tip_rx) = mpsc::channel(100);
    let wallet = MockWallet::new(&chain_config, new_tip_tx);

    run_sync(Arc::clone(&chain_config), node.clone(), wallet);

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
    let node = MockNode::new(&mut rng);
    let chain_config = Arc::clone(node.tf.lock().unwrap().chainstate.get_chain_config());
    let (new_tip_tx, mut new_tip_rx) = mpsc::channel(100);
    let wallet = MockWallet::new(&chain_config, new_tip_tx);

    run_sync(Arc::clone(&chain_config), node.clone(), wallet);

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
async fn account_out_of_sync(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let node = MockNode::new(&mut rng);
    let chain_config = Arc::clone(node.tf.lock().unwrap().chainstate.get_chain_config());
    let (new_tip_tx, mut new_tip_rx) = mpsc::channel(100);
    let mut wallet = MockWallet::new(&chain_config, new_tip_tx);

    // Build blocks
    for height in 1..10 {
        create_chain(&node, &mut rng, height - 1, 1);
    }

    let _ = sync_once(&chain_config, &node, &mut wallet, &WalletEventsNoOp).await;
    wait_new_tip(&node, &mut new_tip_rx).await;

    let reset_to = rng.random_range(1..9);
    wallet.reset_unused_account_to_height(reset_to);

    // Build new blocks
    for height in 10..20 {
        create_chain(&node, &mut rng, height - 1, 1);
    }

    // DEFAULT_ACCOUNT_INDEX is 10 blocks behind but unused account is a bit more
    let _ = sync_once(&chain_config, &node, &mut wallet, &WalletEventsNoOp).await;

    // check that we receive that first the unused account was borough to height 10
    for height in (reset_to + 1)..10 {
        let (acc, block_id) = new_tip_rx.recv().await.unwrap();

        let expected_block_id = node
            .get_block_id_at_height(BlockHeight::new(height as u64))
            .await
            .unwrap()
            .unwrap();

        assert_eq!(acc, AccountType::UnusedAccount);
        assert_eq!(block_id, expected_block_id);
    }

    // Next in order of highest to lowest the accounts will be synced to 20
    for expected_acc in [AccountType::Account(DEFAULT_ACCOUNT_INDEX), AccountType::UnusedAccount] {
        for height in 10..20 {
            let (acc, block_id) = new_tip_rx.recv().await.unwrap();

            let expected_block_id = node
                .get_block_id_at_height(BlockHeight::new(height as u64))
                .await
                .unwrap()
                .unwrap();

            assert_eq!(acc, expected_acc);
            assert_eq!(block_id, expected_block_id);
        }
    }
}

fn chain_info(node: &MockNode) -> ChainInfo {
    node.tf.lock().unwrap().chainstate.info().unwrap()
}

#[tokio::test]
async fn disconnected_ancestry_does_not_trigger_a_genesis_rescan() {
    let mut rng = make_seedable_rng(Seed::from_u64(507));
    let mut node = MockNode::new(&mut rng);
    let cfg = Arc::clone(node.tf.lock().unwrap().chainstate.get_chain_config());
    let (tips, mut events) = mpsc::channel(100);
    let mut wallet = MockWallet::new(&cfg, tips);
    create_chain(&node, &mut rng, 0, 3);
    sync_once(&cfg, &node, &mut wallet, &WalletEventsNoOp).await.unwrap();
    let saved = wallet.get_best_block_id();
    while events.try_recv().is_ok() {}
    create_chain(&node, &mut rng, 3, 1);
    node.disconnect_on_ancestry = true;
    assert!(sync_once(&cfg, &node, &mut wallet, &WalletEventsNoOp).await.is_err());
    assert_eq!(wallet.get_best_block_id(), saved);
    assert!(events.try_recv().is_err());
}

/// A misbehaving node reporting a common ancestor above the wallet's best block must
/// produce a sync error instead of an assertion failure in the wallet's scan.
#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn sync_rejects_common_ancestor_above_wallet_block(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let node = MockNode::new(&mut rng);
    let chain_config = Arc::clone(node.tf.lock().unwrap().chainstate.get_chain_config());
    let (new_tip_tx, _new_tip_rx) = mpsc::channel(100);
    let mut wallet = MockWallet::new(&chain_config, new_tip_tx);

    create_chain(&node, &mut rng, 0, 10);
    let tip = chain_info(&node);

    // The node reports the tip block itself as the common ancestor, so the wallet would
    // be "reset" to the tip height without scanning any block in between.
    node.set_common_ancestor_override(Some((tip.best_block_id, tip.best_block_height)));

    let err = match sync_once(&chain_config, &node, &mut wallet, &WalletEventsNoOp).await {
        Err(ControllerError::SyncError(msg)) => msg,
        _ => panic!("expected a sync error"),
    };
    assert!(
        err.contains("invalid common ancestor"),
        "unexpected error: {err}"
    );

    // The wallet state was not touched by the malicious response
    assert_eq!(wallet.get_block_height(), BlockHeight::zero());

    // An honest node allows the sync to continue
    node.set_common_ancestor_override(None);
    sync_once(&chain_config, &node, &mut wallet, &WalletEventsNoOp).await.unwrap();
    assert_eq!(wallet.get_block_height(), tip.best_block_height);
}

/// A misbehaving node reporting a common ancestor at the wallet's best height that is not
/// the wallet's best block must produce a sync error instead of an assertion failure.
#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn sync_rejects_common_ancestor_with_inconsistent_id(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let node = MockNode::new(&mut rng);
    let chain_config = Arc::clone(node.tf.lock().unwrap().chainstate.get_chain_config());
    let (new_tip_tx, _new_tip_rx) = mpsc::channel(100);
    let mut wallet = MockWallet::new(&chain_config, new_tip_tx);

    create_chain(&node, &mut rng, 0, 10);

    // The wallet is at genesis, so the only valid common ancestor at height 0 is the
    // genesis block. The node reports the block at height 1 instead.
    let bogus_block_id = node.get_block_id_at_height(BlockHeight::one()).await.unwrap().unwrap();
    node.set_common_ancestor_override(Some((bogus_block_id, BlockHeight::zero())));

    assert!(matches!(
        sync_once(&chain_config, &node, &mut wallet, &WalletEventsNoOp).await,
        Err(ControllerError::SyncError(msg)) if msg.contains("invalid common ancestor")
    ));
    assert_eq!(wallet.get_block_height(), BlockHeight::zero());
}

/// A synced account that is already at the node's best block while another account is
/// behind must not trigger an assertion failure.
#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn sync_with_account_already_at_node_tip_does_not_panic(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let node = MockNode::new(&mut rng);
    let chain_config = Arc::clone(node.tf.lock().unwrap().chainstate.get_chain_config());
    let (new_tip_tx, mut new_tip_rx) = mpsc::channel(100);
    let mut wallet = MockWallet::new(&chain_config, new_tip_tx);

    create_chain(&node, &mut rng, 0, 10);
    sync_once(&chain_config, &node, &mut wallet, &WalletEventsNoOp).await.unwrap();
    wait_new_tip(&node, &mut new_tip_rx).await;

    // Roll the unused account back while the main account stays at the node's tip
    wallet.reset_unused_account_to_height(3);

    // The main account group is at the node's best block; this must not panic.
    // The unused account is brought up to the tip, after which there is nothing left
    // to fetch for the merged group.
    let result = sync_once(&chain_config, &node, &mut wallet, &WalletEventsNoOp).await;
    for height in 4..=10 {
        let (acc, block_id) = new_tip_rx.recv().await.unwrap();
        let expected_block_id = node
            .get_block_id_at_height(BlockHeight::new(height as u64))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(acc, AccountType::UnusedAccount);
        assert_eq!(block_id, expected_block_id);
    }
    assert!(matches!(
        result,
        Err(ControllerError::SyncError(msg)) if msg.contains("No new blocks found")
    ));

    // The next sync reports being in sync
    let in_sync = sync_once(&chain_config, &node, &mut wallet, &WalletEventsNoOp).await.unwrap();
    assert!(matches!(in_sync, InSync::Synced));
}

/// The distance between two account groups can exceed the node's per-fetch cap,
/// so the group behind must be advanced with several capped fetches and merged
/// exactly at the next group's common block. A single clamped fetch merged at
/// the claimed height used to leave the group's accounts short of it, and the
/// next scan rejected the out-of-order common block height.
#[rstest]
#[trace]
#[case(test_utils::random::Seed::from_entropy())]
#[tokio::test]
async fn sync_across_a_gap_wider_than_the_fetch_cap_converges(#[case] seed: Seed) {
    let mut rng = make_seedable_rng(seed);
    let node = MockNode::new(&mut rng);
    let chain_config = Arc::clone(node.tf.lock().unwrap().chainstate.get_chain_config());
    let (new_tip_tx, mut new_tip_rx) = mpsc::channel(100);
    let mut wallet = MockWallet::new(&chain_config, new_tip_tx);

    // The account group's common block stands merged_group_height blocks above the
    // unused account's common block (the genesis), a distance wider than the cap,
    // and the tip is above both, so the merged group must still be advanced after
    // the merge.
    let merged_group_height = GET_MAINCHAIN_BLOCKS_MAX_COUNT * 2 + 50;
    let tip_height = merged_group_height + 10;
    {
        let mut tf = node.tf.lock().unwrap();
        let t0 = std::time::Instant::now();
        tf.create_chain_with_empty_blocks(&chain_config.genesis_block_id(), tip_height, &mut rng)
            .unwrap();
        log::info!("{tip_height} empty blocks took {:?}", t0.elapsed());
    }

    // Pretend the account already synced up to merged_group_height while the
    // unused account stayed at the genesis.
    {
        let tf = node.tf.lock().unwrap();
        wallet.blocks =
            (0..merged_group_height).map(|at| *tf.block_indexes[at].block_id()).collect();
    }

    run_sync(Arc::clone(&chain_config), node.clone(), wallet);
    wait_new_tip(&node, &mut new_tip_rx).await;
}

mod sign_raw_cross_check {
    use super::*;
    use common::chain::{
        OutPointSourceId, TxInput, TxOutput, UtxoOutPoint,
        output_value::OutputValue,
        partially_signed_transaction::{
            PartiallySignedTransaction, PartiallySignedTransactionConsistencyCheck,
            TxAdditionalInfo,
        },
    };
    use wallet::wallet::WalletError;

    fn make_ptx(
        outpoint_source_id: Id<GenBlock>,
    ) -> (PartiallySignedTransaction, TxOutput, UtxoOutPoint) {
        let source = OutPointSourceId::from(outpoint_source_id);
        let outpoint = UtxoOutPoint::new(source.clone(), 0);
        let output = TxOutput::Burn(OutputValue::Coin(Amount::from_atoms(1_000)));
        let tx =
            Transaction::new(0, vec![TxInput::from_utxo(source, 0)], vec![output.clone()]).unwrap();
        let ptx = PartiallySignedTransaction::new(
            tx,
            vec![None],
            vec![Some(output.clone())],
            vec![None],
            None,
            TxAdditionalInfo::new(),
            PartiallySignedTransactionConsistencyCheck::Basic,
        )
        .unwrap();
        (ptx, output, outpoint)
    }

    #[tokio::test]
    async fn cross_check_accepts_matching_node_utxos() {
        let mut rng = make_seedable_rng(Seed::from_entropy());
        let node = MockNode::new(&mut rng);
        let genesis_id = node.tf.lock().unwrap().chainstate.get_chain_config().genesis_block_id();
        let (ptx, output, outpoint) = make_ptx(genesis_id);
        node.utxos.lock().unwrap().insert(outpoint, Some(output));

        crate::synced_controller::cross_check_ptx_input_utxos(&node, &ptx)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn cross_check_ignores_inputs_unknown_to_the_node() {
        let mut rng = make_seedable_rng(Seed::from_entropy());
        let node = MockNode::new(&mut rng);
        let genesis_id = node.tf.lock().unwrap().chainstate.get_chain_config().genesis_block_id();
        // The node knows no UTXOs: chained flows legitimately spend outputs of
        // transactions that are not on-chain yet, so an unknown input must not
        // block signing (consensus rejects anything invalid at submission).
        let (ptx, _output, _outpoint) = make_ptx(genesis_id);

        crate::synced_controller::cross_check_ptx_input_utxos(&node, &ptx)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn cross_check_fails_on_a_mismatching_node_utxo() {
        let mut rng = make_seedable_rng(Seed::from_entropy());
        let node = MockNode::new(&mut rng);
        let genesis_id = node.tf.lock().unwrap().chainstate.get_chain_config().genesis_block_id();
        let (ptx, _output, outpoint) = make_ptx(genesis_id);
        let different_output = TxOutput::Burn(OutputValue::Coin(Amount::from_atoms(2_000)));
        node.utxos.lock().unwrap().insert(outpoint.clone(), Some(different_output));

        assert!(matches!(
            crate::synced_controller::cross_check_ptx_input_utxos(&node, &ptx).await,
            Err(crate::ControllerError::WalletError(
                WalletError::PartiallySignedTransactionUtxoMismatch(mismatched)
            )) if mismatched == outpoint
        ));
    }
}
