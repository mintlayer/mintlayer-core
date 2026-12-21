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
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, VecDeque, btree_map::Entry},
    num::NonZeroUsize,
    ops::{Add, Bound},
};

use common::{
    chain::{
        AccountCommand, AccountCommandTag, AccountNonce, AccountSpending, AccountType, ChainConfig,
        DelegationId, Destination, GenBlock, OrderAccountCommand, OrderAccountCommandTag, OrderId,
        OutPointSourceId, PoolId, TokenIdGenerationVersion, Transaction, TxInput, TxOutput,
        UtxoOutPoint,
        block::timestamp::BlockTimestamp,
        make_delegation_id, make_order_id, make_token_id, make_token_id_with_version,
        output_value::{OutputValue, RpcOutputValue},
        output_values_holder::RpcOutputValuesHolder,
        stakelock::StakePoolData,
        tokens::{
            IsTokenFreezable, IsTokenUnfreezable, RPCFungibleTokenInfo, RPCIsTokenFrozen,
            RPCNonFungibleTokenInfo, RPCTokenTotalSupply, TokenId, TokenIssuance, TokenTotalSupply,
            get_referenced_token_ids_ignore_issuance,
        },
    },
    primitives::{Amount, BlockHeight, Id, Idable, id::WithId, per_thousand::PerThousand},
};
use crypto::vrf::VRFPublicKey;
use itertools::Itertools;
use rpc_description::HasValueHint;
use tx_verifier::transaction_verifier::calculate_tokens_burned_in_outputs;
use utils::ensure;
use wallet_types::{
    AccountWalletTxId, BlockInfo, WalletTx,
    utxo_types::{UtxoState, UtxoStates, get_utxo_state},
    wallet_tx::{BlockData, TxData, TxState},
    with_locked::WithLocked,
};

use crate::{WalletError, WalletResult, destination_getters::get_all_tx_output_destinations};

pub type UtxoWithTxOutput<'a> = (UtxoOutPoint, &'a TxOutput);

pub type CreatedBlockKey = (BlockHeight, Id<GenBlock>);
pub type CreatedBlock = (BlockHeight, Id<GenBlock>, PoolId);

pub struct CreatedBlocksPage {
    pub blocks: Vec<CreatedBlock>,
    pub next_cursor: Option<CreatedBlockKey>,
}

#[derive(Debug, Eq, PartialEq, Clone, serde::Serialize, serde::Deserialize, HasValueHint)]
pub struct TxInfo {
    pub id: Id<Transaction>,
    pub height: BlockHeight,
    pub timestamp: BlockTimestamp,
}

impl TxInfo {
    fn new(id: Id<Transaction>, height: BlockHeight, timestamp: BlockTimestamp) -> Self {
        Self {
            id,
            height,
            timestamp,
        }
    }
}

/// Result when adding a transaction representing if anything was changed or the tx already existed
/// in the same state and nothing changed
#[derive(Debug, Eq, PartialEq, Clone, Copy)]
pub enum TxChanged {
    No,
    Yes,
}

pub struct DelegationData {
    pub pool_id: PoolId,
    pub destination: Destination,
    pub last_nonce: Option<AccountNonce>,
    /// Last transaction that changed the delegation state.
    pub last_parent: Option<OutPointSourceId>,
    pub not_staked_yet: bool,
}

impl DelegationData {
    fn new(pool_id: PoolId, destination: Destination) -> DelegationData {
        DelegationData {
            pool_id,
            destination,
            last_nonce: None,
            last_parent: None,
            not_staked_yet: true,
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PoolData {
    pub utxo_outpoint: UtxoOutPoint,
    pub creation_block: BlockInfo,
    pub decommission_key: Destination,
    pub stake_destination: Destination,
    pub vrf_public_key: VRFPublicKey,
    pub margin_ratio_per_thousand: PerThousand,
    pub cost_per_block: Amount,
}

impl PoolData {
    fn new(
        utxo_outpoint: UtxoOutPoint,
        creation_block: BlockInfo,
        pool_data: &StakePoolData,
    ) -> Self {
        PoolData {
            utxo_outpoint,
            creation_block,
            decommission_key: pool_data.decommission_key().clone(),
            stake_destination: pool_data.staker().clone(),
            vrf_public_key: pool_data.vrf_public_key().clone(),
            margin_ratio_per_thousand: pool_data.margin_ratio_per_thousand(),
            cost_per_block: pool_data.cost_per_block(),
        }
    }
}

pub enum TokenCurrentSupplyState {
    Fixed(Amount, Amount),              // fixed to a certain amount
    Lockable(Amount), // not known in advance but can be locked once at some point in time
    Locked(#[allow(dead_code)] Amount), // Locked
    Unlimited(Amount), // limited only by the Amount data type
}

impl From<TokenTotalSupply> for TokenCurrentSupplyState {
    fn from(value: TokenTotalSupply) -> Self {
        match value {
            TokenTotalSupply::Fixed(amount) => TokenCurrentSupplyState::Fixed(amount, Amount::ZERO),
            TokenTotalSupply::Lockable => TokenCurrentSupplyState::Lockable(Amount::ZERO),
            TokenTotalSupply::Unlimited => TokenCurrentSupplyState::Unlimited(Amount::ZERO),
        }
    }
}

impl From<RPCTokenTotalSupply> for TokenCurrentSupplyState {
    fn from(value: RPCTokenTotalSupply) -> Self {
        match value {
            RPCTokenTotalSupply::Fixed { amount } => {
                TokenCurrentSupplyState::Fixed(amount, Amount::ZERO)
            }
            RPCTokenTotalSupply::Lockable => TokenCurrentSupplyState::Lockable(Amount::ZERO),
            RPCTokenTotalSupply::Unlimited => TokenCurrentSupplyState::Unlimited(Amount::ZERO),
        }
    }
}

impl TokenCurrentSupplyState {
    pub fn str_state(&self) -> &'static str {
        match self {
            Self::Unlimited(_) => "Unlimited",
            Self::Locked(_) => "Locked",
            Self::Lockable(_) => "Lockable",
            Self::Fixed(_, _) => "Fixed",
        }
    }

    #[cfg(test)]
    pub fn current_supply(&self) -> Amount {
        match self {
            Self::Unlimited(amount)
            | Self::Fixed(_, amount)
            | Self::Locked(amount)
            | Self::Lockable(amount) => *amount,
        }
    }

    pub fn check_can_mint(&self, amount: Amount) -> WalletResult<()> {
        match self {
            Self::Unlimited(_) | Self::Lockable(_) => Ok(()),
            Self::Fixed(max, current) => {
                let changed = current.add(amount).ok_or(WalletError::OutputAmountOverflow)?;
                ensure!(
                    changed <= *max,
                    WalletError::CannotMintFixedTokenSupply(*max, *current, amount)
                );
                Ok(())
            }
            Self::Locked(_) => Err(WalletError::CannotChangeLockedTokenSupply),
        }
    }

    pub fn check_can_unmint(&self, amount: Amount) -> WalletResult<()> {
        match self {
            Self::Unlimited(current) | Self::Lockable(current) | Self::Fixed(_, current) => {
                ensure!(
                    *current >= amount,
                    WalletError::CannotUnmintTokenSupply(amount, *current)
                );
                Ok(())
            }
            Self::Locked(_) => Err(WalletError::CannotChangeLockedTokenSupply),
        }
    }

    pub fn check_can_lock(&self) -> WalletResult<()> {
        match self {
            TokenCurrentSupplyState::Lockable(_) => Ok(()),
            TokenCurrentSupplyState::Unlimited(_)
            | TokenCurrentSupplyState::Fixed(_, _)
            | TokenCurrentSupplyState::Locked(_) => {
                Err(WalletError::CannotLockTokenSupply(self.str_state()))
            }
        }
    }

    fn mint(&self, amount: Amount) -> WalletResult<TokenCurrentSupplyState> {
        match self {
            TokenCurrentSupplyState::Lockable(current) => Ok(TokenCurrentSupplyState::Lockable(
                (*current + amount).ok_or(WalletError::OutputAmountOverflow)?,
            )),
            TokenCurrentSupplyState::Unlimited(current) => Ok(TokenCurrentSupplyState::Unlimited(
                (*current + amount).ok_or(WalletError::OutputAmountOverflow)?,
            )),
            TokenCurrentSupplyState::Fixed(max, current) => {
                let changed = (*current + amount).ok_or(WalletError::OutputAmountOverflow)?;
                ensure!(
                    changed <= *max,
                    WalletError::CannotMintFixedTokenSupply(*max, *current, amount)
                );
                Ok(TokenCurrentSupplyState::Fixed(*max, changed))
            }
            TokenCurrentSupplyState::Locked(_) => Err(WalletError::CannotChangeLockedTokenSupply),
        }
    }

    fn unmint(&self, amount: Amount) -> WalletResult<TokenCurrentSupplyState> {
        match self {
            TokenCurrentSupplyState::Lockable(current) => Ok(TokenCurrentSupplyState::Lockable(
                (*current - amount)
                    .ok_or(WalletError::CannotUnmintTokenSupply(amount, *current))?,
            )),
            TokenCurrentSupplyState::Unlimited(current) => Ok(TokenCurrentSupplyState::Unlimited(
                (*current - amount)
                    .ok_or(WalletError::CannotUnmintTokenSupply(amount, *current))?,
            )),
            TokenCurrentSupplyState::Fixed(max, current) => Ok(TokenCurrentSupplyState::Fixed(
                *max,
                (*current - amount)
                    .ok_or(WalletError::CannotUnmintTokenSupply(amount, *current))?,
            )),
            TokenCurrentSupplyState::Locked(_) => Err(WalletError::CannotChangeLockedTokenSupply),
        }
    }

    fn lock(&self) -> WalletResult<TokenCurrentSupplyState> {
        match self {
            TokenCurrentSupplyState::Lockable(current) => {
                Ok(TokenCurrentSupplyState::Locked(*current))
            }
            TokenCurrentSupplyState::Unlimited(_)
            | TokenCurrentSupplyState::Fixed(_, _)
            | TokenCurrentSupplyState::Locked(_) => {
                Err(WalletError::CannotLockTokenSupply(self.str_state()))
            }
        }
    }
}

pub struct OwnFungibleTokenInfo {
    frozen: TokenFreezableState,
    last_nonce: Option<AccountNonce>,
    total_supply: TokenCurrentSupplyState,
    authority: Destination,
    num_decimals: u8,
    ticker: Vec<u8>,
}

pub struct FungibleTokenInfo {
    frozen: TokenFreezableState,
    num_decimals: u8,
    ticker: Vec<u8>,
}

impl From<RPCFungibleTokenInfo> for FungibleTokenInfo {
    fn from(value: RPCFungibleTokenInfo) -> Self {
        Self {
            frozen: value.frozen.into(),
            num_decimals: value.number_of_decimals,
            ticker: value.token_ticker.into_bytes(),
        }
    }
}

pub struct NonFungibleTokenInfo {
    ticker: Vec<u8>,
}

impl From<&RPCNonFungibleTokenInfo> for NonFungibleTokenInfo {
    fn from(value: &RPCNonFungibleTokenInfo) -> Self {
        Self {
            ticker: value.metadata.ticker.as_bytes().to_vec(),
        }
    }
}

/// Token info from the Node + any unconfirmed Txs from this wallet
pub enum UnconfirmedTokenInfo {
    /// Token info owned by this wallet
    OwnFungibleToken(TokenId, OwnFungibleTokenInfo),
    /// Token info not owned by this wallet
    FungibleToken(TokenId, FungibleTokenInfo),
    /// NFT info
    NonFungibleToken(TokenId, NonFungibleTokenInfo),
}

impl UnconfirmedTokenInfo {
    pub fn token_id(&self) -> TokenId {
        match self {
            Self::OwnFungibleToken(token_id, _)
            | Self::FungibleToken(token_id, _)
            | Self::NonFungibleToken(token_id, _) => *token_id,
        }
    }

    pub fn num_decimals(&self) -> u8 {
        match self {
            Self::OwnFungibleToken(_, info) => info.num_decimals,
            Self::FungibleToken(_, info) => info.num_decimals,
            Self::NonFungibleToken(_, _) => 0,
        }
    }

    pub fn token_ticker(&self) -> &[u8] {
        match self {
            Self::OwnFungibleToken(_, info) => &info.ticker,
            Self::FungibleToken(_, info) => &info.ticker,
            Self::NonFungibleToken(_, info) => &info.ticker,
        }
    }

    pub fn check_can_be_used(&self) -> WalletResult<()> {
        match self {
            Self::OwnFungibleToken(_, state) => state.frozen.check_can_be_used(),
            Self::FungibleToken(_, state) => state.frozen.check_can_be_used(),
            Self::NonFungibleToken(_, _) => Ok(()),
        }
    }

    pub fn check_can_freeze(&self) -> WalletResult<()> {
        match self {
            Self::OwnFungibleToken(_, state) => state.frozen.check_can_freeze(),
            Self::FungibleToken(token_id, _) => {
                Err(WalletError::CannotChangeNotOwnedToken(*token_id))
            }
            Self::NonFungibleToken(token_id, _) => {
                Err(WalletError::CannotChangeNonFungibleToken(*token_id))
            }
        }
    }

    pub fn check_can_unfreeze(&self) -> WalletResult<()> {
        match self {
            Self::OwnFungibleToken(_, state) => state.frozen.check_can_unfreeze(),
            Self::FungibleToken(token_id, _) => {
                Err(WalletError::CannotChangeNotOwnedToken(*token_id))
            }
            Self::NonFungibleToken(token_id, _) => {
                Err(WalletError::CannotChangeNonFungibleToken(*token_id))
            }
        }
    }

    pub fn get_next_nonce(&self) -> WalletResult<AccountNonce> {
        match self {
            Self::OwnFungibleToken(token_id, state) => state
                .last_nonce
                .map_or(Some(AccountNonce::new(0)), |nonce| nonce.increment())
                .ok_or(WalletError::TokenIssuanceNonceOverflow(*token_id)),
            Self::FungibleToken(token_id, _) => {
                Err(WalletError::CannotChangeNotOwnedToken(*token_id))
            }
            Self::NonFungibleToken(token_id, _) => {
                Err(WalletError::CannotChangeNonFungibleToken(*token_id))
            }
        }
    }

    pub fn authority(&self) -> WalletResult<&Destination> {
        match self {
            Self::OwnFungibleToken(_, state) => Ok(&state.authority),
            Self::FungibleToken(token_id, _) => {
                Err(WalletError::CannotChangeNotOwnedToken(*token_id))
            }
            Self::NonFungibleToken(token_id, _) => {
                Err(WalletError::CannotChangeNonFungibleToken(*token_id))
            }
        }
    }

    pub fn check_can_mint(&self, amount: Amount) -> WalletResult<()> {
        match self {
            Self::OwnFungibleToken(_, state) => state.total_supply.check_can_mint(amount),
            Self::FungibleToken(token_id, _) => {
                Err(WalletError::CannotChangeNotOwnedToken(*token_id))
            }
            Self::NonFungibleToken(token_id, _) => {
                Err(WalletError::CannotChangeNonFungibleToken(*token_id))
            }
        }
    }

    pub fn check_can_unmint(&self, amount: Amount) -> WalletResult<()> {
        match self {
            Self::OwnFungibleToken(_, state) => state.total_supply.check_can_unmint(amount),
            Self::FungibleToken(token_id, _) => {
                Err(WalletError::CannotChangeNotOwnedToken(*token_id))
            }
            Self::NonFungibleToken(token_id, _) => {
                Err(WalletError::CannotChangeNonFungibleToken(*token_id))
            }
        }
    }

    pub fn check_can_lock(&self) -> WalletResult<()> {
        match self {
            Self::OwnFungibleToken(_, state) => state.total_supply.check_can_lock(),
            Self::FungibleToken(token_id, _) => {
                Err(WalletError::CannotChangeNotOwnedToken(*token_id))
            }
            Self::NonFungibleToken(token_id, _) => {
                Err(WalletError::CannotChangeNonFungibleToken(*token_id))
            }
        }
    }

    #[cfg(test)]
    pub fn current_supply(&self) -> Option<Amount> {
        match self {
            Self::OwnFungibleToken(_, state) => Some(state.total_supply.current_supply()),
            Self::FungibleToken(_, _) => None,
            Self::NonFungibleToken(_, _) => None,
        }
    }
}

pub enum TokenFreezableState {
    NotFrozen(IsTokenFreezable),
    Frozen(IsTokenUnfreezable),
}

impl From<RPCIsTokenFrozen> for TokenFreezableState {
    fn from(value: RPCIsTokenFrozen) -> Self {
        match value {
            RPCIsTokenFrozen::NotFrozen { freezable } => match freezable {
                false => Self::NotFrozen(IsTokenFreezable::No),
                true => Self::NotFrozen(IsTokenFreezable::Yes),
            },
            RPCIsTokenFrozen::Frozen { unfreezable } => match unfreezable {
                false => Self::Frozen(IsTokenUnfreezable::No),
                true => Self::Frozen(IsTokenUnfreezable::Yes),
            },
        }
    }
}

impl TokenFreezableState {
    pub fn check_can_be_used(&self) -> WalletResult<()> {
        match self {
            Self::Frozen(_) => Err(WalletError::CannotUseFrozenToken),
            Self::NotFrozen(_) => Ok(()),
        }
    }

    fn freeze(&self, is_unfreezable: IsTokenUnfreezable) -> WalletResult<Self> {
        match self {
            Self::NotFrozen(IsTokenFreezable::Yes) => Ok(Self::Frozen(is_unfreezable)),
            Self::NotFrozen(IsTokenFreezable::No) => {
                Err(WalletError::CannotFreezeNotFreezableToken)
            }
            Self::Frozen(_) => Err(WalletError::CannotFreezeAlreadyFrozenToken),
        }
    }

    pub fn check_can_freeze(&self) -> WalletResult<()> {
        match self {
            Self::NotFrozen(IsTokenFreezable::Yes) => Ok(()),
            Self::NotFrozen(IsTokenFreezable::No) => {
                Err(WalletError::CannotFreezeNotFreezableToken)
            }
            Self::Frozen(_) => Err(WalletError::CannotFreezeAlreadyFrozenToken),
        }
    }

    fn unfreeze(&self) -> WalletResult<Self> {
        match self {
            Self::Frozen(IsTokenUnfreezable::Yes) => Ok(Self::NotFrozen(IsTokenFreezable::Yes)),
            Self::Frozen(IsTokenUnfreezable::No) => Err(WalletError::CannotUnfreezeToken),
            Self::NotFrozen(_) => Err(WalletError::CannotUnfreezeANotFrozenToken),
        }
    }

    pub fn check_can_unfreeze(&self) -> WalletResult<()> {
        match self {
            Self::Frozen(IsTokenUnfreezable::Yes) => Ok(()),
            Self::Frozen(IsTokenUnfreezable::No) => Err(WalletError::CannotUnfreezeToken),
            Self::NotFrozen(_) => Err(WalletError::CannotUnfreezeANotFrozenToken),
        }
    }
}

#[derive(Debug)]
pub struct TokenIssuanceData {
    pub authority: Destination,
    pub last_nonce: Option<AccountNonce>,

    /// Last transaction that changed the token issuance state.
    pub last_parent: Option<OutPointSourceId>,

    /// unconfirmed transactions that modify the total supply or frozen state of this token
    unconfirmed_txs: BTreeSet<OutPointSourceId>,
}

impl TokenIssuanceData {
    fn new(authority: Destination) -> Self {
        Self {
            authority,
            last_nonce: None,
            last_parent: None,
            unconfirmed_txs: BTreeSet::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrderData {
    pub conclude_key: Destination,
    pub initially_asked: RpcOutputValue,
    pub initially_given: RpcOutputValue,

    /// Timestamp of order creation tx, if it is confirmed.
    pub creation_timestamp: Option<BlockTimestamp>,

    pub last_nonce: Option<AccountNonce>,
    /// Last transaction that changed the order state.
    pub last_parent: Option<OutPointSourceId>,

    pub is_concluded: bool,
    pub is_frozen: bool,
}

impl OrderData {
    pub fn new(
        conclude_key: Destination,
        initially_asked: RpcOutputValue,
        initially_given: RpcOutputValue,
        creation_timestamp: Option<BlockTimestamp>,
    ) -> Self {
        Self {
            conclude_key,
            initially_asked,
            initially_given,
            creation_timestamp,
            last_nonce: None,
            last_parent: None,
            is_concluded: false,
            is_frozen: false,
        }
    }
}

impl RpcOutputValuesHolder for OrderData {
    fn rpc_output_values_iter(&self) -> impl Iterator<Item = &RpcOutputValue> {
        [&self.initially_asked, &self.initially_given].into_iter()
    }
}

/// How the private `abandon_transaction_impl` treats a transaction whose
/// cached state is `InMempool`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaleInMempool {
    /// Refuse to touch it: the caller has not verified the transaction is
    /// gone from the mempool.
    Reject,
    /// Tolerate it: the caller has externally verified the transaction is
    /// dead, and its inputs are un-spent on rollback. Passing this for a
    /// live in-mempool transaction corrupts balance accounting until the
    /// next rescan.
    Tolerate,
}

/// A helper structure for the UTXO search.
///
/// All transactions and blocks from the DB are cached here. If a transaction
/// consumes a wallet input (send transaction) or produces a wallet output
/// (receive transaction), it's stored in the DB and cached here. To find all UTXOs,
/// all transaction/block outputs are collected. Then, from all these outputs,
/// we remove all outputs that are consumed by the same locally stored
/// transactions and blocks. Then we filter the outputs that are from our wallet
/// (can be signed) to get the final UTXO list that is ready to use.
/// In case of reorg, top blocks (and the transactions they contain) are simply removed from the DB/cache.
/// A similar approach is used by the Bitcoin Core wallet.
pub struct OutputCache {
    // Contains all txs both confirmed and unconfirmed
    txs: BTreeMap<OutPointSourceId, WalletTx>,
    // Index of cached block rewards with stake kernels. Ownership is checked on read, just
    // like for the legacy listing: it can change independently of the block reward.
    staking_blocks: BTreeSet<CreatedBlockKey>,
    // The collection contains only unconfirmed txs and their descendants.
    // E.g. if there are 3 dependant txs A -> B -> C the layout would be as follows:
    //  {A: {B, C}, B: {C}, C: {}}
    // There are certain invariants associated with it:
    //  - entries must be present in `txs`;
    //  - no confirmed txs are allowed;
    //  - confirmed tx cannot have unconfirmed parent.
    unconfirmed_descendants: BTreeMap<OutPointSourceId, BTreeSet<OutPointSourceId>>,
    // Map of consumed utxos; the value is the state of the tx that consumed the corresponding utxo.
    consumed: BTreeMap<UtxoOutPoint, TxState>,

    pools: BTreeMap<PoolId, PoolData>,
    delegations: BTreeMap<DelegationId, DelegationData>,
    token_issuance: BTreeMap<TokenId, TokenIssuanceData>,
    orders: BTreeMap<OrderId, OrderData>,
}

impl OutputCache {
    pub fn empty() -> Self {
        Self {
            txs: BTreeMap::new(),
            staking_blocks: BTreeSet::new(),
            consumed: BTreeMap::new(),
            unconfirmed_descendants: BTreeMap::new(),
            pools: BTreeMap::new(),
            delegations: BTreeMap::new(),
            token_issuance: BTreeMap::new(),
            orders: BTreeMap::new(),
        }
    }

    pub fn new(
        chain_config: &ChainConfig,
        best_block_height: BlockHeight,
        mut txs: Vec<(AccountWalletTxId, WalletTx)>,
    ) -> WalletResult<Self> {
        let mut cache = Self::empty();

        txs.sort_by(|x, y| wallet_tx_order(&x.1, &y.1));
        for (tx_id, tx) in txs {
            cache.add_tx(chain_config, best_block_height, tx_id.into_item_id(), tx)?;
        }
        Ok(cache)
    }

    pub fn txs_with_unconfirmed(&self) -> &BTreeMap<OutPointSourceId, WalletTx> {
        &self.txs
    }

    pub fn has_confirmed_transactions(&self) -> bool {
        self.txs.values().any(|tx| match tx.state() {
            TxState::Inactive(_)
            | TxState::InMempool(_)
            | TxState::Conflicted(_)
            | TxState::Abandoned => false,
            TxState::Confirmed(_, _, _) => true,
        })
    }

    pub fn get_txo(&self, outpoint: &UtxoOutPoint) -> Option<&TxOutput> {
        self.txs
            .get(&outpoint.source_id())
            .and_then(|tx| tx.outputs().get(outpoint.output_index() as usize))
    }

    /// Return an iterator over pools that haven't been decommissioned yet.
    pub fn pools_iter(&self) -> impl Iterator<Item = (&PoolId, &PoolData)> {
        self.pools
            .iter()
            .filter(|(_, pool_data)| !self.consumed.contains_key(&pool_data.utxo_outpoint))
    }

    fn is_txo_for_pool_id(pool_id_to_find: PoolId, output: &TxOutput) -> bool {
        match output {
            TxOutput::CreateStakePool(pool_id, _) | TxOutput::ProduceBlockFromStake(_, pool_id) => {
                *pool_id == pool_id_to_find
            }
            TxOutput::Burn(_)
            | TxOutput::Transfer(_, _)
            | TxOutput::IssueNft(_, _, _)
            | TxOutput::DataDeposit(_)
            | TxOutput::DelegateStaking(_, _)
            | TxOutput::LockThenTransfer(_, _, _)
            | TxOutput::CreateDelegationId(_, _)
            | TxOutput::IssueFungibleToken(_)
            | TxOutput::Htlc(_, _)
            | TxOutput::CreateOrder(_) => false,
        }
    }

    fn find_latest_utxo_for_pool(&self, pool_id: PoolId) -> Option<UtxoOutPoint> {
        self.txs
            .values()
            .flat_map(|tx| {
                tx.outputs()
                    .iter()
                    .enumerate()
                    .map(|(idx, output)| (output, UtxoOutPoint::new(tx.id(), idx as u32)))
                    .filter(move |(_output, outpoint)| !self.consumed.contains_key(outpoint))
            })
            .find_map(|(output, outpoint)| {
                Self::is_txo_for_pool_id(pool_id, output).then_some(outpoint)
            })
    }

    pub fn pool_data(&self, pool_id: PoolId) -> WalletResult<&PoolData> {
        self.pools.get(&pool_id).ok_or(WalletError::UnknownPoolId(pool_id))
    }

    pub fn delegations_iter(&self) -> impl Iterator<Item = (&DelegationId, &DelegationData)> {
        self.delegations.iter()
    }

    pub fn delegation_data(&self, delegation_id: &DelegationId) -> Option<&DelegationData> {
        self.delegations.get(delegation_id)
    }

    pub fn token_data(&self, token_id: &TokenId) -> Option<&TokenIssuanceData> {
        self.token_issuance.get(token_id)
    }

    /// Return an iterator over all orders, including concluded ones.
    pub fn orders_iter(&self) -> impl Iterator<Item = (&OrderId, &OrderData)> {
        self.orders.iter()
    }

    pub fn order_data(&self, order_id: &OrderId) -> Option<&OrderData> {
        self.orders.get(order_id)
    }

    pub fn get_token_unconfirmed_info<F: Fn(&Destination) -> bool>(
        &self,
        token_info: RPCFungibleTokenInfo,
        is_mine: F,
    ) -> WalletResult<UnconfirmedTokenInfo> {
        let token_data = match self.token_issuance.get(&token_info.token_id) {
            Some(token_data) => {
                if !is_mine(&token_data.authority) {
                    return Ok(UnconfirmedTokenInfo::FungibleToken(
                        token_info.token_id,
                        token_info.into(),
                    ));
                }
                token_data
            }
            // If it is not ours just return what is in the token_info
            None => {
                return Ok(UnconfirmedTokenInfo::FungibleToken(
                    token_info.token_id,
                    token_info.into(),
                ));
            }
        };

        let unconfirmed_txs = token_data
            .unconfirmed_txs
            .iter()
            .map(|tx_id| self.txs.get(tx_id).expect("tx must be present"))
            .sorted_by(|x, y| wallet_tx_order(x, y))
            .collect_vec();

        let mut frozen_state = token_info.frozen.into();
        let mut total_supply: TokenCurrentSupplyState = token_info.total_supply.into();
        total_supply = total_supply.mint(token_info.circulating_supply)?;
        if token_info.is_locked {
            total_supply = total_supply.lock()?;
        }

        for tx in unconfirmed_txs {
            frozen_state = apply_freeze_mutations_from_tx(frozen_state, tx, &token_info.token_id)?;
            total_supply =
                apply_total_supply_mutations_from_tx(total_supply, tx, &token_info.token_id)?;
        }

        Ok(UnconfirmedTokenInfo::OwnFungibleToken(
            token_info.token_id,
            OwnFungibleTokenInfo {
                frozen: frozen_state,
                last_nonce: token_data.last_nonce,
                total_supply,
                authority: token_data.authority.clone(),
                num_decimals: token_info.number_of_decimals,
                ticker: token_info.token_ticker.into_bytes(),
            },
        ))
    }

    pub fn update_conflicting_txs(
        &mut self,
        chain_config: &ChainConfig,
        confirmed_tx: &Transaction,
        block_id: Id<GenBlock>,
    ) -> WalletResult<Vec<(Id<Transaction>, WalletTx)>> {
        // TODO: maybe make it an enum
        struct ConflictCheck {
            frozen_token_id: Option<TokenId>,
            confirmed_account_nonce: Option<(AccountType, AccountNonce)>,
            conflicting_order_command: Option<(OrderAccountCommandTag, OrderId)>,
        }

        let conflict_checks = confirmed_tx
            .inputs()
            .iter()
            .filter_map(|input| {
                match input {
                    TxInput::Utxo(_) => {
                        // TODO: check conflicting utxo spends
                        // See https://github.com/mintlayer/mintlayer-core/issues/1875
                        None
                    }
                    TxInput::Account(outpoint) => Some(ConflictCheck {
                        frozen_token_id: None,
                        confirmed_account_nonce: Some((
                            outpoint.account().into(),
                            outpoint.nonce(),
                        )),
                        conflicting_order_command: None,
                    }),
                    TxInput::AccountCommand(nonce, cmd) => match cmd {
                        AccountCommand::MintTokens(_, _)
                        | AccountCommand::UnmintTokens(_)
                        | AccountCommand::LockTokenSupply(_)
                        | AccountCommand::ChangeTokenMetadataUri(_, _)
                        | AccountCommand::ChangeTokenAuthority(_, _)
                        | AccountCommand::UnfreezeToken(_)
                        | AccountCommand::ConcludeOrder(_)
                        | AccountCommand::FillOrder(_, _, _) => Some(ConflictCheck {
                            frozen_token_id: None,
                            confirmed_account_nonce: Some((cmd.into(), *nonce)),
                            conflicting_order_command: None,
                        }),
                        | AccountCommand::FreezeToken(token_id, _) => Some(ConflictCheck {
                            frozen_token_id: Some(*token_id),
                            confirmed_account_nonce: Some((cmd.into(), *nonce)),
                            conflicting_order_command: None,
                        }),
                    },
                    TxInput::OrderAccountCommand(cmd) => {
                        let order_id = match cmd {
                            OrderAccountCommand::FillOrder(order_id, _)
                            | OrderAccountCommand::FreezeOrder(order_id)
                            | OrderAccountCommand::ConcludeOrder(order_id) => *order_id,
                        };
                        let cmd_tag: OrderAccountCommandTag = cmd.into();
                        match cmd_tag {
                            // ConcludeOrder and FreezeOrder are exclusive: only one tx can win.
                            // Any unconfirmed tx with the same command for the same order conflicts.
                            OrderAccountCommandTag::ConcludeOrder
                            | OrderAccountCommandTag::FreezeOrder => Some(ConflictCheck {
                                frozen_token_id: None,
                                confirmed_account_nonce: None,
                                conflicting_order_command: Some((cmd_tag, order_id)),
                            }),
                            // Multiple fills for the same order can coexist.
                            OrderAccountCommandTag::FillOrder => None,
                        }
                    }
                }
            })
            .collect::<Vec<_>>();

        // Collect all conflicting txs
        let mut conflicting_txs = BTreeSet::new();

        for conflict_check in conflict_checks {
            for unconfirmed in self.unconfirmed_descendants.keys() {
                let unconfirmed_tx = self.txs.get(unconfirmed).expect("must be present");

                match unconfirmed_tx {
                    WalletTx::Tx(tx) => {
                        if let Some(frozen_token_id) = conflict_check.frozen_token_id
                            && self.violates_frozen_token(unconfirmed_tx, &frozen_token_id)
                        {
                            conflicting_txs.insert(tx.get_transaction().get_id());
                            continue;
                        }

                        if let Some((confirmed_account, confirmed_account_nonce)) =
                            conflict_check.confirmed_account_nonce
                            && confirmed_tx.get_id() != tx.get_transaction().get_id()
                            && uses_conflicting_nonce(
                                unconfirmed_tx,
                                confirmed_account,
                                confirmed_account_nonce,
                            )
                        {
                            conflicting_txs.insert(tx.get_transaction().get_id());
                            continue;
                        }

                        if let Some((confirmed_cmd_tag, confirmed_order_id)) =
                            conflict_check.conflicting_order_command
                            && confirmed_tx.get_id() != tx.get_transaction().get_id()
                            && uses_conflicting_order_command(
                                unconfirmed_tx,
                                confirmed_cmd_tag,
                                confirmed_order_id,
                            )
                        {
                            conflicting_txs.insert(tx.get_transaction().get_id());
                            continue;
                        }
                    }
                    WalletTx::Block(_) => {
                        utils::debug_panic_or_log!("Cannot be block reward");
                    }
                };
            }
        }

        // Remove all descendants of conflicting txs
        let mut conflicting_txs_with_descendants = vec![];

        // Note: `conflicting_txs` can contain not only parent txs but also children if they have their
        // own descendants.
        // Because `conflicting_txs` is a set we can't tell the order of processing, so have to track all txs
        // to avoid marking as conflicted txs that has already been marked because they are descendants.
        let mut processed_transactions = BTreeSet::new();

        for conflicting_tx in conflicting_txs {
            let tx_ids_to_rollback = self.remove_from_unconfirmed_descendants(conflicting_tx);

            // Mark conflicting tx and its descendants as Conflicting and update OutputCache data accordingly
            let mut tx_to_rollback_data = vec![];
            for tx_id in tx_ids_to_rollback.into_iter().rev() {
                if !processed_transactions.contains(&tx_id) {
                    match self.txs.entry(tx_id.into()) {
                        Entry::Occupied(mut entry) => match entry.get_mut() {
                            WalletTx::Block(_) => {
                                Err(WalletError::TransactionIdCannotMapToBlock(tx_id))
                            }
                            WalletTx::Tx(tx) => {
                                match tx.state() {
                                    TxState::Inactive(_) | TxState::InMempool(_) => {
                                        tx.set_state(TxState::Conflicted(block_id));
                                        tx_to_rollback_data.push(WalletTx::Tx(tx.clone()));
                                    }
                                    TxState::Conflicted(..)
                                    | TxState::Abandoned
                                    | TxState::Confirmed(..) => {
                                        return Err(
                                            WalletError::CannotMarkTxAsConflictedIfInState(
                                                *tx.state(),
                                            ),
                                        );
                                    }
                                }
                                conflicting_txs_with_descendants
                                    .push((tx_id, WalletTx::Tx(tx.clone())));
                                processed_transactions.insert(tx_id);
                                Ok(())
                            }
                        },
                        Entry::Vacant(_) => {
                            Err(WalletError::CannotFindDescendantTransactionWithId(tx_id))
                        }
                    }?;
                }
            }

            for tx in tx_to_rollback_data {
                self.rollback_tx_data(chain_config, &tx)?;
            }
        }

        Ok(conflicting_txs_with_descendants)
    }

    fn violates_frozen_token(&self, unconfirmed_tx: &WalletTx, frozen_token_id: &TokenId) -> bool {
        let output_uses_frozen_token = |output: &TxOutput| {
            get_referenced_token_ids_ignore_issuance(output).contains(frozen_token_id)
        };

        let order_violates_frozen_token = |order_id| {
            self.order_data(order_id).is_some_and(|data| {
                [&data.initially_asked, &data.initially_given]
                    .into_iter()
                    .any(|v| v.token_id() == Some(frozen_token_id))
            })
        };

        let in_inputs = unconfirmed_tx.inputs().iter().any(|input| match input {
            TxInput::Utxo(outpoint) => self.txs.get(&outpoint.source_id()).is_some_and(|tx| {
                match tx.outputs().get(outpoint.output_index() as usize) {
                    Some(output) => output_uses_frozen_token(output),
                    None => {
                        // A misbehaving node can provide a tx spending an outpoint that
                        // references a non-existent output index of a cached source tx.
                        // Such a tx cannot pass validation chain-side, so treat the input
                        // as not using the frozen token instead of aborting the wallet.
                        logging::log::warn!(
                            "Tx {:?} spends an out-of-range output {} of {:?}; \
                             ignoring it in the frozen token check",
                            unconfirmed_tx.id(),
                            outpoint.output_index(),
                            outpoint.source_id(),
                        );
                        false
                    }
                }
            }),
            TxInput::AccountCommand(_, cmd) => match cmd {
                AccountCommand::LockTokenSupply(token_id)
                | AccountCommand::MintTokens(token_id, _)
                | AccountCommand::FreezeToken(token_id, _)
                | AccountCommand::ChangeTokenMetadataUri(token_id, _)
                | AccountCommand::ChangeTokenAuthority(token_id, _)
                | AccountCommand::UnmintTokens(token_id) => frozen_token_id == token_id,
                AccountCommand::UnfreezeToken(_) => false, // Frozen token can be unfrozen
                AccountCommand::ConcludeOrder(order_id)
                | AccountCommand::FillOrder(order_id, _, _) => {
                    order_violates_frozen_token(order_id)
                }
            },
            TxInput::OrderAccountCommand(cmd) => match cmd {
                OrderAccountCommand::FillOrder(order_id, _)
                | OrderAccountCommand::ConcludeOrder(order_id) => {
                    order_violates_frozen_token(order_id)
                }
                OrderAccountCommand::FreezeOrder(_) => false,
            },
            TxInput::Account(_) => false,
        });

        // Note: it's possible to have a token in tx outputs but not in inputs:
        // 1) zero amount transfers don't require the token to be present in inputs;
        // 2) for a CreateOrder output the ask currency won't be present in the inputs either.
        let in_outputs = unconfirmed_tx.outputs().iter().any(output_uses_frozen_token);

        in_inputs || in_outputs
    }

    pub fn add_tx(
        &mut self,
        chain_config: &ChainConfig,
        best_block_height: BlockHeight,
        tx_id: OutPointSourceId,
        tx: WalletTx,
    ) -> WalletResult<TxChanged> {
        let existing_tx = self.txs.get(&tx_id);
        let existing_tx_already_confirmed_or_same = existing_tx.is_some_and(|existing_tx| {
            matches!(
                (existing_tx.state(), tx.state()),
                (TxState::Confirmed(_, _, _), _)
                    | (TxState::Inactive(_), TxState::Inactive(_))
                    | (TxState::Abandoned, TxState::Abandoned)
                    | (TxState::Conflicted(_), TxState::Conflicted(_))
                    | (TxState::InMempool(_), TxState::InMempool(_))
            )
        });

        if existing_tx_already_confirmed_or_same {
            return Ok(TxChanged::No);
        }

        let already_present = existing_tx.is_some_and(|tx| match tx.state() {
            TxState::Abandoned | TxState::Conflicted(_) => false,
            TxState::Confirmed(_, _, _) | TxState::InMempool(_) | TxState::Inactive(_) => true,
        });
        let is_unconfirmed = match tx.state() {
            TxState::Inactive(_)
            | TxState::InMempool(_)
            | TxState::Conflicted(_)
            | TxState::Abandoned => true,
            TxState::Confirmed(_, _, _) => false,
        };

        if is_unconfirmed {
            self.unconfirmed_descendants.entry(tx_id.clone()).or_default();
        } else {
            self.unconfirmed_descendants.remove(&tx_id);
        }

        self.update_inputs(&tx, is_unconfirmed, &tx_id, already_present)?;

        self.update_outputs(
            chain_config,
            best_block_height,
            &tx,
            get_block_info(&tx),
            already_present,
        )?;

        if let WalletTx::Block(block) = &tx
            && !block.kernel_inputs().is_empty()
        {
            self.staking_blocks.insert((block.height(), *block.block_id()));
        }
        self.txs.insert(tx_id, tx);
        Ok(TxChanged::Yes)
    }

    /// Update the pool states for a newly confirmed transaction
    fn update_outputs(
        &mut self,
        chain_config: &ChainConfig,
        best_block_height: BlockHeight,
        tx: &WalletTx,
        block_info: Option<BlockInfo>,
        already_present: bool,
    ) -> Result<(), WalletError> {
        for (idx, output) in tx.outputs().iter().enumerate() {
            match output {
                TxOutput::ProduceBlockFromStake(_, pool_id) => {
                    if let Some(pool_data) = self.pools.get_mut(pool_id) {
                        pool_data.utxo_outpoint = UtxoOutPoint::new(tx.id(), idx as u32)
                    } else {
                        return Err(WalletError::InconsistentProduceBlockFromStake(*pool_id));
                    }
                }
                TxOutput::CreateStakePool(pool_id, data) => {
                    if let Some(block_info) = block_info {
                        self.pools
                            .entry(*pool_id)
                            .and_modify(|entry| {
                                entry.utxo_outpoint = UtxoOutPoint::new(tx.id(), idx as u32)
                            })
                            .or_insert_with(|| {
                                PoolData::new(
                                    UtxoOutPoint::new(tx.id(), idx as u32),
                                    block_info,
                                    data,
                                )
                            });
                    }
                }
                TxOutput::DelegateStaking(_, delegation_id) => {
                    if block_info.is_none() {
                        continue;
                    }
                    if let Some(delegation_data) = self.delegations.get_mut(delegation_id) {
                        delegation_data.not_staked_yet = false;
                    }
                    // Else it is not ours
                }
                TxOutput::CreateDelegationId(destination, pool_id) => {
                    if block_info.is_none() {
                        continue;
                    }
                    let delegation_id = make_delegation_id(tx.inputs())?;
                    self.delegations.insert(
                        delegation_id,
                        DelegationData::new(*pool_id, destination.clone()),
                    );
                }
                | TxOutput::Burn(_)
                | TxOutput::DataDeposit(_)
                | TxOutput::Transfer(_, _)
                | TxOutput::LockThenTransfer(_, _, _)
                | TxOutput::Htlc(_, _) => {}
                TxOutput::IssueFungibleToken(issuance) => {
                    if already_present {
                        continue;
                    }
                    let issuing_height_estimate = match block_info {
                        Some(info) => info.height,
                        None => crate::wallet::checked_next_height(best_block_height)?,
                    };
                    let token_id =
                        make_token_id(chain_config, issuing_height_estimate, tx.inputs())?;
                    match issuance.as_ref() {
                        TokenIssuance::V1(data) => {
                            self.token_issuance
                                .insert(token_id, TokenIssuanceData::new(data.authority.clone()));
                        }
                    }
                }
                TxOutput::IssueNft(_, _, _) => {}
                TxOutput::CreateOrder(order_data) => {
                    let order_id = make_order_id(tx.inputs())?;
                    let initially_asked = RpcOutputValue::from_output_value(order_data.ask())
                        .ok_or(WalletError::TokenV0(tx.id()))?;
                    let initially_given = RpcOutputValue::from_output_value(order_data.give())
                        .ok_or(WalletError::TokenV0(tx.id()))?;
                    self.orders.insert(
                        order_id,
                        OrderData::new(
                            order_data.conclude_key().clone(),
                            initially_asked,
                            initially_given,
                            block_info.map(|info| info.timestamp),
                        ),
                    );
                }
            };
        }
        Ok(())
    }

    /// Update the inputs for a new transaction, mark them as consumed and update delegation account
    /// balances, token issuance states and order states.
    fn update_inputs(
        &mut self,
        tx: &WalletTx,
        is_unconfirmed: bool,
        tx_id: &OutPointSourceId,
        already_present: bool,
    ) -> Result<(), WalletError> {
        for input in tx.inputs() {
            match input {
                TxInput::Utxo(outpoint) => {
                    // A misbehaving node can provide a tx spending an outpoint that references
                    // a non-existent output index of a cached source tx. Skip caching such an
                    // impossible input: the tx cannot pass validation chain-side.
                    if self.txs.get(&outpoint.source_id()).is_some_and(|source_tx| {
                        outpoint.output_index() as usize >= source_tx.outputs().len()
                    }) {
                        logging::log::warn!(
                            "Tx {:?} spends an out-of-range output {} of {:?}; skipping the input",
                            tx_id,
                            outpoint.output_index(),
                            outpoint.source_id(),
                        );
                        continue;
                    }
                    self.consumed.insert(outpoint.clone(), tx.state());
                    if let Some(descendants) =
                        self.unconfirmed_descendants.get_mut(&outpoint.source_id())
                    {
                        ensure!(
                            is_unconfirmed,
                            OutputCacheInconsistencyError::ConfirmedTxAmongUnconfirmedDescendants(
                                tx_id.clone()
                            )
                        );
                        descendants.insert(tx_id.clone());
                    }
                }
                TxInput::Account(outpoint) => match outpoint.account() {
                    AccountSpending::DelegationBalance(delegation_id, _) => {
                        if !already_present
                            && let Some(data) = self.delegations.get_mut(delegation_id)
                        {
                            Self::update_delegation_state(
                                &mut self.unconfirmed_descendants,
                                data,
                                delegation_id,
                                outpoint.nonce(),
                                tx_id,
                            )?;
                        }
                    }
                },
                TxInput::AccountCommand(nonce, op) => match op {
                    AccountCommand::MintTokens(token_id, _)
                    | AccountCommand::UnmintTokens(token_id)
                    | AccountCommand::LockTokenSupply(token_id)
                    | AccountCommand::FreezeToken(token_id, _)
                    | AccountCommand::UnfreezeToken(token_id)
                    | AccountCommand::ChangeTokenMetadataUri(token_id, _) => {
                        if let Some(data) = self.token_issuance.get_mut(token_id) {
                            if !already_present {
                                Self::update_token_issuance_state(
                                    &mut self.unconfirmed_descendants,
                                    data,
                                    token_id,
                                    *nonce,
                                    tx_id,
                                )?;
                            }
                            if is_unconfirmed {
                                data.unconfirmed_txs.insert(tx_id.clone());
                            } else {
                                data.unconfirmed_txs.remove(tx_id);
                            }
                        }
                    }
                    AccountCommand::ChangeTokenAuthority(token_id, authority) => {
                        if let Some(data) = self.token_issuance.get_mut(token_id) {
                            if !already_present {
                                Self::update_token_issuance_state(
                                    &mut self.unconfirmed_descendants,
                                    data,
                                    token_id,
                                    *nonce,
                                    tx_id,
                                )?;
                                data.authority = authority.clone();
                            }
                            if is_unconfirmed {
                                data.unconfirmed_txs.insert(tx_id.clone());
                            } else {
                                data.unconfirmed_txs.remove(tx_id);
                            }
                        } else if !is_unconfirmed {
                            let mut data = TokenIssuanceData::new(authority.clone());
                            data.last_nonce = Some(*nonce);
                            self.token_issuance.insert(*token_id, data);
                        }
                    }
                    AccountCommand::ConcludeOrder(order_id)
                    | AccountCommand::FillOrder(order_id, _, _) => {
                        if !already_present {
                            let op_tag: AccountCommandTag = op.into();
                            let cmd_tag = if op_tag == AccountCommandTag::ConcludeOrder {
                                OrderAccountCommandTag::ConcludeOrder
                            } else {
                                OrderAccountCommandTag::FillOrder
                            };
                            if let Some(data) = self.orders.get_mut(order_id) {
                                Self::update_order_state(
                                    &mut self.unconfirmed_descendants,
                                    data,
                                    order_id,
                                    cmd_tag,
                                    Some(*nonce),
                                    tx_id,
                                )?;
                            }
                        }
                    }
                },
                TxInput::OrderAccountCommand(cmd) => match cmd {
                    OrderAccountCommand::FillOrder(order_id, _)
                    | OrderAccountCommand::FreezeOrder(order_id)
                    | OrderAccountCommand::ConcludeOrder(order_id) => {
                        if !already_present && let Some(data) = self.orders.get_mut(order_id) {
                            Self::update_order_state(
                                &mut self.unconfirmed_descendants,
                                data,
                                order_id,
                                cmd.into(),
                                None,
                                tx_id,
                            )?;
                        }
                    }
                },
            }
        }
        Ok(())
    }

    /// Update delegation state with new tx input
    fn update_delegation_state(
        unconfirmed_descendants: &mut BTreeMap<OutPointSourceId, BTreeSet<OutPointSourceId>>,
        data: &mut DelegationData,
        delegation_id: &DelegationId,
        delegation_nonce: AccountNonce,
        tx_id: &OutPointSourceId,
    ) -> Result<(), WalletError> {
        let next_nonce = data
            .last_nonce
            .map_or(Some(AccountNonce::new(0)), |nonce| nonce.increment())
            .ok_or(WalletError::DelegationNonceOverflow(*delegation_id))?;

        ensure!(
            delegation_nonce == next_nonce,
            OutputCacheInconsistencyError::InconsistentDelegationDuplicateNonce(
                *delegation_id,
                delegation_nonce
            )
        );

        data.last_nonce = Some(delegation_nonce);
        // update unconfirmed descendants
        if let Some(descendants) = data
            .last_parent
            .as_ref()
            .and_then(|parent_tx_id| unconfirmed_descendants.get_mut(parent_tx_id))
        {
            descendants.insert(tx_id.clone());
        }
        data.last_parent = Some(tx_id.clone());
        Ok(())
    }

    /// Update token issuance state with new tx input
    fn update_token_issuance_state(
        unconfirmed_descendants: &mut BTreeMap<OutPointSourceId, BTreeSet<OutPointSourceId>>,
        data: &mut TokenIssuanceData,
        token_id: &TokenId,
        token_nonce: AccountNonce,
        tx_id: &OutPointSourceId,
    ) -> Result<(), WalletError> {
        let next_nonce = data
            .last_nonce
            .map_or(Some(AccountNonce::new(0)), |nonce| nonce.increment())
            .ok_or(WalletError::TokenIssuanceNonceOverflow(*token_id))?;

        ensure!(
            token_nonce == next_nonce,
            OutputCacheInconsistencyError::InconsistentTokenIssuanceDuplicateNonce(
                *token_id,
                token_nonce
            )
        );

        data.last_nonce = Some(token_nonce);
        // update unconfirmed descendants
        if let Some(descendants) = data
            .last_parent
            .as_ref()
            .and_then(|parent_tx_id| unconfirmed_descendants.get_mut(parent_tx_id))
        {
            descendants.insert(tx_id.clone());
        }
        data.last_parent = Some(tx_id.clone());
        Ok(())
    }

    /// Update order state with new tx input
    fn update_order_state(
        unconfirmed_descendants: &mut BTreeMap<OutPointSourceId, BTreeSet<OutPointSourceId>>,
        data: &mut OrderData,
        order_id: &OrderId,
        command_tag: OrderAccountCommandTag,
        nonce: Option<AccountNonce>,
        tx_id: &OutPointSourceId,
    ) -> Result<(), WalletError> {
        if let Some(nonce) = nonce {
            let next_nonce = data
                .last_nonce
                .map_or(Some(AccountNonce::new(0)), |nonce| nonce.increment())
                .ok_or(WalletError::OrderNonceOverflow(*order_id))?;

            ensure!(
                nonce == next_nonce,
                OutputCacheInconsistencyError::InconsistentOrderDuplicateNonce(*order_id, nonce)
            );

            data.last_nonce = Some(nonce);
        }

        // update unconfirmed descendants
        if let Some(descendants) = data
            .last_parent
            .as_ref()
            .and_then(|parent_tx_id| unconfirmed_descendants.get_mut(parent_tx_id))
        {
            descendants.insert(tx_id.clone());
        }
        data.last_parent = Some(tx_id.clone());

        match command_tag {
            OrderAccountCommandTag::FillOrder => {}
            OrderAccountCommandTag::FreezeOrder => {
                ensure!(
                    !data.is_frozen,
                    OutputCacheInconsistencyError::OrderAlreadyFrozen(*order_id)
                );
                data.is_frozen = true;
            }
            OrderAccountCommandTag::ConcludeOrder => {
                ensure!(
                    !data.is_concluded,
                    OutputCacheInconsistencyError::OrderAlreadyConcluded(*order_id)
                );
                data.is_concluded = true;
            }
        }

        Ok(())
    }

    pub fn remove_confirmed_tx(
        &mut self,
        chain_config: &ChainConfig,
        tx_id: &OutPointSourceId,
    ) -> WalletResult<()> {
        if let Some(tx) = self.txs.remove(tx_id) {
            assert!(matches!(tx.state(), TxState::Confirmed(..)));
            if let WalletTx::Block(block) = &tx {
                self.staking_blocks.remove(&(block.height(), *block.block_id()));
            }
            self.rollback_tx_data(chain_config, &tx)?;
        }

        ensure!(
            !self.unconfirmed_descendants.contains_key(tx_id),
            OutputCacheInconsistencyError::ConfirmedTxAmongUnconfirmedDescendants(tx_id.clone())
        );

        Ok(())
    }

    /// Reset all transactions that are currently in-mempool to inactive state.
    ///
    /// Return an iterator of the transactions that were reset.
    pub fn reset_inmempool_txs_to_inactive(&mut self) -> impl Iterator<Item = &WalletTx> {
        self.consumed.values_mut().for_each(|tx_state| {
            tx_state.reset_inmempool_to_inactive();
        });

        self.txs
            .values_mut()
            .filter_map(|tx| tx.reset_inmempool_to_inactive().then_some(&*tx))
    }

    fn is_consumed(&self, utxo_states: UtxoStates, outpoint: &UtxoOutPoint) -> bool {
        self.consumed
            .get(outpoint)
            .is_some_and(|consumed_state| utxo_states.contains(get_utxo_state(consumed_state)))
    }

    pub fn find_unspent_unlocked_utxo(
        &self,
        utxo: &UtxoOutPoint,
        current_block_info: BlockInfo,
    ) -> WalletResult<&TxOutput> {
        let tx = self
            .txs
            .get(&utxo.source_id())
            .ok_or(WalletError::CannotFindUtxo(utxo.clone()))?;
        let tx_block_info = get_block_info(tx);
        let output = tx
            .outputs()
            .get(utxo.output_index() as usize)
            .ok_or(WalletError::CannotFindUtxo(utxo.clone()))?;

        ensure!(
            !self.is_consumed(
                UtxoState::Confirmed | UtxoState::InMempool | UtxoState::Inactive,
                utxo,
            ),
            WalletError::ConsumedUtxo(utxo.clone())
        );

        ensure!(
            is_specific_lock_state(
                WithLocked::Unlocked,
                output,
                current_block_info,
                tx_block_info,
                utxo,
            ),
            WalletError::LockedUtxo(utxo.clone())
        );

        ensure!(
            !is_v0_token_output(output),
            WalletError::TokenV0Utxo(utxo.clone())
        );

        Ok(output)
    }

    pub fn find_used_tokens(
        &self,
        current_block_info: BlockInfo,
        inputs: &[UtxoOutPoint],
    ) -> WalletResult<BTreeSet<TokenId>> {
        inputs.iter().try_fold(BTreeSet::new(), |mut token_ids, utxo| {
            let new_ids = self
                .find_unspent_unlocked_utxo(utxo, current_block_info)
                .map(get_referenced_token_ids_ignore_issuance)?;
            token_ids.extend(new_ids);

            Ok(token_ids)
        })
    }

    pub fn find_utxos(
        &self,
        current_block_info: BlockInfo,
        inputs: Vec<UtxoOutPoint>,
    ) -> WalletResult<Vec<UtxoWithTxOutput<'_>>> {
        inputs
            .into_iter()
            .map(|utxo| {
                self.find_unspent_unlocked_utxo(&utxo, current_block_info)
                    .map(|res| (utxo, res))
            })
            .collect()
    }

    pub fn utxos<F: Fn(&TxOutput) -> bool>(
        &self,
        current_block_info: BlockInfo,
        utxo_states: UtxoStates,
        locked_state: WithLocked,
        output_filter: F,
    ) -> Vec<(UtxoOutPoint, &TxOutput)> {
        self.utxos_with_states(current_block_info, utxo_states, locked_state, output_filter)
            .into_iter()
            .map(|(outpoint, output, _state)| (outpoint, output))
            .collect()
    }

    /// The shared UTXO scan pipeline behind every UTXO consumer (balances,
    /// coin selection, the RPC listings): returns the [`UtxoState`] of the
    /// transaction that created each output alongside the output itself.
    pub fn utxos_with_states<F: Fn(&TxOutput) -> bool>(
        &self,
        current_block_info: BlockInfo,
        utxo_states: UtxoStates,
        locked_state: WithLocked,
        output_filter: F,
    ) -> Vec<(UtxoOutPoint, &TxOutput, UtxoState)> {
        let output_filter = &output_filter;
        self.txs
            .values()
            .filter(|tx| is_in_state(tx, utxo_states))
            .flat_map(|tx| {
                let tx_block_info = get_block_info(tx);
                let utxo_state = get_utxo_state(&tx.state());

                tx.outputs()
                    .iter()
                    .enumerate()
                    .map(|(idx, output)| (output, UtxoOutPoint::new(tx.id(), idx as u32)))
                    .filter(move |(output, outpoint)| {
                        !self.is_consumed(utxo_states, outpoint)
                            && is_specific_lock_state(
                                locked_state,
                                output,
                                current_block_info,
                                tx_block_info,
                                outpoint,
                            )
                            && !is_v0_token_output(output)
                            && output_filter(output)
                    })
                    .map(move |(output, outpoint)| (outpoint, output, utxo_state))
            })
            .collect()
    }

    pub fn pending_transactions(&self) -> Vec<WithId<&Transaction>> {
        self.txs
            .values()
            .filter_map(|tx| match tx {
                WalletTx::Block(_) => None,
                WalletTx::Tx(tx) => match tx.state() {
                    TxState::Inactive(_) | TxState::Conflicted(_) | TxState::InMempool(_) => {
                        Some(tx.get_transaction_with_id())
                    }
                    TxState::Confirmed(_, _, _) | TxState::Abandoned => None,
                },
            })
            .collect()
    }

    pub fn mainchain_transactions(
        &self,
        destination: Option<Destination>,
        limit: usize,
    ) -> Vec<TxInfo> {
        let mut txs: Vec<&WalletTx> = self.txs.values().collect();
        txs.sort_by_key(|tx| Reverse((tx.state().block_height(), tx.state().block_order_index())));

        txs.iter()
            .filter_map(|tx| match tx {
                WalletTx::Block(_) => None,
                WalletTx::Tx(tx) => match tx.state() {
                    TxState::Confirmed(block_height, timestamp, _) => {
                        let tx_with_id = tx.get_transaction_with_id();
                        if let Some(dest) = &destination {
                            (self.destination_in_tx_outputs(&tx_with_id, dest)
                                || self.destination_in_tx_inputs(&tx_with_id, dest))
                            .then_some(TxInfo::new(tx_with_id.get_id(), *block_height, *timestamp))
                        } else {
                            Some(TxInfo::new(tx_with_id.get_id(), *block_height, *timestamp))
                        }
                    }
                    TxState::Inactive(_)
                    | TxState::Conflicted(_)
                    | TxState::InMempool(_)
                    | TxState::Abandoned => None,
                },
            })
            .take(limit)
            .collect()
    }

    /// Returns true if the destination is found in the transaction's inputs
    fn destination_in_tx_inputs(&self, tx: &WithId<&Transaction>, dest: &Destination) -> bool {
        tx.inputs().iter().any(|inp| match inp {
            TxInput::Utxo(utxo) => self
                .txs
                .get(&utxo.source_id())
                .and_then(|tx| tx.outputs().get(utxo.output_index() as usize))
                .and_then(|txo| {
                    get_all_tx_output_destinations(txo, &|pool_id| self.pools.get(pool_id))
                })
                .is_some_and(|output_dest| output_dest.contains(dest)),
            TxInput::Account(_)
            | TxInput::AccountCommand(_, _)
            | TxInput::OrderAccountCommand(_) => false,
        })
    }

    /// Returns true if the destination is found in the transaction's outputs
    fn destination_in_tx_outputs(&self, tx: &WithId<&Transaction>, dest: &Destination) -> bool {
        tx.outputs().iter().any(|txo| {
            get_all_tx_output_destinations(txo, &|pool_id| self.pools.get(pool_id))
                .is_some_and(|output_dest| output_dest.contains(dest))
        })
    }

    // Removes a tx and all its descendants from unconfirmed descendants collection.
    // Returns provided tx and all the descendants in such way that parent always comes before its
    // descendants. Returned collection contains no duplicates.
    fn remove_from_unconfirmed_descendants(
        &mut self,
        tx_id: Id<Transaction>,
    ) -> Vec<Id<Transaction>> {
        let mut all_txs = Vec::new();
        let mut all_txs_as_set = BTreeSet::new();
        let mut to_update: VecDeque<OutPointSourceId> = [tx_id.into()].into();

        while let Some(outpoint_source_id) = to_update.pop_front() {
            let tx_id = *outpoint_source_id.get_tx_id().expect("must be a transaction");
            if all_txs_as_set.insert(tx_id) {
                all_txs.push(tx_id);
            }

            if let Some(descendants) = self.unconfirmed_descendants.remove(&outpoint_source_id) {
                to_update.extend(descendants)
            }
        }

        all_txs
    }

    // After tx is removed as a result of reorg, abandoning or marking as conflicted
    // its effect on OutputCache's data fields should be rolled back
    fn rollback_tx_data(&mut self, chain_config: &ChainConfig, tx: &WalletTx) -> WalletResult<()> {
        let tx_id = tx.id();

        let tx_block_height = get_block_info(tx).map(|info| info.height);

        // Iterate in reverse to handle situations where an account is modified twice in the same tx.
        // It's currently impossible to have more than 1 account command but it's safer to use rev() anyway.
        for input in tx.inputs().iter().rev() {
            match input {
                TxInput::Utxo(outpoint) => {
                    self.consumed.remove(outpoint);
                }
                TxInput::Account(outpoint) => match outpoint.account() {
                    AccountSpending::DelegationBalance(delegation_id, _) => {
                        if let Some(data) = self.delegations.get_mut(delegation_id) {
                            data.last_nonce = outpoint.nonce().decrement();
                            data.last_parent = find_parent(&self.unconfirmed_descendants, &tx_id);
                        }
                    }
                },
                TxInput::AccountCommand(nonce, op) => match op {
                    AccountCommand::MintTokens(token_id, _)
                    | AccountCommand::UnmintTokens(token_id)
                    | AccountCommand::LockTokenSupply(token_id)
                    | AccountCommand::FreezeToken(token_id, _)
                    | AccountCommand::UnfreezeToken(token_id)
                    | AccountCommand::ChangeTokenMetadataUri(token_id, _)
                    | AccountCommand::ChangeTokenAuthority(token_id, _) => {
                        if let Some(data) = self.token_issuance.get_mut(token_id) {
                            data.last_nonce = nonce.decrement();
                            data.last_parent = find_parent(&self.unconfirmed_descendants, &tx_id);
                            data.unconfirmed_txs.remove(&tx_id);
                        }
                    }
                    AccountCommand::ConcludeOrder(order_id)
                    | AccountCommand::FillOrder(order_id, _, _) => {
                        if let Some(data) = self.orders.get_mut(order_id) {
                            data.last_nonce = nonce.decrement();
                            data.last_parent = find_parent(&self.unconfirmed_descendants, &tx_id);

                            let op_tag: AccountCommandTag = op.into();
                            if op_tag == AccountCommandTag::ConcludeOrder {
                                ensure!(data.is_concluded, OutputCacheInconsistencyError::OrderMustBeConcludedToRevertConclude(*order_id));
                                data.is_concluded = false;
                            }
                        }
                    }
                },
                TxInput::OrderAccountCommand(cmd) => match cmd {
                    OrderAccountCommand::FillOrder(order_id, _)
                    | OrderAccountCommand::FreezeOrder(order_id)
                    | OrderAccountCommand::ConcludeOrder(order_id) => {
                        if let Some(data) = self.orders.get_mut(order_id) {
                            data.last_parent = find_parent(&self.unconfirmed_descendants, &tx_id);

                            let cmd_tag: OrderAccountCommandTag = cmd.into();
                            match cmd_tag {
                                OrderAccountCommandTag::FillOrder => {}
                                OrderAccountCommandTag::FreezeOrder => {
                                    ensure!(data.is_frozen, OutputCacheInconsistencyError::OrderMustBeFrozenToRevertFreeze(*order_id));
                                    data.is_frozen = false;
                                }
                                OrderAccountCommandTag::ConcludeOrder => {
                                    ensure!(data.is_concluded, OutputCacheInconsistencyError::OrderMustBeConcludedToRevertConclude(*order_id));
                                    data.is_concluded = false;
                                }
                            }
                        }
                    }
                },
            }
        }

        for output in tx.outputs().iter().rev() {
            match output {
                TxOutput::CreateStakePool(pool_id, _) => {
                    self.pools.remove(pool_id);
                }
                TxOutput::ProduceBlockFromStake(_, pool_id) => {
                    if self.pools.contains_key(pool_id) {
                        let latest_utxo = self.find_latest_utxo_for_pool(*pool_id);
                        if let Some(pool_data) = self.pools.get_mut(pool_id) {
                            pool_data.utxo_outpoint = latest_utxo.expect("must be present");
                        }
                    }
                }
                TxOutput::CreateDelegationId(_, _) => {
                    let delegation_id = make_delegation_id(tx.inputs())?;
                    self.delegations.remove(&delegation_id);
                }
                TxOutput::IssueFungibleToken(_) => {
                    if let Some(tx_block_height) = &tx_block_height {
                        let token_id = make_token_id(chain_config, *tx_block_height, tx.inputs())?;
                        self.token_issuance.remove(&token_id);
                    } else {
                        // If the tx is not from a block, technically we don't know how the token id
                        // was generated, so we have to try removing both of them.
                        // But note that this is just a precaution - currently the wallet always
                        // creates token issuance transactions with a UTXO as the first input,
                        // in which case token_id_v0 and token_id_v1 will be identical.
                        // In the future, when the fork height plus 1000 (the reorg limit) will
                        // have been passed, we can remove the "remove(&token_id_v0)" call here.
                        let token_id_v0 =
                            make_token_id_with_version(TokenIdGenerationVersion::V0, tx.inputs())?;
                        self.token_issuance.remove(&token_id_v0);

                        let token_id_v1 =
                            make_token_id_with_version(TokenIdGenerationVersion::V1, tx.inputs())?;
                        self.token_issuance.remove(&token_id_v1);
                    }
                }
                TxOutput::CreateOrder(_) => {
                    let order_id = make_order_id(tx.inputs())?;
                    self.orders.remove(&order_id);
                }
                TxOutput::Burn(_)
                | TxOutput::Transfer(_, _)
                | TxOutput::IssueNft(_, _, _)
                | TxOutput::DataDeposit(_)
                | TxOutput::DelegateStaking(_, _)
                | TxOutput::LockThenTransfer(_, _, _)
                | TxOutput::Htlc(_, _) => {}
            }
        }

        Ok(())
    }

    /// Mark a transaction and its descendants as abandoned.
    /// Return a Vec of the transactions and the Ids that have been abandoned.
    pub fn abandon_transaction(
        &mut self,
        chain_config: &ChainConfig,
        tx_id: Id<Transaction>,
    ) -> WalletResult<Vec<(Id<Transaction>, WalletTx)>> {
        self.abandon_transaction_impl(chain_config, tx_id, StaleInMempool::Reject)
    }

    /// Same as [`Self::abandon_transaction`], but also tolerates a stale
    /// `InMempool` state. Used when pruning transactions that are known to be
    /// dead (probed missing from the mempool) but are still cached as in-mempool.
    ///
    /// # Caller obligation
    ///
    /// The caller must have verified the transaction is dead — probed missing
    /// from the mempool with its parent present and a node-observed rejection,
    /// as in `rebroadcast::reconcile` — before calling this. Tolerating a
    /// *live* in-mempool transaction corrupts balance accounting until the
    /// next rescan. Note the verification is inherently racy (the transaction
    /// could re-enter the mempool between probe and prune); such a race is
    /// self-healing — when the transaction confirms, the block scan re-adds it
    /// as a wallet transaction — but the wallet state in between is wrong.
    pub fn prune_dead_transaction(
        &mut self,
        chain_config: &ChainConfig,
        tx_id: Id<Transaction>,
    ) -> WalletResult<Vec<(Id<Transaction>, WalletTx)>> {
        self.abandon_transaction_impl(chain_config, tx_id, StaleInMempool::Tolerate)
    }

    fn abandon_transaction_impl(
        &mut self,
        chain_config: &ChainConfig,
        tx_id: Id<Transaction>,
        stale_in_mempool: StaleInMempool,
    ) -> WalletResult<Vec<(Id<Transaction>, WalletTx)>> {
        if let Some(tx) = self.txs.get(&tx_id.into()) {
            let cannot_abandon = match tx.state() {
                TxState::Confirmed(_, _, _) | TxState::Abandoned => true,
                TxState::InMempool(_) => stale_in_mempool != StaleInMempool::Tolerate,
                TxState::Inactive(_) | TxState::Conflicted(_) => false,
            };
            if cannot_abandon {
                return Err(WalletError::CannotChangeTransactionState(
                    tx.state(),
                    TxState::Abandoned,
                ));
            }
        }
        let all_abandoned = self.remove_from_unconfirmed_descendants(tx_id);
        let mut txs_to_rollback = vec![];

        let result = all_abandoned
            .iter()
            .map(|tx_id| -> WalletResult<_> {
                match self.txs.entry((*tx_id).into()) {
                    Entry::Occupied(mut entry) => match entry.get_mut() {
                        WalletTx::Block(_) => Err(WalletError::CannotFindTransactionWithId(*tx_id)),
                        WalletTx::Tx(tx) => {
                            let need_rollback = match tx.state() {
                                TxState::Inactive(_) => true,
                                TxState::Conflicted(_) => false,
                                TxState::InMempool(_) => {
                                    // A stale in-mempool transaction's inputs are marked as
                                    // spent in the cache and must be un-spent on pruning.
                                    if stale_in_mempool != StaleInMempool::Tolerate {
                                        return Err(WalletError::CannotChangeTransactionState(
                                            *tx.state(),
                                            TxState::Abandoned,
                                        ));
                                    }
                                    true
                                }
                                state @ (TxState::Confirmed(_, _, _) | TxState::Abandoned) => {
                                    return Err(WalletError::CannotChangeTransactionState(
                                        *state,
                                        TxState::Abandoned,
                                    ));
                                }
                            };

                            tx.set_state(TxState::Abandoned);

                            if need_rollback {
                                txs_to_rollback.push(WalletTx::Tx(tx.clone()));
                            }

                            Ok((*tx_id, WalletTx::Tx(tx.clone())))
                        }
                    },
                    Entry::Vacant(_) => Err(WalletError::CannotFindTransactionWithId(*tx_id)),
                }
            })
            .collect::<Result<Vec<_>, _>>()?;

        for tx in txs_to_rollback.iter().rev() {
            self.rollback_tx_data(chain_config, tx)?;
        }

        Ok(result)
    }

    pub fn get_transaction(&self, transaction_id: Id<Transaction>) -> WalletResult<&TxData> {
        match self.txs.get(&transaction_id.into()) {
            None | Some(WalletTx::Block(_)) => Err(WalletError::NoTransactionFound(transaction_id)),
            Some(WalletTx::Tx(tx)) => Ok(tx),
        }
    }

    pub fn get_created_blocks<F: Fn(&Destination) -> bool>(
        &self,
        is_mine: F,
    ) -> Vec<(BlockHeight, Id<GenBlock>, PoolId)> {
        self.txs
            .values()
            .filter_map(|wtx| match wtx {
                WalletTx::Tx(_) => None,
                WalletTx::Block(block) => self.created_block(block, &is_mine),
            })
            .collect_vec()
    }

    pub fn get_created_blocks_page<F: Fn(&Destination) -> bool>(
        &self,
        before: Option<CreatedBlockKey>,
        limit: NonZeroUsize,
        is_mine: F,
    ) -> WalletResult<CreatedBlocksPage> {
        let lookup = |&(_, id): &CreatedBlockKey| {
            let Some(WalletTx::Block(block)) = self.txs.get(&OutPointSourceId::BlockReward(id))
            else {
                unreachable!("staking block index must refer to a cached block reward");
            };
            self.created_block(block, &is_mine)
        };
        if let Some(key) = before {
            ensure!(
                self.staking_blocks.contains(&key) && lookup(&key).is_some(),
                WalletError::InvalidCreatedBlocksCursor
            );
        }

        let mut history = self
            .staking_blocks
            .range((
                Bound::Unbounded,
                before.map_or(Bound::Unbounded, Bound::Excluded),
            ))
            .rev()
            .filter_map(lookup);
        let blocks: Vec<_> = history.by_ref().take(limit.get()).collect();
        let next_cursor = if history.next().is_some() {
            let &(height, id, _) = blocks.last().expect("nonzero limit and more blocks");
            Some((height, id))
        } else {
            None
        };
        Ok(CreatedBlocksPage {
            blocks,
            next_cursor,
        })
    }

    fn created_block<F: Fn(&Destination) -> bool>(
        &self,
        block: &BlockData,
        is_mine: &F,
    ) -> Option<CreatedBlock> {
        block
            .kernel_inputs()
            .iter()
            .find_map(|inp| self.created_by_our_stake_pool(inp, is_mine))
            .map(|pool_id| (block.height(), *block.block_id(), pool_id))
    }

    fn created_by_our_stake_pool<F: Fn(&Destination) -> bool>(
        &self,
        inp: &TxInput,
        is_mine: &F,
    ) -> Option<PoolId> {
        match inp {
            TxInput::Account(_)
            | TxInput::AccountCommand(_, _)
            | TxInput::OrderAccountCommand(_) => None,
            TxInput::Utxo(outpoint) => self
                .txs
                .get(&outpoint.source_id())
                .and_then(|tx| tx.outputs().get(outpoint.output_index() as usize))
                .and_then(|out| match out {
                    TxOutput::IssueFungibleToken(_)
                    | TxOutput::CreateDelegationId(_, _)
                    | TxOutput::DelegateStaking(_, _)
                    | TxOutput::DataDeposit(_)
                    | TxOutput::IssueNft(_, _, _)
                    | TxOutput::Burn(_)
                    | TxOutput::Transfer(_, _)
                    | TxOutput::LockThenTransfer(_, _, _)
                    | TxOutput::Htlc(_, _)
                    | TxOutput::CreateOrder(_) => None,
                    TxOutput::ProduceBlockFromStake(_, pool_id)
                    | TxOutput::CreateStakePool(pool_id, _) => {
                        self.pools.get(pool_id).and_then(|pool_data| {
                            is_mine(&pool_data.stake_destination).then_some(*pool_id)
                        })
                    }
                }),
        }
    }
}

fn wallet_tx_order(x: &WalletTx, y: &WalletTx) -> std::cmp::Ordering {
    match (x.state(), y.state()) {
        (TxState::Confirmed(h1, _, idx1), TxState::Confirmed(h2, _, idx2)) => {
            (h1, idx1).cmp(&(h2, idx2))
        }
        (TxState::Confirmed(_, _, _), _) => std::cmp::Ordering::Less,
        (_, TxState::Confirmed(_, _, _)) => std::cmp::Ordering::Greater,
        (TxState::InMempool(idx1), TxState::InMempool(idx2)) => idx1.cmp(&idx2),
        (TxState::InMempool(idx1), TxState::Inactive(idx2)) => idx1.cmp(&idx2),
        (TxState::Inactive(idx1), TxState::Inactive(idx2)) => idx1.cmp(&idx2),
        (TxState::Inactive(idx1), TxState::InMempool(idx2)) => idx1.cmp(&idx2),
        (_, _) => std::cmp::Ordering::Equal,
    }
}

/// Check if the TxOutput is a v0 token
fn is_v0_token_output(output: &TxOutput) -> bool {
    match output {
        TxOutput::LockThenTransfer(out, _, _)
        | TxOutput::Transfer(out, _)
        | TxOutput::Htlc(out, _) => match out {
            OutputValue::TokenV0(_) => true,
            OutputValue::Coin(_) | OutputValue::TokenV1(_, _) => false,
        },
        TxOutput::Burn(_)
        | TxOutput::CreateStakePool(_, _)
        | TxOutput::CreateDelegationId(_, _)
        | TxOutput::DelegateStaking(_, _)
        | TxOutput::IssueNft(_, _, _)
        | TxOutput::IssueFungibleToken(_)
        | TxOutput::DataDeposit(_)
        | TxOutput::ProduceBlockFromStake(_, _)
        | TxOutput::CreateOrder(_) => false,
    }
}

/// Checks the output against the current block height and compares it with the locked_state parameter.
/// If they match, the function return true, if they don't, it returns false.
/// For example, if we would like to check that an output is locked,
/// we pass locked_state = WithLocked::Locked, and pass the output in question.
/// If the output is locked, the function returns true. Otherwise, it returns false
fn is_specific_lock_state(
    locked_state: WithLocked,
    output: &TxOutput,
    current_block_info: BlockInfo,
    tx_block_info: Option<BlockInfo>,
    outpoint: &UtxoOutPoint,
) -> bool {
    match locked_state {
        WithLocked::Any => true,
        WithLocked::Locked => {
            !valid_timelock(output, &current_block_info, &tx_block_info, outpoint)
        }
        WithLocked::Unlocked => {
            valid_timelock(output, &current_block_info, &tx_block_info, outpoint)
        }
    }
}

/// Get the block info (block height and timestamp) if the Tx is in confirmed state
fn get_block_info(tx: &WalletTx) -> Option<BlockInfo> {
    match tx.state() {
        TxState::Confirmed(height, timestamp, _) => Some(BlockInfo { height, timestamp }),
        TxState::InMempool(_)
        | TxState::Inactive(_)
        | TxState::Conflicted(_)
        | TxState::Abandoned => None,
    }
}

/// Check the TxOutput's timelock is unlocked
fn valid_timelock(
    output: &TxOutput,
    current_block_info: &BlockInfo,
    transaction_block_info: &Option<BlockInfo>,
    outpoint: &UtxoOutPoint,
) -> bool {
    output.timelock().is_none_or(|timelock| {
        transaction_block_info.as_ref().is_some_and(|transaction_block_info| {
            tx_verifier::timelock_check::check_timelock(
                &transaction_block_info.height,
                &transaction_block_info.timestamp,
                timelock,
                &current_block_info.height,
                &current_block_info.timestamp,
                outpoint,
            )
            .is_ok()
        })
    })
}

/// Check Tx is in the selected state Confirmed/Inactive/Abandoned...
fn is_in_state(tx: &WalletTx, utxo_states: UtxoStates) -> bool {
    utxo_states.contains(get_utxo_state(&tx.state()))
}

/// Find the parent tx if it is in the unconfirmed transactions
fn find_parent(
    unconfirmed_descendants: &BTreeMap<OutPointSourceId, BTreeSet<OutPointSourceId>>,
    tx_id: &OutPointSourceId,
) -> Option<OutPointSourceId> {
    unconfirmed_descendants
        .iter()
        .find_map(|(parent_id, descendants)| descendants.contains(tx_id).then_some(parent_id))
        .cloned()
}

fn apply_freeze_mutations_from_tx(
    mut frozen_state: TokenFreezableState,
    tx: &WalletTx,
    own_token_id: &TokenId,
) -> WalletResult<TokenFreezableState> {
    for inp in tx.inputs() {
        match inp {
            TxInput::Utxo(_) => {}
            TxInput::Account(acc) => match acc.account() {
                AccountSpending::DelegationBalance(_, _) => {}
            },
            TxInput::AccountCommand(_, op) => match op {
                AccountCommand::FreezeToken(token_id, is_unfreezable) => {
                    if token_id == own_token_id {
                        frozen_state = frozen_state.freeze(*is_unfreezable)?;
                    }
                }
                AccountCommand::UnfreezeToken(token_id) => {
                    if token_id == own_token_id {
                        frozen_state = frozen_state.unfreeze()?;
                    }
                }
                AccountCommand::MintTokens(_, _)
                | AccountCommand::UnmintTokens(_)
                | AccountCommand::LockTokenSupply(_)
                | AccountCommand::ChangeTokenMetadataUri(_, _)
                | AccountCommand::ChangeTokenAuthority(_, _)
                | AccountCommand::ConcludeOrder(_)
                | AccountCommand::FillOrder(_, _, _) => {}
            },
            TxInput::OrderAccountCommand(..) => {}
        }
    }

    Ok(frozen_state)
}

fn apply_total_supply_mutations_from_tx(
    mut total_supply: TokenCurrentSupplyState,
    tx: &WalletTx,
    own_token_id: &TokenId,
) -> WalletResult<TokenCurrentSupplyState> {
    for inp in tx.inputs() {
        match inp {
            TxInput::Utxo(_) => {}
            TxInput::Account(acc) => match acc.account() {
                AccountSpending::DelegationBalance(_, _) => {}
            },
            TxInput::AccountCommand(_, op) => match op {
                AccountCommand::MintTokens(token_id, amount) => {
                    if token_id == own_token_id {
                        total_supply = total_supply.mint(*amount)?;
                    }
                }
                AccountCommand::UnmintTokens(token_id) => match tx {
                    WalletTx::Tx(tx) => {
                        let total_burned =
                            calculate_tokens_burned_in_outputs(tx.get_transaction(), token_id)
                                .map_err(|_| WalletError::OutputAmountOverflow)?;
                        total_supply = total_supply.unmint(total_burned)?;
                    }
                    WalletTx::Block(_) => {}
                },
                AccountCommand::LockTokenSupply(_) => {
                    total_supply = total_supply.lock()?;
                }
                AccountCommand::FreezeToken(_, _)
                | AccountCommand::UnfreezeToken(_)
                | AccountCommand::ChangeTokenMetadataUri(_, _)
                | AccountCommand::ChangeTokenAuthority(_, _)
                | AccountCommand::ConcludeOrder(_)
                | AccountCommand::FillOrder(_, _, _) => {}
            },
            TxInput::OrderAccountCommand(..) => {}
        }
    }

    Ok(total_supply)
}

fn uses_conflicting_nonce(
    unconfirmed_tx: &WalletTx,
    confirmed_account_type: AccountType,
    confirmed_nonce: AccountNonce,
) -> bool {
    unconfirmed_tx.inputs().iter().any(|input| match input {
        TxInput::Utxo(_) | TxInput::OrderAccountCommand(_) => false,
        TxInput::AccountCommand(nonce, cmd) => {
            confirmed_account_type == cmd.into() && *nonce <= confirmed_nonce
        }
        TxInput::Account(outpoint) => {
            confirmed_account_type == outpoint.account().into()
                && outpoint.nonce() <= confirmed_nonce
        }
    })
}

fn uses_conflicting_order_command(
    unconfirmed_tx: &WalletTx,
    confirmed_cmd_tag: OrderAccountCommandTag,
    confirmed_order_id: OrderId,
) -> bool {
    unconfirmed_tx.inputs().iter().any(|input| match input {
        TxInput::OrderAccountCommand(cmd) => {
            let unconfirmed_order_id = match cmd {
                OrderAccountCommand::FillOrder(id, _)
                | OrderAccountCommand::FreezeOrder(id)
                | OrderAccountCommand::ConcludeOrder(id) => *id,
            };
            // It is only a conflict if it is the same order id
            if unconfirmed_order_id != confirmed_order_id {
                return false;
            }

            let unconfirmed_cmd_tag: OrderAccountCommandTag = cmd.into();
            match confirmed_cmd_tag {
                // Confirmed fill orders do not conflict with anything
                OrderAccountCommandTag::FillOrder => false,
                // Confirmed conclude order conflict with any other unconfirmed operation on the
                // order
                OrderAccountCommandTag::ConcludeOrder => true,
                // Confirmed Freeze order conflicts with any unconfirmed Fill or Freeze order
                OrderAccountCommandTag::FreezeOrder => match unconfirmed_cmd_tag {
                    OrderAccountCommandTag::FillOrder | OrderAccountCommandTag::FreezeOrder => true,
                    OrderAccountCommandTag::ConcludeOrder => false,
                },
            }
        }
        TxInput::Utxo(_) | TxInput::Account(_) | TxInput::AccountCommand(_, _) => false,
    })
}

#[derive(thiserror::Error, Debug, Eq, PartialEq)]
pub enum OutputCacheInconsistencyError {
    #[error("Transaction from {0:?} is confirmed and among unconfirmed descendants")]
    ConfirmedTxAmongUnconfirmedDescendants(OutPointSourceId),

    #[error("Delegation {0:x} has duplicate AccountNonce: {1}")]
    InconsistentDelegationDuplicateNonce(DelegationId, AccountNonce),

    #[error("Token {0:x} has duplicate AccountNonce: {1}")]
    InconsistentTokenIssuanceDuplicateNonce(TokenId, AccountNonce),

    #[error("Order {0:x} has duplicate AccountNonce: {1}")]
    InconsistentOrderDuplicateNonce(OrderId, AccountNonce),

    #[error("Order {0:x} is already frozen")]
    OrderAlreadyFrozen(OrderId),

    #[error("Order {0:x} is already concluded")]
    OrderAlreadyConcluded(OrderId),

    #[error("Order {0:x} must already be concluded to revert the conclusion")]
    OrderMustBeConcludedToRevertConclude(OrderId),

    #[error("Order {0:x} must already be frozen to revert the freezing")]
    OrderMustBeFrozenToRevertFreeze(OrderId),
}

#[cfg(test)]
mod tests;
