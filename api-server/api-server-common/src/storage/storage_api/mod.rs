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
    collections::{BTreeMap, BTreeSet},
    fmt::Display,
    str::FromStr,
};

use common::{
    address::Address,
    chain::{
        AccountNonce, Block, ChainConfig, DelegationId, Destination, IdCreationError, OrderId,
        PoolId, SignedTransaction, Transaction, TxOutput, UtxoOutPoint,
        block::timestamp::BlockTimestamp,
        timelock::OutputTimeLock,
        tokens::{
            IsTokenFreezable, IsTokenFrozen, IsTokenUnfreezable, NftIssuance, RPCFungibleTokenInfo,
            TokenId, TokenTotalSupply,
        },
    },
    primitives::{Amount, BlockHeight, CoinOrTokenId, Id, per_thousand::PerThousand},
};
use crypto::vrf::VRFPublicKey;
use pos_accounting::{Error as PosError, PoolData};
use serialization::{Decode, Encode};

use self::block_aux_data::{BlockAuxData, BlockWithExtraData};
use crate::streaming::{StreamEvent, StreamEventId, StreamEventReadError};

/// Hard cap on the number of live orders a single order-book query may consume;
/// both backends return at most this many entries, largest ask balance first, and
/// when the cap truncates the book, the smallest-balance orders are omitted;
/// `has_more` signals a truncated result.
pub const ORDER_BOOK_MAX_ORDERS: usize = 10_000;

pub mod block_aux_data;

#[allow(dead_code)]
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum ApiServerStorageError {
    #[error("Low level storage error: {0}")]
    LowLevelStorageError(String),
    #[error("Deserialization error: {0}")]
    DeserializationError(String),
    #[error("Storage initialization failed: {0}")]
    InitializationError(String),
    #[error("Invalid initialized state")]
    InvalidInitializedState(String),
    #[error("Acquiring connection from the pool/transaction failed with error: {0}")]
    AcquiringConnectionFailed(String),
    #[error("Read-only tx begin failed: {0}")]
    RoTxBeginFailed(String),
    #[error("Read/write tx begin failed: {0}")]
    RwTxBeginFailed(String),
    #[error("Transaction commit failed: {0}")]
    TxCommitFailed(String),
    #[error("Transaction rw rollback failed: {0}")]
    TxRwRollbackFailed(String),
    #[error("Invalid block received: {0}")]
    InvalidBlock(String),
    #[error("Addressable error")]
    AddressableError,
    #[error("Block timestamp too high: {0}")]
    TimestampTooHigh(BlockTimestamp),
    #[error("Block height too high: {0}")]
    BlockHeightTooHigh(BlockHeight),
    #[error("Tx global index too high: {0}")]
    TxGlobalIndexTooHigh(u64),
    #[error("Id creation error: {0}")]
    IdCreationError(#[from] IdCreationError),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum CoinOrTokenStatistic {
    CirculatingSupply,
    Staked,
    Burned,
    Preminted,
    /// The value currently locked in open HTLC outputs. An HTLC output is
    /// neither an address balance nor a pool/stake balance, but its value
    /// stays spendable while the contract is open, so it is tracked in its
    /// own bucket: credited when an HTLC output is created and decremented
    /// when it is spent or refunded. Without it the circulating supply would
    /// exceed the sum of the served balances by exactly the open HTLC
    /// amounts.
    OpenHtlc,
    /// The value currently locked in open order accounts. An order account
    /// holds two live balances that no served balance bucket tracks: the
    /// remaining give amount locked by the maker at creation, and the
    /// accumulated ask-currency payments of the takers' fills (released to
    /// the maker at conclusion). The bucket is credited with the give amount
    /// when the order is created, pays out the give amount and holds the ask
    /// payment on each fill, and is emptied by the conclusion; without it the
    /// circulating supply would exceed the sum of the served balances by
    /// exactly the open order amounts.
    OpenOrder,
}

impl CoinOrTokenStatistic {
    /// Order matters: the array is serialized into the `ANY($1)` statistics filter
    /// as text (via `to_string`), so it must stay in sync with the enum variants
    /// AND their string spellings.
    pub const VARIANTS: [Self; 6] = {
        // compile-time exhaustiveness guard: adding a variant without updating the
        // array below fails to compile here because this match has no wildcard
        match Self::CirculatingSupply {
            Self::CirculatingSupply
            | Self::Staked
            | Self::Burned
            | Self::Preminted
            | Self::OpenHtlc
            | Self::OpenOrder => {}
        }
        [
            Self::CirculatingSupply,
            Self::Staked,
            Self::Burned,
            Self::Preminted,
            Self::OpenHtlc,
            Self::OpenOrder,
        ]
    };
}

impl FromStr for CoinOrTokenStatistic {
    type Err = ApiServerStorageError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let statistic = match s {
            "CirculatingSupply" => Self::CirculatingSupply,
            "Staked" => Self::Staked,
            "Burned" => Self::Burned,
            "Preminted" => Self::Preminted,
            "OpenHtlc" => Self::OpenHtlc,
            "OpenOrder" => Self::OpenOrder,
            _ => {
                return Err(ApiServerStorageError::DeserializationError(format!(
                    "invalid coin or token statistic type: {s}"
                )));
            }
        };

        Ok(statistic)
    }
}

impl Display for CoinOrTokenStatistic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let str = match self {
            Self::CirculatingSupply => "CirculatingSupply",
            Self::Staked => "Staked",
            Self::Burned => "Burned",
            Self::Preminted => "Preminted",
            Self::OpenHtlc => "OpenHtlc",
            Self::OpenOrder => "OpenOrder",
        };

        f.write_str(str)
    }
}

#[derive(Debug, Eq, PartialEq, Clone, Encode, Decode)]
pub struct Delegation {
    creation_block_height: BlockHeight,
    spend_destination: Destination,
    pool_id: PoolId,
    balance: Amount,
    next_nonce: AccountNonce,
}

impl Delegation {
    pub fn new(
        creation_block_height: BlockHeight,
        spend_destination: Destination,
        pool_id: PoolId,
        balance: Amount,
        next_nonce: AccountNonce,
    ) -> Self {
        Self {
            creation_block_height,
            spend_destination,
            pool_id,
            balance,
            next_nonce,
        }
    }

    pub fn creation_block_height(&self) -> BlockHeight {
        self.creation_block_height
    }

    pub fn spend_destination(&self) -> &Destination {
        &self.spend_destination
    }

    pub fn pool_id(&self) -> &PoolId {
        &self.pool_id
    }

    pub fn balance(&self) -> &Amount {
        &self.balance
    }

    pub fn next_nonce(&self) -> &AccountNonce {
        &self.next_nonce
    }

    pub fn stake(self, rewards: Amount) -> Result<Self, ApiServerStorageError> {
        let balance = (self.balance + rewards).ok_or_else(|| {
            ApiServerStorageError::InvalidBlock("delegation balance overflow".to_string())
        })?;
        Ok(Self {
            spend_destination: self.spend_destination,
            pool_id: self.pool_id,
            balance,
            next_nonce: self.next_nonce,
            creation_block_height: self.creation_block_height,
        })
    }

    pub fn spend_share(self, amount: Amount, nonce: AccountNonce) -> Result<Self, PosError> {
        Ok(Self {
            spend_destination: self.spend_destination,
            pool_id: self.pool_id,
            balance: (self.balance - amount).ok_or(PosError::DelegationBalanceSubtractionError)?,
            next_nonce: nonce.increment().ok_or(PosError::AdditionError)?,
            creation_block_height: self.creation_block_height,
        })
    }
}

#[derive(Debug, Eq, PartialEq, Clone, Encode, Decode)]
pub struct PoolDataWithExtraInfo {
    pub pool_data: PoolData,
    pub delegations_balance: Amount,
}

impl PoolDataWithExtraInfo {
    pub fn new(pool_data: PoolData) -> Self {
        Self {
            pool_data,
            delegations_balance: Amount::ZERO,
        }
    }

    pub fn increase_delegation_balance(self, stake: Amount) -> Result<Self, ApiServerStorageError> {
        let delegations_balance = (self.delegations_balance + stake).ok_or_else(|| {
            ApiServerStorageError::InvalidBlock("pool delegations balance overflow".to_string())
        })?;
        Ok(Self {
            pool_data: self.pool_data,
            delegations_balance,
        })
    }

    pub fn decrease_delegation_balance(self, stake: Amount) -> Result<Self, PosError> {
        Ok(Self {
            pool_data: self.pool_data,
            delegations_balance: (self.delegations_balance - stake)
                .ok_or(PosError::DelegationBalanceSubtractionError)?,
        })
    }

    pub fn staker_balance(&self) -> Result<Amount, PosError> {
        self.pool_data.staker_balance()
    }

    pub fn is_decommissioned(&self) -> bool {
        self.pool_data.is_decommissioned()
    }

    pub fn decommission_destination(&self) -> &Destination {
        self.pool_data.decommission_destination()
    }

    pub fn pledge_amount(&self) -> Amount {
        self.pool_data.pledge_amount()
    }

    pub fn vrf_public_key(&self) -> &VRFPublicKey {
        self.pool_data.vrf_public_key()
    }

    pub fn cost_per_block(&self) -> Amount {
        self.pool_data.cost_per_block()
    }

    pub fn margin_ratio_per_thousand(&self) -> PerThousand {
        self.pool_data.margin_ratio_per_thousand()
    }

    pub fn decommission_pool(self) -> Self {
        Self {
            pool_data: self.pool_data.decommission_pool(),
            delegations_balance: self.delegations_balance,
        }
    }
}

/// Freezing an already frozen order means the indexed state diverged from the
/// chain (the consensus rules only allow one freeze), so callers surface it as
/// an error instead of panicking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("Attempt to freeze an already frozen order")]
pub struct OrderAlreadyFrozenError;

#[derive(Debug, Eq, PartialEq, Clone, Encode, Decode)]
pub struct Order {
    pub creation_block_height: BlockHeight,
    pub conclude_destination: Destination,

    pub give_currency: CoinOrTokenId,
    pub initially_given: Amount,
    pub give_balance: Amount,

    pub ask_currency: CoinOrTokenId,
    pub initially_asked: Amount,
    pub ask_balance: Amount,

    pub is_frozen: bool,
    // An exact fill can leave both balances zero without concluding the order.
    pub is_concluded: bool,

    pub next_nonce: AccountNonce,
}

impl Order {
    pub fn fill(
        self,
        chain_config: &ChainConfig,
        block_height: BlockHeight,
        fill_amount_in_ask_currency: Amount,
    ) -> Result<Self, ApiServerStorageError> {
        let (ask_balance, give_balance) = match chain_config
            .chainstate_upgrades()
            .version_at_height(block_height)
            .1
            .orders_version()
        {
            common::chain::OrdersVersion::V0 => (self.ask_balance, self.give_balance),
            common::chain::OrdersVersion::V1 => (self.initially_asked, self.initially_given),
        };
        let filled_amount = orders_accounting::calculate_filled_amount(
            ask_balance,
            give_balance,
            fill_amount_in_ask_currency,
        )
        .ok_or_else(|| {
            ApiServerStorageError::InvalidBlock("order fill calculation overflow".to_string())
        })?;

        let give_balance = (self.give_balance - filled_amount).ok_or_else(|| {
            ApiServerStorageError::InvalidBlock("order give balance underflow".to_string())
        })?;
        let ask_balance = (self.ask_balance - fill_amount_in_ask_currency).ok_or_else(|| {
            ApiServerStorageError::InvalidBlock("order ask balance underflow".to_string())
        })?;
        let next_nonce = self.next_nonce.increment().ok_or_else(|| {
            ApiServerStorageError::InvalidBlock("order nonce overflow".to_string())
        })?;

        Ok(Self {
            creation_block_height: self.creation_block_height,
            conclude_destination: self.conclude_destination,
            give_currency: self.give_currency,
            initially_given: self.initially_given,
            give_balance,
            ask_currency: self.ask_currency,
            initially_asked: self.initially_asked,
            ask_balance,
            is_frozen: self.is_frozen,
            is_concluded: self.is_concluded,
            next_nonce,
        })
    }

    pub fn conclude(self) -> Result<Self, ApiServerStorageError> {
        let next_nonce = self.next_nonce.increment().ok_or_else(|| {
            ApiServerStorageError::InvalidBlock("order nonce overflow".to_string())
        })?;

        Ok(Self {
            creation_block_height: self.creation_block_height,
            conclude_destination: self.conclude_destination,
            give_currency: self.give_currency,
            initially_given: self.initially_given,
            give_balance: Amount::ZERO,
            ask_currency: self.ask_currency,
            initially_asked: self.initially_asked,
            ask_balance: Amount::ZERO,
            is_frozen: self.is_frozen,
            is_concluded: true,
            next_nonce,
        })
    }

    pub fn freeze(self) -> Result<Self, OrderAlreadyFrozenError> {
        if self.is_frozen {
            return Err(OrderAlreadyFrozenError);
        }
        Ok(Self {
            creation_block_height: self.creation_block_height,
            conclude_destination: self.conclude_destination,
            give_currency: self.give_currency,
            initially_given: self.initially_given,
            give_balance: self.give_balance,
            ask_currency: self.ask_currency,
            initially_asked: self.initially_asked,
            ask_balance: self.ask_balance,
            is_frozen: true,
            is_concluded: self.is_concluded,
            next_nonce: self.next_nonce,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UtxoLock {
    UntilHeight(BlockHeight),
    UntilTime(BlockTimestamp),
}

impl UtxoLock {
    // Largest lock expiry the storage schema can represent: the postgres backend
    // stores expiries as `i64` (see `block_height_to_postgres_friendly` and
    // `block_time_to_postgres_friendly`), so saturating an out-of-range
    // consensus-valid lock to `u64::MAX` would make the write path reject it.
    // Realistic block timestamps and heights stay far below this bound, so a
    // saturated lock is still locked effectively forever.
    const MAX_REPRESENTABLE_TIMESTAMP: BlockTimestamp =
        BlockTimestamp::from_int_seconds(i64::MAX as u64);
    const MAX_REPRESENTABLE_HEIGHT: BlockHeight = BlockHeight::new(i64::MAX as u64);

    /// Saturate an expiry computation to [`Self::MAX_REPRESENTABLE_TIMESTAMP`]:
    /// `None` (arithmetic overflow) and results beyond the representable range
    /// both map to the sentinel.
    fn saturate_time(expires: Option<BlockTimestamp>) -> BlockTimestamp {
        expires
            .unwrap_or(Self::MAX_REPRESENTABLE_TIMESTAMP)
            .min(Self::MAX_REPRESENTABLE_TIMESTAMP)
    }

    /// Saturate an expiry computation to [`Self::MAX_REPRESENTABLE_HEIGHT`]:
    /// `None` (arithmetic overflow) and results beyond the representable range
    /// both map to the sentinel.
    fn saturate_height(expires: Option<BlockHeight>) -> BlockHeight {
        expires
            .unwrap_or(Self::MAX_REPRESENTABLE_HEIGHT)
            .min(Self::MAX_REPRESENTABLE_HEIGHT)
    }

    pub fn from_output_lock(
        lock: OutputTimeLock,
        block_timestamp: BlockTimestamp,
        block_height: BlockHeight,
    ) -> Self {
        match lock {
            OutputTimeLock::UntilTime(time) => {
                UtxoLock::UntilTime(time.min(Self::MAX_REPRESENTABLE_TIMESTAMP))
            }
            OutputTimeLock::UntilHeight(height) => {
                UtxoLock::UntilHeight(height.min(Self::MAX_REPRESENTABLE_HEIGHT))
            }
            OutputTimeLock::ForSeconds(time) => {
                // Consensus-valid inputs may carry unbounded lock durations; saturate to
                // the representable maximum instead of aborting (locked effectively
                // forever).
                UtxoLock::UntilTime(Self::saturate_time(block_timestamp.add_int_seconds(time)))
            }
            OutputTimeLock::ForBlockCount(height) => {
                // Consensus-valid inputs may carry unbounded lock durations; saturate to
                // the representable maximum instead of aborting (locked effectively
                // forever).
                UtxoLock::UntilHeight(Self::saturate_height(block_height.checked_add(height)))
            }
        }
    }

    pub fn into_time_and_height(self) -> (Option<BlockTimestamp>, Option<BlockHeight>) {
        match self {
            Self::UntilHeight(height) => (None, Some(height)),
            Self::UntilTime(time) => (Some(time), None),
        }
    }
}

#[derive(Debug, Clone, Encode, Decode, PartialEq, Eq)]
pub struct UtxoWithExtraInfo {
    pub output: TxOutput,
    pub token_decimals: Option<u8>,
}

impl UtxoWithExtraInfo {
    pub fn new(output: TxOutput, token_decimals: Option<u8>) -> Self {
        Self {
            output,
            token_decimals,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LockedUtxo {
    utxo: UtxoWithExtraInfo,
    lock: UtxoLock,
}

impl LockedUtxo {
    pub fn new_with_info(utxo: UtxoWithExtraInfo, lock: UtxoLock) -> Self {
        Self { utxo, lock }
    }

    pub fn new(output: TxOutput, token_decimals: Option<u8>, lock: UtxoLock) -> Self {
        Self {
            utxo: UtxoWithExtraInfo {
                output,
                token_decimals,
            },
            lock,
        }
    }

    pub fn utxo_with_extra_info(&self) -> &UtxoWithExtraInfo {
        &self.utxo
    }

    pub fn output(&self) -> &TxOutput {
        &self.utxo.output
    }

    pub fn into_output(self) -> TxOutput {
        self.utxo.output
    }

    pub fn lock(&self) -> UtxoLock {
        self.lock
    }
}

#[derive(Debug, Clone, Encode, Decode, PartialEq, Eq)]
pub struct Utxo {
    utxo: UtxoWithExtraInfo,
    spent_at_block_height: Option<BlockHeight>,
}

impl Utxo {
    pub fn new_with_info(
        utxo: UtxoWithExtraInfo,
        spent_at_block_height: Option<BlockHeight>,
    ) -> Self {
        Self {
            utxo,
            spent_at_block_height,
        }
    }

    pub fn new(
        output: TxOutput,
        token_decimals: Option<u8>,
        spent_at_block_height: Option<BlockHeight>,
    ) -> Self {
        Self {
            utxo: UtxoWithExtraInfo {
                output,
                token_decimals,
            },
            spent_at_block_height,
        }
    }

    pub fn utxo_with_extra_info(&self) -> &UtxoWithExtraInfo {
        &self.utxo
    }

    pub fn output(&self) -> &TxOutput {
        &self.utxo.output
    }

    pub fn into_output(self) -> TxOutput {
        self.utxo.output
    }

    pub fn spent_at_block_height(&self) -> Option<BlockHeight> {
        self.spent_at_block_height
    }

    pub fn spent(&self) -> bool {
        self.spent_at_block_height.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct FungibleTokenData {
    pub token_ticker: Vec<u8>,
    pub number_of_decimals: u8,
    pub metadata_uri: Vec<u8>,
    pub circulating_supply: Amount,
    pub total_supply: TokenTotalSupply,
    pub is_locked: bool,
    pub frozen: IsTokenFrozen,
    pub authority: Destination,
    pub next_nonce: AccountNonce,
}

impl FungibleTokenData {
    pub fn into_rpc_token_info(self, token_id: TokenId) -> RPCFungibleTokenInfo {
        RPCFungibleTokenInfo {
            token_id,
            token_ticker: self.token_ticker.into(),
            number_of_decimals: self.number_of_decimals,
            metadata_uri: self.metadata_uri.into(),
            circulating_supply: self.circulating_supply,
            total_supply: self.total_supply.into(),
            is_locked: self.is_locked,
            frozen: self.frozen.into(),
            authority: self.authority,
        }
    }

    fn next_token_nonce(nonce: AccountNonce) -> Result<AccountNonce, ApiServerStorageError> {
        nonce
            .increment()
            .ok_or_else(|| ApiServerStorageError::InvalidBlock("token nonce overflow".to_string()))
    }

    pub fn mint_tokens(
        mut self,
        amount: Amount,
        nonce: AccountNonce,
    ) -> Result<Self, ApiServerStorageError> {
        self.circulating_supply = (self.circulating_supply + amount).ok_or_else(|| {
            ApiServerStorageError::InvalidBlock("token circulating supply overflow".to_string())
        })?;
        self.next_nonce = Self::next_token_nonce(nonce)?;
        Ok(self)
    }

    pub fn unmint_tokens(
        mut self,
        amount: Amount,
        nonce: AccountNonce,
    ) -> Result<Self, ApiServerStorageError> {
        self.circulating_supply = (self.circulating_supply - amount).ok_or_else(|| {
            ApiServerStorageError::InvalidBlock("token circulating supply underflow".to_string())
        })?;
        self.next_nonce = Self::next_token_nonce(nonce)?;
        Ok(self)
    }

    pub fn freeze(
        mut self,
        is_token_unfreezable: IsTokenUnfreezable,
        nonce: AccountNonce,
    ) -> Result<Self, ApiServerStorageError> {
        self.frozen = IsTokenFrozen::Yes(is_token_unfreezable);
        self.next_nonce = Self::next_token_nonce(nonce)?;
        Ok(self)
    }

    pub fn unfreeze(mut self, nonce: AccountNonce) -> Result<Self, ApiServerStorageError> {
        self.frozen = IsTokenFrozen::No(IsTokenFreezable::Yes);
        self.next_nonce = Self::next_token_nonce(nonce)?;
        Ok(self)
    }

    pub fn lock(mut self, nonce: AccountNonce) -> Result<Self, ApiServerStorageError> {
        self.is_locked = true;
        self.next_nonce = Self::next_token_nonce(nonce)?;
        Ok(self)
    }

    pub fn change_authority(
        mut self,
        authority: Destination,
        nonce: AccountNonce,
    ) -> Result<Self, ApiServerStorageError> {
        self.authority = authority;
        self.next_nonce = Self::next_token_nonce(nonce)?;
        Ok(self)
    }

    pub fn change_metadata_uri(
        mut self,
        metadata_uri: Vec<u8>,
        nonce: AccountNonce,
    ) -> Result<Self, ApiServerStorageError> {
        self.metadata_uri = metadata_uri;
        self.next_nonce = Self::next_token_nonce(nonce)?;
        Ok(self)
    }
}

#[derive(Debug, Clone)]
pub struct NftWithOwner {
    pub nft: NftIssuance,
    pub owner: Option<Destination>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct TxAdditionalInfo {
    pub fee: Amount,
    pub input_utxos: Vec<Option<TxOutput>>,
    pub token_decimals: BTreeMap<TokenId, u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct TransactionInfo {
    pub tx: SignedTransaction,
    pub additional_info: TxAdditionalInfo,
}

#[derive(Debug, Clone)]
pub struct TransactionWithBlockInfo {
    pub tx_info: TransactionInfo,
    pub block_aux: BlockAuxData,
    pub tx_global_index: u64,
}

pub struct PoolBlockStats {
    pub block_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockInfo {
    pub block: BlockWithExtraData,
    pub height: Option<BlockHeight>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmountWithDecimals {
    pub amount: Amount,
    pub decimals: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenTransaction {
    pub tx_global_index: u64,
    pub tx_id: Id<Transaction>,
}

#[async_trait::async_trait]
pub trait ApiServerStorageRead: Sync {
    async fn is_initialized(&self) -> Result<bool, ApiServerStorageError>;

    async fn get_storage_version(&self) -> Result<Option<u32>, ApiServerStorageError>;

    async fn get_address_balance(
        &self,
        address: &str,
        coin_or_token_id: CoinOrTokenId,
    ) -> Result<Option<Amount>, ApiServerStorageError>;

    /// Returns up to `len` holders of the asset with the largest balances, ordered by
    /// the balance (descending, ties broken by the address in descending BYTE order);
    /// keyset (cursor) pagination, the cursor is the (address, amount) of the last
    /// returned holder, exclusive, with the amount encoded as a plain atom-count
    /// string (`into_atoms().to_string()`) — not a decimal/fixed-point form.
    /// Addresses with a zero balance are excluded.
    async fn get_top_address_amounts(
        &self,
        coin_or_token_id: CoinOrTokenId,
        len: u32,
        cursor: Option<(String, Amount)>,
    ) -> Result<Vec<(String, Amount)>, ApiServerStorageError>;

    async fn get_address_balances(
        &self,
        address: &str,
    ) -> Result<BTreeMap<CoinOrTokenId, AmountWithDecimals>, ApiServerStorageError>;

    async fn get_address_locked_balance(
        &self,
        address: &str,
        coin_or_token_id: CoinOrTokenId,
    ) -> Result<Option<Amount>, ApiServerStorageError>;

    /// Returns at most `max_rows` transaction ids of the address, newest blocks
    /// first, so one read cannot make the backend materialize and transfer the
    /// complete history of a hot address. The web listing reads `max_rows + 1`
    /// and reports the overflow as a `truncated` response flag.
    async fn get_address_transactions(
        &self,
        address: &str,
        max_rows: u32,
    ) -> Result<Vec<Id<Transaction>>, ApiServerStorageError>;

    /// Returns a page of transaction IDs that reference this `token_id`, limited to `len` entries
    /// and starting `offset` entries into the full, newest-first list for the token. An offset
    /// greater than or equal to the number of transactions for the token yields an empty page.
    /// As with the other offset-paginated queries, the cost of a request grows linearly with the
    /// offset.
    async fn get_token_transactions(
        &self,
        token_id: TokenId,
        len: u32,
        offset: u64,
    ) -> Result<Vec<TokenTransaction>, ApiServerStorageError>;

    async fn get_best_block(&self) -> Result<BlockAuxData, ApiServerStorageError>;

    /// The height through which the secondary history tables (address and
    /// token transaction listings) are known to be complete. `None` means no
    /// scan has deferred them, i.e. they are complete wherever they exist.
    /// See `set_secondary_indexed_height`.
    async fn secondary_indexed_height(&self) -> Result<Option<BlockHeight>, ApiServerStorageError>;

    /// The transaction global indices of all transactions whose owning block
    /// is the main-chain block at `block_height`, in ascending index order.
    /// Used by the secondary-index backfill to stamp token transaction rows
    /// with the same indices the live scan assigned.
    async fn get_block_transaction_indices(
        &self,
        block_height: BlockHeight,
    ) -> Result<Vec<(Id<Transaction>, u64)>, ApiServerStorageError>;

    async fn get_latest_blocktimestamps(
        &self,
    ) -> Result<Vec<BlockTimestamp>, ApiServerStorageError>;

    async fn get_block(
        &self,
        block_id: Id<Block>,
    ) -> Result<Option<BlockInfo>, ApiServerStorageError>;

    async fn get_block_aux_data(
        &self,
        block_id: Id<Block>,
    ) -> Result<Option<BlockAuxData>, ApiServerStorageError>;

    // Note:
    // 1) The input time range is inclusive on both ends.
    // 2) The returned heights won't include the genesis height normally.
    // However, if there are no blocks on the mainchain in the specified time range (except genesis),
    // the function will return (0, 0).
    async fn get_block_range_from_time_range(
        &self,
        time_range: (BlockTimestamp, BlockTimestamp),
    ) -> Result<(BlockHeight, BlockHeight), ApiServerStorageError>;

    async fn get_delegation(
        &self,
        delegation_id: DelegationId,
    ) -> Result<Option<Delegation>, ApiServerStorageError>;

    /// Returns at most `max_rows` delegations of the pool (the ones with the
    /// smallest delegation ids), so one read cannot make the backend materialize
    /// and transfer the complete delegation set of a hot pool. The web listing
    /// reads `max_rows + 1` and reports the overflow as a `truncated` flag.
    async fn get_pool_delegations(
        &self,
        pool_id: PoolId,
        max_rows: u32,
    ) -> Result<BTreeMap<DelegationId, Delegation>, ApiServerStorageError>;

    async fn get_main_chain_block_id(
        &self,
        block_height: BlockHeight,
    ) -> Result<Option<Id<Block>>, ApiServerStorageError>;

    async fn get_pool_data(
        &self,
        pool_id: PoolId,
    ) -> Result<Option<PoolDataWithExtraInfo>, ApiServerStorageError>;

    /// Point-in-time variant of [`Self::get_pool_data`]: returns the pool state as of
    /// `block_height`, i.e. the latest history row with `block_height <= block_height`.
    ///
    /// Replay code must use this instead of [`Self::get_pool_data`]: connecting a block
    /// at height `h` must never observe state written by blocks above `h`, otherwise
    /// rewards get credited on top of future state and the accumulated balances
    /// silently drift from the chain.
    async fn get_pool_data_at_or_below_height(
        &self,
        pool_id: PoolId,
        block_height: BlockHeight,
    ) -> Result<Option<PoolDataWithExtraInfo>, ApiServerStorageError>;

    /// Point-in-time variant of [`Self::get_delegation`]: returns the delegation state
    /// as of `block_height`, i.e. the latest history row with
    /// `block_height <= block_height`.
    async fn get_delegation_at_or_below_height(
        &self,
        delegation_id: DelegationId,
        block_height: BlockHeight,
    ) -> Result<Option<Delegation>, ApiServerStorageError>;

    /// Point-in-time variant of [`Self::get_pool_delegations`]: for every delegation
    /// of the pool, its latest history row with `block_height <= block_height`.
    async fn get_pool_delegations_at_or_below_height(
        &self,
        pool_id: PoolId,
        block_height: BlockHeight,
    ) -> Result<BTreeMap<DelegationId, Delegation>, ApiServerStorageError>;

    async fn get_pool_block_stats(
        &self,
        pool_id: PoolId,
        block_range: (BlockHeight, BlockHeight),
    ) -> Result<Option<PoolBlockStats>, ApiServerStorageError>;

    async fn get_latest_pool_data(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<(PoolId, PoolDataWithExtraInfo)>, ApiServerStorageError>;

    /// Keyset (cursor) pagination of the pool listing by creation height (descending);
    /// the cursor is the (creation height, pool id) of the last returned pool, exclusive.
    /// Returns the creation height of each pool alongside its id and data.
    async fn get_latest_pool_data_before(
        &self,
        len: u32,
        cursor: Option<(BlockHeight, PoolId)>,
    ) -> Result<Vec<(BlockHeight, PoolId, PoolDataWithExtraInfo)>, ApiServerStorageError>;

    async fn get_pool_data_with_largest_staker_balance(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<(PoolId, PoolDataWithExtraInfo)>, ApiServerStorageError>;

    #[allow(clippy::type_complexity)]
    async fn get_transaction_with_block(
        &self,
        transaction_id: Id<Transaction>,
    ) -> Result<Option<(Option<BlockAuxData>, TransactionInfo)>, ApiServerStorageError>;

    #[allow(clippy::type_complexity)]
    async fn get_transaction(
        &self,
        transaction_id: Id<Transaction>,
    ) -> Result<Option<(Id<Block>, TransactionInfo)>, ApiServerStorageError>;

    async fn get_transactions_with_block_info(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<TransactionWithBlockInfo>, ApiServerStorageError>;

    async fn get_transactions_with_block_info_before_tx_global_index(
        &self,
        len: u32,
        tx_global_index: u64,
    ) -> Result<Vec<TransactionWithBlockInfo>, ApiServerStorageError>;

    async fn get_last_transaction_global_index(&self)
    -> Result<Option<u64>, ApiServerStorageError>;

    async fn get_utxo(&self, outpoint: UtxoOutPoint)
    -> Result<Option<Utxo>, ApiServerStorageError>;

    /// (experimental) Fetch multiple UTXOs in one round trip, preserving the
    /// input order. The default implementation loops over `get_utxo`; backends
    /// override it with a single batched query.
    async fn get_utxos(
        &self,
        outpoints: &[UtxoOutPoint],
    ) -> Result<Vec<Option<Utxo>>, ApiServerStorageError> {
        let mut result = Vec::with_capacity(outpoints.len());
        for outpoint in outpoints {
            result.push(self.get_utxo(outpoint.clone()).await?);
        }
        Ok(result)
    }

    /// Each listing returns at most `max_rows` UTXOs of the address (a
    /// deterministic subset in outpoint order), so one read cannot make the
    /// backend materialize and transfer the complete UTXO set of a hot address.
    /// The web listings read `max_rows + 1` and report the overflow as a
    /// `truncated` response flag.
    async fn get_address_available_utxos(
        &self,
        address: &str,
        max_rows: u32,
    ) -> Result<Vec<(UtxoOutPoint, UtxoWithExtraInfo)>, ApiServerStorageError>;

    async fn get_address_all_utxos(
        &self,
        address: &str,
        max_rows: u32,
    ) -> Result<Vec<(UtxoOutPoint, UtxoWithExtraInfo)>, ApiServerStorageError>;

    /// Returns the locked UTXOs whose lock expires at `block_height` or whose
    /// time lock crossed between the two median times.
    ///
    /// Retention note: expired rows are kept (never purged at expiry) by
    /// design. The row is the replay source for the unlock transition: a
    /// reorg that disconnects blocks above the expiry height rolls the
    /// balance moves and the unlocked UTXO rows back, and reconnecting the
    /// expiry block re-drives them from this query. Deleting expired rows
    /// would permanently lose the unlock (the balance would stay locked and
    /// the UTXO unservable), so rows are only removed by the reorg cleanup
    /// above the lock's creation height. This holds for already-consumed
    /// locks too: the rollback also deletes the unlocked UTXO row stamped at
    /// the expiry height, and re-driving the unlock is what lets the
    /// reconnected spending block consume it again.
    async fn get_locked_utxos_until_now(
        &self,
        block_height: BlockHeight,
        time_range: (BlockTimestamp, BlockTimestamp),
    ) -> Result<Vec<(UtxoOutPoint, UtxoWithExtraInfo)>, ApiServerStorageError>;

    /// Returns at most `max_rows` delegations whose spend destination is
    /// `address` (a deterministic subset in delegation-id order), so one read
    /// cannot make the backend materialize and transfer the complete delegation
    /// set of a hot address. The web listing reads `max_rows + 1` and reports
    /// the overflow as a `truncated` response flag.
    async fn get_delegations_from_address(
        &self,
        address: &Destination,
        max_rows: u32,
    ) -> Result<Vec<(DelegationId, Delegation)>, ApiServerStorageError>;

    async fn get_fungible_tokens_by_authority(
        &self,
        authority: Destination,
    ) -> Result<Vec<TokenId>, ApiServerStorageError>;

    async fn get_fungible_token_issuance(
        &self,
        token_id: TokenId,
    ) -> Result<Option<FungibleTokenData>, ApiServerStorageError>;

    /// Point-in-time variant of [`Self::get_fungible_token_issuance`]: returns the token
    /// issuance state as of `block_height`, i.e. the latest history row with
    /// `block_height <= block_height`.
    async fn get_fungible_token_issuance_at_or_below_height(
        &self,
        token_id: TokenId,
        block_height: BlockHeight,
    ) -> Result<Option<FungibleTokenData>, ApiServerStorageError>;

    async fn get_nft_token_issuance(
        &self,
        token_id: TokenId,
    ) -> Result<Option<NftWithOwner>, ApiServerStorageError>;

    async fn get_token_num_decimals(
        &self,
        token_id: TokenId,
    ) -> Result<Option<u8>, ApiServerStorageError>;

    async fn get_token_ids(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<TokenId>, ApiServerStorageError>;

    async fn get_token_ids_by_ticker(
        &self,
        len: u32,
        offset: u64,
        ticker: &str,
    ) -> Result<Vec<TokenId>, ApiServerStorageError>;

    async fn get_statistic(
        &self,
        statistic: CoinOrTokenStatistic,
        coin_or_token_id: CoinOrTokenId,
    ) -> Result<Option<Amount>, ApiServerStorageError>;

    async fn get_all_statistic(
        &self,
        coin_or_token_id: CoinOrTokenId,
    ) -> Result<BTreeMap<CoinOrTokenStatistic, Amount>, ApiServerStorageError>;

    async fn get_order(&self, order_id: OrderId) -> Result<Option<Order>, ApiServerStorageError>;

    /// Point-in-time variant of [`Self::get_order`]: returns the order state as of
    /// `block_height`, i.e. the latest history row with `block_height <= block_height`.
    async fn get_order_at_or_below_height(
        &self,
        order_id: OrderId,
        block_height: BlockHeight,
    ) -> Result<Option<Order>, ApiServerStorageError>;

    async fn get_all_orders(
        &self,
        len: u32,
        offset: u64,
    ) -> Result<Vec<(OrderId, Order)>, ApiServerStorageError>;

    /// Unconcluded orders, including frozen and fully filled orders. Seek strictly
    /// below (creation height, canonical encoded order id) in descending byte order.
    async fn get_orders_by_destination(
        &self,
        destination: &Destination,
        before: Option<(BlockHeight, String)>,
        len: u32,
    ) -> Result<Vec<(OrderId, Order)>, ApiServerStorageError>;

    async fn get_orders_for_trading_pair(
        &self,
        pair: (CoinOrTokenId, CoinOrTokenId),
        len: u32,
        offset: u64,
    ) -> Result<Vec<(OrderId, Order)>, ApiServerStorageError>;

    /// Remaining balances of the live (not concluded, not frozen) orders of a trading
    /// pair, as (ask_balance, give_balance) pairs; the price of each order is derived
    /// from these in the web layer. At most [`ORDER_BOOK_MAX_ORDERS`] entries
    /// are returned, ordered by ask balance (descending, ties broken by the order id
    /// in descending byte order); `has_more` reports whether the cap truncated the
    /// book (the entries with the largest ask balance are returned; when the cap
    /// truncates the book, the smallest-balance orders are omitted).
    async fn get_order_book_entries(
        &self,
        ask_currency: CoinOrTokenId,
        give_currency: CoinOrTokenId,
    ) -> Result<(Vec<(Amount, Amount)>, bool), ApiServerStorageError>;

    /// Read the stream events with an id greater than `last_seen_id`, in ascending id order.
    ///
    /// Note: backends that don't support stream events simply return an empty list.
    async fn read_stream_events_after(
        &self,
        _last_seen_id: StreamEventId,
    ) -> Result<Vec<(StreamEventId, StreamEvent)>, StreamEventReadError> {
        Ok(Vec::new())
    }

    /// The id of the most recently committed stream event, if any.
    ///
    /// Note: backends that don't support stream events simply return `None`.
    async fn latest_stream_event_id(&self) -> Result<Option<StreamEventId>, ApiServerStorageError> {
        Ok(None)
    }
}

#[async_trait::async_trait]
pub trait ApiServerStorageWrite: ApiServerStorageRead {
    /// Upgrade one batch of schema 31 order history. Commit and check the version
    /// again before starting the scanner. Never fall back to a reset on failure.
    async fn upgrade_order_index(&mut self) -> Result<(), ApiServerStorageError> {
        Err(ApiServerStorageError::InitializationError(
            "Order index migration not supported by this backend".to_owned(),
        ))
    }

    async fn reinitialize_storage(
        &mut self,
        chain_config: &ChainConfig,
    ) -> Result<(), ApiServerStorageError>;

    async fn del_address_balance_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    async fn del_address_locked_balance_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    async fn del_address_transactions_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    async fn del_token_transactions_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    /// Records that the secondary history tables are complete through
    /// `block_height` inclusive. Maintained by the scan (lagging while fast
    /// catch-up defers history rows) and by the backfill pass; rolled back on
    /// reorg disconnects together with the rows it describes.
    async fn set_secondary_indexed_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    /// Stores the balance under the string encoding carried by the given address:
    /// scanning constructs addresses via `Address::new`, so the stored encoding is
    /// the canonical one, which the byte-ordered tie-break comparison of the
    /// top-addresses listing relies on.
    async fn set_address_balance_at_height(
        &mut self,
        address: &Address<Destination>,
        amount: Amount,
        coin_or_token_id: CoinOrTokenId,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    async fn set_address_locked_balance_at_height(
        &mut self,
        address: &Address<Destination>,
        amount: Amount,
        coin_or_token_id: CoinOrTokenId,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    async fn set_address_transactions_at_height(
        &mut self,
        address: &str,
        transaction_ids: BTreeSet<Id<Transaction>>,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    /// Sets the `token_id`–`transaction_id` pair at the specified `block_height` along with the
    /// `tx_global_index`.
    /// If the pair already exists at that `block_height`, the `tx_global_index` is updated.
    async fn set_token_transaction_at_height(
        &mut self,
        token_id: TokenId,
        transaction_id: Id<Transaction>,
        block_height: BlockHeight,
        tx_global_index: u64,
    ) -> Result<(), ApiServerStorageError>;

    async fn set_mainchain_block(
        &mut self,
        block_id: Id<Block>,
        block_height: BlockHeight,
        block: &BlockWithExtraData,
    ) -> Result<(), ApiServerStorageError>;

    async fn set_delegation_at_height(
        &mut self,
        delegation_id: DelegationId,
        delegation: &Delegation,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    async fn set_transaction(
        &mut self,
        transaction_id: Id<Transaction>,
        tx_global_index: u64,
        owning_block: Id<Block>,
        transaction: &TransactionInfo,
    ) -> Result<(), ApiServerStorageError>;

    async fn set_block_aux_data(
        &mut self,
        block_id: Id<Block>,
        block_aux_data: &BlockAuxData,
    ) -> Result<(), ApiServerStorageError>;

    /// Deletes the transactions owned by the main-chain blocks above
    /// `block_height`; part of the reorg rollback.
    ///
    /// Note: the disconnected blocks are identified through their main-chain
    /// heights, which `del_main_chain_blocks_above_height` clears, so this must
    /// be called before it (see `disconnect_tables_above_height`).
    async fn del_transactions_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    /// Deletes the aux data of the main-chain blocks above `block_height`;
    /// part of the reorg rollback.
    ///
    /// Note: the same ordering constraint as `del_transactions_above_height`.
    async fn del_block_aux_data_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    async fn del_main_chain_blocks_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    async fn set_pool_data_at_height(
        &mut self,
        pool_id: PoolId,
        pool_data: &PoolDataWithExtraInfo,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    async fn del_delegations_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    async fn del_pools_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    async fn set_utxo_at_height(
        &mut self,
        outpoint: UtxoOutPoint,
        utxo: Utxo,
        addresses: &[&str],
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    async fn set_locked_utxo_at_height(
        &mut self,
        outpoint: UtxoOutPoint,
        utxo: LockedUtxo,
        addresses: &[&str],
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    async fn del_utxo_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    /// Deletes the locked UTXOs created above `block_height` (the reorg
    /// cleanup). Rows at or below `block_height` are retained even when their
    /// lock has already expired: see `get_locked_utxos_until_now` for the
    /// retention semantics.
    async fn del_locked_utxo_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    async fn set_fungible_token_issuance(
        &mut self,
        token_id: TokenId,
        block_height: BlockHeight,
        issuance: FungibleTokenData,
    ) -> Result<(), ApiServerStorageError>;

    async fn set_fungible_token_data(
        &mut self,
        token_id: TokenId,
        block_height: BlockHeight,
        data: FungibleTokenData,
    ) -> Result<(), ApiServerStorageError>;

    async fn set_nft_token_issuance(
        &mut self,
        token_id: TokenId,
        block_height: BlockHeight,
        issuance: NftIssuance,
        owner: &Destination,
    ) -> Result<(), ApiServerStorageError>;

    /// Sets the owner of an already-issued NFT at `block_height`, inserting a
    /// new versioned issuance row (or updating the row at this height) that
    /// carries the latest issuance payload and the given owner. The scan
    /// tracks the current owner with this write in transaction/output order;
    /// address balance writes do not derive it implicitly.
    /// An unknown `token_id` is ignored, mirroring the reads that serve `None`
    /// for unissued tokens.
    async fn set_nft_token_owner(
        &mut self,
        token_id: TokenId,
        block_height: BlockHeight,
        owner: Option<&Destination>,
    ) -> Result<(), ApiServerStorageError>;

    async fn del_token_issuance_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    async fn del_nft_issuance_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    async fn del_coin_or_token_decimals_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    async fn set_statistic(
        &mut self,
        statistic: CoinOrTokenStatistic,
        coin_or_token_id: CoinOrTokenId,
        block_height: BlockHeight,
        amount: Amount,
    ) -> Result<(), ApiServerStorageError>;

    async fn del_statistics_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    async fn set_order_at_height(
        &mut self,
        order_id: OrderId,
        order: &Order,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    async fn del_orders_above_height(
        &mut self,
        block_height: BlockHeight,
    ) -> Result<(), ApiServerStorageError>;

    /// Append an event to the stream event log and return the assigned event id.
    ///
    /// The event becomes visible to readers only after the enclosing transaction has been
    /// committed, which is what guarantees that an event is never observed before the data it
    /// refers to.
    ///
    /// Note: backends that don't support stream events silently drop the event and return a
    /// dummy id.
    async fn append_stream_event(
        &mut self,
        _event: &StreamEvent,
    ) -> Result<StreamEventId, ApiServerStorageError> {
        Ok(0)
    }

    /// Request a notification to be delivered to stream event listeners when (and only when) the
    /// enclosing transaction commits, signaling that all events up to `last_event_id` are
    /// available.
    ///
    /// Note: backends that don't support stream event notifications silently do nothing; listeners
    /// are expected to poll for new events as a fallback anyway.
    async fn notify_new_stream_events(
        &mut self,
        _last_event_id: StreamEventId,
    ) -> Result<(), ApiServerStorageError> {
        Ok(())
    }

    /// Delete the stream events that fell out of the retention window.
    ///
    /// Note: backends that don't support stream events silently do nothing.
    async fn prune_stream_events(&mut self) -> Result<(), ApiServerStorageError> {
        Ok(())
    }
}

#[async_trait::async_trait]
pub trait ApiServerTransactionRw: ApiServerStorageWrite + ApiServerStorageRead {
    async fn commit(self) -> Result<(), ApiServerStorageError>;
    async fn rollback(self) -> Result<(), ApiServerStorageError>;
}

#[async_trait::async_trait]
pub trait ApiServerTransactionRo: ApiServerStorageRead {
    /// Pin a consistent snapshot before the first read of a multi-query page.
    async fn pin_snapshot(&self) -> Result<(), ApiServerStorageError>;

    async fn close(self) -> Result<(), ApiServerStorageError>;
}

#[async_trait::async_trait]
pub trait Transactional<'tx> {
    /// Associated read-only transaction type.
    type TransactionRo: ApiServerTransactionRo + Send + 'tx;

    /// Associated read-write transaction type.
    type TransactionRw: ApiServerTransactionRw + Send + 'tx;

    /// Start a read-only transaction.
    async fn transaction_ro<'db: 'tx>(
        &'db self,
    ) -> Result<Self::TransactionRo, ApiServerStorageError>;

    /// Start a read-write transaction.
    async fn transaction_rw<'db: 'tx>(
        &'db mut self,
    ) -> Result<Self::TransactionRw, ApiServerStorageError>;
}

pub trait ApiServerStorage: for<'tx> Transactional<'tx> + Send + Sync {}

#[cfg(test)]
mod tests {
    use super::*;
    use common::primitives::{BlockHeight, H256, per_thousand::PerThousand};
    use crypto::vrf::{VRFKeyKind, VRFPrivateKey};
    use test_utils::random::{Seed, make_seedable_rng};

    fn test_delegation(balance: Amount) -> Delegation {
        Delegation::new(
            BlockHeight::new(1),
            Destination::AnyoneCanSpend,
            PoolId::new(H256::zero()),
            balance,
            AccountNonce::new(7),
        )
    }

    /// Regression: spending more than the delegation balance must return an error,
    /// not panic - a stale scanner state must not take the whole scanner down.
    #[test]
    fn spend_share_underflow_returns_error() {
        let delegation = test_delegation(Amount::from_atoms(100));
        let err = delegation
            .spend_share(Amount::from_atoms(101), AccountNonce::new(8))
            .expect_err("underflow must be an error");
        assert!(matches!(err, PosError::DelegationBalanceSubtractionError));
    }

    #[test]
    fn spend_share_exact_balance_succeeds_and_bumps_nonce() {
        let delegation = test_delegation(Amount::from_atoms(100));
        let spent = delegation
            .spend_share(Amount::from_atoms(100), AccountNonce::new(8))
            .expect("exact spend must succeed");
        assert_eq!(spent.balance(), &Amount::ZERO);
        assert_eq!(spent.next_nonce(), &AccountNonce::new(9));
    }

    /// The `VARIANTS` array is serialized into the postgres `ANY($1)` statistics
    /// filter as text and the rows are parsed back with `from_str` (see the
    /// comment on `VARIANTS`), so every variant's `Display` spelling must
    /// round-trip through `FromStr`: a drift would make the historical rows
    /// unparseable or silently unmatched by the filter.
    #[test]
    fn coin_or_token_statistic_spelling_roundtrips() {
        for variant in CoinOrTokenStatistic::VARIANTS {
            assert_eq!(
                CoinOrTokenStatistic::from_str(&variant.to_string()),
                Ok(variant)
            );
        }
    }

    #[test]
    fn decrease_delegation_balance_underflow_returns_error() {
        let mut rng = make_seedable_rng(Seed::from(1u64));
        let (_, vrf_public_key) = VRFPrivateKey::new_from_rng(&mut rng, VRFKeyKind::Schnorrkel);
        let pool_data = PoolDataWithExtraInfo::new(PoolData::new(
            Destination::AnyoneCanSpend,
            Amount::from_atoms(1_000),
            Amount::ZERO,
            vrf_public_key,
            PerThousand::new(0).unwrap(),
            Amount::ZERO,
        ));
        let err = pool_data
            .decrease_delegation_balance(Amount::from_atoms(1))
            .expect_err("underflow must be an error");
        assert!(matches!(err, PosError::DelegationBalanceSubtractionError));
    }

    /// Consensus-valid inputs may carry unbounded lock durations or direct
    /// until-values beyond the storage schema's `i64` range, so locks must
    /// saturate to the largest schema-representable expiry (locked effectively
    /// forever) instead of panicking or producing an unwritable value.
    #[test]
    fn utxo_lock_from_output_lock_saturates_on_overflow() {
        let block_timestamp = BlockTimestamp::from_int_seconds(1);
        let block_height = BlockHeight::new(1);
        let max_representable_timestamp = BlockTimestamp::from_int_seconds(i64::MAX as u64);
        let max_representable_height = BlockHeight::new(i64::MAX as u64);

        // arithmetic overflow saturates to the representable maximum
        assert_eq!(
            UtxoLock::from_output_lock(
                OutputTimeLock::ForSeconds(u64::MAX),
                block_timestamp,
                block_height,
            ),
            UtxoLock::UntilTime(max_representable_timestamp),
        );
        assert_eq!(
            UtxoLock::from_output_lock(
                OutputTimeLock::ForBlockCount(u64::MAX),
                block_timestamp,
                block_height,
            ),
            UtxoLock::UntilHeight(max_representable_height),
        );

        // a direct until-value beyond the representable range is clamped
        assert_eq!(
            UtxoLock::from_output_lock(
                OutputTimeLock::UntilTime(BlockTimestamp::from_int_seconds(u64::MAX)),
                block_timestamp,
                block_height,
            ),
            UtxoLock::UntilTime(max_representable_timestamp),
        );
        assert_eq!(
            UtxoLock::from_output_lock(
                OutputTimeLock::UntilHeight(BlockHeight::new(u64::MAX)),
                block_timestamp,
                block_height,
            ),
            UtxoLock::UntilHeight(max_representable_height),
        );

        // a sum that fits u64 but exceeds the representable range is clamped
        assert_eq!(
            UtxoLock::from_output_lock(
                OutputTimeLock::ForSeconds(1),
                BlockTimestamp::from_int_seconds(i64::MAX as u64),
                block_height,
            ),
            UtxoLock::UntilTime(max_representable_timestamp),
        );

        // in-range locks are preserved as-is
        assert_eq!(
            UtxoLock::from_output_lock(
                OutputTimeLock::UntilTime(block_timestamp),
                block_timestamp,
                block_height,
            ),
            UtxoLock::UntilTime(block_timestamp),
        );
        assert_eq!(
            UtxoLock::from_output_lock(
                OutputTimeLock::UntilHeight(block_height),
                block_timestamp,
                block_height,
            ),
            UtxoLock::UntilHeight(block_height),
        );
    }

    #[test]
    fn storage_model_arithmetic_overflow_and_underflow_return_errors() {
        use common::{
            chain::{
                config::create_unit_test_config,
                tokens::{IsTokenFreezable, IsTokenFrozen, TokenTotalSupply},
            },
            primitives::{H256, per_thousand::PerThousand},
        };
        use crypto::{
            key::{KeyKind, PrivateKey},
            vrf::{VRFKeyKind, VRFPrivateKey},
        };
        use test_utils::random::Seed;

        let mut rng = test_utils::random::make_seedable_rng(Seed(42));
        let (_, pk) = PrivateKey::new_from_rng(&mut rng, KeyKind::Secp256k1Schnorr);
        let (_, vrf_pk) = VRFPrivateKey::new_from_rng(&mut rng, VRFKeyKind::Schnorrkel);
        let chain_config = create_unit_test_config();

        let delegation = Delegation::new(
            BlockHeight::new(1),
            Destination::AnyoneCanSpend,
            PoolId::new(H256::zero()),
            Amount::MAX,
            AccountNonce::new(0),
        );
        assert!(matches!(
            delegation.stake(Amount::from_atoms(1)),
            Err(ApiServerStorageError::InvalidBlock(_))
        ));

        let mut pool_data = PoolDataWithExtraInfo::new(PoolData::new(
            Destination::PublicKey(pk),
            Amount::from_atoms(100),
            Amount::ZERO,
            vrf_pk,
            PerThousand::new(0).unwrap(),
            Amount::ZERO,
        ));
        pool_data.delegations_balance = Amount::MAX;
        assert!(matches!(
            pool_data.increase_delegation_balance(Amount::from_atoms(1)),
            Err(ApiServerStorageError::InvalidBlock(_))
        ));

        let order = Order {
            creation_block_height: BlockHeight::new(1),
            conclude_destination: Destination::AnyoneCanSpend,
            initially_asked: Amount::from_atoms(10),
            initially_given: Amount::from_atoms(10),
            ask_balance: Amount::from_atoms(10),
            ask_currency: CoinOrTokenId::Coin,
            give_balance: Amount::from_atoms(10),
            give_currency: CoinOrTokenId::Coin,
            is_frozen: false,
            is_concluded: false,
            next_nonce: AccountNonce::new(u64::MAX),
        };
        assert!(matches!(
            order.clone().fill(&chain_config, BlockHeight::new(1), Amount::from_atoms(1)),
            Err(ApiServerStorageError::InvalidBlock(_))
        ));
        assert!(matches!(
            order.conclude(),
            Err(ApiServerStorageError::InvalidBlock(_))
        ));

        let token = FungibleTokenData {
            token_ticker: b"TKN".to_vec(),
            number_of_decimals: 2,
            metadata_uri: vec![],
            circulating_supply: Amount::MAX,
            total_supply: TokenTotalSupply::Unlimited,
            is_locked: false,
            frozen: IsTokenFrozen::No(IsTokenFreezable::Yes),
            authority: Destination::AnyoneCanSpend,
            next_nonce: AccountNonce::new(0),
        };
        assert!(matches!(
            token.clone().mint_tokens(Amount::from_atoms(1), AccountNonce::new(0)),
            Err(ApiServerStorageError::InvalidBlock(_))
        ));

        let empty_token = FungibleTokenData {
            circulating_supply: Amount::ZERO,
            ..token
        };
        assert!(matches!(
            empty_token.unmint_tokens(Amount::from_atoms(1), AccountNonce::new(0)),
            Err(ApiServerStorageError::InvalidBlock(_))
        ));
    }
}
