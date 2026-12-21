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

pub mod currency_grouper;
mod output_cache;
pub mod transaction_list;
mod utxo_selector;

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    num::NonZeroUsize,
    ops::{Add, Sub},
    sync::Arc,
};

use itertools::{Itertools, izip};

use common::{
    Uint256,
    address::{Address, RpcAddress, pubkeyhash::PublicKeyHash},
    chain::{
        AccountCommand, AccountNonce, AccountOutPoint, AccountSpending, Block, ChainConfig,
        Currency, DelegationId, Destination, GenBlock, OrderAccountCommand, OrderId, OrdersVersion,
        PoolId, RpcOrderInfo, SignedTransaction, Transaction, TxInput, TxOutput, UtxoOutPoint,
        block::timestamp::BlockTimestamp,
        classic_multisig::ClassicMultisigChallenge,
        htlc::{HashedTimelockContract, HtlcSecret},
        make_token_id,
        output_value::{OutputValue, RpcOutputValue},
        signature::inputsig::authorize_hashed_timelock_contract_spend::AuthorizedHashedTimelockContractSpendTag,
        tokens::{
            IsTokenUnfreezable, NftIssuance, NftIssuanceV0, RPCFungibleTokenInfo, TokenId,
            TokenIssuance,
        },
    },
    primitives::{
        Amount, BlockHeight, Id,
        id::{H256, Idable, WithId},
    },
    size_estimation::{
        DestinationInfoProvider, input_signature_size, input_signature_size_from_destination,
        input_signatures_size_from_destinations, inputs_encoded_size, outputs_encoded_size,
        tx_size_with_num_inputs_and_outputs,
    },
};
use consensus::PoSGenerateBlockInputData;
use crypto::{
    key::{
        PrivateKey, PublicKey,
        extended::ExtendedPublicKey,
        hdkd::{child_number::ChildNumber, u31::U31},
    },
    vrf::VRFPublicKey,
};
use mempool::{FeeRate, MempoolConfig};
use serialization::hex_encoded::HexEncoded;
use utils::{ensure, iter::CloneableExactSizeIterator};
use wallet_storage::{
    StoreTxRw, WalletStorageReadLocked, WalletStorageReadUnlocked, WalletStorageWriteLocked,
    WalletStorageWriteUnlocked,
};
use wallet_types::{
    AccountId, AccountInfo, AccountWalletCreatedTxId, AccountWalletTxId, BlockInfo, KeyPurpose,
    KeychainUsageState, WalletTx,
    account_id::AccountPrefixedId,
    account_info::{StandaloneAddressDetails, StandaloneAddresses},
    partially_signed_transaction::PartiallySignedTransaction,
    utxo_types::{UtxoState, UtxoStates, UtxoType, UtxoTypes, get_utxo_type},
    wallet_tx::{BlockData, TxData, TxState},
    with_locked::WithLocked,
};

use crate::{
    SendRequest, WalletError, WalletResult,
    account::output_cache::StaleInMempool,
    account::utxo_selector::{OutputGroup, select_coins_preferring_confirmed},
    destination_getters::{HtlcSpendingCondition, get_tx_output_destination},
    key_chain::{AccountKeyChains, KeyChainError, VRFAccountKeyChains},
    send_request::{
        IssueNftArguments, SelectedInputs, StakePoolCreationArguments,
        StakePoolCreationResolvedArguments, make_address_output,
        make_address_output_from_delegation, make_address_output_token,
        make_decommission_stake_pool_output, make_mint_token_outputs, make_stake_output,
        make_unmint_token_outputs,
    },
    wallet::WalletPoolsFilter,
    wallet_events::{WalletEvents, WalletEventsNoOp},
};

use self::{
    output_cache::{OutputCache, TokenIssuanceData},
    transaction_list::{TransactionList, get_transaction_list},
    utxo_selector::{PayFee, SelectionResult},
};

pub use self::{
    output_cache::{
        CreatedBlock, CreatedBlockKey, CreatedBlocksPage, DelegationData, OrderData,
        OutputCacheInconsistencyError, OwnFungibleTokenInfo, PoolData, TxChanged, TxInfo,
        UnconfirmedTokenInfo, UtxoWithTxOutput,
    },
    utxo_selector::{CoinSelectionAlgo, UtxoSelectorError},
};

#[derive(Debug, Clone, Copy)]
pub struct CurrentFeeRate {
    pub current_fee_rate: FeeRate,
    pub consolidate_fee_rate: FeeRate,
}

#[derive(Debug)]
pub enum TransactionToSign {
    Tx(Transaction),
    Partial(PartiallySignedTransaction),
}

impl TransactionToSign {
    pub fn to_hex(self) -> String {
        match self {
            Self::Tx(tx) => HexEncoded::new(tx).to_string(),
            Self::Partial(tx) => HexEncoded::new(tx).to_string(),
        }
    }
}

pub struct Account<K> {
    chain_config: Arc<ChainConfig>,
    key_chain: K,
    output_cache: OutputCache,
    account_info: AccountInfo,
}

impl<K: AccountKeyChains> Account<K> {
    /// Create a new account by providing a key chain
    pub fn new(
        chain_config: Arc<ChainConfig>,
        db_tx: &mut impl WalletStorageWriteLocked,
        key_chain: K,
        name: Option<String>,
    ) -> WalletResult<Self> {
        let account_id = key_chain.get_account_id();

        let account_info = AccountInfo::new(
            &chain_config,
            key_chain.account_index(),
            key_chain.account_public_key().clone(),
            key_chain.lookahead_size(),
            name,
        );

        db_tx.set_account(&account_id, &account_info)?;
        db_tx.set_account_unconfirmed_tx_counter(&account_id, 0)?;

        let output_cache = OutputCache::empty();

        let mut account = Account {
            chain_config,
            key_chain,
            output_cache,
            account_info,
        };

        account.scan_genesis(db_tx, &WalletEventsNoOp)?;

        Ok(account)
    }

    pub fn load_from_database(
        chain_config: Arc<ChainConfig>,
        db_tx: &impl WalletStorageReadLocked,
        id: &AccountId,
    ) -> WalletResult<Self> {
        let mut account_infos = db_tx.get_accounts_info()?;
        let account_info =
            account_infos.remove(id).ok_or(KeyChainError::NoAccountFound(id.clone()))?;

        let key_chain = K::load_from_database(chain_config.clone(), db_tx, id, &account_info)?;

        let txs = db_tx.get_transactions(&key_chain.get_account_id())?;
        let output_cache =
            OutputCache::new(chain_config.as_ref(), account_info.best_block_height(), txs)?;

        Ok(Account {
            chain_config,
            key_chain,
            output_cache,
            account_info,
        })
    }

    pub fn key_chain(&self) -> &K {
        &self.key_chain
    }

    pub fn find_used_tokens(
        &self,
        input_utxos: &[UtxoOutPoint],
        median_time: BlockTimestamp,
    ) -> WalletResult<BTreeSet<TokenId>> {
        let current_block_info = BlockInfo {
            height: self.account_info.best_block_height(),
            timestamp: median_time,
        };
        self.output_cache.find_used_tokens(current_block_info, input_utxos)
    }

    // Note: the default selection algo depends on whether input_utxos are empty.
    // TODO: utxo selection algorithm must be improved, so that it avoids creating transaction
    // clusters that violate the corresponding mempool limits. Bitcoin's `AutomaticCoinSelection`
    // may be used as an inspiration, e.g. we may want to:
    // *) prefer confirmed utxos is general;
    // *) prefer utxos that have fewer unconfirmed dependencies;
    // *) take into account the number of confirmations, especially for utxos coming from a
    //    different wallet.
    // Also note that at the moment of writing this mempool only considers utxo-based relations to
    // determine tx clusters. But this will be fixed in the (hopefully near) future, and all
    // dependencies will be considered (e.g. the account-based ones and things like order creation
    // vs order commands). The new algorithm will have to take this into account as well.
    // See https://github.com/mintlayer/mintlayer-core/issues/2066.
    #[allow(clippy::too_many_arguments)]
    pub fn select_inputs_for_send_request(
        &mut self,
        mut request: SendRequest,
        input_utxos: SelectedInputs,
        selection_algo: Option<CoinSelectionAlgo>,
        mut change_addresses: BTreeMap<Currency, Address<Destination>>,
        db_tx: &mut impl WalletStorageWriteLocked,
        median_time: BlockTimestamp,
        fee_rates: CurrentFeeRate,
        order_info: Option<BTreeMap<OrderId, &RpcOrderInfo>>,
        mempool_config: &MempoolConfig,
    ) -> WalletResult<SendRequest> {
        // TODO: allow to pay fees with different currency?
        let pay_fee_with_currency = Currency::Coin;

        let mut preselected_inputs = group_preselected_inputs(
            &request,
            fee_rates.current_fee_rate,
            &self.chain_config,
            self.account_info.best_block_height(),
            Some(self),
            order_info,
        )?;

        let mut output_currency_amounts = currency_grouper::group_outputs_with_issuance_fee(
            request.outputs().iter(),
            |&output| output,
            |grouped: &mut Amount, _, new_amount| -> WalletResult<()> {
                *grouped = grouped.add(new_amount).ok_or(WalletError::OutputAmountOverflow)?;
                Ok(())
            },
            Amount::ZERO,
            &self.chain_config,
            self.account_info.best_block_height(),
        )?;

        // update output currency amount with burn requirements of preselected inputs
        preselected_inputs
            .amounts
            .iter()
            .filter_map(|(currency, input)| {
                (input.burn > Amount::ZERO).then_some((currency, input.burn))
            })
            .try_for_each(|(currency, burn)| -> WalletResult<()> {
                let entry = output_currency_amounts.entry(*currency).or_insert(Amount::ZERO);
                *entry = (*entry + burn).ok_or(WalletError::OutputAmountOverflow)?;
                Ok(())
            })?;

        let (utxos, confirmed_utxos, selection_algo) = if input_utxos.is_empty() {
            let utxo_types = UtxoType::Transfer | UtxoType::LockThenTransfer | UtxoType::IssueNft;
            let utxos = self.get_utxos(
                utxo_types,
                median_time,
                UtxoState::Confirmed | UtxoState::InMempool | UtxoState::Inactive,
                WithLocked::Unlocked,
            );
            // Prefer confirmed utxos during selection: spending an unconfirmed utxo forms a
            // mempool cluster, which is size limited, so building on top of confirmed utxos
            // reduces the chance of producing a tx that the mempool would reject (see issue
            // #2066). The confirmed-only set is tried first, with a fallback to the full set.
            //
            // The confirmed-only query filters by the state of the transaction that produced
            // an utxo, and its state mask is also used to decide whether an utxo has already
            // been consumed. That mask alone would therefore re-admit utxos of confirmed
            // transactions that the wallet has already spent in its own pending (in-mempool)
            // or evicted transactions. Intersecting with the full set keeps the confirmed
            // pool a subset of it, so such utxos stay excluded from selection.
            let confirmed_utxos = {
                let full_outpoints: BTreeSet<_> =
                    utxos.iter().map(|(outpoint, _)| outpoint.clone()).collect();
                self.get_utxos(
                    utxo_types,
                    median_time,
                    UtxoState::Confirmed.into(),
                    WithLocked::Unlocked,
                )
                .into_iter()
                .filter(|(outpoint, _)| full_outpoints.contains(outpoint))
                .collect()
            };
            (
                utxos,
                Some(confirmed_utxos),
                selection_algo.unwrap_or(CoinSelectionAlgo::Randomize),
            )
        } else {
            let selection_algo = selection_algo.unwrap_or(CoinSelectionAlgo::UsePreselected);
            let utxos = match input_utxos {
                SelectedInputs::Utxos(input_utxos) => {
                    let current_block_info = BlockInfo {
                        height: self.account_info.best_block_height(),
                        timestamp: median_time,
                    };
                    self.output_cache.find_utxos(current_block_info, input_utxos)?
                }
                SelectedInputs::Inputs(ref inputs) => {
                    inputs.iter().map(|(outpoint, utxo)| (outpoint.clone(), utxo)).collect()
                }
            };
            (utxos, None, selection_algo)
        };

        let current_fee_rate = fee_rates.current_fee_rate;
        let mut utxos_by_currency =
            self.utxo_output_groups_by_currency(fee_rates, &pay_fee_with_currency, utxos)?;
        let mut confirmed_utxos_by_currency = confirmed_utxos
            .map(|confirmed_utxos| {
                self.utxo_output_groups_by_currency(
                    fee_rates,
                    &pay_fee_with_currency,
                    confirmed_utxos,
                )
            })
            .transpose()?;

        let amount_to_be_paid_in_currency_with_fees =
            output_currency_amounts.remove(&pay_fee_with_currency).unwrap_or(Amount::ZERO);

        let mut total_fees_not_paid = Amount::ZERO;
        let mut total_tx_size = 0;

        let mut get_or_create_change_destination = |currency| -> WalletResult<_> {
            match change_addresses.remove(currency) {
                None => {
                    let address = self.key_chain.next_unused_address(db_tx, KeyPurpose::Change)?.1;
                    Ok(address.into_object())
                }
                Some(address) => Ok(address.into_object()),
            }
        };

        // The maximum possible size for a tx. ChainConfig::max_tx_size_for_mempool() is the
        // absolute limit, but a transaction cannot be bigger than the cluster size limit.
        // TODO: currently this value is only passed to select_coins, but the actual tx size
        // may become bigger after change is added (also, select_coins will ignore the passed value
        // in the `CoinSelectionAlgo::UsePreselected` case). This should probably be fixed as a part
        // of a general utxo selection revamp, see the TODO at the top of this function.
        let max_tx_size = std::cmp::min(
            self.chain_config.max_tx_size_for_mempool(),
            *mempool_config.max_cluster_size_bytes,
        );

        let mut selected_inputs: BTreeMap<_, _> = output_currency_amounts
            .iter()
            .map(|(currency, output_amount)| -> WalletResult<_> {
                let utxos = utxos_by_currency.remove(currency).unwrap_or(vec![]);
                let confirmed_utxos = confirmed_utxos_by_currency
                    .as_mut()
                    .map(|by_currency| by_currency.remove(currency).unwrap_or_default());
                let preselected_amount = preselected_inputs
                    .amounts
                    .remove(currency)
                    .map_or(Amount::ZERO, |inputs| inputs.amount);

                let change_address = get_or_create_change_destination(currency)?;
                let (size_of_change, cost_of_change) = output_change_size_and_fees(
                    current_fee_rate,
                    currency,
                    change_address.clone(),
                )?;

                let selection_result = select_coins_preferring_confirmed(
                    confirmed_utxos,
                    utxos,
                    output_amount.sub(preselected_amount).unwrap_or(Amount::ZERO),
                    PayFee::DoNotPayFeeWithThisCurrency,
                    // TODO: change this to cost_of_change calculated in this currency
                    // when we allow paying fees with different currency
                    Amount::ZERO,
                    selection_algo,
                    max_tx_size,
                )?;

                total_tx_size += selection_result.get_weight();

                total_fees_not_paid = (total_fees_not_paid + selection_result.get_total_fees())
                    .ok_or(WalletError::OutputAmountOverflow)?;

                let preselected_change =
                    (preselected_amount - *output_amount).unwrap_or(Amount::ZERO);
                let selection_result = selection_result.add_change(preselected_change)?;
                let change_amount = selection_result.get_change();
                if change_amount > Amount::ZERO {
                    total_fees_not_paid = (total_fees_not_paid + cost_of_change)
                        .ok_or(WalletError::OutputAmountOverflow)?;
                    total_tx_size += size_of_change;

                    let change_output = match currency {
                        Currency::Coin => make_address_output(change_address, change_amount),
                        Currency::Token(token_id) => {
                            make_address_output_token(change_address, change_amount, *token_id)
                        }
                    };
                    request.add_outputs([change_output]);
                }

                Ok((*currency, selection_result))
            })
            .try_collect()?;

        let utxos = utxos_by_currency.remove(&pay_fee_with_currency).unwrap_or(vec![]);
        let confirmed_utxos = confirmed_utxos_by_currency
            .as_mut()
            .map(|by_currency| by_currency.remove(&pay_fee_with_currency).unwrap_or_default());

        let num_inputs = selected_inputs
            .values()
            .map(SelectionResult::num_selected_inputs)
            .sum::<usize>()
            + request.inputs().len();
        let max_possible_num_inputs =
            num_inputs + utxos.iter().map(|group| group.outputs.len()).sum::<usize>();

        let num_change_outputs = selected_inputs
            .values()
            .filter(|selection_result| selection_result.get_change() > Amount::ZERO)
            .count();
        let tx_outputs_size =
            // +1 output for the possible change output for pay_fee_with_currency
            tx_size_with_num_inputs_and_outputs(request.outputs().len() + num_change_outputs + 1, max_possible_num_inputs)?
                + outputs_encoded_size(request.outputs());
        let tx_outputs_fee: Amount = current_fee_rate
            .compute_fee(tx_outputs_size)
            .map_err(|_| UtxoSelectorError::AmountArithmeticError)?
            .into();

        let preselected_amount = preselected_inputs
            .amounts
            .remove(&pay_fee_with_currency)
            .map_or(Amount::ZERO, |inputs| inputs.amount);

        total_tx_size += tx_outputs_size + preselected_inputs.total_input_sizes;

        total_fees_not_paid =
            (total_fees_not_paid + tx_outputs_fee).ok_or(WalletError::OutputAmountOverflow)?;
        total_fees_not_paid = (total_fees_not_paid + preselected_inputs.total_input_fees)
            .ok_or(WalletError::OutputAmountOverflow)?;

        let amount_to_be_paid_in_currency_with_fees = (amount_to_be_paid_in_currency_with_fees
            + total_fees_not_paid)
            .ok_or(WalletError::OutputAmountOverflow)?;

        let change_address = get_or_create_change_destination(&pay_fee_with_currency)?;
        let (size_of_change, cost_of_change) = output_change_size_and_fees(
            current_fee_rate,
            &pay_fee_with_currency,
            change_address.clone(),
        )?;

        let selection_result = select_coins_preferring_confirmed(
            confirmed_utxos,
            utxos,
            (amount_to_be_paid_in_currency_with_fees - preselected_amount).unwrap_or(Amount::ZERO),
            PayFee::PayFeeWithThisCurrency,
            cost_of_change,
            selection_algo,
            max_tx_size,
        )?;

        let mut selection_result = selection_result.add_change(
            (preselected_amount - amount_to_be_paid_in_currency_with_fees).unwrap_or(Amount::ZERO),
        )?;

        let change_amount = selection_result.get_change();
        total_tx_size += selection_result.get_weight();
        total_fees_not_paid = (total_fees_not_paid + selection_result.get_total_fees())
            .ok_or(WalletError::OutputAmountOverflow)?;

        // Recalculate the tx size with the known number of inputs and outputs
        let num_change_outputs = if selection_result.get_change() > Amount::ZERO {
            num_change_outputs + 1
        } else {
            num_change_outputs
        };

        let new_tx_outputs_size = tx_size_with_num_inputs_and_outputs(
            request.outputs().len() + num_change_outputs,
            num_inputs + selection_result.num_selected_inputs(),
        )? + outputs_encoded_size(request.outputs());

        total_tx_size = total_tx_size - tx_outputs_size + new_tx_outputs_size;

        if change_amount > Amount::ZERO {
            total_fees_not_paid =
                (total_fees_not_paid + cost_of_change).ok_or(WalletError::OutputAmountOverflow)?;

            // There can be a small rounding error of computing the fee for each individual input
            // and then summing them vs computing the fee of the total size at once.
            let new_total_fees_not_paid = current_fee_rate
                .compute_fee(total_tx_size + size_of_change)
                .map_err(|_| UtxoSelectorError::AmountArithmeticError)?
                .into();

            // Add the difference if any back as change
            selection_result = selection_result.add_change(
                (total_fees_not_paid - new_total_fees_not_paid).unwrap_or(Amount::ZERO),
            )?;
            let change_amount = selection_result.get_change();
            let change_output = match pay_fee_with_currency {
                Currency::Coin => make_address_output(change_address.clone(), change_amount),
                Currency::Token(token_id) => {
                    make_address_output_token(change_address.clone(), change_amount, token_id)
                }
            };
            request.add_outputs([change_output]);
            request.add_fee(pay_fee_with_currency, new_total_fees_not_paid)?;
        } else {
            let new_total_fees_not_paid = current_fee_rate
                .compute_fee(total_tx_size)
                .map_err(|_| UtxoSelectorError::AmountArithmeticError)?
                .into();
            request.add_fee(pay_fee_with_currency, new_total_fees_not_paid)?;
        }

        selected_inputs.insert(pay_fee_with_currency, selection_result);

        let selected_inputs = selected_inputs
            .into_iter()
            .flat_map(|x| x.1.into_output_pairs())
            .map(|(inp, out)| (inp, out, None));

        let pool_data_getter = |pool_id: &PoolId| self.output_cache.pool_data(*pool_id).ok();
        request.with_inputs(selected_inputs, &pool_data_getter)
    }

    // Note: this function is supposed to be called for non-htlc utxos only.
    fn utxo_output_groups_by_currency(
        &self,
        fee_rates: CurrentFeeRate,
        pay_fee_with_currency: &Currency,
        utxos: Vec<(UtxoOutPoint, &TxOutput)>,
    ) -> Result<BTreeMap<Currency, Vec<OutputGroup>>, WalletError> {
        let utxo_to_output_group =
            |(outpoint, txo): (UtxoOutPoint, TxOutput)| -> WalletResult<OutputGroup> {
                let tx_input: TxInput = outpoint.into();
                let input_size = serialization::Encode::encoded_size(&tx_input);

                let inp_sig_size = input_signature_size(&txo, None, Some(self))?;
                let weight = input_size + inp_sig_size;

                let fee = fee_rates
                    .current_fee_rate
                    .compute_fee(weight)
                    .map_err(|_| UtxoSelectorError::AmountArithmeticError)?;
                let consolidate_fee = fee_rates
                    .consolidate_fee_rate
                    .compute_fee(weight)
                    .map_err(|_| UtxoSelectorError::AmountArithmeticError)?;

                let out_group =
                    OutputGroup::new((tx_input, txo), fee.into(), consolidate_fee.into(), weight)?;

                Ok(out_group)
            };

        currency_grouper::group_utxos_for_input(
            utxos.into_iter(),
            |(_, tx_output)| tx_output,
            |grouped: &mut Vec<(UtxoOutPoint, TxOutput)>, element, _| -> WalletResult<()> {
                grouped.push((element.0.clone(), element.1.clone()));
                Ok(())
            },
            vec![],
        )?
        .into_iter()
        .map(
            |(currency, utxos)| -> WalletResult<(Currency, Vec<OutputGroup>)> {
                let utxo_groups = utxos
                    .into_iter()
                    // TODO: group outputs by destination
                    .map(utxo_to_output_group)
                    .filter(|group| {
                        group.as_ref().map_or(true, |group| {
                            // Same predicate as the guard in `select_coins`; kept here
                            // only so the `max_possible_num_inputs` estimate stays
                            // conservative.
                            // Note: preselected inputs dropped by this rule are omitted
                            // from the transaction silently (pre-existing behavior).
                            currency != *pay_fee_with_currency || group.value > group.fee
                        })
                    })
                    .try_collect()?;

                Ok((currency, utxo_groups))
            },
        )
        .try_collect()
    }

    pub fn sweep_addresses(
        &mut self,
        destination: Destination,
        mut request: SendRequest,
        current_fee_rate: FeeRate,
    ) -> WalletResult<SendRequest> {
        let mut grouped_inputs = group_preselected_inputs(
            &request,
            current_fee_rate,
            &self.chain_config,
            self.account_info.best_block_height(),
            Some(self),
            None,
        )?;

        let total_input_sizes = grouped_inputs.total_input_sizes;
        let input_fees = *current_fee_rate
            .compute_fee(total_input_sizes)
            .map_err(|_| UtxoSelectorError::AmountArithmeticError)?;

        let coin_input =
            grouped_inputs.amounts.remove(&Currency::Coin).ok_or(WalletError::NoUtxos)?;

        let mut outputs = grouped_inputs
            .amounts
            .into_iter()
            .filter_map(|(currency, input_amounts)| {
                let value = match currency {
                    Currency::Coin => return None,
                    Currency::Token(token_id) => {
                        OutputValue::TokenV1(token_id, input_amounts.amount)
                    }
                };

                Some(TxOutput::Transfer(value, destination.clone()))
            })
            .collect::<Vec<_>>();

        let coin_output = TxOutput::Transfer(
            OutputValue::Coin((coin_input.amount - input_fees).ok_or(
                WalletError::InsufficientUtxoAmount(coin_input.amount, input_fees),
            )?),
            destination.clone(),
        );

        outputs.push(coin_output);
        let tx_size = tx_size_with_num_inputs_and_outputs(outputs.len(), request.inputs().len())?
            + outputs_encoded_size(outputs.as_slice());
        let total_fee: Amount = current_fee_rate
            .compute_fee(tx_size + total_input_sizes)
            .map_err(|_| UtxoSelectorError::AmountArithmeticError)?
            .into();
        outputs.pop();

        let coin_output = TxOutput::Transfer(
            OutputValue::Coin((coin_input.amount - total_fee).ok_or(
                WalletError::InsufficientUtxoAmount(coin_input.amount, input_fees),
            )?),
            destination,
        );
        outputs.push(coin_output);
        request.add_fee(Currency::Coin, total_fee)?;

        Ok(request.with_outputs(outputs))
    }

    pub fn sweep_delegation(
        &mut self,
        address: Address<Destination>,
        delegation_id: DelegationId,
        delegation_share: Amount,
        current_fee_rate: FeeRate,
    ) -> WalletResult<SendRequest> {
        let current_block_height = self.best_block().1;
        let output = make_address_output_from_delegation(
            self.chain_config.as_ref(),
            address.clone(),
            delegation_share,
            current_block_height,
        );
        let delegation_data = self.find_delegation(&delegation_id)?;
        let nonce = delegation_data
            .last_nonce
            .map_or(Some(AccountNonce::new(0)), |nonce| nonce.increment())
            .ok_or(WalletError::DelegationNonceOverflow(delegation_id))?;

        let outputs = vec![output];

        let tx_input = TxInput::Account(AccountOutPoint::new(
            nonce,
            AccountSpending::DelegationBalance(delegation_id, delegation_share),
        ));
        let input_size = serialization::Encode::encoded_size(&tx_input);
        let total_fee: Amount = current_fee_rate
            .compute_fee(
                tx_size_with_num_inputs_and_outputs(outputs.len(), 1)?
                    + outputs_encoded_size(outputs.as_slice())
                    + input_size
                    + input_signature_size_from_destination(
                        &delegation_data.destination,
                        None,
                        Some(self),
                    )?,
            )
            .map_err(|_| WalletError::OutputAmountOverflow)?
            .into();

        let amount = (delegation_share - total_fee).ok_or(UtxoSelectorError::NotEnoughFunds(
            delegation_share,
            total_fee,
        ))?;

        let output = make_address_output_from_delegation(
            self.chain_config.as_ref(),
            address,
            amount,
            current_block_height,
        );

        let mut req = SendRequest::new()
            .with_inputs_and_destinations([(tx_input, delegation_data.destination.clone())])
            .with_outputs([output]);
        req.add_fee(Currency::Coin, total_fee)?;

        Ok(req)
    }

    fn calculate_tx_fee<'a>(
        &self,
        current_fee_rate: FeeRate,
        outputs: impl ExactSizeIterator<Item = &'a TxOutput>,
        inputs_with_destinations: impl CloneableExactSizeIterator<
            Item = (
                &'a TxInput,
                Option<(
                    &'a Destination,
                    Option<AuthorizedHashedTimelockContractSpendTag>,
                )>,
            ),
        >,
    ) -> WalletResult<Amount> {
        let size =
            tx_size_with_num_inputs_and_outputs(outputs.len(), inputs_with_destinations.len())?
                + outputs_encoded_size(outputs)
                + inputs_encoded_size(inputs_with_destinations.clone().map(|(input, _)| input))
                + input_signatures_size_from_destinations(
                    inputs_with_destinations
                        .filter_map(|(_, dest_and_htlc_spend_tag)| dest_and_htlc_spend_tag),
                    Some(self),
                )?;

        Ok(current_fee_rate
            .compute_fee(size)
            .map_err(|_| UtxoSelectorError::AmountArithmeticError)?
            .into())
    }

    fn decommission_stake_pool_impl(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        pool_id: PoolId,
        pool_balance: Amount,
        output_address: Option<Destination>,
        current_fee_rate: FeeRate,
    ) -> WalletResult<SendRequest> {
        let output_destination = if let Some(dest) = output_address {
            dest
        } else {
            self.get_new_address(db_tx, KeyPurpose::ReceiveFunds)?.1.into_object()
        };

        let pool_data = self.output_cache.pool_data(pool_id)?;
        let best_block_height = self.best_block().1;
        let tx_input = TxInput::Utxo(pool_data.utxo_outpoint.clone());

        let network_fee = self.calculate_tx_fee(
            current_fee_rate,
            [make_decommission_stake_pool_output(
                self.chain_config.as_ref(),
                output_destination.clone(),
                pool_balance,
                best_block_height,
            )?]
            .iter(),
            [(&tx_input, Some((&pool_data.decommission_key, None)))].into_iter(),
        )?;

        let output = make_decommission_stake_pool_output(
            self.chain_config.as_ref(),
            output_destination,
            (pool_balance - network_fee).ok_or(WalletError::InsufficientUtxoAmount(
                network_fee,
                pool_balance,
            ))?,
            best_block_height,
        )?;

        let input_utxo = self
            .output_cache
            .get_txo(&pool_data.utxo_outpoint)
            .ok_or(WalletError::UtxoMissing(pool_data.utxo_outpoint.clone()))?;

        let mut req = SendRequest::new()
            .with_inputs([(tx_input, input_utxo.clone(), None)], &|id| {
                (*id == pool_id).then_some(pool_data)
            })?
            .with_outputs([output]);
        req.add_fee(Currency::Coin, network_fee)?;

        Ok(req)
    }

    pub fn decommission_stake_pool(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        pool_id: PoolId,
        pool_balance: Amount,
        output_address: Option<Destination>,
        current_fee_rate: FeeRate,
    ) -> WalletResult<SendRequest> {
        self.decommission_stake_pool_impl(
            db_tx,
            pool_id,
            pool_balance,
            output_address,
            current_fee_rate,
        )
    }

    pub fn decommission_stake_pool_request(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        pool_id: PoolId,
        pool_balance: Amount,
        output_address: Option<Destination>,
        current_fee_rate: FeeRate,
    ) -> WalletResult<SendRequest> {
        self.decommission_stake_pool_impl(
            db_tx,
            pool_id,
            pool_balance,
            output_address,
            current_fee_rate,
        )
    }

    pub fn spend_from_delegation(
        &mut self,
        address: Address<Destination>,
        amount: Amount,
        delegation_id: DelegationId,
        delegation_share: Amount,
        current_fee_rate: FeeRate,
    ) -> WalletResult<SendRequest> {
        let current_block_height = self.best_block().1;
        let output = make_address_output_from_delegation(
            self.chain_config.as_ref(),
            address,
            amount,
            current_block_height,
        );
        let delegation_data = self.find_delegation(&delegation_id)?;
        let nonce = delegation_data
            .last_nonce
            .map_or(Some(AccountNonce::new(0)), |nonce| nonce.increment())
            .ok_or(WalletError::DelegationNonceOverflow(delegation_id))?;

        let outputs = vec![output];
        let network_fee: Amount = current_fee_rate
            .compute_fee(
                tx_size_with_num_inputs_and_outputs(outputs.len(), 1)?
                    + outputs_encoded_size(outputs.as_slice())
                    + input_signature_size_from_destination(
                        &delegation_data.destination,
                        None,
                        Some(self),
                    )?,
            )
            .map_err(|_| UtxoSelectorError::AmountArithmeticError)?
            .into();

        let amount_with_fee = (amount + network_fee).ok_or(WalletError::OutputAmountOverflow)?;
        let mut tx_input = TxInput::Account(AccountOutPoint::new(
            nonce,
            AccountSpending::DelegationBalance(delegation_id, amount_with_fee),
        ));
        // as the input size depends on the amount we specify the fee will also change a bit so
        // loop until it converges.
        let mut input_size = serialization::Encode::encoded_size(&tx_input);
        let mut total_fee;
        loop {
            total_fee = current_fee_rate
                .compute_fee(input_size)
                .map_err(|_| UtxoSelectorError::AmountArithmeticError)?
                .into();

            let new_amount_with_fee =
                (amount_with_fee + total_fee).ok_or(WalletError::OutputAmountOverflow)?;
            ensure!(
                new_amount_with_fee <= delegation_share,
                UtxoSelectorError::NotEnoughFunds(delegation_share, new_amount_with_fee)
            );

            tx_input = TxInput::Account(AccountOutPoint::new(
                nonce,
                AccountSpending::DelegationBalance(delegation_id, new_amount_with_fee),
            ));

            let new_input_size = serialization::Encode::encoded_size(&tx_input);
            if new_input_size == input_size {
                break;
            }
            input_size = new_input_size;
        }

        let mut req = SendRequest::new()
            .with_inputs_and_destinations([(tx_input, delegation_data.destination.clone())])
            .with_outputs(outputs);
        req.add_fee(Currency::Coin, total_fee)?;
        Ok(req)
    }

    pub fn get_pools(
        &self,
        filter: WalletPoolsFilter,
    ) -> impl Iterator<Item = (&PoolId, &PoolData)> {
        self.output_cache.pools_iter().filter(move |(_, pool_data)| match filter {
            WalletPoolsFilter::All => true,
            WalletPoolsFilter::Decommission => {
                self.key_chain.has_private_key_for_destination(&pool_data.decommission_key)
            }
            WalletPoolsFilter::Stake => {
                self.key_chain.has_private_key_for_destination(&pool_data.stake_destination)
            }
        })
    }

    pub fn get_delegations(&self) -> impl Iterator<Item = (&DelegationId, &DelegationData)> {
        self.output_cache
            .delegations_iter()
            .filter(|(_, data)| self.is_destination_mine(&data.destination))
    }

    pub fn find_delegation(&self, delegation_id: &DelegationId) -> WalletResult<&DelegationData> {
        self.output_cache
            .delegation_data(delegation_id)
            .filter(|data| self.is_destination_mine(&data.destination))
            .ok_or(WalletError::DelegationNotFound(*delegation_id))
    }

    pub fn find_token(&self, token_id: &TokenId) -> WalletResult<&TokenIssuanceData> {
        self.output_cache
            .token_data(token_id)
            .filter(|data| self.is_destination_mine(&data.authority))
            .ok_or(WalletError::UnknownTokenId(*token_id))
    }

    pub fn get_orders(&self) -> impl Iterator<Item = (&OrderId, &OrderData)> {
        self.output_cache
            .orders_iter()
            .filter(|(_, data)| self.is_destination_mine(&data.conclude_key))
    }

    pub fn find_order(&self, order_id: &OrderId) -> WalletResult<&OrderData> {
        self.output_cache
            .order_data(order_id)
            .filter(|data| self.is_destination_mine(&data.conclude_key))
            .ok_or(WalletError::UnknownOrderId(*order_id))
    }

    pub fn get_token_unconfirmed_info(
        &self,
        token_info: RPCFungibleTokenInfo,
    ) -> WalletResult<UnconfirmedTokenInfo> {
        self.output_cache
            .get_token_unconfirmed_info(token_info, |destination: &Destination| {
                self.is_destination_mine(destination)
            })
    }

    pub fn create_htlc_tx(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        output_value: OutputValue,
        htlc: HashedTimelockContract,
        median_time: BlockTimestamp,
        fee_rate: CurrentFeeRate,
        mempool_config: &MempoolConfig,
    ) -> WalletResult<SendRequest> {
        let output = TxOutput::Htlc(output_value, Box::new(htlc));
        let request = SendRequest::new().with_outputs([output]);

        self.select_inputs_for_send_request(
            request,
            SelectedInputs::Utxos(vec![]),
            None,
            BTreeMap::new(),
            db_tx,
            median_time,
            fee_rate,
            None,
            mempool_config,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_order_tx(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        ask_value: OutputValue,
        give_value: OutputValue,
        conclude_address: Address<Destination>,
        median_time: BlockTimestamp,
        fee_rate: CurrentFeeRate,
        mempool_config: &MempoolConfig,
    ) -> WalletResult<SendRequest> {
        let order_data =
            common::chain::OrderData::new(conclude_address.into_object(), ask_value, give_value);
        let output = TxOutput::CreateOrder(Box::new(order_data));
        let request = SendRequest::new().with_outputs([output]);

        self.select_inputs_for_send_request(
            request,
            SelectedInputs::Utxos(vec![]),
            None,
            BTreeMap::new(),
            db_tx,
            median_time,
            fee_rate,
            None,
            mempool_config,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_conclude_order_tx(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        order_id: OrderId,
        order_info: RpcOrderInfo,
        output_address: Option<Destination>,
        median_time: BlockTimestamp,
        fee_rate: CurrentFeeRate,
        mempool_config: &MempoolConfig,
    ) -> WalletResult<SendRequest> {
        let output_destination = if let Some(dest) = output_address {
            dest
        } else {
            self.get_new_address(db_tx, KeyPurpose::ReceiveFunds)?.1.into_object()
        };

        let mut outputs = vec![];

        if order_info.give_balance > Amount::ZERO {
            let given_currency = Currency::from_rpc_output_value(&order_info.initially_given);
            let output_value = given_currency.into_output_value(order_info.give_balance);
            outputs.push(TxOutput::Transfer(output_value, output_destination.clone()));
        }

        let filled_amount = (order_info.initially_asked.amount() - order_info.ask_balance)
            .ok_or(WalletError::OutputAmountOverflow)?;
        if filled_amount > Amount::ZERO {
            let asked_currency = Currency::from_rpc_output_value(&order_info.initially_asked);
            let output_value = asked_currency.into_output_value(filled_amount);
            outputs.push(TxOutput::Transfer(output_value, output_destination));
        }

        let next_block_height =
            crate::wallet::checked_next_height(self.account_info.best_block_height())?;
        let version = self
            .chain_config
            .chainstate_upgrades()
            .version_at_height(next_block_height)
            .1
            .orders_version();

        let request = match version {
            common::chain::OrdersVersion::V0 => {
                let nonce = order_info
                    .nonce
                    .map_or(Some(AccountNonce::new(0)), |n| n.increment())
                    .ok_or(WalletError::OrderNonceOverflow(order_id))?;
                SendRequest::new().with_outputs(outputs).with_inputs_and_destinations([(
                    TxInput::AccountCommand(nonce, AccountCommand::ConcludeOrder(order_id)),
                    order_info.conclude_key.clone(),
                )])
            }
            common::chain::OrdersVersion::V1 => {
                SendRequest::new().with_outputs(outputs).with_inputs_and_destinations([(
                    TxInput::OrderAccountCommand(OrderAccountCommand::ConcludeOrder(order_id)),
                    order_info.conclude_key.clone(),
                )])
            }
        };

        self.select_inputs_for_send_request(
            request,
            SelectedInputs::Utxos(vec![]),
            None,
            BTreeMap::new(),
            db_tx,
            median_time,
            fee_rate,
            Some(BTreeMap::from_iter([(order_id, &order_info)])),
            mempool_config,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_fill_order_tx(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        order_id: OrderId,
        order_info: RpcOrderInfo,
        fill_amount_in_ask_currency: Amount,
        output_address: Option<Destination>,
        median_time: BlockTimestamp,
        fee_rate: CurrentFeeRate,
        mempool_config: &MempoolConfig,
    ) -> WalletResult<SendRequest> {
        let output_destination = if let Some(dest) = output_address {
            dest
        } else {
            self.get_new_address(db_tx, KeyPurpose::ReceiveFunds)?.1.into_object()
        };

        let next_block_height =
            crate::wallet::checked_next_height(self.account_info.best_block_height())?;
        let version = self
            .chain_config
            .chainstate_upgrades()
            .version_at_height(next_block_height)
            .1
            .orders_version();

        let request = match version {
            common::chain::OrdersVersion::V0 => {
                let filled_amount = orders_accounting::calculate_filled_amount(
                    order_info.ask_balance,
                    order_info.give_balance,
                    fill_amount_in_ask_currency,
                )
                .ok_or(WalletError::CalculateOrderFilledAmountFailed(order_id))?;
                let output_value = match order_info.initially_given {
                    RpcOutputValue::Coin { .. } => OutputValue::Coin(filled_amount),
                    RpcOutputValue::Token { id, .. } => OutputValue::TokenV1(id, filled_amount),
                };
                let outputs = vec![TxOutput::Transfer(output_value, output_destination.clone())];

                let nonce = order_info
                    .nonce
                    .map_or(Some(AccountNonce::new(0)), |n| n.increment())
                    .ok_or(WalletError::OrderNonceOverflow(order_id))?;
                SendRequest::new().with_outputs(outputs).with_inputs_and_destinations([(
                    TxInput::AccountCommand(
                        nonce,
                        AccountCommand::FillOrder(
                            order_id,
                            fill_amount_in_ask_currency,
                            // Note: this destination is only present here due to historical reasons
                            // and can be arbitrary.
                            Destination::AnyoneCanSpend,
                        ),
                    ),
                    // In orders v0, FillOrder input signatures are not checked. It's still better to
                    // use AnyoneCanSpend here instead of output_destination, to avoid revealing the
                    // public key associated with the destination (which is normally PublicKeyHash).
                    Destination::AnyoneCanSpend,
                )])
            }
            common::chain::OrdersVersion::V1 => {
                let filled_amount = orders_accounting::calculate_filled_amount(
                    order_info.initially_asked.amount(),
                    order_info.initially_given.amount(),
                    fill_amount_in_ask_currency,
                )
                .ok_or(WalletError::CalculateOrderFilledAmountFailed(order_id))?;
                let output_value = match order_info.initially_given {
                    RpcOutputValue::Coin { .. } => OutputValue::Coin(filled_amount),
                    RpcOutputValue::Token { id, .. } => OutputValue::TokenV1(id, filled_amount),
                };
                let outputs = vec![TxOutput::Transfer(output_value, output_destination.clone())];

                SendRequest::new().with_outputs(outputs).with_inputs_and_destinations([(
                    TxInput::OrderAccountCommand(OrderAccountCommand::FillOrder(
                        order_id,
                        fill_amount_in_ask_currency,
                    )),
                    // In orders v1, FillOrder inputs are required not to have signatures.
                    Destination::AnyoneCanSpend,
                )])
            }
        };

        self.select_inputs_for_send_request(
            request,
            SelectedInputs::Utxos(vec![]),
            None,
            BTreeMap::new(),
            db_tx,
            median_time,
            fee_rate,
            Some(BTreeMap::from_iter([(order_id, &order_info)])),
            mempool_config,
        )
    }

    pub fn create_freeze_order_tx(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        order_id: OrderId,
        order_info: RpcOrderInfo,
        median_time: BlockTimestamp,
        fee_rate: CurrentFeeRate,
        mempool_config: &MempoolConfig,
    ) -> WalletResult<SendRequest> {
        let request = SendRequest::new().with_inputs_and_destinations([(
            TxInput::OrderAccountCommand(OrderAccountCommand::FreezeOrder(order_id)),
            order_info.conclude_key.clone(),
        )]);

        self.select_inputs_for_send_request(
            request,
            SelectedInputs::Utxos(vec![]),
            None,
            BTreeMap::new(),
            db_tx,
            median_time,
            fee_rate,
            Some(BTreeMap::from_iter([(order_id, &order_info)])),
            mempool_config,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_spend_utxo_tx(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        utxo_outpoint: UtxoOutPoint,
        output_address: Destination,
        htlc_secret: Option<HtlcSecret>,
        median_time: BlockTimestamp,
        fee_rate: CurrentFeeRate,
        mempool_config: &MempoolConfig,
    ) -> WalletResult<SendRequest> {
        let utxo = self
            .output_cache
            .get_txo(&utxo_outpoint)
            .ok_or_else(|| WalletError::UtxoMissing(utxo_outpoint.clone()))?
            .clone();

        let (utxo_output_value, utxo_destination, htlc_secret_hash) = match &utxo {
            TxOutput::Transfer(output_value, dest)
            | TxOutput::LockThenTransfer(output_value, dest, _) => {
                (output_value.clone(), dest, None)
            }
            | TxOutput::Htlc(output_value, htlc) => {
                let dest = match &htlc_secret {
                    Some(_) => &htlc.spend_key,
                    None => &htlc.refund_key,
                };
                (output_value.clone(), dest, Some(&htlc.secret_hash))
            }
            TxOutput::IssueNft(nft_id, _, dest) => (
                OutputValue::TokenV1(*nft_id, Amount::from_atoms(1)),
                dest,
                None,
            ),
            TxOutput::Burn(_)
            | TxOutput::CreateStakePool(_, _)
            | TxOutput::ProduceBlockFromStake(_, _)
            | TxOutput::CreateDelegationId(_, _)
            | TxOutput::DelegateStaking(_, _)
            | TxOutput::IssueFungibleToken(_)
            | TxOutput::DataDeposit(_)
            | TxOutput::CreateOrder(_) => {
                return Err(WalletError::UnsupportedUtxoType((&utxo).into()));
            }
        };

        // Check that the htlc secret is consistent with the utxo and determine the spend tag.
        let htlc_spend_tag = match (htlc_secret.as_ref(), htlc_secret_hash) {
            (None, None) => {
                // Non-htlc utxo, no secret.
                None
            }
            (None, Some(_)) => {
                // Htlc utxo, no secret => we're refunding.
                Some(AuthorizedHashedTimelockContractSpendTag::Refund)
            }
            (Some(_), None) => {
                // Non-htlc utxo, but a secret was provided
                return Err(WalletError::HtlcSecretProvidedForNonHtlcUtxo);
            }
            (Some(secret), Some(secret_hash)) => {
                // Got htlc utxo and the secret => we're spending.
                // Check that the hashes match.
                let actual_secret_hash = secret.hash();
                ensure!(
                    &actual_secret_hash == secret_hash,
                    WalletError::HtlcSecretDoesntMatchHash {
                        actual: actual_secret_hash,
                        expected: *secret_hash
                    }
                );

                Some(AuthorizedHashedTimelockContractSpendTag::Spend)
            }
        };

        // Check that the destination belongs to this account, to avoid a fairly cryptic error message
        // "Failed to convert partially signed tx to signed".
        ensure!(
            self.is_destination_mine(utxo_destination),
            WalletError::NoKeysToSignTx
        );

        let tx_input = TxInput::Utxo(utxo_outpoint);

        // When dealing with coin utxo we calculate the fee manually instead of using
        // `select_inputs_for_send_request`, to avoid selecting redundant extra utxos for the fee.
        if let Some(coin_amount) = utxo_output_value.coin_amount() {
            let fee = self.calculate_tx_fee(
                fee_rate.current_fee_rate,
                [TxOutput::Transfer(OutputValue::Coin(coin_amount), output_address.clone())].iter(),
                [(&tx_input, Some((utxo_destination, htlc_spend_tag)))].into_iter(),
            )?;

            let transfer_amount =
                (coin_amount - fee).ok_or(WalletError::InsufficientUtxoAmount(fee, coin_amount))?;

            let output = TxOutput::Transfer(OutputValue::Coin(transfer_amount), output_address);

            let mut request = SendRequest::new().with_outputs([output]).with_all_inputs_data([(
                tx_input,
                utxo_destination.clone(),
                Some(utxo),
                htlc_secret,
            )]);

            request.add_fee(Currency::Coin, fee)?;

            Ok(request)
        } else {
            let output = TxOutput::Transfer(utxo_output_value.clone(), output_address);

            let request = SendRequest::new().with_outputs([output]).with_all_inputs_data([(
                tx_input,
                utxo_destination.clone(),
                Some(utxo),
                htlc_secret,
            )]);

            self.select_inputs_for_send_request(
                request,
                SelectedInputs::Utxos(vec![]),
                None,
                BTreeMap::new(),
                db_tx,
                median_time,
                fee_rate,
                None,
                mempool_config,
            )
        }
    }

    pub fn create_issue_nft_tx(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        nft_issue_arguments: IssueNftArguments,
        median_time: BlockTimestamp,
        fee_rate: CurrentFeeRate,
        mempool_config: &MempoolConfig,
    ) -> WalletResult<SendRequest> {
        let nft_issuance = NftIssuanceV0 {
            metadata: nft_issue_arguments.metadata,
        };
        tx_verifier::check_nft_issuance_data(&self.chain_config, &nft_issuance)?;

        // the first UTXO is needed to calculate the id, so just make a dummy id
        // and then replace it with the actual one when we can calculate it
        let dummy_token_id = TokenId::new(H256::zero());
        let dummy_issuance_output = TxOutput::IssueNft(
            dummy_token_id,
            Box::new(NftIssuance::V0(nft_issuance)),
            nft_issue_arguments.destination,
        );

        let request = SendRequest::new().with_outputs([dummy_issuance_output]);
        let mut request = self.select_inputs_for_send_request(
            request,
            SelectedInputs::Utxos(vec![]),
            None,
            BTreeMap::new(),
            db_tx,
            median_time,
            fee_rate,
            None,
            mempool_config,
        )?;

        let next_block_height =
            crate::wallet::checked_next_height(self.account_info.best_block_height())?;
        let new_token_id = make_token_id(&self.chain_config, next_block_height, request.inputs())?;

        // update the dummy_token_id with the new_token_id
        let old_token_id = request
            .get_outputs_mut()
            .iter_mut()
            .find_map(|output| match output {
                TxOutput::CreateStakePool(_, _)
                | TxOutput::Burn(_)
                | TxOutput::Transfer(_, _)
                | TxOutput::DelegateStaking(_, _)
                | TxOutput::LockThenTransfer(_, _, _)
                | TxOutput::CreateDelegationId(_, _)
                | TxOutput::ProduceBlockFromStake(_, _)
                | TxOutput::IssueFungibleToken(_)
                | TxOutput::DataDeposit(_)
                | TxOutput::Htlc(_, _)
                | TxOutput::CreateOrder(_) => None,
                TxOutput::IssueNft(token_id, _, _) => {
                    (*token_id == dummy_token_id).then_some(token_id)
                }
            })
            .expect("find output with dummy_token_id");
        *old_token_id = new_token_id;

        Ok(request)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mint_tokens(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        token_info: &UnconfirmedTokenInfo,
        address: Address<Destination>,
        amount: Amount,
        median_time: BlockTimestamp,
        fee_rate: CurrentFeeRate,
        mempool_config: &MempoolConfig,
    ) -> WalletResult<SendRequest> {
        let token_id = token_info.token_id();
        let outputs = make_mint_token_outputs(token_id, amount, address);

        token_info.check_can_mint(amount)?;

        let nonce = token_info.get_next_nonce()?;
        let tx_input = TxInput::AccountCommand(nonce, AccountCommand::MintTokens(token_id, amount));
        let authority = token_info.authority()?.clone();

        self.make_change_token_transaction(
            authority,
            tx_input,
            outputs,
            db_tx,
            median_time,
            fee_rate,
            mempool_config,
        )
    }

    pub fn unmint_tokens(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        token_info: &UnconfirmedTokenInfo,
        amount: Amount,
        median_time: BlockTimestamp,
        fee_rate: CurrentFeeRate,
        mempool_config: &MempoolConfig,
    ) -> WalletResult<SendRequest> {
        let token_id = token_info.token_id();
        let outputs = make_unmint_token_outputs(token_id, amount);

        token_info.check_can_unmint(amount)?;

        let nonce = token_info.get_next_nonce()?;
        let tx_input = TxInput::AccountCommand(nonce, AccountCommand::UnmintTokens(token_id));
        let authority = token_info.authority()?.clone();

        self.make_change_token_transaction(
            authority,
            tx_input,
            outputs,
            db_tx,
            median_time,
            fee_rate,
            mempool_config,
        )
    }

    pub fn lock_token_supply(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        token_info: &UnconfirmedTokenInfo,
        median_time: BlockTimestamp,
        fee_rate: CurrentFeeRate,
        mempool_config: &MempoolConfig,
    ) -> WalletResult<SendRequest> {
        let token_id = token_info.token_id();
        token_info.check_can_lock()?;

        let nonce = token_info.get_next_nonce()?;
        let tx_input = TxInput::AccountCommand(nonce, AccountCommand::LockTokenSupply(token_id));
        let authority = token_info.authority()?.clone();

        self.make_change_token_transaction(
            authority,
            tx_input,
            vec![],
            db_tx,
            median_time,
            fee_rate,
            mempool_config,
        )
    }

    pub fn freeze_token(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        token_info: &UnconfirmedTokenInfo,
        is_token_unfreezable: IsTokenUnfreezable,
        median_time: BlockTimestamp,
        fee_rate: CurrentFeeRate,
        mempool_config: &MempoolConfig,
    ) -> WalletResult<SendRequest> {
        token_info.check_can_freeze()?;

        let nonce = token_info.get_next_nonce()?;
        let tx_input = TxInput::AccountCommand(
            nonce,
            AccountCommand::FreezeToken(token_info.token_id(), is_token_unfreezable),
        );
        let authority = token_info.authority()?.clone();

        self.make_change_token_transaction(
            authority,
            tx_input,
            vec![],
            db_tx,
            median_time,
            fee_rate,
            mempool_config,
        )
    }

    pub fn unfreeze_token(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        token_info: &UnconfirmedTokenInfo,
        median_time: BlockTimestamp,
        fee_rate: CurrentFeeRate,
        mempool_config: &MempoolConfig,
    ) -> WalletResult<SendRequest> {
        token_info.check_can_unfreeze()?;

        let nonce = token_info.get_next_nonce()?;
        let tx_input =
            TxInput::AccountCommand(nonce, AccountCommand::UnfreezeToken(token_info.token_id()));
        let authority = token_info.authority()?.clone();

        self.make_change_token_transaction(
            authority,
            tx_input,
            vec![],
            db_tx,
            median_time,
            fee_rate,
            mempool_config,
        )
    }

    pub fn change_token_authority(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        token_info: &UnconfirmedTokenInfo,
        address: Address<Destination>,
        median_time: BlockTimestamp,
        fee_rate: CurrentFeeRate,
        mempool_config: &MempoolConfig,
    ) -> WalletResult<SendRequest> {
        let new_authority = address.into_object();

        let nonce = token_info.get_next_nonce()?;
        let tx_input = TxInput::AccountCommand(
            nonce,
            AccountCommand::ChangeTokenAuthority(token_info.token_id(), new_authority),
        );
        let authority = token_info.authority()?.clone();

        self.make_change_token_transaction(
            authority,
            tx_input,
            vec![],
            db_tx,
            median_time,
            fee_rate,
            mempool_config,
        )
    }

    pub fn change_token_metadata_uri(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        token_info: &UnconfirmedTokenInfo,
        metadata_uri: Vec<u8>,
        median_time: BlockTimestamp,
        fee_rate: CurrentFeeRate,
        mempool_config: &MempoolConfig,
    ) -> WalletResult<SendRequest> {
        let nonce = token_info.get_next_nonce()?;
        let tx_input = TxInput::AccountCommand(
            nonce,
            AccountCommand::ChangeTokenMetadataUri(token_info.token_id(), metadata_uri),
        );
        let authority = token_info.authority()?.clone();

        self.make_change_token_transaction(
            authority,
            tx_input,
            vec![],
            db_tx,
            median_time,
            fee_rate,
            mempool_config,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn make_change_token_transaction(
        &mut self,
        authority: Destination,
        tx_input: TxInput,
        outputs: Vec<TxOutput>,
        db_tx: &mut impl WalletStorageWriteLocked,
        median_time: BlockTimestamp,
        fee_rate: CurrentFeeRate,
        mempool_config: &MempoolConfig,
    ) -> Result<SendRequest, WalletError> {
        let request = SendRequest::new()
            .with_outputs(outputs)
            .with_inputs_and_destinations([(tx_input, authority)]);

        self.select_inputs_for_send_request(
            request,
            SelectedInputs::Utxos(vec![]),
            None,
            BTreeMap::new(),
            db_tx,
            median_time,
            fee_rate,
            None,
            mempool_config,
        )
    }

    pub fn create_stake_pool_with_vrf_key(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        mut stake_pool_arguments: StakePoolCreationArguments,
        median_time: BlockTimestamp,
        fee_rate: CurrentFeeRate,
        mempool_config: &MempoolConfig,
    ) -> WalletResult<SendRequest> {
        let Some(vrf_public_key) = stake_pool_arguments.vrf_public_key.take() else {
            return Err(WalletError::VrfKeyMustBeProvided);
        };

        self.create_stake_pool_impl(
            stake_pool_arguments,
            db_tx,
            vrf_public_key,
            median_time,
            fee_rate,
            mempool_config,
        )
    }

    fn create_stake_pool_impl(
        &mut self,
        stake_pool_arguments: StakePoolCreationArguments,
        db_tx: &mut impl WalletStorageWriteLocked,
        vrf_public_key: VRFPublicKey,
        median_time: BlockTimestamp,
        fee_rate: CurrentFeeRate,
        mempool_config: &MempoolConfig,
    ) -> Result<SendRequest, WalletError> {
        let staker = match stake_pool_arguments.staker_key {
            Some(staker) => match staker {
                Destination::PublicKey(_) => staker,
                // Note: technically it's possible to create a pool with PublicKeyHash as the staker,
                // the pool will seem to work and will actually try producing blocks. However,
                // the produced blocks will be rejected by chainstate, see get_staking_kernel_destination
                // in `consensus`.
                Destination::AnyoneCanSpend
                | Destination::PublicKeyHash(_)
                | Destination::ScriptHash(_)
                | Destination::ClassicMultisig(_) => {
                    return Err(WalletError::StakerDestinationMustBePublicKey);
                }
            },
            None => Destination::PublicKey(
                self.key_chain.issue_key(db_tx, KeyPurpose::ReceiveFunds)?.into_public_key(),
            ),
        };

        // the first UTXO is needed to calculate the id, so just make a dummy id
        // and then replace it with the actual one when we can calculate it
        let dummy_pool_id = PoolId::new(Uint256::from_u64(0).into());
        let dummy_stake_output = make_stake_output(
            dummy_pool_id,
            StakePoolCreationResolvedArguments {
                amount: stake_pool_arguments.amount,
                margin_ratio_per_thousand: stake_pool_arguments.margin_ratio_per_thousand,
                cost_per_block: stake_pool_arguments.cost_per_block,
                decommission_key: stake_pool_arguments.decommission_key,
                staker_key: staker,
                vrf_public_key,
            },
        );
        let request = SendRequest::new().with_outputs([dummy_stake_output]);
        let mut request = self.select_inputs_for_send_request(
            request,
            SelectedInputs::Utxos(vec![]),
            None,
            BTreeMap::new(),
            db_tx,
            median_time,
            fee_rate,
            None,
            mempool_config,
        )?;

        let new_pool_id = common::chain::make_pool_id(request.inputs())?;

        // update the dummy_pool_id with the new pool_id
        let old_pool_id = request
            .get_outputs_mut()
            .iter_mut()
            .find_map(|out| match out {
                TxOutput::CreateStakePool(pool_id, _) if *pool_id == dummy_pool_id => Some(pool_id),
                TxOutput::CreateStakePool(_, _)
                | TxOutput::Burn(_)
                | TxOutput::Transfer(_, _)
                | TxOutput::DelegateStaking(_, _)
                | TxOutput::LockThenTransfer(_, _, _)
                | TxOutput::CreateDelegationId(_, _)
                | TxOutput::ProduceBlockFromStake(_, _)
                | TxOutput::IssueFungibleToken(_)
                | TxOutput::IssueNft(_, _, _)
                | TxOutput::DataDeposit(_)
                | TxOutput::Htlc(_, _)
                | TxOutput::CreateOrder(_) => None,
            })
            .expect("find output with dummy_pool_id");
        *old_pool_id = new_pool_id;

        Ok(request)
    }

    pub fn pool_exists(&self, pool_id: PoolId) -> bool {
        self.output_cache.pool_data(pool_id).is_ok()
    }

    pub fn find_account_destination(
        &self,
        acc_outpoint: &AccountOutPoint,
    ) -> WalletResult<Destination> {
        match acc_outpoint.account() {
            AccountSpending::DelegationBalance(delegation_id, _) => self
                .output_cache
                .delegation_data(delegation_id)
                .map(|data| data.destination.clone())
                .ok_or(WalletError::DelegationNotFound(*delegation_id)),
        }
    }

    pub fn find_account_command_destination(
        &self,
        cmd: &AccountCommand,
    ) -> WalletResult<Destination> {
        match cmd {
            AccountCommand::MintTokens(token_id, _)
            | AccountCommand::UnmintTokens(token_id)
            | AccountCommand::LockTokenSupply(token_id)
            | AccountCommand::ChangeTokenAuthority(token_id, _)
            | AccountCommand::ChangeTokenMetadataUri(token_id, _)
            | AccountCommand::FreezeToken(token_id, _)
            | AccountCommand::UnfreezeToken(token_id) => self
                .output_cache
                .token_data(token_id)
                .map(|data| data.authority.clone())
                .ok_or(WalletError::UnknownTokenId(*token_id)),
            AccountCommand::ConcludeOrder(order_id) => self
                .output_cache
                .order_data(order_id)
                .map(|data| data.conclude_key.clone())
                .ok_or(WalletError::UnknownOrderId(*order_id)),
            AccountCommand::FillOrder(_, _, dest) => Ok(dest.clone()),
        }
    }

    pub fn find_order_account_command_destination(
        &self,
        cmd: &OrderAccountCommand,
    ) -> WalletResult<Destination> {
        match cmd {
            // In orders v1 FillOrder inputs must not be signed.
            OrderAccountCommand::FillOrder(_, _) => Ok(Destination::AnyoneCanSpend),
            OrderAccountCommand::FreezeOrder(order_id)
            | OrderAccountCommand::ConcludeOrder(order_id) => self
                .output_cache
                .order_data(order_id)
                .map(|data| data.conclude_key.clone())
                .ok_or(WalletError::UnknownOrderId(*order_id)),
        }
    }

    pub fn find_unspent_utxo_and_destination(
        &self,
        outpoint: &UtxoOutPoint,
        current_block_info: BlockInfo,
        htlc_spending_condition: HtlcSpendingCondition,
    ) -> WalletResult<(TxOutput, Destination)> {
        let txo = self.output_cache.find_unspent_unlocked_utxo(outpoint, current_block_info)?;

        Ok((
            txo.clone(),
            get_tx_output_destination(
                txo,
                &|pool_id| self.output_cache.pool_data(*pool_id).ok(),
                htlc_spending_condition,
            )
            .ok_or(WalletError::InputCannotBeSpent(txo.clone()))?,
        ))
    }

    pub fn account_index(&self) -> U31 {
        self.key_chain.account_index()
    }

    /// Get the id of this account
    pub fn get_account_id(&self) -> AccountId {
        self.key_chain.get_account_id()
    }

    /// Reload the keys from the DB
    /// Used to reset the in-memory state after a failed operation
    pub fn reload_keys(&mut self, db_tx: &impl WalletStorageReadLocked) -> WalletResult<()> {
        self.key_chain.reload_keys(db_tx)?;
        Ok(())
    }

    /// Reload the entire account state (keys, output cache, account info) from DB
    /// to resynchronize memory after a rolled-back write transaction.
    pub fn reload_from_database(
        &mut self,
        db_tx: &impl WalletStorageReadLocked,
    ) -> WalletResult<()> {
        *self = Self::load_from_database(self.chain_config.clone(), db_tx, &self.get_account_id())?;
        Ok(())
    }

    /// Add, rename or delete a label for a standalone address
    pub fn standalone_address_label_rename(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        address: Destination,
        label: Option<String>,
    ) -> WalletResult<()> {
        Ok(self.key_chain.standalone_address_label_rename(db_tx, address, label)?)
    }

    /// Add a standalone address not derived from this account's key chain to be watched
    pub fn add_standalone_address(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        address: PublicKeyHash,
        label: Option<String>,
    ) -> WalletResult<()> {
        Ok(self.key_chain.add_standalone_watch_only_address(db_tx, address, label)?)
    }

    /// Add a standalone private key not derived from this account's key chain to be watched
    pub fn add_standalone_private_key(
        &mut self,
        db_tx: &mut impl WalletStorageWriteUnlocked,
        private_key: PrivateKey,
        label: Option<String>,
    ) -> WalletResult<()> {
        Ok(self.key_chain.add_standalone_private_key(db_tx, private_key, label)?)
    }

    /// Add a standalone multisig address to be watched
    pub fn add_standalone_multisig(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        challenge: ClassicMultisigChallenge,
        label: Option<String>,
    ) -> WalletResult<PublicKeyHash> {
        Ok(self.key_chain.add_standalone_multisig(db_tx, challenge, label)?)
    }

    /// Get a new address that hasn't been used before
    pub fn get_new_address(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        purpose: KeyPurpose,
    ) -> WalletResult<(ChildNumber, Address<Destination>)> {
        Ok(self.key_chain.issue_address(db_tx, purpose)?)
    }

    /// Get the corresponding public key for a given public key hash
    pub fn find_corresponding_pub_key(
        &self,
        public_key_hash: &PublicKeyHash,
    ) -> WalletResult<PublicKey> {
        self.key_chain
            .get_public_key_from_public_key_hash(public_key_hash)
            .ok_or(WalletError::AddressNotFound)
    }

    pub fn get_extended_public_key(&self) -> &ExtendedPublicKey {
        self.account_info.account_key()
    }

    pub fn get_all_issued_addresses(
        &self,
        key_purpose: KeyPurpose,
    ) -> BTreeMap<ChildNumber, Address<Destination>> {
        self.key_chain.get_all_issued_addresses(key_purpose)
    }

    pub fn get_all_standalone_addresses(&self) -> StandaloneAddresses {
        self.key_chain.get_all_standalone_addresses()
    }

    pub fn get_all_standalone_address_details(
        &self,
        address: Destination,
        median_time: BlockTimestamp,
    ) -> WalletResult<(
        Destination,
        BTreeMap<Currency, Amount>,
        StandaloneAddressDetails,
    )> {
        let (address, standalone_key) = self
            .key_chain
            .get_all_standalone_address_details(address.clone())
            .ok_or_else(|| {
                let addr = RpcAddress::new(&self.chain_config, address).expect("addressable");
                WalletError::StandaloneAddressNotFound(addr)
            })?;

        let current_block_info = BlockInfo {
            height: self.account_info.best_block_height(),
            timestamp: median_time,
        };
        let amounts_by_currency = currency_grouper::group_utxos_for_input(
            self.output_cache
                .utxos(
                    current_block_info,
                    UtxoState::Confirmed.into(),
                    WithLocked::Unlocked,
                    |txo| get_utxo_type(txo).is_some() && self.is_watched_by(txo, &address),
                )
                .into_iter(),
            |(_, tx_output)| tx_output,
            |total: &mut Amount, _, amount| -> WalletResult<()> {
                *total = (*total + amount).ok_or(WalletError::OutputAmountOverflow)?;
                Ok(())
            },
            Amount::ZERO,
        )?;

        Ok((address, amounts_by_currency, standalone_key))
    }

    pub fn get_addresses_usage(&self, key_purpose: KeyPurpose) -> &KeychainUsageState {
        self.key_chain.get_addresses_usage_state(key_purpose)
    }

    fn collect_output_destinations(&self, txo: &TxOutput) -> Vec<Destination> {
        match txo {
            TxOutput::Transfer(_, d)
            | TxOutput::LockThenTransfer(_, d, _)
            | TxOutput::CreateDelegationId(d, _)
            | TxOutput::IssueNft(_, _, d) => vec![d.clone()],
            | TxOutput::ProduceBlockFromStake(d, pool_id) => {
                let mut destinations = vec![d.clone()];
                if let Ok(pool_data) = self.output_cache.pool_data(*pool_id) {
                    destinations.push(pool_data.decommission_key.clone());
                }
                destinations
            }
            TxOutput::CreateStakePool(_, data) => {
                vec![data.decommission_key().clone(), data.staker().clone()]
            }
            TxOutput::Htlc(_, htlc) => vec![htlc.spend_key.clone(), htlc.refund_key.clone()],
            TxOutput::IssueFungibleToken(data) => match data.as_ref() {
                TokenIssuance::V1(data) => vec![data.authority.clone()],
            },
            TxOutput::DelegateStaking(_, delegation_id) => self
                .output_cache
                .delegation_data(delegation_id)
                .map_or(vec![], |data| vec![data.destination.clone()]),
            TxOutput::CreateOrder(data) => {
                vec![data.conclude_key().clone()]
            }
            TxOutput::Burn(_) | TxOutput::DataDeposit(_) => Vec::new(),
        }
    }

    /// Return true if this transaction output can be spent by this account
    fn is_mine(&self, txo: &TxOutput) -> bool {
        self.collect_output_destinations(txo)
            .iter()
            .any(|d| self.is_destination_mine(d))
    }

    /// Return true if this transaction output can be spent by this account or if it is being
    /// watched.
    fn is_mine_or_watched(&self, txo: &TxOutput) -> bool {
        self.collect_output_destinations(txo)
            .iter()
            .any(|d| self.is_destination_mine_or_watched(d))
    }

    /// Return true if this transaction output is a multisig that is being watched
    fn is_watched_multisig_output(&self, txo: &TxOutput) -> bool {
        self.collect_output_destinations(txo)
            .iter()
            .any(|destination| match destination {
                Destination::PublicKeyHash(_)
                | Destination::PublicKey(_)
                | Destination::AnyoneCanSpend
                | Destination::ScriptHash(_) => false,
                Destination::ClassicMultisig(_) => {
                    self.key_chain.get_multisig_challenge(destination).is_some()
                }
            })
    }

    /// Return true if this transaction output can be spent by this account
    fn is_watched_by(&self, txo: &TxOutput, watched_by: &Destination) -> bool {
        self.collect_output_destinations(txo).contains(watched_by)
    }

    /// Return true if this destination can be spent by this account
    fn is_destination_mine(&self, destination: &Destination) -> bool {
        self.key_chain.has_private_key_for_destination(destination)
    }

    /// Return true if this destination can be spent by this account or if it is being watched.
    fn is_destination_mine_or_watched(&self, destination: &Destination) -> bool {
        match destination {
            Destination::PublicKeyHash(pkh) => {
                self.key_chain.is_public_key_hash_mine_or_watched(*pkh)
            }
            Destination::PublicKey(pk) => self.key_chain.is_public_key_mine_or_watched(pk.clone()),
            Destination::AnyoneCanSpend => false,
            Destination::ScriptHash(_) => false,
            Destination::ClassicMultisig(_) => {
                self.key_chain.get_multisig_challenge(destination).is_some()
            }
        }
    }

    fn mark_outputs_as_seen(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        outputs: &[TxOutput],
    ) -> WalletResult<bool> {
        let mut found = false;
        // Process all outputs (without short-circuiting)
        for output in outputs {
            found |= self.mark_output_as_seen(db_tx, output)?;
        }
        Ok(found)
    }

    fn mark_output_as_seen(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        output: &TxOutput,
    ) -> WalletResult<bool> {
        self.mark_created_stake_pool_as_seen(output, db_tx)?;

        let mut found = false;
        // Process all destinations (without short-circuiting), so that keys used by later
        // destinations are marked as used too.
        for destination in self.collect_output_destinations(output) {
            match destination {
                Destination::PublicKeyHash(pkh) => {
                    found |= self.key_chain.mark_public_key_hash_as_used(db_tx, &pkh)?;
                    found |= self.key_chain.is_public_key_hash_watched(pkh);
                }
                Destination::PublicKey(pk) => {
                    found |= self.key_chain.mark_public_key_as_used(db_tx, &pk)?;
                    found |= self.key_chain.is_public_key_watched(pk.clone());
                }
                Destination::AnyoneCanSpend => {}
                Destination::ClassicMultisig(_) => {
                    found |= self.key_chain.get_multisig_challenge(&destination).is_some();
                }
                Destination::ScriptHash(_) => {}
            }
        }

        Ok(found)
    }

    /// check if the output is a CreateStakePool and check if the VRF key or decommission_key
    /// are tracked by this wallet and mark them as used
    fn mark_created_stake_pool_as_seen(
        &mut self,
        output: &TxOutput,
        db_tx: &mut impl WalletStorageWriteLocked,
    ) -> Result<(), WalletError> {
        if let TxOutput::CreateStakePool(_, data) = output {
            self.key_chain.mark_vrf_public_key_as_used(db_tx, data.vrf_public_key())?;
            match data.decommission_key() {
                Destination::PublicKeyHash(pkh) => {
                    self.key_chain.mark_public_key_hash_as_used(db_tx, pkh)?;
                }
                Destination::PublicKey(pk) => {
                    self.key_chain.mark_public_key_as_used(db_tx, pk)?;
                }
                Destination::AnyoneCanSpend
                | Destination::ClassicMultisig(_)
                | Destination::ScriptHash(_) => {}
            }
        }
        Ok(())
    }

    pub fn get_balance(
        &self,
        utxo_states: UtxoStates,
        median_time: BlockTimestamp,
        with_locked: WithLocked,
    ) -> WalletResult<BTreeMap<Currency, Amount>> {
        let amounts_by_currency = currency_grouper::group_utxos_for_input(
            self.get_utxos(
                UtxoType::Transfer | UtxoType::LockThenTransfer | UtxoType::IssueNft,
                median_time,
                utxo_states,
                with_locked,
            )
            .into_iter(),
            |(_, tx_output)| tx_output,
            |total: &mut Amount, _, amount| -> WalletResult<()> {
                *total = (*total + amount).ok_or(WalletError::OutputAmountOverflow)?;
                Ok(())
            },
            Amount::ZERO,
        )?;
        Ok(amounts_by_currency)
    }

    pub fn get_address_coin_balances(
        &self,
        utxo_states: UtxoStates,
        median_time: BlockTimestamp,
        with_locked: WithLocked,
    ) -> WalletResult<BTreeMap<Destination, Amount>> {
        let amounts_by_destination = currency_grouper::group_coin_utxos_for_input_by_destination(
            self.get_utxos(
                UtxoType::Transfer | UtxoType::LockThenTransfer,
                median_time,
                utxo_states,
                with_locked,
            ),
            |(_, tx_output)| tx_output,
            |total: &mut Amount, _, amount| -> WalletResult<()> {
                *total = (*total + amount).ok_or(WalletError::OutputAmountOverflow)?;
                Ok(())
            },
            Amount::ZERO,
        )?;
        Ok(amounts_by_destination)
    }

    pub fn get_multisig_utxos(
        &self,
        utxo_types: UtxoTypes,
        median_time: BlockTimestamp,
        utxo_states: UtxoStates,
        with_locked: WithLocked,
    ) -> Vec<(UtxoOutPoint, &TxOutput)> {
        self.get_multisig_utxos_with_states(utxo_types, median_time, utxo_states, with_locked)
            .into_iter()
            .map(|(outpoint, output, _state)| (outpoint, output))
            .collect()
    }

    /// Same as [`Self::get_multisig_utxos`], but also returns the [`UtxoState`]
    /// of the transaction that created each output.
    pub fn get_multisig_utxos_with_states(
        &self,
        utxo_types: UtxoTypes,
        median_time: BlockTimestamp,
        utxo_states: UtxoStates,
        with_locked: WithLocked,
    ) -> Vec<(UtxoOutPoint, &TxOutput, UtxoState)> {
        let current_block_info = BlockInfo {
            height: self.account_info.best_block_height(),
            timestamp: median_time,
        };
        self.output_cache
            .utxos_with_states(current_block_info, utxo_states, with_locked, |txo| {
                self.is_watched_multisig_output(txo)
                    && get_utxo_type(txo).is_some_and(|v| utxo_types.contains(v))
            })
    }

    pub fn get_utxos(
        &self,
        utxo_types: UtxoTypes,
        median_time: BlockTimestamp,
        utxo_states: UtxoStates,
        with_locked: WithLocked,
    ) -> Vec<(UtxoOutPoint, &TxOutput)> {
        self.get_utxos_with_states(utxo_types, median_time, utxo_states, with_locked)
            .into_iter()
            .map(|(outpoint, output, _state)| (outpoint, output))
            .collect()
    }

    /// Same as [`Self::get_utxos`], but also returns the [`UtxoState`] of the
    /// transaction that created each output.
    pub fn get_utxos_with_states(
        &self,
        utxo_types: UtxoTypes,
        median_time: BlockTimestamp,
        utxo_states: UtxoStates,
        with_locked: WithLocked,
    ) -> Vec<(UtxoOutPoint, &TxOutput, UtxoState)> {
        let current_block_info = BlockInfo {
            height: self.account_info.best_block_height(),
            timestamp: median_time,
        };
        self.output_cache
            .utxos_with_states(current_block_info, utxo_states, with_locked, |txo| {
                self.is_mine(txo) && get_utxo_type(txo).is_some_and(|v| utxo_types.contains(v))
            })
    }

    pub fn get_transaction_list(&self, skip: usize, count: usize) -> WalletResult<TransactionList> {
        get_transaction_list(&self.key_chain, &self.output_cache, skip, count)
    }

    pub fn get_transaction(&self, transaction_id: Id<Transaction>) -> WalletResult<&TxData> {
        self.output_cache.get_transaction(transaction_id)
    }

    pub fn reset_to_height<B: storage::Backend>(
        &mut self,
        db_tx: &mut StoreTxRw<B>,
        wallet_events: &impl WalletEvents,
        common_block_height: BlockHeight,
    ) -> WalletResult<()> {
        let mut revoked_txs = self
            .output_cache
            .txs_with_unconfirmed()
            .iter()
            .filter_map(|(id, tx)| match tx.state() {
                TxState::Confirmed(height, _, idx) => (height > common_block_height).then_some((
                    AccountWalletTxId::new(self.get_account_id(), id.clone()),
                    (height, idx),
                )),
                TxState::Inactive(_)
                | TxState::Conflicted(_)
                | TxState::InMempool(_)
                | TxState::Abandoned => None,
            })
            .collect::<Vec<_>>();

        // sort from latest tx down to remove them in order
        revoked_txs.sort_by_key(|&(_, height_idx)| Reverse(height_idx));

        for (tx_id, _) in revoked_txs {
            db_tx.del_transaction(&tx_id)?;
            let source = tx_id.into_item_id();
            self.output_cache.remove_confirmed_tx(&self.chain_config, &source)?;
            wallet_events.del_transaction(self.account_index(), source);
        }

        Ok(())
    }

    /// Store a block or tx in the DB if any of the inputs or outputs belong to this wallet
    /// returns true if tx was added false otherwise
    fn add_wallet_tx_if_relevant(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        wallet_events: &impl WalletEvents,
        tx: WalletTx,
    ) -> WalletResult<bool> {
        let relevant_inputs = tx.inputs().iter().any(|input| match input {
            TxInput::Utxo(outpoint) => self
                .output_cache
                .get_txo(outpoint)
                .is_some_and(|txo| self.is_mine_or_watched(txo)),
            TxInput::Account(outpoint) => match outpoint.account() {
                AccountSpending::DelegationBalance(delegation_id, _) => {
                    self.find_delegation(delegation_id).is_ok()
                }
            },
            TxInput::OrderAccountCommand(cmd) => match cmd {
                OrderAccountCommand::FillOrder(order_id, _) => self.find_order(order_id).is_ok(),
                OrderAccountCommand::FreezeOrder(order_id)
                | OrderAccountCommand::ConcludeOrder(order_id) => self.find_order(order_id).is_ok(),
            },
            TxInput::AccountCommand(_, op) => match op {
                AccountCommand::MintTokens(token_id, _)
                | AccountCommand::UnmintTokens(token_id)
                | AccountCommand::LockTokenSupply(token_id)
                | AccountCommand::FreezeToken(token_id, _)
                | AccountCommand::UnfreezeToken(token_id)
                | AccountCommand::ChangeTokenMetadataUri(token_id, _) => {
                    self.find_token(token_id).is_ok()
                }
                AccountCommand::ChangeTokenAuthority(token_id, address) => {
                    self.find_token(token_id).is_ok()
                        || self.is_destination_mine_or_watched(address)
                }
                AccountCommand::ConcludeOrder(order_id) => self.find_order(order_id).is_ok(),
                // Note: the destination in v0 FillOrder can be arbitrary, so we ignore it.
                AccountCommand::FillOrder(order_id, _, _) => self.find_order(order_id).is_ok(),
            },
        });
        let relevant_outputs = self.mark_outputs_as_seen(db_tx, tx.outputs())?;
        if relevant_inputs || relevant_outputs {
            let id = AccountWalletTxId::new(self.get_account_id(), tx.id());
            let changed = self.output_cache.add_tx(
                &self.chain_config,
                self.account_info.best_block_height(),
                id.clone().into_item_id(),
                tx.clone(),
            )?;
            if changed == TxChanged::Yes {
                db_tx.set_transaction(&id, &tx)?;
                wallet_events.set_transaction(self.account_index(), &tx);
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn scan_genesis(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        wallet_events: &impl WalletEvents,
    ) -> WalletResult<()> {
        let chain_config = Arc::clone(&self.chain_config);

        let block = BlockData::from_genesis(chain_config.genesis_block());
        self.add_wallet_tx_if_relevant(db_tx, wallet_events, WalletTx::Block(block))?;

        Ok(())
    }

    /// Scan the new blocks for relevant transactions and updates the state
    /// Returns true if a new transaction was added else false
    pub fn scan_new_blocks<B: storage::Backend>(
        &mut self,
        db_tx: &mut StoreTxRw<B>,
        wallet_events: &impl WalletEvents,
        common_block_height: BlockHeight,
        blocks: &[Block],
    ) -> WalletResult<bool> {
        ensure!(!blocks.is_empty(), WalletError::ScanNoBlocks);
        ensure!(
            common_block_height <= self.account_info.best_block_height(),
            WalletError::ScanInvalidCommonBlockHeight {
                common_block_height,
                best_block_height: self.account_info.best_block_height(),
            }
        );

        if self.account_info.best_block_height() > common_block_height {
            self.reset_to_height(db_tx, wallet_events, common_block_height)?;
        }

        let new_tx_was_added = blocks.iter().enumerate().try_fold(
            false,
            |mut new_tx_was_added, (index, block)| -> WalletResult<bool> {
                let block_height = common_block_height
                    .into_int()
                    .checked_add(index as u64)
                    .and_then(|height| height.checked_add(1))
                    .map(BlockHeight::new)
                    .ok_or(WalletError::ScanBlockHeightOverflow)?;
                let wallet_tx = WalletTx::Block(BlockData::from_block(block, block_height));

                new_tx_was_added |=
                    self.add_wallet_tx_if_relevant(db_tx, wallet_events, wallet_tx)?;

                block.transactions().iter().enumerate().try_fold(
                    new_tx_was_added,
                    |mut new_tx_was_added, (idx, signed_tx)| {
                        let tx_state =
                            TxState::Confirmed(block_height, block.timestamp(), idx as u64);
                        let wallet_tx = WalletTx::Tx(TxData::new(signed_tx.clone(), tx_state));

                        self.update_conflicting_txs(signed_tx.transaction(), block, db_tx)?;

                        new_tx_was_added |= self
                            .add_wallet_tx_if_relevant_and_remove_from_user_txs(
                                db_tx,
                                wallet_events,
                                wallet_tx,
                                signed_tx.transaction().get_id(),
                            )?;
                        Ok(new_tx_was_added)
                    },
                )
            },
        )?;

        // Update best_block_height and best_block_id only after successful commit call!
        let best_block_height = common_block_height
            .into_int()
            .checked_add(blocks.len() as u64)
            .ok_or(WalletError::ScanBlockHeightOverflow)?
            .into();
        let best_block_id =
            blocks.last().ok_or(WalletError::ScanNoBlocks)?.header().block_id().into();

        self.account_info.update_best_block(best_block_height, best_block_id);
        db_tx.set_account(&self.key_chain.get_account_id(), &self.account_info)?;

        Ok(new_tx_was_added)
    }

    /// Check for any conflicting txs and update the new state in the DB
    fn update_conflicting_txs<B: storage::Backend>(
        &mut self,
        confirmed_tx: &Transaction,
        block: &Block,
        db_tx: &mut StoreTxRw<B>,
    ) -> WalletResult<()> {
        let acc_id = self.get_account_id();
        let conflicting_txs = self.output_cache.update_conflicting_txs(
            &self.chain_config,
            confirmed_tx,
            block.get_id().into(),
        )?;

        for (tx_id, tx) in conflicting_txs {
            db_tx.set_transaction(&AccountWalletTxId::new(acc_id.clone(), tx.id()), &tx)?;
            db_tx.del_user_transaction(&AccountWalletCreatedTxId::new(acc_id.clone(), tx_id))?;
        }

        Ok(())
    }

    /// Add a new wallet tx if relevant for this account and remove it from the user transactions
    /// to not be rebroadcast again
    fn add_wallet_tx_if_relevant_and_remove_from_user_txs(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        wallet_events: &impl WalletEvents,
        wallet_tx: WalletTx,
        tx_id: Id<Transaction>,
    ) -> Result<bool, WalletError> {
        Ok(
            if self.add_wallet_tx_if_relevant(db_tx, wallet_events, wallet_tx)? {
                let id = AccountWalletCreatedTxId::new(self.get_account_id(), tx_id);
                db_tx.del_user_transaction(&id)?;
                true
            } else {
                false
            },
        )
    }

    /// Reset all transactions that are currently in-mempool to inactive state
    pub fn reset_inmempool_txs_to_inactive<B: storage::Backend>(
        &mut self,
        db_tx: &mut StoreTxRw<B>,
        wallet_events: Option<&impl WalletEvents>,
    ) -> WalletResult<()> {
        let acc_id = self.get_account_id();
        let account_index = self.account_index();

        for tx in self.output_cache.reset_inmempool_txs_to_inactive() {
            db_tx.set_transaction(&AccountWalletTxId::new(acc_id.clone(), tx.id()), tx)?;

            if let Some(wallet_events) = wallet_events {
                wallet_events.set_transaction(account_index, tx);
            }
        }

        Ok(())
    }

    pub fn update_best_block(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        best_block_height: BlockHeight,
        best_block_id: Id<GenBlock>,
    ) -> WalletResult<()> {
        self.account_info.update_best_block(best_block_height, best_block_id);
        db_tx.set_account(&self.key_chain.get_account_id(), &self.account_info)?;
        Ok(())
    }

    pub fn scan_new_inmempool_transactions(
        &mut self,
        transactions: &[SignedTransaction],
        db_tx: &mut impl WalletStorageWriteLocked,
        wallet_events: &impl WalletEvents,
    ) -> WalletResult<()> {
        self.scan_new_unconfirmed_transactions(
            transactions,
            TxState::InMempool,
            db_tx,
            wallet_events,
        )
    }

    pub fn scan_new_inactive_transactions(
        &mut self,
        transactions: &[SignedTransaction],
        db_tx: &mut impl WalletStorageWriteLocked,
        wallet_events: &impl WalletEvents,
    ) -> WalletResult<()> {
        self.scan_new_unconfirmed_transactions(
            transactions,
            TxState::Inactive,
            db_tx,
            wallet_events,
        )
    }

    fn scan_new_unconfirmed_transactions(
        &mut self,
        transactions: &[SignedTransaction],
        make_tx_state: fn(u64) -> TxState,
        db_tx: &mut impl WalletStorageWriteLocked,
        wallet_events: &impl WalletEvents,
    ) -> WalletResult<()> {
        let account_id = self.get_account_id();
        let mut not_added = vec![];
        let mut counter = db_tx
            .get_account_unconfirmed_tx_counter(&account_id)?
            .ok_or(WalletError::WalletNotInitialized)?;

        for signed_tx in transactions {
            counter += 1;
            let tx_state = make_tx_state(counter);
            let wallet_tx = WalletTx::Tx(TxData::new(signed_tx.clone(), tx_state));

            if !self.add_wallet_tx_if_relevant(db_tx, wallet_events, wallet_tx)? {
                not_added.push((signed_tx, tx_state));
            } else {
                let id =
                    AccountPrefixedId::new(account_id.clone(), signed_tx.transaction().get_id());
                db_tx.set_user_transaction(&id, signed_tx)?;
            }
        }

        // check them again after adding all we could
        // and keep looping as long as we add a new tx
        loop {
            let mut not_added_next = vec![];
            let previously_not_added = not_added.len();
            for (signed_tx, tx_state) in not_added {
                let wallet_tx = WalletTx::Tx(TxData::new(signed_tx.clone(), tx_state));

                if !self.add_wallet_tx_if_relevant(db_tx, wallet_events, wallet_tx)? {
                    not_added_next.push((signed_tx, tx_state));
                } else {
                    let id = AccountPrefixedId::new(
                        account_id.clone(),
                        signed_tx.transaction().get_id(),
                    );
                    db_tx.set_user_transaction(&id, signed_tx)?;
                }
            }

            // if no new tx was added break
            if not_added_next.len() == previously_not_added {
                break;
            }

            not_added = not_added_next;
        }

        // update the new counter in the DB
        db_tx.set_account_unconfirmed_tx_counter(&self.get_account_id(), counter)?;

        Ok(())
    }

    pub fn best_block(&self) -> (Id<GenBlock>, BlockHeight) {
        (
            self.account_info.best_block_id(),
            self.account_info.best_block_height(),
        )
    }

    pub fn has_transactions(&self) -> bool {
        self.output_cache.has_confirmed_transactions()
    }

    pub fn name(&self) -> &Option<String> {
        self.account_info.name()
    }

    pub fn pending_transactions(&self) -> Vec<WithId<&Transaction>> {
        self.output_cache.pending_transactions()
    }

    pub fn mainchain_transactions(
        &self,
        destination: Option<Destination>,
        limit: usize,
    ) -> Vec<TxInfo> {
        self.output_cache.mainchain_transactions(destination, limit)
    }

    pub fn abandon_transaction(
        &mut self,
        tx_id: Id<Transaction>,
        db_tx: &mut impl WalletStorageWriteLocked,
    ) -> WalletResult<()> {
        self.abandon_transaction_impl(tx_id, db_tx, StaleInMempool::Reject)
    }

    /// Prune a transaction that is known to be dead (probed missing from the
    /// mempool with its parent present, or otherwise deterministically rejected),
    /// together with its pending descendants. Unlike [`Self::abandon_transaction`],
    /// this tolerates a stale `InMempool` cache state.
    ///
    /// # Caller obligation
    ///
    /// See [`OutputCache::prune_dead_transaction`]: the caller must have
    /// verified the transaction is dead; the verification is racy and a
    /// too-late re-entry self-heals on confirmation or rescan.
    pub fn prune_dead_transaction(
        &mut self,
        tx_id: Id<Transaction>,
        db_tx: &mut impl WalletStorageWriteLocked,
    ) -> WalletResult<()> {
        self.abandon_transaction_impl(tx_id, db_tx, StaleInMempool::Tolerate)
    }

    fn abandon_transaction_impl(
        &mut self,
        tx_id: Id<Transaction>,
        db_tx: &mut impl WalletStorageWriteLocked,
        stale_in_mempool: StaleInMempool,
    ) -> WalletResult<()> {
        let abandoned_txs = if stale_in_mempool == StaleInMempool::Tolerate {
            self.output_cache.prune_dead_transaction(&self.chain_config, tx_id)?
        } else {
            self.output_cache.abandon_transaction(&self.chain_config, tx_id)?
        };
        let acc_id = self.get_account_id();

        for (tx_id, tx) in abandoned_txs {
            db_tx.set_transaction(&AccountWalletTxId::new(acc_id.clone(), tx.id()), &tx)?;
            db_tx.del_user_transaction(&AccountWalletCreatedTxId::new(acc_id.clone(), tx_id))?;
        }

        Ok(())
    }

    pub fn set_name(
        &mut self,
        name: Option<String>,
        db_tx: &mut impl WalletStorageWriteLocked,
    ) -> WalletResult<()> {
        self.account_info.set_name(name);
        db_tx.set_account(&self.get_account_id(), &self.account_info)?;
        Ok(())
    }

    pub fn get_created_blocks(&self) -> Vec<(BlockHeight, Id<GenBlock>, PoolId)> {
        self.output_cache
            .get_created_blocks(|destination| self.is_destination_mine(destination))
    }

    pub fn get_created_blocks_page(
        &self,
        before: Option<CreatedBlockKey>,
        limit: NonZeroUsize,
    ) -> WalletResult<CreatedBlocksPage> {
        self.output_cache.get_created_blocks_page(before, limit, |destination| {
            self.is_destination_mine(destination)
        })
    }

    pub fn top_up_addresses(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
    ) -> WalletResult<()> {
        self.key_chain.top_up_all(db_tx)?;
        Ok(())
    }
}

impl<K: AccountKeyChains> common::size_estimation::DestinationInfoProvider for Account<K> {
    fn get_multisig_info(
        &self,
        destination: &Destination,
    ) -> Option<common::size_estimation::MultisigInfo> {
        self.key_chain
            .get_multisig_challenge(destination)
            .map(common::size_estimation::MultisigInfo::from_challenge)
    }
}

#[derive(Debug)]
struct PreselectedInputAmounts {
    // Available amount from input
    pub amount: Amount,
    // Burn requirement introduced by an input
    pub burn: Amount,
}

impl PreselectedInputAmounts {
    fn new_with_amount(amount: Amount) -> Self {
        Self {
            amount,
            burn: Amount::ZERO,
        }
    }

    fn new_with_burn(burn: Amount) -> Self {
        Self {
            amount: Amount::ZERO,
            burn,
        }
    }
}

struct PreselectedInputs {
    amounts: BTreeMap<Currency, PreselectedInputAmounts>,
    total_input_sizes: usize,
    total_input_fees: Amount,
}

impl<K: AccountKeyChains + VRFAccountKeyChains> Account<K> {
    fn get_vrf_public_key(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
    ) -> WalletResult<VRFPublicKey> {
        Ok(self.key_chain.issue_vrf_key(db_tx)?.1.into_public_key())
    }

    pub fn get_all_issued_vrf_public_keys(
        &self,
    ) -> BTreeMap<ChildNumber, (Address<VRFPublicKey>, bool)> {
        self.key_chain.get_all_issued_vrf_public_keys()
    }

    pub fn get_legacy_vrf_public_key(&self) -> Address<VRFPublicKey> {
        self.key_chain.get_legacy_vrf_public_key()
    }

    /// Get a new vrf key that hasn't been used before
    pub fn get_new_vrf_key(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
    ) -> WalletResult<(ChildNumber, Address<VRFPublicKey>)> {
        Ok(
            self.key_chain.issue_vrf_key(db_tx).map(|(child_number, vrf_key)| {
                (
                    child_number,
                    Address::new(&self.chain_config, vrf_key.public_key().clone())
                        .expect("addressable"),
                )
            })?,
        )
    }

    pub fn get_pos_gen_block_data(
        &self,
        db_tx: &impl WalletStorageReadUnlocked,
        pool_id: PoolId,
    ) -> WalletResult<PoSGenerateBlockInputData> {
        let pool_data = self.output_cache.pool_data(pool_id)?;
        let kernel_input: TxInput = pool_data.utxo_outpoint.clone().into();
        let stake_destination = &pool_data.stake_destination;
        let kernel_input_utxo =
            self.output_cache.get_txo(&pool_data.utxo_outpoint).expect("must exist");

        let stake_private_key = self
            .key_chain
            .get_private_key_for_destination(stake_destination, db_tx)?
            .ok_or(WalletError::KeyChainError(KeyChainError::NoPrivateKeyFound))?;

        let vrf_private_key = self
            .key_chain
            .get_vrf_private_key_for_public_key(&pool_data.vrf_public_key, db_tx)?
            .ok_or(WalletError::KeyChainError(
                KeyChainError::NoVRFPrivateKeyFound,
            ))?
            .private_key();

        let data = PoSGenerateBlockInputData::new(
            stake_private_key,
            vrf_private_key,
            pool_id,
            vec![kernel_input],
            vec![kernel_input_utxo.clone()],
        );

        Ok(data)
    }

    pub fn create_stake_pool(
        &mut self,
        db_tx: &mut impl WalletStorageWriteLocked,
        mut stake_pool_arguments: StakePoolCreationArguments,
        median_time: BlockTimestamp,
        fee_rate: CurrentFeeRate,
        mempool_config: &MempoolConfig,
    ) -> WalletResult<SendRequest> {
        let vrf_public_key = match stake_pool_arguments.vrf_public_key.take() {
            Some(vrf_public_key) => vrf_public_key,
            None => self.get_vrf_public_key(db_tx)?,
        };
        self.create_stake_pool_impl(
            stake_pool_arguments,
            db_tx,
            vrf_public_key,
            median_time,
            fee_rate,
            mempool_config,
        )
    }
}

/// There are some preselected inputs like the Token account inputs with a nonce
/// that need to be included in the request
/// Here we group them up by currency and sum the total amount and fee they bring to the
/// transaction
fn group_preselected_inputs(
    request: &SendRequest,
    current_fee_rate: FeeRate,
    chain_config: &ChainConfig,
    block_height: BlockHeight,
    dest_info_provider: Option<&dyn DestinationInfoProvider>,
    order_info: Option<BTreeMap<OrderId, &RpcOrderInfo>>,
) -> Result<PreselectedInputs, WalletError> {
    let mut preselected_inputs = BTreeMap::new();
    let mut total_input_sizes = 0;
    let mut total_input_fees = Amount::ZERO;
    for (input, destination, utxo, htlc_secret) in izip!(
        request.inputs(),
        request.destinations(),
        request.utxos(),
        request.htlc_secrets()
    ) {
        let htlc_spend_tag = if let Some(utxo) = utxo {
            match utxo {
                TxOutput::Htlc(_, _) => {
                    if htlc_secret.is_some() {
                        Some(AuthorizedHashedTimelockContractSpendTag::Spend)
                    } else {
                        Some(AuthorizedHashedTimelockContractSpendTag::Refund)
                    }
                }

                TxOutput::Transfer(_, _)
                | TxOutput::LockThenTransfer(_, _, _)
                | TxOutput::Burn(_)
                | TxOutput::CreateStakePool(_, _)
                | TxOutput::ProduceBlockFromStake(_, _)
                | TxOutput::CreateDelegationId(_, _)
                | TxOutput::DelegateStaking(_, _)
                | TxOutput::IssueFungibleToken(_)
                | TxOutput::IssueNft(_, _, _)
                | TxOutput::DataDeposit(_)
                | TxOutput::CreateOrder(_) => None,
            }
        } else {
            None
        };

        let input_size = serialization::Encode::encoded_size(&input);
        let inp_sig_size =
            input_signature_size_from_destination(destination, htlc_spend_tag, dest_info_provider)?;
        let total_input_size = input_size + inp_sig_size;

        let fee = current_fee_rate
            .compute_fee(total_input_size)
            .map_err(|_| UtxoSelectorError::AmountArithmeticError)?
            .into();

        // increase fee and total_input_size, this is same for all inputs
        total_input_sizes += total_input_size;
        total_input_fees = (total_input_fees + fee).ok_or(WalletError::OutputAmountOverflow)?;

        // only increase amount and burn according to the specific input type
        let mut update_preselected_inputs = |currency: Currency,
                                             amount: Amount,
                                             burn_currency: Currency,
                                             burn: Amount|
         -> WalletResult<()> {
            match preselected_inputs.entry(currency) {
                Entry::Vacant(entry) => {
                    entry.insert(PreselectedInputAmounts::new_with_amount(amount));
                }
                Entry::Occupied(mut entry) => {
                    let existing = entry.get_mut();
                    existing.amount =
                        (existing.amount + amount).ok_or(WalletError::OutputAmountOverflow)?;
                }
            }
            match preselected_inputs.entry(burn_currency) {
                Entry::Vacant(entry) => {
                    entry.insert(PreselectedInputAmounts::new_with_burn(burn));
                }
                Entry::Occupied(mut entry) => {
                    let existing = entry.get_mut();
                    existing.burn =
                        (existing.burn + burn).ok_or(WalletError::OutputAmountOverflow)?;
                }
            }
            Ok(())
        };

        match input {
            TxInput::Utxo(_) => {
                let output = utxo.as_ref().expect("must be present");
                let (currency, value) = match output {
                    TxOutput::Transfer(v, _)
                    | TxOutput::LockThenTransfer(v, _, _)
                    | TxOutput::Htlc(v, _) => match v {
                        OutputValue::Coin(output_amount) => (Currency::Coin, *output_amount),
                        OutputValue::TokenV0(_) => {
                            return Err(WalletError::UnsupportedTransactionOutput(Box::new(
                                output.clone(),
                            )));
                        }
                        OutputValue::TokenV1(token_id, output_amount) => {
                            (Currency::Token(*token_id), *output_amount)
                        }
                    },
                    TxOutput::IssueNft(token_id, _, _) => {
                        (Currency::Token(*token_id), Amount::from_atoms(1))
                    }
                    TxOutput::CreateStakePool(_, _)
                    | TxOutput::ProduceBlockFromStake(_, _)
                    | TxOutput::Burn(_)
                    | TxOutput::CreateDelegationId(_, _)
                    | TxOutput::DelegateStaking(_, _)
                    | TxOutput::IssueFungibleToken(_)
                    | TxOutput::DataDeposit(_)
                    | TxOutput::CreateOrder(_) => {
                        return Err(WalletError::UnsupportedTransactionOutput(Box::new(
                            output.clone(),
                        )));
                    }
                };
                update_preselected_inputs(currency, value, Currency::Coin, Amount::ZERO)?;
            }
            TxInput::Account(outpoint) => match outpoint.account() {
                AccountSpending::DelegationBalance(_, amount) => {
                    update_preselected_inputs(
                        Currency::Coin,
                        *amount,
                        Currency::Coin,
                        Amount::ZERO,
                    )?;
                }
            },
            TxInput::AccountCommand(_, op) => match op {
                AccountCommand::MintTokens(token_id, amount) => {
                    update_preselected_inputs(
                        Currency::Token(*token_id),
                        *amount,
                        Currency::Coin,
                        chain_config.token_supply_change_fee(block_height),
                    )?;
                }
                AccountCommand::LockTokenSupply(token_id)
                | AccountCommand::UnmintTokens(token_id) => {
                    update_preselected_inputs(
                        Currency::Token(*token_id),
                        Amount::ZERO,
                        Currency::Coin,
                        chain_config.token_supply_change_fee(block_height),
                    )?;
                }
                AccountCommand::FreezeToken(token_id, _)
                | AccountCommand::UnfreezeToken(token_id) => {
                    update_preselected_inputs(
                        Currency::Token(*token_id),
                        Amount::ZERO,
                        Currency::Coin,
                        chain_config.token_freeze_fee(block_height),
                    )?;
                }
                AccountCommand::ChangeTokenAuthority(token_id, _) => {
                    update_preselected_inputs(
                        Currency::Token(*token_id),
                        Amount::ZERO,
                        Currency::Coin,
                        chain_config.token_change_authority_fee(block_height),
                    )?;
                }
                AccountCommand::ChangeTokenMetadataUri(token_id, _) => {
                    update_preselected_inputs(
                        Currency::Token(*token_id),
                        Amount::ZERO,
                        Currency::Coin,
                        chain_config.token_change_metadata_uri_fee(),
                    )?;
                }
                AccountCommand::ConcludeOrder(order_id) => {
                    handle_conclude_order(
                        *order_id,
                        order_info.as_ref(),
                        &mut update_preselected_inputs,
                    )?;
                }
                AccountCommand::FillOrder(order_id, fill_amount_in_ask_currency, _) => {
                    handle_fill_order_op(
                        *order_id,
                        *fill_amount_in_ask_currency,
                        order_info.as_ref(),
                        &mut update_preselected_inputs,
                        OrdersVersion::V0,
                    )?;
                }
            },
            TxInput::OrderAccountCommand(cmd) => match cmd {
                OrderAccountCommand::FillOrder(id, fill_amount_in_ask_currency) => {
                    handle_fill_order_op(
                        *id,
                        *fill_amount_in_ask_currency,
                        order_info.as_ref(),
                        &mut update_preselected_inputs,
                        OrdersVersion::V1,
                    )?;
                }
                OrderAccountCommand::ConcludeOrder(order_id) => {
                    handle_conclude_order(
                        *order_id,
                        order_info.as_ref(),
                        &mut update_preselected_inputs,
                    )?;
                }
                OrderAccountCommand::FreezeOrder(_) => {}
            },
        }
    }

    Ok(PreselectedInputs {
        amounts: preselected_inputs,
        total_input_sizes,
        total_input_fees,
    })
}

fn handle_fill_order_op(
    order_id: OrderId,
    fill_amount_in_ask_currency: Amount,
    order_info: Option<&BTreeMap<OrderId, &RpcOrderInfo>>,
    update_preselected_inputs: &mut impl FnMut(Currency, Amount, Currency, Amount) -> WalletResult<()>,
    version: OrdersVersion,
) -> WalletResult<()> {
    let order_info = order_info
        .as_ref()
        .and_then(|info| info.get(&order_id))
        .ok_or(WalletError::OrderInfoMissing(order_id))?;

    let filled_amount = match version {
        OrdersVersion::V0 => orders_accounting::calculate_filled_amount(
            order_info.ask_balance,
            order_info.give_balance,
            fill_amount_in_ask_currency,
        ),
        OrdersVersion::V1 => orders_accounting::calculate_filled_amount(
            order_info.initially_asked.amount(),
            order_info.initially_given.amount(),
            fill_amount_in_ask_currency,
        ),
    }
    .ok_or(WalletError::CalculateOrderFilledAmountFailed(order_id))?;

    let given_currency = Currency::from_rpc_output_value(&order_info.initially_given);
    let asked_currency = Currency::from_rpc_output_value(&order_info.initially_asked);
    update_preselected_inputs(
        given_currency,
        filled_amount,
        asked_currency,
        fill_amount_in_ask_currency,
    )?;

    Ok(())
}

fn handle_conclude_order(
    order_id: OrderId,
    order_info: Option<&BTreeMap<OrderId, &RpcOrderInfo>>,
    update_preselected_inputs: &mut impl FnMut(Currency, Amount, Currency, Amount) -> WalletResult<()>,
) -> WalletResult<()> {
    let order_info = order_info
        .as_ref()
        .and_then(|info| info.get(&order_id))
        .ok_or(WalletError::OrderInfoMissing(order_id))?;

    let given_currency = Currency::from_rpc_output_value(&order_info.initially_given);
    update_preselected_inputs(
        given_currency,
        order_info.give_balance,
        Currency::Coin,
        Amount::ZERO,
    )?;

    let asked_currency = Currency::from_rpc_output_value(&order_info.initially_asked);
    let filled_amount = (order_info.initially_asked.amount() - order_info.ask_balance)
        .ok_or(WalletError::OutputAmountOverflow)?;
    update_preselected_inputs(asked_currency, filled_amount, Currency::Coin, Amount::ZERO)?;

    Ok(())
}

/// Calculate the encoded size and fee that needs to be paid to add a change output
fn output_change_size_and_fees(
    feerate: mempool::FeeRate,
    currency: &Currency,
    destination: Destination,
) -> WalletResult<(usize, Amount)> {
    let output = match currency {
        Currency::Coin => TxOutput::Transfer(OutputValue::Coin(Amount::MAX), destination),
        Currency::Token(_) => TxOutput::Transfer(
            OutputValue::TokenV1(
                TokenId::zero(),
                // TODO: as the  amount is compact there is an edge case where those extra few bytes of
                // size can cause the output fee to be go over the available amount of coins thus not
                // including a change output, and losing money for the user
                // e.g. available money X and need to transfer Y and the difference Z = X - Y is just
                // enough the make an output with change but the amount having single byte encoding
                // but by using Amount::MAX the algorithm thinks that the change output will cost more
                // than Z and it will not create a change output
                Amount::MAX,
            ),
            destination,
        ),
    };

    let size = serialization::Encode::encoded_size(&output);
    let fee = feerate
        .compute_fee(size)
        .map_err(|_| UtxoSelectorError::AmountArithmeticError)?
        .into();

    Ok((size, fee))
}

#[cfg(test)]
mod tests;
