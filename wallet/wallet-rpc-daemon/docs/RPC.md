# RPC documentation for Mintlayer node wallet

Version `1.5.1`.

## Module `WalletRpc`

RPC methods available in the hot wallet mode.


### Method `wallet_sync`

Force the wallet to scan the remaining blocks from node until the tip is reached


Parameters:
```
{}
```

Returns:
```
nothing
```

### Method `wallet_rescan`

Rescan the blockchain and re-detect all operations related to the selected account in this wallet


Parameters:
```
{}
```

Returns:
```
nothing
```

### Method `wallet_best_block`

Returns information about the current best block


Parameters:
```
{}
```

Returns:
```
{
    "id": hex string,
    "height": number,
}
```

### Method `account_create`

Creates a new account with an optional name.

Returns an error if the last created account does not have a transaction history.


Parameters:
```
{ "name": EITHER OF
     1) string
     2) null }
```

Returns:
```
{
    "account": number,
    "name": EITHER OF
         1) string
         2) null,
}
```

### Method `account_rename`

Renames the selected account with an optional name.
If the name is not specified, it will remove any existing name for the account.


Parameters:
```
{
    "account": number,
    "name": EITHER OF
         1) string
         2) null,
}
```

Returns:
```
{
    "account": number,
    "name": EITHER OF
         1) string
         2) null,
}
```

### Method `standalone_address_label_rename`

Add, rename or delete a label to an already added standalone address.

Specifying a label will add or replace the existing one,
and not specifying a label will remove the existing one.


Parameters:
```
{
    "account": number,
    "address": bech32 string,
    "label": EITHER OF
         1) string
         2) null,
}
```

Returns:
```
nothing
```

### Method `standalone_add_watch_only_address`

Add a new standalone watch-only address not derived from the selected account's key chain


Parameters:
```
{
    "account": number,
    "address": bech32 string,
    "label": EITHER OF
         1) string
         2) null,
    "no_rescan": EITHER OF
         1) bool
         2) null,
}
```

Returns:
```
nothing
```

### Method `standalone_add_private_key_from_hex`

Add a new standalone private key not derived from the selected account's key chain


Parameters:
```
{
    "account": number,
    "hex_private_key": hex string,
    "label": EITHER OF
         1) string
         2) null,
    "no_rescan": EITHER OF
         1) bool
         2) null,
}
```

Returns:
```
nothing
```

### Method `standalone_add_multisig`

Add a new standalone multi-signature address.

Use the `transaction_compose` command to use the new multisig address as input or output


Parameters:
```
{
    "account": number,
    "min_required_signatures": number,
    "public_keys": [ bech32 string, .. ],
    "label": EITHER OF
         1) string
         2) null,
    "no_rescan": EITHER OF
         1) bool
         2) null,
}
```

Returns:
```
string
```

### Method `standalone_multisig_utxos`

Lists all the utxos owned by multisig addresses watched by this account


Parameters:
```
{
    "account": number,
    "utxo_types": [ EITHER OF
         1) "Transfer"
         2) "LockThenTransfer"
         3) "IssueNft"
         4) "CreateStakePool"
         5) "ProduceBlockFromStake"
         6) "Htlc", .. ],
    "utxo_states": [ EITHER OF
         1) "Confirmed"
         2) "Conflicted"
         3) "Inactive"
         4) "Abandoned"
         5) "InMempool", .. ],
    "with_locked": EITHER OF
         1) "Any"
         2) "Unlocked"
         3) "Locked"
         4) null,
}
```

Returns:
```
[ {
    "outpoint": {
        "source_id": EITHER OF
             1) {
                    "type": "Transaction",
                    "content": { "tx_id": hex string },
                }
             2) {
                    "type": "BlockReward",
                    "content": { "block_id": hex string },
                },
        "index": number,
    },
    "output": EITHER OF
         1) {
                "type": "Transfer",
                "content": {
                    "value": EITHER OF
                         1) {
                                "type": "Coin",
                                "content": { "amount": {
                                    "atoms": number string,
                                    "decimal": decimal string,
                                } },
                            }
                         2) {
                                "type": "Token",
                                "content": {
                                    "id": bech32 string,
                                    "amount": {
                                        "atoms": number string,
                                        "decimal": decimal string,
                                    },
                                },
                            },
                    "destination": bech32 string,
                },
            }
         2) {
                "type": "LockThenTransfer",
                "content": {
                    "value": EITHER OF
                         1) {
                                "type": "Coin",
                                "content": { "amount": {
                                    "atoms": number string,
                                    "decimal": decimal string,
                                } },
                            }
                         2) {
                                "type": "Token",
                                "content": {
                                    "id": bech32 string,
                                    "amount": {
                                        "atoms": number string,
                                        "decimal": decimal string,
                                    },
                                },
                            },
                    "destination": bech32 string,
                    "timelock": EITHER OF
                         1) {
                                "type": "UntilHeight",
                                "content": number,
                            }
                         2) {
                                "type": "UntilTime",
                                "content": { "timestamp": number },
                            }
                         3) {
                                "type": "ForBlockCount",
                                "content": number,
                            }
                         4) {
                                "type": "ForSeconds",
                                "content": number,
                            },
                },
            }
         3) {
                "type": "Burn",
                "content": { "value": EITHER OF
                     1) {
                            "type": "Coin",
                            "content": { "amount": {
                                "atoms": number string,
                                "decimal": decimal string,
                            } },
                        }
                     2) {
                            "type": "Token",
                            "content": {
                                "id": bech32 string,
                                "amount": {
                                    "atoms": number string,
                                    "decimal": decimal string,
                                },
                            },
                        } },
            }
         4) {
                "type": "CreateStakePool",
                "content": {
                    "pool_id": bech32 string,
                    "data": {
                        "pledge": {
                            "atoms": number string,
                            "decimal": decimal string,
                        },
                        "staker": bech32 string,
                        "vrf_public_key": bech32 string,
                        "decommission_key": bech32 string,
                        "margin_ratio_per_thousand": string,
                        "cost_per_block": {
                            "atoms": number string,
                            "decimal": decimal string,
                        },
                    },
                },
            }
         5) {
                "type": "ProduceBlockFromStake",
                "content": {
                    "destination": bech32 string,
                    "pool_id": bech32 string,
                },
            }
         6) {
                "type": "CreateDelegationId",
                "content": {
                    "destination": bech32 string,
                    "pool_id": bech32 string,
                },
            }
         7) {
                "type": "DelegateStaking",
                "content": {
                    "amount": {
                        "atoms": number string,
                        "decimal": decimal string,
                    },
                    "delegation_id": bech32 string,
                },
            }
         8) {
                "type": "IssueFungibleToken",
                "content": { "data": {
                    "token_ticker": {
                        "text": EITHER OF
                             1) string
                             2) null,
                        "hex": hex string,
                    },
                    "number_of_decimals": number,
                    "metadata_uri": {
                        "text": EITHER OF
                             1) string
                             2) null,
                        "hex": hex string,
                    },
                    "total_supply": EITHER OF
                         1) {
                                "type": "Fixed",
                                "content": { "amount": {
                                    "atoms": number string,
                                    "decimal": decimal string,
                                } },
                            }
                         2) { "type": "Lockable" }
                         3) { "type": "Unlimited" },
                    "authority": bech32 string,
                    "is_freezable": bool,
                } },
            }
         9) {
                "type": "IssueNft",
                "content": {
                    "token_id": bech32 string,
                    "data": { "metadata": {
                        "creator": EITHER OF
                             1) bech32 string
                             2) null,
                        "name": {
                            "text": EITHER OF
                                 1) string
                                 2) null,
                            "hex": hex string,
                        },
                        "description": {
                            "text": EITHER OF
                                 1) string
                                 2) null,
                            "hex": hex string,
                        },
                        "ticker": {
                            "text": EITHER OF
                                 1) string
                                 2) null,
                            "hex": hex string,
                        },
                        "icon_uri": EITHER OF
                             1) {
                                    "text": EITHER OF
                                         1) string
                                         2) null,
                                    "hex": hex string,
                                }
                             2) null,
                        "additional_metadata_uri": EITHER OF
                             1) {
                                    "text": EITHER OF
                                         1) string
                                         2) null,
                                    "hex": hex string,
                                }
                             2) null,
                        "media_uri": EITHER OF
                             1) {
                                    "text": EITHER OF
                                         1) string
                                         2) null,
                                    "hex": hex string,
                                }
                             2) null,
                        "media_hash": hex string,
                    } },
                    "destination": bech32 string,
                },
            }
        10) {
                "type": "DataDeposit",
                "content": { "data": hex string },
            }
        11) {
                "type": "Htlc",
                "content": {
                    "value": EITHER OF
                         1) {
                                "type": "Coin",
                                "content": { "amount": {
                                    "atoms": number string,
                                    "decimal": decimal string,
                                } },
                            }
                         2) {
                                "type": "Token",
                                "content": {
                                    "id": bech32 string,
                                    "amount": {
                                        "atoms": number string,
                                        "decimal": decimal string,
                                    },
                                },
                            },
                    "htlc": {
                        "secret_hash": hex string,
                        "spend_key": bech32 string,
                        "refund_timelock": EITHER OF
                             1) {
                                    "type": "UntilHeight",
                                    "content": number,
                                }
                             2) {
                                    "type": "UntilTime",
                                    "content": { "timestamp": number },
                                }
                             3) {
                                    "type": "ForBlockCount",
                                    "content": number,
                                }
                             4) {
                                    "type": "ForSeconds",
                                    "content": number,
                                },
                        "refund_key": bech32 string,
                    },
                },
            }
        12) {
                "type": "CreateOrder",
                "content": {
                    "authority": bech32 string,
                    "ask_value": EITHER OF
                         1) {
                                "type": "Coin",
                                "content": { "amount": {
                                    "atoms": number string,
                                    "decimal": decimal string,
                                } },
                            }
                         2) {
                                "type": "Token",
                                "content": {
                                    "id": bech32 string,
                                    "amount": {
                                        "atoms": number string,
                                        "decimal": decimal string,
                                    },
                                },
                            },
                    "give_value": EITHER OF
                         1) {
                                "type": "Coin",
                                "content": { "amount": {
                                    "atoms": number string,
                                    "decimal": decimal string,
                                } },
                            }
                         2) {
                                "type": "Token",
                                "content": {
                                    "id": bech32 string,
                                    "amount": {
                                        "atoms": number string,
                                        "decimal": decimal string,
                                    },
                                },
                            },
                },
            },
    "state": EITHER OF
         1) "Confirmed"
         2) "Conflicted"
         3) "Inactive"
         4) "Abandoned"
         5) "InMempool",
}, .. ]
```

### Method `account_balance`

Get the total balance in the selected account in this wallet. See available options to include more categories, like locked coins.


Parameters:
```
{
    "account": number,
    "utxo_states": [ EITHER OF
         1) "Confirmed"
         2) "Conflicted"
         3) "Inactive"
         4) "Abandoned"
         5) "InMempool", .. ],
    "with_locked": EITHER OF
         1) "Any"
         2) "Unlocked"
         3) "Locked"
         4) null,
}
```

Returns:
```
{
    "coins": {
        "atoms": number string,
        "decimal": decimal string,
    },
    "tokens": { bech32 string: {
        "atoms": number string,
        "decimal": decimal string,
    }, .. },
}
```

### Method `account_utxos`

Lists all the utxos owned by this account.

When `utxo_states` is omitted (or given as an empty array), utxos in
all states are returned. Each utxo carries the state of the transaction
that created it, so the results can be filtered further client-side.
With identical `utxo_states` and `with_locked` values, the coin sum of
the returned Transfer/LockThenTransfer outputs equals `account_balance`
called with the same values (other utxo types are listed but not
counted towards the balance). When `with_locked` is omitted, locked
utxos are excluded.


Parameters:
```
{
    "account": number,
    "utxo_types": EITHER OF
         1) [ EITHER OF
                 1) "Transfer"
                 2) "LockThenTransfer"
                 3) "IssueNft"
                 4) "CreateStakePool"
                 5) "ProduceBlockFromStake"
                 6) "Htlc", .. ]
         2) null,
    "utxo_states": EITHER OF
         1) [ EITHER OF
                 1) "Confirmed"
                 2) "Conflicted"
                 3) "Inactive"
                 4) "Abandoned"
                 5) "InMempool", .. ]
         2) null,
    "with_locked": EITHER OF
         1) "Any"
         2) "Unlocked"
         3) "Locked"
         4) null,
}
```

Returns:
```
[ {
    "outpoint": {
        "source_id": EITHER OF
             1) {
                    "type": "Transaction",
                    "content": { "tx_id": hex string },
                }
             2) {
                    "type": "BlockReward",
                    "content": { "block_id": hex string },
                },
        "index": number,
    },
    "output": EITHER OF
         1) {
                "type": "Transfer",
                "content": {
                    "value": EITHER OF
                         1) {
                                "type": "Coin",
                                "content": { "amount": {
                                    "atoms": number string,
                                    "decimal": decimal string,
                                } },
                            }
                         2) {
                                "type": "Token",
                                "content": {
                                    "id": bech32 string,
                                    "amount": {
                                        "atoms": number string,
                                        "decimal": decimal string,
                                    },
                                },
                            },
                    "destination": bech32 string,
                },
            }
         2) {
                "type": "LockThenTransfer",
                "content": {
                    "value": EITHER OF
                         1) {
                                "type": "Coin",
                                "content": { "amount": {
                                    "atoms": number string,
                                    "decimal": decimal string,
                                } },
                            }
                         2) {
                                "type": "Token",
                                "content": {
                                    "id": bech32 string,
                                    "amount": {
                                        "atoms": number string,
                                        "decimal": decimal string,
                                    },
                                },
                            },
                    "destination": bech32 string,
                    "timelock": EITHER OF
                         1) {
                                "type": "UntilHeight",
                                "content": number,
                            }
                         2) {
                                "type": "UntilTime",
                                "content": { "timestamp": number },
                            }
                         3) {
                                "type": "ForBlockCount",
                                "content": number,
                            }
                         4) {
                                "type": "ForSeconds",
                                "content": number,
                            },
                },
            }
         3) {
                "type": "Burn",
                "content": { "value": EITHER OF
                     1) {
                            "type": "Coin",
                            "content": { "amount": {
                                "atoms": number string,
                                "decimal": decimal string,
                            } },
                        }
                     2) {
                            "type": "Token",
                            "content": {
                                "id": bech32 string,
                                "amount": {
                                    "atoms": number string,
                                    "decimal": decimal string,
                                },
                            },
                        } },
            }
         4) {
                "type": "CreateStakePool",
                "content": {
                    "pool_id": bech32 string,
                    "data": {
                        "pledge": {
                            "atoms": number string,
                            "decimal": decimal string,
                        },
                        "staker": bech32 string,
                        "vrf_public_key": bech32 string,
                        "decommission_key": bech32 string,
                        "margin_ratio_per_thousand": string,
                        "cost_per_block": {
                            "atoms": number string,
                            "decimal": decimal string,
                        },
                    },
                },
            }
         5) {
                "type": "ProduceBlockFromStake",
                "content": {
                    "destination": bech32 string,
                    "pool_id": bech32 string,
                },
            }
         6) {
                "type": "CreateDelegationId",
                "content": {
                    "destination": bech32 string,
                    "pool_id": bech32 string,
                },
            }
         7) {
                "type": "DelegateStaking",
                "content": {
                    "amount": {
                        "atoms": number string,
                        "decimal": decimal string,
                    },
                    "delegation_id": bech32 string,
                },
            }
         8) {
                "type": "IssueFungibleToken",
                "content": { "data": {
                    "token_ticker": {
                        "text": EITHER OF
                             1) string
                             2) null,
                        "hex": hex string,
                    },
                    "number_of_decimals": number,
                    "metadata_uri": {
                        "text": EITHER OF
                             1) string
                             2) null,
                        "hex": hex string,
                    },
                    "total_supply": EITHER OF
                         1) {
                                "type": "Fixed",
                                "content": { "amount": {
                                    "atoms": number string,
                                    "decimal": decimal string,
                                } },
                            }
                         2) { "type": "Lockable" }
                         3) { "type": "Unlimited" },
                    "authority": bech32 string,
                    "is_freezable": bool,
                } },
            }
         9) {
                "type": "IssueNft",
                "content": {
                    "token_id": bech32 string,
                    "data": { "metadata": {
                        "creator": EITHER OF
                             1) bech32 string
                             2) null,
                        "name": {
                            "text": EITHER OF
                                 1) string
                                 2) null,
                            "hex": hex string,
                        },
                        "description": {
                            "text": EITHER OF
                                 1) string
                                 2) null,
                            "hex": hex string,
                        },
                        "ticker": {
                            "text": EITHER OF
                                 1) string
                                 2) null,
                            "hex": hex string,
                        },
                        "icon_uri": EITHER OF
                             1) {
                                    "text": EITHER OF
                                         1) string
                                         2) null,
                                    "hex": hex string,
                                }
                             2) null,
                        "additional_metadata_uri": EITHER OF
                             1) {
                                    "text": EITHER OF
                                         1) string
                                         2) null,
                                    "hex": hex string,
                                }
                             2) null,
                        "media_uri": EITHER OF
                             1) {
                                    "text": EITHER OF
                                         1) string
                                         2) null,
                                    "hex": hex string,
                                }
                             2) null,
                        "media_hash": hex string,
                    } },
                    "destination": bech32 string,
                },
            }
        10) {
                "type": "DataDeposit",
                "content": { "data": hex string },
            }
        11) {
                "type": "Htlc",
                "content": {
                    "value": EITHER OF
                         1) {
                                "type": "Coin",
                                "content": { "amount": {
                                    "atoms": number string,
                                    "decimal": decimal string,
                                } },
                            }
                         2) {
                                "type": "Token",
                                "content": {
                                    "id": bech32 string,
                                    "amount": {
                                        "atoms": number string,
                                        "decimal": decimal string,
                                    },
                                },
                            },
                    "htlc": {
                        "secret_hash": hex string,
                        "spend_key": bech32 string,
                        "refund_timelock": EITHER OF
                             1) {
                                    "type": "UntilHeight",
                                    "content": number,
                                }
                             2) {
                                    "type": "UntilTime",
                                    "content": { "timestamp": number },
                                }
                             3) {
                                    "type": "ForBlockCount",
                                    "content": number,
                                }
                             4) {
                                    "type": "ForSeconds",
                                    "content": number,
                                },
                        "refund_key": bech32 string,
                    },
                },
            }
        12) {
                "type": "CreateOrder",
                "content": {
                    "authority": bech32 string,
                    "ask_value": EITHER OF
                         1) {
                                "type": "Coin",
                                "content": { "amount": {
                                    "atoms": number string,
                                    "decimal": decimal string,
                                } },
                            }
                         2) {
                                "type": "Token",
                                "content": {
                                    "id": bech32 string,
                                    "amount": {
                                        "atoms": number string,
                                        "decimal": decimal string,
                                    },
                                },
                            },
                    "give_value": EITHER OF
                         1) {
                                "type": "Coin",
                                "content": { "amount": {
                                    "atoms": number string,
                                    "decimal": decimal string,
                                } },
                            }
                         2) {
                                "type": "Token",
                                "content": {
                                    "id": bech32 string,
                                    "amount": {
                                        "atoms": number string,
                                        "decimal": decimal string,
                                    },
                                },
                            },
                },
            },
    "state": EITHER OF
         1) "Confirmed"
         2) "Conflicted"
         3) "Inactive"
         4) "Abandoned"
         5) "InMempool",
}, .. ]
```

### Method `node_submit_transaction`

Submits a transaction to mempool, and if it is valid, broadcasts it to the network


Parameters:
```
{
    "tx": hex string,
    "do_not_store": bool,
    "options": { "trust_policy": "Untrusted" },
}
```

Returns:
```
{ "tx_id": hex string }
```

### Method `address_send`

Send a given coin amount to a given address. The wallet will automatically calculate the required fees.

Optionally, you can also mention the utxos to be used.


Parameters:
```
{
    "account": number,
    "address": bech32 string,
    "amount": EITHER OF
         1) { "atoms": number string }
         2) { "decimal": decimal string },
    "selected_utxos": [ {
        "source_id": EITHER OF
             1) {
                    "type": "Transaction",
                    "content": { "tx_id": hex string },
                }
             2) {
                    "type": "BlockReward",
                    "content": { "block_id": hex string },
                },
        "index": number,
    }, .. ],
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `address_sweep_spendable`

Sweep all spendable coins or tokens from an address or addresses specified in `from_addresses`
or all addresses from this account if `all` is set to true, to the given destination address.
Either 1 or more addresses need to be specified in `from_addresses` with `all` set to false, or
`from_addresses` needs to be empty and `all` set to true.

Spendable coins are any coins that are not locked, and tokens that are not frozen or locked.
The wallet will automatically calculate the required fees.


Parameters:
```
{
    "account": number,
    "destination_address": bech32 string,
    "from_addresses": [ bech32 string, .. ],
    "all": bool,
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `staking_sweep_delegation`

Sweep all the coins from a delegation to a given address.
The wallet will automatically calculate the required fees.


Parameters:
```
{
    "account": number,
    "destination_address": bech32 string,
    "delegation_id": bech32 string,
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `transaction_create_from_cold_input`

Creates a transaction that spends from a specific address,
and returns the change to the same address (unless one is specified), without signature.

This transaction is used for "withdrawing" small amounts from a cold storage
without changing the ownership address. Once this is created,
it can be signed using account-sign-raw-transaction in the cold wallet
and then broadcast through any hot wallet.
In summary, this creates a transaction with one input and two outputs,
with one of the outputs being change returned to the same owner of the input.


Parameters:
```
{
    "account": number,
    "address": bech32 string,
    "amount": EITHER OF
         1) { "atoms": number string }
         2) { "decimal": decimal string },
    "selected_utxo": {
        "source_id": EITHER OF
             1) {
                    "type": "Transaction",
                    "content": { "tx_id": hex string },
                }
             2) {
                    "type": "BlockReward",
                    "content": { "block_id": hex string },
                },
        "index": number,
    },
    "change_address": EITHER OF
         1) bech32 string
         2) null,
    "options": { "in_top_x_mb": EITHER OF
         1) number
         2) null },
}
```

Returns:
```
{
    "hex": string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
}
```

### Method `transaction_inspect`

Print the summary of a transaction.

Note that currently this will only work for transactions whose inputs have not been spent
yet (i.e. it won't work if the transaction has already been included in a block).
Also, it doesn't support certain input types (such as account-based inputs).

The main purpose of this command is to be able to inspect the result of transaction-compose
and account-sign-raw-transaction before sending it to the network.


Parameters:
```
{ "transaction": hex string }
```

Returns:
```
{
    "tx": hex string,
    "fees": EITHER OF
         1) {
                "coins": {
                    "atoms": number string,
                    "decimal": decimal string,
                },
                "tokens": { bech32 string: {
                    "atoms": number string,
                    "decimal": decimal string,
                }, .. },
            }
         2) null,
    "stats": {
        "num_inputs": number,
        "total_signatures": number,
        "validated_signatures": EITHER OF
             1) {
                    "num_valid_signatures": number,
                    "num_invalid_signatures": number,
                    "signature_statuses": [ EITHER OF
                         1) { "type": "NotSigned" }
                         2) { "type": "InvalidSignature" }
                         3) { "type": "UnknownSignature" }
                         4) { "type": "FullySigned" }
                         5) {
                                "type": "PartialMultisig",
                                "content": {
                                    "required_signatures": number,
                                    "num_signatures": number,
                                },
                            }, .. ],
                }
             2) null,
    },
}
```

### Method `staking_create_pool`

Create a staking pool. The pool will be capable of creating blocks and gaining rewards,
as well as taking delegations from other users.

The decommission key is the key that can decommission the pool.

Cost per block and margin ratio are parameters that control how delegators receive rewards.
The cost per block is an amount in coins to be subtracted from the total rewards in a block first,
and handed to the staking pool. After subtracting the cost per block, a fraction equal to
the margin ratio is taken from what is left, and given to the staking pool. Finally, what is left
is distributed among delegators, pro-rata, based on their delegation amounts.

The optional "staker address" and "vrf public key" specify, respectively, the key that will sign new blocks
and the VRF key that will be used to produce PoS hashes during staking.
You only need to specify them if the wallet where the pool is being created differs from
the one where the actual staking will be performed.
In such a case, make sure that the specified keys are owned by the wallet that will be used to stake.
On the other hand, if the current wallet will be used for staking, just leave them empty
and the wallet will select appropriate values itself.
Note: the staker address must be a "public key" address and not a "public key hash" one.


Parameters:
```
{
    "account": number,
    "amount": EITHER OF
         1) { "atoms": number string }
         2) { "decimal": decimal string },
    "cost_per_block": EITHER OF
         1) { "atoms": number string }
         2) { "decimal": decimal string },
    "margin_ratio_per_thousand": string,
    "decommission_address": bech32 string,
    "staker_address": EITHER OF
         1) bech32 string
         2) null,
    "vrf_public_key": EITHER OF
         1) bech32 string
         2) null,
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `staking_decommission_pool`

Decommission a staking pool, given its id. This assumes that the decommission key is owned
by the selected account in this wallet.


Parameters:
```
{
    "account": number,
    "pool_id": bech32 string,
    "output_address": EITHER OF
         1) bech32 string
         2) null,
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `staking_decommission_pool_request`

Create a request to decommission a pool. This assumes that the decommission key is owned
by another wallet.

The output of this command should be passed to account-sign-raw-transaction
in the wallet that owns the decommission key. The result from signing, assuming success, can
then be broadcast to network to commence the decommissioning.


Parameters:
```
{
    "account": number,
    "pool_id": bech32 string,
    "output_address": EITHER OF
         1) bech32 string
         2) null,
    "options": { "in_top_x_mb": EITHER OF
         1) number
         2) null },
}
```

Returns:
```
hex string
```

### Method `delegation_create`

Create a delegation to a given pool id and the owner address/destination.

The owner of a delegation is the key authorized to withdraw from the delegation.
The delegation creation will result in creating a delegation id, where coins sent to that id will be staked by the pool id provided, automatically.
The pool, to which the delegation is made, doesn't have the authority to spend the coins.


Parameters:
```
{
    "account": number,
    "address": bech32 string,
    "pool_id": bech32 string,
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "delegation_id": bech32 string,
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `delegation_stake`

Send coins to a delegation id to be staked


Parameters:
```
{
    "account": number,
    "amount": EITHER OF
         1) { "atoms": number string }
         2) { "decimal": decimal string },
    "delegation_id": bech32 string,
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `delegation_withdraw`

Send coins from a delegation id (that you own) to stop staking them.
Note that stopping the delegation requires a lock period.


Parameters:
```
{
    "account": number,
    "address": bech32 string,
    "amount": EITHER OF
         1) { "atoms": number string }
         2) { "decimal": decimal string },
    "delegation_id": bech32 string,
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `staking_start`

Start staking, assuming there are staking pools in the selected account in this wallet.


Parameters:
```
{ "account": number }
```

Returns:
```
nothing
```

### Method `staking_stop`

Stop staking, assuming there are staking pools staking currently in the selected account in this wallet.


Parameters:
```
{ "account": number }
```

Returns:
```
nothing
```

### Method `staking_status`

Show the staking status for the currently selected account in this wallet.


Parameters:
```
{ "account": number }
```

Returns:
```
EITHER OF
     1) "Staking"
     2) "NotStaking"
```

### Method `staking_list_pools`

List ids of pools that are controlled by the selected account in this wallet


Parameters:
```
{ "account": number }
```

Returns:
```
[ {
    "pool_id": bech32 string,
    "pledge": {
        "atoms": number string,
        "decimal": decimal string,
    },
    "balance": {
        "atoms": number string,
        "decimal": decimal string,
    },
    "height": number,
    "block_timestamp": { "timestamp": number },
    "vrf_public_key": bech32 string,
    "decommission_key": bech32 string,
    "staker": bech32 string,
    "margin_ratio_per_thousand": string,
    "cost_per_block": {
        "atoms": number string,
        "decimal": decimal string,
    },
}, .. ]
```

### Method `staking_list_owned_pools_for_decommission`

List pools that can be decommissioned by the selected account in this wallet


Parameters:
```
{ "account": number }
```

Returns:
```
[ {
    "pool_id": bech32 string,
    "pledge": {
        "atoms": number string,
        "decimal": decimal string,
    },
    "balance": {
        "atoms": number string,
        "decimal": decimal string,
    },
    "height": number,
    "block_timestamp": { "timestamp": number },
    "vrf_public_key": bech32 string,
    "decommission_key": bech32 string,
    "staker": bech32 string,
    "margin_ratio_per_thousand": string,
    "cost_per_block": {
        "atoms": number string,
        "decimal": decimal string,
    },
}, .. ]
```

### Method `staking_pool_balance`

Obtain the balance of a staking pool


Parameters:
```
{ "pool_id": bech32 string }
```

Returns:
```
{ "balance": EITHER OF
     1) string
     2) null }
```

### Method `delegation_list_ids`

List delegation ids controlled by the selected account in this wallet, with their balances


Parameters:
```
{ "account": number }
```

Returns:
```
[ {
    "delegation_id": bech32 string,
    "pool_id": bech32 string,
    "balance": {
        "atoms": number string,
        "decimal": decimal string,
    },
}, .. ]
```

### Method `staking_list_created_block_ids`

List the blocks created by the selected account in this wallet through staking/mining/etc


Parameters:
```
{ "account": number }
```

Returns:
```
[ {
    "id": hex string,
    "height": number,
    "pool_id": string,
}, .. ]
```

### Method `staking_list_created_block_ids_paginated`

List blocks created through staking by the selected account, sorted by descending
height and then descending block ID. `limit` defaults to 100 and must be 1–1000.
Omit `cursor` (or pass `null`) for the first page; for subsequent pages, pass the
previous page's `next_cursor` unchanged. `next_cursor` is absent on the last page.

This is a live view of the wallet's scanned chain, not a snapshot. If a reorg removes
the cursor block from this account's history, the RPC returns invalid params (`-32602`);
restart without a cursor. If the cursor block survives, pagination continues strictly
below it. Restart from the first page to see new or replaced blocks above the cursor.


Parameters:
```
{
    "account": number,
    "limit": EITHER OF
         1) number
         2) null,
    "cursor": EITHER OF
         1) {
                "id": hex string,
                "height": number,
            }
         2) null,
}
```

Returns:
```
EITHER OF
     1) {
            "blocks": [ {
                "id": hex string,
                "height": number,
                "pool_id": string,
            }, .. ],
            "next_cursor": {
                "id": hex string,
                "height": number,
            },
        }
     2) { "blocks": [ {
            "id": hex string,
            "height": number,
            "pool_id": string,
        }, .. ] }
```

### Method `token_nft_issue_new`

Issue a new non-fungible token (NFT)


Parameters:
```
{
    "account": number,
    "destination_address": bech32 string,
    "metadata": {
        "media_hash": string,
        "name": EITHER OF
             1) string
             2) { "hex": hex string },
        "description": EITHER OF
             1) string
             2) { "hex": hex string },
        "ticker": string,
        "creator": EITHER OF
             1) hex string
             2) null,
        "icon_uri": EITHER OF
             1) string
             2) { "hex": hex string }
             3) null,
        "media_uri": EITHER OF
             1) string
             2) { "hex": hex string }
             3) null,
        "additional_metadata_uri": EITHER OF
             1) string
             2) { "hex": hex string }
             3) null,
    },
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "token_id": bech32 string,
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `token_issue_new`

Issue a new fungible token.

Notice that issuing a token defines the token's total supply. To have tokens that are spendable,
the issuer must "mint" tokens, taking them from the total supply into the circulating supply.


Parameters:
```
{
    "account": number,
    "destination_address": bech32 string,
    "metadata": {
        "token_ticker": EITHER OF
             1) string
             2) { "hex": hex string },
        "number_of_decimals": number,
        "metadata_uri": EITHER OF
             1) string
             2) { "hex": hex string },
        "token_supply": EITHER OF
             1) {
                    "type": "Fixed",
                    "content": EITHER OF
                         1) { "atoms": number string }
                         2) { "decimal": decimal string },
                }
             2) { "type": "Lockable" }
             3) { "type": "Unlimited" },
        "is_freezable": bool,
    },
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "token_id": bech32 string,
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `token_change_authority`

Change the authority address of a token.


Parameters:
```
{
    "account": number,
    "token_id": bech32 string,
    "address": bech32 string,
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `token_change_metadata_uri`

Change the metadata URI of a token


Parameters:
```
{
    "account": number,
    "token_id": bech32 string,
    "metadata_uri": hex string,
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `token_mint`

Given a token that is already issued, mint new tokens and increase the circulating supply


Parameters:
```
{
    "account": number,
    "token_id": bech32 string,
    "address": bech32 string,
    "amount": EITHER OF
         1) { "atoms": number string }
         2) { "decimal": decimal string },
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `token_unmint`

Unmint existing tokens and reduce the circulating supply.

Unminting reduces the circulating supply and puts the unminted tokens back at the issuer's control.

The wallet must own the tokens that are being unminted.


Parameters:
```
{
    "account": number,
    "token_id": bech32 string,
    "amount": EITHER OF
         1) { "atoms": number string }
         2) { "decimal": decimal string },
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `token_lock_supply`

Lock the circulating supply for the token. THIS IS IRREVERSIBLE.

Once locked, tokens lose the ability to be minted/unminted.


Parameters:
```
{
    "account_index": number,
    "token_id": bech32 string,
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `token_freeze`

Freeze the token, which forbids any operations with it (except for the optional unfreeze).

After a token is frozen, no transfers, spends, or any other operation can be done.

This wallet (and selected account) must own the authority key to be able to freeze.


Parameters:
```
{
    "account": number,
    "token_id": bech32 string,
    "is_unfreezable": bool,
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `token_unfreeze`

Unfreeze the token, making all operations available for it again.

Notice that this is only possible if the token was specified to be unfreezable during freezing.

This wallet (and selected account) must own the authority key to be able to unfreeze.


Parameters:
```
{
    "account": number,
    "token_id": bech32 string,
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `token_send`

Send the given token amount to the given address.

The wallet will automatically calculate the required fees.


Parameters:
```
{
    "account": number,
    "token_id": bech32 string,
    "address": bech32 string,
    "amount": EITHER OF
         1) { "atoms": number string }
         2) { "decimal": decimal string },
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `token_make_tx_to_send_with_intent`

Create a transaction for sending tokens to the given address, together with the so-called "intent".

The wallet will automatically calculate the required fees.

The "intent" is an arbitrary string that will be concatenated with the id of the created transaction
and signed by all the keys that were used to sign the transaction itself; this can be used to declare
the intent of the transaction.
E.g. when bridging Mintlayer tokens to another chain, you need to send tokens to an address provided
by the bridge and provide the bridge with the destination address on the foreign chain where you want
to receive them. In this case you will set "intent" to this foreign destination address; the signed intent
will then serve as a proof to the bridge that the provided destination address is what it's meant to be.


Parameters:
```
{
    "account": number,
    "token_id": bech32 string,
    "address": bech32 string,
    "amount": EITHER OF
         1) { "atoms": number string }
         2) { "decimal": decimal string },
    "intent": string,
    "options": { "in_top_x_mb": EITHER OF
         1) number
         2) null },
}
```

Returns:
```
[
    hex string,
    hex string,
]
```

### Method `make_tx_to_send_tokens_from_multisig_address`

Create a transaction for sending tokens from a multisig address to other addresses, returning the change to
the original multisig address.

The utxos to pay fees from will be selected automatically; these will be normal, single-sig utxos.
The `fee_change_address` parameter specifies the destination for the change for the fee payment;
If it's `None`, the destination will be taken from one of existing single-sig utxos.


Parameters:
```
{
    "account_arg": number,
    "from_address": bech32 string,
    "fee_change_address": EITHER OF
         1) bech32 string
         2) null,
    "outputs": [ object, .. ],
    "options": { "in_top_x_mb": EITHER OF
         1) number
         2) null },
}
```

Returns:
```
{
    "transaction": hex string,
    "current_signatures": [ EITHER OF
         1) { "type": "NotSigned" }
         2) { "type": "InvalidSignature" }
         3) { "type": "UnknownSignature" }
         4) { "type": "FullySigned" }
         5) {
                "type": "PartialMultisig",
                "content": {
                    "required_signatures": number,
                    "num_signatures": number,
                },
            }, .. ],
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
}
```

### Method `address_deposit_data`

Store data on the blockchain.

The data is provided as a hex string.
Note that there is a high fee for storing data on the blockchain.


Parameters:
```
{
    "account": number,
    "data": hex string,
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `create_htlc_transaction`

Creates a transaction that locks a given number of coins or tokens in a Hashed Timelock Contract.

The created transaction is not broadcast by this function.


Parameters:
```
{
    "account": number,
    "amount": EITHER OF
         1) { "atoms": number string }
         2) { "decimal": decimal string },
    "token_id": EITHER OF
         1) bech32 string
         2) null,
    "htlc": {
        "secret_hash": hex string,
        "spend_address": bech32 string,
        "refund_address": bech32 string,
        "refund_timelock": EITHER OF
             1) {
                    "type": "UntilHeight",
                    "content": number,
                }
             2) {
                    "type": "UntilTime",
                    "content": { "timestamp": number },
                }
             3) {
                    "type": "ForBlockCount",
                    "content": number,
                }
             4) {
                    "type": "ForSeconds",
                    "content": number,
                },
    },
    "options": { "in_top_x_mb": EITHER OF
         1) number
         2) null },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
}
```

### Method `order_create`

Create an order for exchanging an amount of one ("given") currency for a certain amount of
another ("asked") currency. Either of the currencies can be coins or tokens.

Conclude key is the key that can authorize the conclude order command, closing the order
and withdrawing all the remaining funds from it.


Parameters:
```
{
    "account": number,
    "ask": EITHER OF
         1) {
                "type": "Coin",
                "content": { "amount": EITHER OF
                     1) { "atoms": number string }
                     2) { "decimal": decimal string } },
            }
         2) {
                "type": "Token",
                "content": {
                    "id": bech32 string,
                    "amount": EITHER OF
                         1) { "atoms": number string }
                         2) { "decimal": decimal string },
                },
            },
    "give": EITHER OF
         1) {
                "type": "Coin",
                "content": { "amount": EITHER OF
                     1) { "atoms": number string }
                     2) { "decimal": decimal string } },
            }
         2) {
                "type": "Token",
                "content": {
                    "id": bech32 string,
                    "amount": EITHER OF
                         1) { "atoms": number string }
                         2) { "decimal": decimal string },
                },
            },
    "conclude_address": bech32 string,
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "order_id": bech32 string,
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `order_conclude`

Conclude an order, given its id.

This assumes that the conclude key is owned by the selected account in this wallet.

Optionally, an output address can be provided where remaining funds from the order are transferred.
If not specified, a new receive address will be generated for this purpose.


Parameters:
```
{
    "account": number,
    "order_id": bech32 string,
    "output_address": EITHER OF
         1) bech32 string
         2) null,
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `order_fill`

Fill order completely or partially given its id and an amount in the order's "asked" currency.

Optionally, an output address can be provided where the exchanged funds from the order are transferred.
If not specified, a new receive address will be generated for this purpose.


Parameters:
```
{
    "account": number,
    "order_id": bech32 string,
    "fill_amount_in_ask_currency": EITHER OF
         1) { "atoms": number string }
         2) { "decimal": decimal string },
    "output_address": EITHER OF
         1) bech32 string
         2) null,
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `order_freeze`

Freeze an order given its id. This prevents an order from being filled.
Only a conclude operation is allowed afterwards.


Parameters:
```
{
    "account": number,
    "order_id": bech32 string,
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `order_list_own`

List orders whose conclude key is owned by the given account.


Parameters:
```
{ "account": number }
```

Returns:
```
[ {
    "order_id": bech32 string,
    "initially_asked": EITHER OF
         1) {
                "type": "Coin",
                "content": { "amount": {
                    "atoms": number string,
                    "decimal": decimal string,
                } },
            }
         2) {
                "type": "Token",
                "content": {
                    "id": bech32 string,
                    "amount": {
                        "atoms": number string,
                        "decimal": decimal string,
                    },
                },
            },
    "initially_given": EITHER OF
         1) {
                "type": "Coin",
                "content": { "amount": {
                    "atoms": number string,
                    "decimal": decimal string,
                } },
            }
         2) {
                "type": "Token",
                "content": {
                    "id": bech32 string,
                    "amount": {
                        "atoms": number string,
                        "decimal": decimal string,
                    },
                },
            },
    "existing_order_data": EITHER OF
         1) {
                "ask_balance": {
                    "atoms": number string,
                    "decimal": decimal string,
                },
                "give_balance": {
                    "atoms": number string,
                    "decimal": decimal string,
                },
                "creation_timestamp": { "timestamp": number },
                "is_frozen": bool,
            }
         2) null,
    "is_marked_as_frozen_in_wallet": bool,
    "is_marked_as_concluded_in_wallet": bool,
}, .. ]
```

### Method `order_list_all_active`

List all active (i.e. non-concluded, non-frozen) orders whose currencies match the passed ones.
If a passed currency is None, any order will match.


Parameters:
```
{
    "account": number,
    "ask_currency": EITHER OF
         1) { "type": "Coin" }
         2) {
                "type": "Token",
                "content": bech32 string,
            }
         3) null,
    "give_currency": EITHER OF
         1) { "type": "Coin" }
         2) {
                "type": "Token",
                "content": bech32 string,
            }
         3) null,
}
```

Returns:
```
[ {
    "order_id": bech32 string,
    "initially_asked": EITHER OF
         1) {
                "type": "Coin",
                "content": { "amount": {
                    "atoms": number string,
                    "decimal": decimal string,
                } },
            }
         2) {
                "type": "Token",
                "content": {
                    "id": bech32 string,
                    "amount": {
                        "atoms": number string,
                        "decimal": decimal string,
                    },
                },
            },
    "initially_given": EITHER OF
         1) {
                "type": "Coin",
                "content": { "amount": {
                    "atoms": number string,
                    "decimal": decimal string,
                } },
            }
         2) {
                "type": "Token",
                "content": {
                    "id": bech32 string,
                    "amount": {
                        "atoms": number string,
                        "decimal": decimal string,
                    },
                },
            },
    "ask_balance": {
        "atoms": number string,
        "decimal": decimal string,
    },
    "give_balance": {
        "atoms": number string,
        "decimal": decimal string,
    },
    "is_own": bool,
}, .. ]
```

### Method `utxo_spend`

Spend the specified utxo, moving the corresponding funds (coins or tokens) to the specified
address.

If the utxo is an HTLC, specifying `htlc_secret` means that the HTLC will be spent,
and omitting it means that the HTLC will be refunded.

When moving coins, the method will use the same utxo to pay the fees. When moving tokens,
extra coin inputs will be selected to pay the fees and extra coin outputs will be added
to pay back the change, with the change being sent to a newly generated change address.

This method cannot be used to decommission a pool.


Parameters:
```
{
    "account": number,
    "utxo": {
        "source_id": EITHER OF
             1) {
                    "type": "Transaction",
                    "content": { "tx_id": hex string },
                }
             2) {
                    "type": "BlockReward",
                    "content": { "block_id": hex string },
                },
        "index": number,
    },
    "output_address": bech32 string,
    "htlc_secret": EITHER OF
         1) hex string
         2) null,
    "options": {
        "in_top_x_mb": EITHER OF
             1) number
             2) null,
        "broadcast_to_mempool": EITHER OF
             1) bool
             2) null,
    },
}
```

Returns:
```
{
    "tx_id": hex string,
    "tx": hex string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
    "broadcasted": bool,
}
```

### Method `node_version`

Obtain the node version


Parameters:
```
{}
```

Returns:
```
{ "version": string }
```

### Method `node_shutdown`

Shutdown the node


Parameters:
```
{}
```

Returns:
```
nothing
```

### Method `node_enable_networking`

Enable or disable p2p networking in the node


Parameters:
```
{ "enable": bool }
```

Returns:
```
nothing
```

### Method `node_connect_to_peer`

Connect to a remote peer in the node


Parameters:
```
{ "address": string }
```

Returns:
```
nothing
```

### Method `node_disconnect_peer`

Disconnect a remote peer in the node.

Note that this will also cause the node to forget the peer address if the connection was
an outbound one, which will effectively prevent the node from reconnecting to it until
the address is re-discovered. For a more refined control over connections to a specific
address, consider banning/unbanning it explicitly.


Parameters:
```
{ "peer_id": number }
```

Returns:
```
nothing
```

### Method `node_list_banned_peers`

List banned peers in the node


Parameters:
```
{}
```

Returns:
```
[ [
    string,
    { "time": [
        secs number,
        nanos number,
    ] },
], .. ]
```

### Method `node_ban_peer_address`

Ban an address in the node for the specified duration


Parameters:
```
{
    "address": string,
    "duration": [
        secs number,
        nanos number,
    ],
}
```

Returns:
```
nothing
```

### Method `node_unban_peer_address`

Unban an address in the node


Parameters:
```
{ "address": string }
```

Returns:
```
nothing
```

### Method `node_list_discouraged_peers`

List discouraged peers in the node


Parameters:
```
{}
```

Returns:
```
[ [
    string,
    { "time": [
        secs number,
        nanos number,
    ] },
], .. ]
```

### Method `node_undiscourage_peer_address`

Undiscourage an address in the node


Parameters:
```
{ "address": string }
```

Returns:
```
nothing
```

### Method `node_peer_count`

Get the number of connected peers in the node


Parameters:
```
{}
```

Returns:
```
number
```

### Method `node_list_connected_peers`

List connected peers in the node


Parameters:
```
{}
```

Returns:
```
[ {
    "peer_id": number,
    "address": string,
    "peer_role": EITHER OF
         1) "Inbound"
         2) "OutboundFullRelay"
         3) "OutboundBlockRelay"
         4) "OutboundReserved"
         5) "OutboundManual"
         6) "Feeler",
    "ban_score": number,
    "user_agent": string,
    "software_version": string,
    "ping_wait": EITHER OF
         1) number
         2) null,
    "ping_last": EITHER OF
         1) number
         2) null,
    "ping_min": EITHER OF
         1) number
         2) null,
    "last_tip_block_time": EITHER OF
         1) number
         2) null,
}, .. ]
```

### Method `node_list_reserved_peers`

List reserved peers in the node


Parameters:
```
{}
```

Returns:
```
[ string, .. ]
```

### Method `node_add_reserved_peer`

Add a reserved peer in the node


Parameters:
```
{ "address": string }
```

Returns:
```
nothing
```

### Method `node_remove_reserved_peer`

Remove a reserved peer in the node


Parameters:
```
{ "address": string }
```

Returns:
```
nothing
```

### Method `node_submit_block`

Submit a block to be included in the chain


Parameters:
```
{ "block": hex string }
```

Returns:
```
nothing
```

### Method `node_chainstate_info`

Returns the current node's chainstate information (block height and more)


Parameters:
```
{}
```

Returns:
```
{
    "best_block_height": number,
    "best_block_id": hex string,
    "best_block_timestamp": { "timestamp": number },
    "median_time": { "timestamp": number },
    "is_initial_block_download": bool,
}
```

### Method `transaction_abandon`

Abandon an unconfirmed transaction in the wallet database, and make the consumed inputs available to be used again.

Note that this doesn't necessarily mean that the network will agree. This assumes the transaction is either still
not confirmed in the network or somehow invalid.


Parameters:
```
{
    "account": number,
    "transaction_id": hex string,
}
```

Returns:
```
nothing
```

### Method `transaction_list_pending`

List the pending transactions that can be abandoned


Parameters:
```
{ "account": number }
```

Returns:
```
[ hex string, .. ]
```

### Method `transaction_list_by_address`

List transactions owned by this account that have already been included in a block, with an optional address filter.


Parameters:
```
{
    "account": number,
    "address": EITHER OF
         1) bech32 string
         2) null,
    "limit": number,
}
```

Returns:
```
[ {
    "id": hex string,
    "height": number,
    "timestamp": { "timestamp": number },
}, .. ]
```

### Method `transaction_get`

Get a transaction from the wallet, if present


Parameters:
```
{
    "account": number,
    "transaction_id": hex string,
}
```

Returns:
```
json
```

### Method `transaction_get_raw`

Get a transaction from the wallet, if present, as hex-encoded raw transaction


Parameters:
```
{
    "account": number,
    "transaction_id": hex string,
}
```

Returns:
```
hex string
```

### Method `transaction_get_signed_raw`

Get a signed transaction from the wallet, if present, as hex-encoded raw transaction


Parameters:
```
{
    "account": number,
    "transaction_id": hex string,
}
```

Returns:
```
hex string
```

### Method `transaction_compose`

Compose a new transaction from the specified outputs and selected utxos.

The transaction is returned in a hex-encoded form that can be passed to account-sign-raw-transaction.

The fees that will be paid by the transaction are also returned.


Parameters:
```
{
    "inputs": [ {
        "source_id": EITHER OF
             1) {
                    "type": "Transaction",
                    "content": { "tx_id": hex string },
                }
             2) {
                    "type": "BlockReward",
                    "content": { "block_id": hex string },
                },
        "index": number,
    }, .. ],
    "outputs": [ object, .. ],
    "htlc_secrets": EITHER OF
         1) [ EITHER OF
                 1) hex string
                 2) null, .. ]
         2) null,
    "only_transaction": bool,
}
```

Returns:
```
{
    "hex": string,
    "fees": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
}
```

### Method `node_best_block_id`

Returns the current best block id


Parameters:
```
{}
```

Returns:
```
hex string
```

### Method `node_best_block_height`

Returns the current best block height


Parameters:
```
{}
```

Returns:
```
number
```

### Method `node_block_id`

Get the block id of the block at a given height


Parameters:
```
{ "block_height": number }
```

Returns:
```
EITHER OF
     1) hex string
     2) null
```

### Method `node_generate_block`

Generate a block with the given transactions to the specified
reward destination.

If no transactions are provided, the block will be
generated with available transactions in the mempool


Parameters:
```
{
    "account": number,
    "transactions": [ hex string, .. ],
}
```

Returns:
```
nothing
```

### Method `node_generate_blocks`

Parameters:
```
{
    "account": number,
    "block_count": number,
}
```

Returns:
```
nothing
```

### Method `node_find_timestamps_for_staking`

For each block height in the specified range, find timestamps where staking is/was possible
for the given pool.

`min_height` must not be zero; `max_height` must not exceed the best block height plus one.

The length of the height range, its distance from the chain tip and
`seconds_to_check_for_height` are capped; the call fails with an error if the caps
are exceeded.

If `check_all_timestamps_between_blocks` is `false`, `seconds_to_check_for_height + 1` is the number
of seconds that will be checked at each height in the range.
If `check_all_timestamps_between_blocks` is `true`, `seconds_to_check_for_height` only applies to the
last height in the range; for all other heights the maximum timestamp is the timestamp
of the next block.


Parameters:
```
{
    "pool_id": bech32 string,
    "min_height": number,
    "max_height": EITHER OF
         1) number
         2) null,
    "seconds_to_check_for_height": number,
    "check_all_timestamps_between_blocks": bool,
}
```

Returns:
```
{ number: [ { "timestamp": number }, .. ], .. }
```

### Method `node_get_block`

Get a block by its id, represented as hex-encoded bytes


Parameters:
```
{ "block_id": hex string }
```

Returns:
```
EITHER OF
     1) hex string
     2) null
```

### Method `node_get_block_ids_as_checkpoints`

Return mainchain block ids with heights in the range start_height..end_height using
the given step.


Parameters:
```
{
    "start_height": number,
    "end_height": number,
    "step": non-zero number,
}
```

Returns:
```
[ [
    number,
    hex string,
], .. ]
```

### Method `node_get_tokens_info`

Return token infos for the given token ids.


Parameters:
```
{ "token_ids": [ bech32 string, .. ] }
```

Returns:
```
[ EITHER OF
     1) {
            "type": "FungibleToken",
            "content": {
                "token_id": hexified token id,
                "token_ticker": {
                    "text": EITHER OF
                         1) string
                         2) null,
                    "hex": hex string,
                },
                "number_of_decimals": number,
                "metadata_uri": {
                    "text": EITHER OF
                         1) string
                         2) null,
                    "hex": hex string,
                },
                "circulating_supply": { "atoms": number string },
                "total_supply": EITHER OF
                     1) {
                            "type": "Fixed",
                            "content": { "amount": { "atoms": number string } },
                        }
                     2) { "type": "Lockable" }
                     3) { "type": "Unlimited" },
                "is_locked": bool,
                "frozen": EITHER OF
                     1) {
                            "type": "NotFrozen",
                            "content": { "freezable": bool },
                        }
                     2) {
                            "type": "Frozen",
                            "content": { "unfreezable": bool },
                        },
                "authority": hexified destination,
            },
        }
     2) {
            "type": "NonFungibleToken",
            "content": {
                "token_id": hexified token id,
                "creation_tx_id": hex string,
                "creation_block_id": hex string,
                "metadata": {
                    "creator": EITHER OF
                         1) hex string
                         2) null,
                    "name": {
                        "text": EITHER OF
                             1) string
                             2) null,
                        "hex": hex string,
                    },
                    "description": {
                        "text": EITHER OF
                             1) string
                             2) null,
                        "hex": hex string,
                    },
                    "ticker": {
                        "text": EITHER OF
                             1) string
                             2) null,
                        "hex": hex string,
                    },
                    "icon_uri": EITHER OF
                         1) {
                                "text": EITHER OF
                                     1) string
                                     2) null,
                                "hex": hex string,
                            }
                         2) null,
                    "additional_metadata_uri": EITHER OF
                         1) {
                                "text": EITHER OF
                                     1) string
                                     2) null,
                                "hex": hex string,
                            }
                         2) null,
                    "media_uri": EITHER OF
                         1) {
                                "text": EITHER OF
                                     1) string
                                     2) null,
                                "hex": hex string,
                            }
                         2) null,
                    "media_hash": hex string,
                },
            },
        }, .. ]
```

## Module `ColdWalletRpc`

RPC methods available in the cold wallet mode.


### Method `shutdown`

Parameters:
```
{}
```

Returns:
```
nothing
```

### Method `version`

Return the version of the wallet software.


Parameters:
```
{}
```

Returns:
```
string
```

### Method `wallet_create`

Create a new wallet. This will create a new file without scanning the blockchain.


Parameters:
```
{
    "path": string,
    "store_seed_phrase": bool,
    "mnemonic": EITHER OF
         1) string
         2) null,
    "passphrase": EITHER OF
         1) string
         2) null,
    "hardware_wallet": EITHER OF
         1) {
                "type": "Trezor",
                "content": { "device_id": EITHER OF
                     1) string
                     2) null },
            }
         2) { "type": "Ledger" }
         3) null,
}
```

Returns:
```
{
    "mnemonic": EITHER OF
         1) { "type": "UserProvided" }
         2) {
                "type": "NewlyGenerated",
                "content": { "mnemonic": string },
            },
    "multiple_devices_available": EITHER OF
         1) {
                "type": "Trezor",
                "content": { "devices": [ {
                    "device_name": string,
                    "device_id": string,
                }, .. ] },
            }
         2) null,
}
```

### Method `wallet_recover`

Recover a wallet. This will create a new wallet file and scan the blockchain for associated transactions.

Note: mnemonic must be specified when recovering a software wallet.


Parameters:
```
{
    "path": string,
    "store_seed_phrase": bool,
    "mnemonic": EITHER OF
         1) string
         2) null,
    "passphrase": EITHER OF
         1) string
         2) null,
    "hardware_wallet": EITHER OF
         1) {
                "type": "Trezor",
                "content": { "device_id": EITHER OF
                     1) string
                     2) null },
            }
         2) { "type": "Ledger" }
         3) null,
}
```

Returns:
```
{
    "mnemonic": EITHER OF
         1) { "type": "UserProvided" }
         2) {
                "type": "NewlyGenerated",
                "content": { "mnemonic": string },
            },
    "multiple_devices_available": EITHER OF
         1) {
                "type": "Trezor",
                "content": { "devices": [ {
                    "device_name": string,
                    "device_id": string,
                }, .. ] },
            }
         2) null,
}
```

### Method `wallet_open`

Open an exiting wallet file.


Parameters:
```
{
    "path": string,
    "password": EITHER OF
         1) string
         2) null,
    "force_migrate_wallet_type": EITHER OF
         1) bool
         2) null,
    "hardware_wallet": EITHER OF
         1) {
                "type": "Trezor",
                "content": { "device_id": EITHER OF
                     1) string
                     2) null },
            }
         2) { "type": "Ledger" }
         3) null,
}
```

Returns:
```
EITHER OF
     1) { "type": "Opened" }
     2) {
            "type": "MultipleDevicesAvailable",
            "content": { "available": {
                "type": "Trezor",
                "content": { "devices": [ {
                    "device_name": string,
                    "device_id": string,
                }, .. ] },
            } },
        }
```

### Method `wallet_close`

Close the currently opened wallet file


Parameters:
```
{}
```

Returns:
```
nothing
```

### Method `wallet_info`

Obtain certain information about the wallet, such as the number of accounts and their names


Parameters:
```
{}
```

Returns:
```
{
    "wallet_id": hex string,
    "account_names": [ EITHER OF
         1) string
         2) null, .. ],
    "extra_info": EITHER OF
         1) { "type": "SoftwareWallet" }
         2) {
                "type": "TrezorWallet",
                "content": {
                    "device_name": string,
                    "device_id": string,
                    "firmware_version": string,
                },
            }
         3) {
                "type": "LedgerWallet",
                "content": {
                    "app_version": string,
                    "model": string,
                },
            },
}
```

### Method `wallet_encrypt_private_keys`

Encrypts the private keys with a new password, expects the wallet to be unlocked


Parameters:
```
{ "password": string }
```

Returns:
```
nothing
```

### Method `wallet_disable_private_keys_encryption`

Completely and totally remove any existing encryption, expects the wallet to be unlocked.
WARNING: After this, your wallet file will be USABLE BY ANYONE without a password.


Parameters:
```
{}
```

Returns:
```
nothing
```

### Method `wallet_unlock_private_keys`

Unlocks the private keys for usage.


Parameters:
```
{ "password": string }
```

Returns:
```
nothing
```

### Method `wallet_lock_private_keys`

Locks the private keys so they can't be used until they are unlocked again


Parameters:
```
{}
```

Returns:
```
nothing
```

### Method `wallet_show_seed_phrase`

Show the seed phrase for the loaded wallet if it has been stored.


Parameters:
```
{}
```

Returns:
```
EITHER OF
     1) {
            "seed_phrase": [ string, .. ],
            "passphrase": EITHER OF
                 1) string
                 2) null,
        }
     2) null
```

### Method `wallet_purge_seed_phrase`

Delete the seed phrase from the loaded wallet's database, if it has been stored.


Parameters:
```
{}
```

Returns:
```
EITHER OF
     1) {
            "seed_phrase": [ string, .. ],
            "passphrase": EITHER OF
                 1) string
                 2) null,
        }
     2) null
```

### Method `wallet_set_lookahead_size`

Set the lookahead size for key generation.

The lookahead size, also known as the gap limit, determines the number of addresses
to generate and monitor on the blockchain, following the last known address used in a transaction.

Only reduce this value if you are certain there are no incoming transactions using these addresses.


Parameters:
```
{
    "lookahead_size": number,
    "i_know_what_i_am_doing": bool,
}
```

Returns:
```
nothing
```

### Method `address_show`

Show receive-addresses with their usage state.

Note that whether an address is used isn't based on the wallet,
but on the blockchain. So if an address is used in a transaction,
it will be marked as used only when the transaction is included
in a block.


Parameters:
```
{
    "account": number,
    "include_change_addresses": bool,
}
```

Returns:
```
[ {
    "address": bech32 string,
    "index": string,
    "purpose": EITHER OF
         1) "Receive"
         2) "Change",
    "used": bool,
    "coins": {
        "atoms": number string,
        "decimal": decimal string,
    },
}, .. ]
```

### Method `standalone_address_show`

Show added standalone addresses with their labels.


Parameters:
```
{ "account": number }
```

Returns:
```
{
    "watch_only_addresses": [ {
        "address": bech32 string,
        "label": EITHER OF
             1) string
             2) null,
    }, .. ],
    "multisig_addresses": [ {
        "address": bech32 string,
        "label": EITHER OF
             1) string
             2) null,
    }, .. ],
    "private_key_addresses": [ {
        "public_key": bech32 string,
        "public_key_hash": bech32 string,
        "label": EITHER OF
             1) string
             2) null,
    }, .. ],
}
```

### Method `standalone_address_details`

Show standalone address details.


Parameters:
```
{
    "account": number,
    "address": bech32 string,
}
```

Returns:
```
{
    "address": string,
    "label": EITHER OF
         1) string
         2) null,
    "details": EITHER OF
         1) { "type": "WatchOnly" }
         2) { "type": "FromPrivateKey" }
         3) {
                "type": "Multisig",
                "content": {
                    "min_required_signatures": number,
                    "public_keys": [ bech32 string, .. ],
                },
            },
    "balances": {
        "coins": {
            "atoms": number string,
            "decimal": decimal string,
        },
        "tokens": { bech32 string: {
            "atoms": number string,
            "decimal": decimal string,
        }, .. },
    },
}
```

### Method `address_new`

Generate a new unused address


Parameters:
```
{ "account": number }
```

Returns:
```
{
    "address": string,
    "index": string,
}
```

### Method `address_reveal_public_key`

Reveal the public key behind this address in hex encoding and address encoding.

Note that this isn't a normal address to be used in transactions.
It's preferred to take the address from address-show command


Parameters:
```
{
    "account": number,
    "address": bech32 string,
}
```

Returns:
```
{
    "public_key_hex": hex string,
    "public_key_address": bech32 string,
}
```

### Method `staking_new_vrf_public_key`

Issue a new staking VRF (Verifiable Random Function) key for this account.

VRF keys are used as a trustless mechanism to ensure the randomness of the staking process,
where no one can control the possible outcomes, to ensure decentralization.

NOTE: Under normal circumstances you don't need to generate VRF keys manually.
Creating a new staking pool will do it for you. This is available for specialized use-cases.


Parameters:
```
{ "account": number }
```

Returns:
```
{
    "vrf_public_key": bech32 string,
    "child_number": number,
    "used": bool,
}
```

### Method `staking_show_legacy_vrf_key`

Shows the legacy VRF key that uses an abandoned derivation mechanism.

This will not be used for new pools and should be avoided


Parameters:
```
{ "account": number }
```

Returns:
```
{ "vrf_public_key": string }
```

### Method `staking_show_vrf_public_keys`

Show the issued staking VRF (Verifiable Random Function) keys for this account.

These keys are generated when pools are created.
VRF keys are used as a trustless mechanism to ensure the randomness of the staking process,
where no one can control the possible outcomes, to ensure decentralization.


Parameters:
```
{ "account": number }
```

Returns:
```
[ {
    "vrf_public_key": bech32 string,
    "child_number": number,
    "used": bool,
}, .. ]
```

### Method `account_extended_public_key`

Shows the account's extended public key.

The returned extended public key can be used to derive receiving or change addresses for
this account.


Parameters:
```
{ "account_arg": number }
```

Returns:
```
{
    "public_key": hex string,
    "chain_code": hex string,
}
```

### Method `account_sign_raw_transaction`

Signs transaction inputs that are not yet signed.

The input is a hex-encoded transaction or PartiallySignedTransaction. This format is
automatically used in this wallet in functions such as staking-decommission-pool-request.

Once all signatures are complete, the result can be broadcast to the network.


Parameters:
```
{
    "account": number,
    "raw_tx": hex string,
    "options": { "in_top_x_mb": EITHER OF
         1) number
         2) null },
}
```

Returns:
```
{
    "hex": string,
    "is_complete": bool,
    "previous_signatures": [ EITHER OF
         1) { "type": "NotSigned" }
         2) { "type": "InvalidSignature" }
         3) { "type": "UnknownSignature" }
         4) { "type": "FullySigned" }
         5) {
                "type": "PartialMultisig",
                "content": {
                    "required_signatures": number,
                    "num_signatures": number,
                },
            }, .. ],
    "current_signatures": [ EITHER OF
         1) { "type": "NotSigned" }
         2) { "type": "InvalidSignature" }
         3) { "type": "UnknownSignature" }
         4) { "type": "FullySigned" }
         5) {
                "type": "PartialMultisig",
                "content": {
                    "required_signatures": number,
                    "num_signatures": number,
                },
            }, .. ],
}
```

### Method `challenge_sign_plain`

Signs a challenge with a private key corresponding to the provided address.


Parameters:
```
{
    "account": number,
    "challenge": string,
    "address": bech32 string,
}
```

Returns:
```
hex string
```

### Method `challenge_sign_hex`

Signs a challenge with a private key corresponding to the provided address.


Parameters:
```
{
    "account": number,
    "challenge": hex string,
    "address": bech32 string,
}
```

Returns:
```
hex string
```

### Method `challenge_verify_plain`

Verifies a signed challenge against an address.


Parameters:
```
{
    "message": string,
    "signed_challenge": hex string,
    "address": bech32 string,
}
```

Returns:
```
nothing
```

### Method `challenge_verify_hex`

Verifies a signed challenge against an address.


Parameters:
```
{
    "message": hex string,
    "signed_challenge": hex string,
    "address": bech32 string,
}
```

Returns:
```
nothing
```

