# Wallet RPC

This crate provides the ability to control a Mintlayer wallet via RPC. It exposes methods
to generate addresses, query balances, submit transactions, stake coins and more.

A hot wallet needs a reachable full node at startup. If the upstream WebSocket closes
later, the daemon keeps the wallet open and reconnects to the same address. It rereads
the node cookie on each attempt, or reuses the configured username and password.
It checks the genesis block before using a connection. Retries continue with randomized
backoff capped at 30 seconds between attempts. A single slow request does not by itself
cause a reconnect.

Node-dependent calls can fail during an outage. Once the node catches up, the wallet
resumes from its saved chain state, refreshes the node's mempool policy and subscription,
and reconciles the current mempool. This restores current state, not a history of every
event during the gap. Cold wallets do not use this connection.

Reconnection does not retry interrupted commands. If a transaction submission loses its
response, check the transaction ID before sending anything again: the node may already
have accepted it. The wallet's normal periodic reconciliation of pending transactions
still applies.

## Available commands for the wallet RPC

The full set of methods is specified in [this readme file](./docs/RPC.md).

## Accessing from command line

Both http and websocket are reached using the same port number. When running the RPC server of the wallet, it will
bind to a single port that will be used for both. By default, this port is 3034 for the wallet (13034 for testnet).

In RPC, websocket functionality is a superset of http functionality. In addition to simple RPC calls,
that are achieved using http's simple request/response mechanism, websocket provides subscription to events
in the wallet (and node). For example, the user can subscribe to incoming transactions to the wallet,
or incoming blocks to the node, and a notification will be sent out through the active websocket connection
when events happen.

### Example on using RPC with the command line

Using `curl` over HTTP (replace all caps placeholders as appropriate):

```sh
curl -H 'Content-Type: application/json' -d '{"jsonrpc": "2.0", "id": ID, "method": METHOD, "params": [PARAM1, PARAM2, ...]}' http://USER:PASS@HOST:PORT
```

for example, to get the balance of account with index 0 from an open wallet, counting only confirmed UTXOs, assuming authentication is disabled

```sh
curl -H 'Content-Type: application/json' -d '{"jsonrpc": "2.0", "id": 1, "method": "account_balance", "params": {"account": 0, "utxo_states": ["Confirmed"]}}' http://127.0.0.1:3034
```

For websocket, you can use `websocat` (replace all caps placeholders as appropriate):

```sh
websocat ws://USER:PASS@HOST:PORT
```

and then type in the method invocations one per line in the following format:

```
{"jsonrpc": "2.0", "id": ID, "method": METHOD, "params": [PARAM1, PARAM2, ...]}
```

for example, to get the balance of account with index 0 from an open wallet, with RPC

```
{"jsonrpc": "2.0", "id": 1, "method": "account_balance", "params": {"account": 0, "utxo_states": ["Confirmed"]}}
```

as another example, since this is websocket, you can also subscribe to events. So to do that, send the function:

```
{"jsonrpc": "2.0", "method": "subscribe_wallet_events", "params":[{}], "id": 1}
```

which will return a confirmation with a result. Then, the wallet will notify you for events.

## Value representations

* Wallet account IDs are represented as hex strings.
* Wallet addresses and pool IDs are represented as `bech32` strings
* Coin / token amounts are represented as strings containing the decimal number with the amount.
  This is to avoid the loss of precision due to internal number representation in Json libraries
  which is often a floating point number.

## Event notifications

**Important**: The event notification feature only works when connecting to the RPC via WebSockets.

It is often useful to be notified when state changes, e.g. the wallet receives a new transaction,
a transaction is confirmed or a new block arrives. For this, a special `subscribe_wallet_events`
RPC method has been introduced.

Events can be unsubscribed by calling the `unsubscribe_wallet_events` RPC method called with
the subscription ID as an argument.

The mechanism to subscribe to and to deliver events follows the [Ethereum pubsub spec][1].
However, the emitted events take slightly different shape.

To see how the events are defined in full detail, see the `Event` type
in [events.rs](/wallet/wallet-rpc-lib/src/service/events.rs).

### NewBlock

```json
{"NewBlock": {}}
```

New block has been connected to the best chain.

### TxUpdated

```json
{"TxUpdated": {
  "account_id": ACCOUNT_ID,
  "tx_id": TRANSACTION_ID,
  "state": TRANSACTION_STATE,
}}
```

Transaction state has been updated. This is also emitted for new transactions.

Here, `ACCOUNT_ID` is a unique string of wallet account ID.

### TxDropped

```json
{"TxDropped": {
  "account_id": ACCOUNT_ID,
  "tx_id": TRANSACTION_ID,
}}
```

The transaction is no longer tracked by the wallet.

### RewardAdded

```json
{"RewardAdded": {
  "account_id": ACCOUNT_ID,
  "block_id": BLOCK_ID,
  "height": BLOCK_HEIGHT,
  "timestamp": BLOCK_TIMESTAMP,
  "utxos": LIST_OF_REWARD_UTXOS,
  ...
}}
```

Wallet received a block reward.

### RewardDropped

```json
{"RewardDropped": {
  "account_id": ACCOUNT_ID,
  "block_id": BLOCK_ID,
}}
```

Reward dropped due to being reorged out.

[1]: https://geth.ethereum.org/docs/interacting-with-geth/rpc/pubsub
