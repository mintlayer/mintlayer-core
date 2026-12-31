# API server changelog

All notable changes to the API server will be documented in this file.

The format is loosely based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [1.5.3]

### Added
- Order details and listings now expose `frozen`, `concluded`, `ask_decimals`
  and `give_decimals`. Unknown token precision is `null`, not zero.
- `GET /api/v2/address/{address}/orders` lists unconcluded orders by exact
  conclusion destination, with cursors bound to the indexed chain tip.

### Changed
- The scanner upgrades schema 31 to 32 from locally stored order history and
  blocks. Back up first. Do not point older scanners at the upgraded database.
  See [upgrade and rollback instructions](README.md#database-schema-versions-and-upgrades).

## [1.5.2]

### Added
- `--security-config` accepts a TOML file with the Explorer's exact browser origin
  allowlist and per-client request budget. Without it, all existing defaults and
  endpoint contracts are unchanged. Higher budgets require a loopback listener.
  This change does not require a database migration or rescan.

### Fixed
- Node-backed REST endpoints recover after the node restarts without restarting
  the Explorer. The REST client checks the node's genesis ID on startup and on
  reconnect before using it. An interrupted request can still fail; transaction
  submissions are never automatically replayed.

## [1.5.0]

### Changed
- Upgrading from v1.4.5 raises the API server storage version from 28 to 31.
  The scanner drops and recreates the PostgreSQL `ml` schema, then rescans the
  chain. The drop cascades to dependent objects. Back up custom objects or
  rescan into a separate database before switching traffic. This does not
  require a mainnet node chainstate resync.

### Fixed
- The Postgres storage returned the order book (`GET /order-book/{ask_currency}/{give_currency}`) from a mis-ordered internal read once a trading pair exceeded the 10,000-order cap: the query selected `ask_balance::text` while ordering by bare `ask_balance`, which Postgres resolves to the text OUTPUT alias rather than the numeric column, so the cap truncation kept the lexicographically largest atom strings instead of the largest ask balances ('99' ranking above '100' and above '1000000000000000000'). The select now aliases the casts (`ask_balance_text`, `give_balance_text`) so the ordering is numeric (balance descending, the encoded order id descending as tie-break), consistent with the in-memory storage and the ask-balance index. Below the cap the web layer re-sorts into price levels and was unaffected. This read-path fix does not itself change the storage schema.
- The scanner's fast catch-up mode no longer leaves the address and token transaction history permanently incomplete: a backfill pass now rebuilds the deferred history rows from the locally stored blocks after catching up, without touching balances or UTXOs. Databases written by builds predating the history watermark are seeded at startup so their history is rebuilt too.
- The unpaginated listing endpoints (`/api/v2/address/{address}`, `/api/v2/address/{address}/spendable-utxos`, `/api/v2/address/{address}/all-utxos`, `/api/v2/address/{address}/delegations` and `/api/v2/pool/{pool_id}/delegations`) no longer read the complete history of the queried entity on every request: the backing storage queries themselves are capped at 1000 rows. When the cap truncates the result, the response carries a `truncated: true` flag (an object wrapping the rows for the array-shaped endpoints, an additive field for the object-shaped address endpoint), so a partial listing is never silently presented as complete.
- The `offset` parameter of the legacy offset pagination is now capped at 1000000 on every paginated endpoint; larger offsets are rejected with `400 offset too large` (the message names the cap and points at the cursor pagination) instead of being served, since a positional `OFFSET` has to produce and discard the skipped rows on every request, which let a single request force a walk of the whole underlying index. The keyset (cursor) pagination of `/api/v2/transaction`, `/api/v2/pool` and the holders listings is unchanged and stays the way to walk deeper into those listings. The absolute `offset_mode` of `/api/v2/transaction`, whose `offset` is a transaction global index the backends seek to rather than a skip count, is exempt from the cap and stays as before, being only bounded by the signed 64-bit range of the transaction index (larger values are rejected with `400 offset too large`). Combining pagination parameters keeps its strict behavior: pairing a `cursor` with an `offset_mode` is a `400` bad request, and an `offset` above the cap is rejected even on a cursor-mode request that would otherwise ignore it.
- A failed `POST /api/v2/transaction` request no longer echoes the error text of the connected node to the client; the details are kept in the server log and the client receives the generic `Transaction submission failed` error. The log line is at the debug level now, since the endpoint is unauthenticated where it is enabled and a hostile client could otherwise flood the log with one line per failed submission.
- The HTLC output rendering no longer aborts the response when the spend witness of an HTLC input cannot be decoded: the `secret` field is omitted (as for refund inputs) and the failure is logged at the debug level, instead of panicking on chain data.
- `/api/v2/feerate` no longer panics when the connected node serves no fee rate points: the empty estimate is reported as a typed `503 Feerate estimation is unavailable` the client can retry, instead of a panic (surfaced as an internal server error).
- A fabricated or stale keyset pagination cursor with the wrong number of sort keys for the endpoint it is presented to (`/api/v2/transaction`, `/api/v2/pool`, the holders listings, the order book) is now rejected with `400 invalid cursor` instead of being silently misread with its extra (or missing) keys ignored; the endpoint key counts are documented in the cursor validation code.
- The web server no longer accepts cross-origin browser requests: requests carrying an `Origin` header are rejected with `403` unless they come from the server's own origin or from another loopback address, and on loopback-bound deployments the `Host` header must name the loopback host of the listening port (which defeats DNS rebinding). On non-loopback bindings the operator's domain names stay accepted, but a `Host` header naming a loopback host is rejected, since the server is not reachable through a loopback name there. See the README section "Browser access and cross-origin requests" for operating deployments that are intentionally exposed to browser clients from other origins.
- Every client IP address is now served with a request rate budget (a burst of 600 requests, refilled at 100 per second); requests past the budget are rejected with `429 Too Many Requests` instead of reaching the API handlers (see the README section "Request rate limiting"). Normal exploration is unaffected; a flood of requests from one address — e.g. against the unauthenticated transaction submission endpoint where it is enabled — is rejected once the budget is spent.
- The `confirmations` field of the `/api/v2/transaction` listing responses no longer serves an empty string when the transaction's block transiently compares ahead of the tip (e.g. during a reorg catch-up): the value is normalized to `"0"` in that case. A transaction in the tip block keeps serving `"0"`; a pending (mempool) transaction keeps serving `null`.
- The real-time event stream applies a per-client-IP subscriber cap (16) in addition to the global `--stream-events-max-subscribers` cap, so that a single host can no longer hold every global subscriber slot.
- A spent block reward (including the genesis premint) now debits the receiving address, the same way a spent transaction output always has: previously the spend was recorded at the UTXO level while `address_amount` kept the stale balance forever, listing spent-out addresses (notably the genesis premint destination) as phantom top holders. The storage version is bumped, so scanners reinitialize and rescan on the next start, rebuilding the address balances and the holders listing from the fixed logic.

## [1.4.5] - 2026-11-10

### Fixed


## [1.4.4] - 2026-10-31

### Fixed
- The scanner no longer credits block rewards on top of pool or delegation state written by higher (future) blocks when it reconnects blocks after an interrupted scan: all pool, delegation and delegation-shares reads performed while connecting a block at height h are now point-in-time reads (state as of h), so replaying a range of blocks always reproduces the same history as a clean scan instead of silently accumulating duplicated rewards.
- Spending a delegation share with an amount larger than the delegation's balance, or an overflowing nonce, now fails with a typed PoS accounting error instead of panicking and crash-looping the scanner daemon.

### Changed
- The api-server storage version was bumped from 27 to 28 (point-in-time replay reads); the scanner re-initializes the database when it finds a different version, as before. Full resync is required, which also repairs databases whose stored balances already drifted from the chain through the replay bug above.

## [1.4.1]

### Added
- Pending transactions are now served through the regular REST endpoints: `GET /v2/transaction/{id}` falls back to the mempool of the connected node when the transaction is not confirmed yet, and a new `GET /v2/mempool/transactions` endpoint lists the pending transactions (paginated with `offset`/`items`, with an optional `order=dependency` parameter that lists transactions after the transactions they depend on).\
  The responses have the same shape as the confirmed ones, except that for a pending transaction the `block_id`/`timestamp`/`confirmations` fields are `null` (the values are not applicable until the transaction is confirmed), the `fee` field is omitted, and the spent utxos of the inputs are not populated. The decimals of a transferred token are resolved from the api-server storage; if the token is not indexed yet, i.e. its issuance may be pending in the mempool itself, the decimals are taken from the issuing transaction of the mempool listing (fetched only in that case), and a token that cannot be resolved at all is rendered with zero decimals. The endpoints proxy the mempool of the connected node, so the data reflects the view of that node and disappears once the transactions are confirmed, evicted or reorganized away. Unlike the other GET endpoints, the cost of `GET /v2/mempool/transactions` is proportional to the size of the node's mempool (which is capped by the node configuration) rather than the size of the requested page, and `GET /v2/transaction/{id}` pays that cost too when it has to resolve the decimals of a token that is not indexed yet.
- New endpoint `/v2/stream` (Server-Sent Events) that streams `tx_seen`, `block` and `reorg` events in real time, with an optional `types` filter parameter.\
  The stream carries keepalive comments, an in-stream reconnection hint, and a `lag` advisory for clients that fall behind; there is no replay, so missed events must be recovered through the regular REST endpoints.
- New web server options: `--stream-events-broadcast-capacity`, `--stream-events-max-subscribers`, `--stream-events-poll-interval-secs`, `--stream-events-keepalive-interval-secs`.
- The scanner now emits block/reorg events into a new `ml.emitted_events` table (transactionally consistent with the indexed data) and notifies listeners on commit.\
  Transactions seen in the node's mempool are bridged into `tx_seen` events by the web server.

### Changed
- The `items` query parameter is now validated the same way on every paginated `v2` endpoint: `items=0` is rejected with `400 invalid num items` instead of returning an empty page. Previously the offset-based endpoints returned an empty listing for `items=0`; the new keyset-paginated endpoints (pools, transactions, holders, order book) reject it from the start.
- The api-server storage version was bumped from 25 to 26 (new `ml.emitted_events` table); the scanner re-initializes the database when it finds a different version, as before. Full resync is required.
- `RemoteNode::is_connection_error` is now a required trait method (no default); external implementors of the `RemoteNode` trait must provide it. `ClientErrorExt::is_connection_error` now classifies `ClientError::RequestTimeout` as application-level (the connection may still be usable), and the node WS client enables WS-level pings and pins its request timeout to 60 seconds, so half-dead connections are detected and reconnected instead of wedging.
- The stream event retention pruning no longer deletes events that the event pump has not consumed yet: the pump records its progress in the database and the pruning never overtakes it (with a hard limit of 100k retained events before the first progress record or during a pump outage, logged as an error when it kicks in).
- A terminated streaming background task (the event pump or the mempool bridge) now brings the web server process down instead of leaving the event stream silently dead while the REST endpoints keep working.
- The streaming CLI options are validated (`clap` range checks) instead of silently clamping invalid values, and an SSE connection above `--stream-events-max-subscribers` is rejected with `429 Too Many Requests`.
- A `lag` advisory (`skipped: 0`) is now broadcast when the node's mempool subscription is lost or an event cannot be decoded, so clients can detect gaps; a single undecodable event no longer stalls the whole stream.

### Fixed
- The scanner daemon no longer requires a manual restart when the WebSocket connection to the node is lost.\
  Connection-level failures (the node being unreachable, closing the connection or timing out) are now recovered in place: the daemon re-establishes the connection with an exponential backoff (1s doubling up to 60s, jittered by ±20%, only reset by a successful sync), logs each reconnection attempt and resumes indexing from the tip stored in the database. Errors that reconnecting cannot fix (e.g. an invalid RPC configuration) still terminate the process, and persistent non-connection sync failures back off exponentially instead of logging at a fixed rate.
- The web server's mempool bridge runs on its own connection to the node and recovers from connection loss in place.\
  Previously it shared the WebSocket client with the REST endpoints and re-subscribed on it after a loss, which cannot succeed: once the node closes the connection, a jsonrpsee WS client stays broken forever. Now the bridge keeps the connection parameters, re-creates its client whenever a connection-level failure is detected and resumes the `tx_seen` stream (with the usual `lag` advisory for the gap); the REST traffic is unaffected by the subscription channel and vice versa. Note that the REST client itself is still created once at startup and is not re-created.
- `/v2/token` and `/v2/token/ticker/{ticker}` no longer return the same id more than once.\
  Both tokens and NFTs are stored with a row per block height they changed at, and every one
  of those rows was being listed. Tokens that were updated, and NFTs that changed owner, now
  appear once each, so the composition of a page has changed.
- The same two endpoints no longer return more entries than the requested `items`.

## [1.4.0] - 2026-07-09

No changes

## [1.3.1] - 2026-06-03

No changes

## [1.3.0] - 2026-04-09

### Added
- New endpoint was added: `/v2/transaction/{id}/output/{idx}`.
- New endpoint was added: `/v2/token/{id}/transactions` will return all transactions related to a token.\
  Pagination works like the new absolute mode in `/v2/transaction`, using `offset` and `items`.

### Changed
- `/v2/token/ticker/{ticker}` will now return all tokens whose ticker has the specified `{ticker}`
  as a substring (previously only exact matches were returned).

- `CURRENT_STORAGE_VERSION` was increased, full resync is required.

## [1.2.1] - 2026-02-28

No changes

## [1.2.0] - 2025-10-27

No changes

## [1.1.0] - 2025-08-21

### Added
- New endpoint was added: `/v2/address/{address}/token-authority`

### Changed
- Transactions returned by `/v2/transaction` now have a fixed global order; it is defined by the order of blocks and the
  order of transactions in each particular block.

  Also, the endpoint gained an additional parameter - `offset_mode`, which alters the meaning of the `offset` parameter.\
  The possible values are:
  - `legacy` (default); this is the original behavior, where `offset` is relative to the end of the overall transaction list.\
    I.e. `/v2/transaction?offset=0&items=10` will return the 10 latest transactions.

  - `absolute`; here `offset` is just an index in the overall transaction list.\
    Similarly to the legacy mode, `items` specifies the number of transactions *before* the specified position in the global
    transaction list. I.e. `/v2/transaction?offset_mode=absolute&offset=0&items=10` will return an empty list and
    `/v2/transaction?offset_mode=absolute&offset=1000&items=10` will return transactions with indices in the range [990, 999].

- `/v2/address/{address}` now also returns token balances for the address.

- In endpoints that return transaction info (such as `transaction/{id}`), the returned info about a spent HTLC UTXO now
  includes the HTLC secret.

- `/v2/pool` and `/v2/pool/{id}` now also return the total delegations balance.

- `/v2/token/{id}` now also returns the token's next nonce.

- Optimized database queries for the retrieval of the latest delegation states.

- `CURRENT_STORAGE_VERSION` was increased, full resync is required.

### Fixed
- Fixed the issue of `Burn` outputs being incorrectly reported as `LockThenTransfer`.

- Fixed the issue of the `MintTokens`'s `amount` being calculated using coin's decimals instead of the token's.

### Removed
- In endpoints that return transaction info (such as `transaction/{id}`), the returned info about a `FillOrder` input
  no longer includes `destination`.

## [1.0.2] - 2025-01-19

### Added
- New endpoints were added:
  - `/v2/order`
  - `/v2/order/{id}`
  - `/v2/order/pair/{asset1}_{asset2}`

### Changed
- The `/v2/nft/{id}` endpoint now also returns the owner of the NFT.
- The `/v2/order/{id}` endpoint now also returns the current nonce of the order.
- `CURRENT_STORAGE_VERSION` was increased, full resync is required.

### Fixed
- Fixed a crash in the `/v2/transaction/{id}` endpoint due to token info missing in the db after an order fill transaction
  has been processed.

## [1.0.1] - 2024-12-11

No changes

## [1.0.0] - 2024-11-15

First major release.
