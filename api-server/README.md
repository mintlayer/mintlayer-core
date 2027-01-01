## Mintlayer API server

### Introduction

The Mintlayer API server is a tool that scans the blockchain and publishes its data in a database for easy access. Technically speaking, this is done to achieve the trade-off where the blockchain itself contains the minimal required amount of data, while the API server indexes all the data for easy reach. The API server is used by block explorers and web wallets. The API server is made to be usable in many ways, including in exchanges, by people interested in writing tooling for the blockchain, or anything else.

For example to understand what problem the API server solves, the node software only stores blocks of the blockchain, but it does not index the transactions by their id. Meaning: Attempting to find a transaction by its id is virtually impossible without going through all blocks. The same applies to more information that's not directly, minimally, required to operate the blockchain. In that case, using the API server solves all these problems, since the API server is made to index the information and put it in the database.

## Architecture

#### The API web server

The API web server contains the restful endpoints that can be reached by the client application, such as the block explorer or the web wallet. The API web server communicates with the database in the backend to respond to queries, in addition to the optional possibility to communicate with the node for specialized requests, such as submitting transactions or finding out the current transaction fee in the mempool.

#### The blockchain scanner daemon

The blockchain scanner daemon is a tool that runs in the backend, scans the blockchain, and updates the database information.

#### How the API web server and the blockchain scanner daemon work together

The architecture of the API server is made to be distributed as much as desired. You can run the database on as many servers as you wish in master-slave mode. This is achieved by separating the "API web server" from the "blockchain scanner daemon". You can have a single "blockchain scanner daemon", communicating with the `node-daemon` of Mintlayer, collecting information about new blocks and writing it to the master database, while having as many instances of the API web server reading from the slave databases. This ensures virtually an infinitely scalable infrastructure.

#### Real-time event streaming

The scanner daemon and the API web server also cooperate to provide a real-time event stream for block explorer clients. When the scanner indexes new blocks, it writes the corresponding events into the `ml.emitted_events` table *inside the same database transaction* that performs the indexing, and a notification is delivered to listeners when the transaction commits. The API web server runs an "event pump" that listens for these notifications on a dedicated database connection (with automatic reconnection and a periodic polling fallback) and forwards the events to connected clients. Independently of this, transactions reaching the node's mempool are bridged from the node's WebSocket RPC (over a dedicated connection with automatic reconnection) and delivered as `tx_seen` events immediately, before the block containing them is indexed. The key guarantee for clients: once a `block` event is delivered, the referenced block and its transactions are immediately queryable through the regular REST endpoints; there is no race between the event and the data it refers to.

### Using other database infrastructures

Currently, the API server uses PostgreSQL for storage, but the design is extremely flexible and any desired database can be added if needed by implementing some interface (trait) in the rust code.

In addition to the PostgreSQL, an implementation of a full in-memory storage exists, which we use for testing and as a reference implementation. Hence, when adding a new database implementation, the in-memory implementation can be used as a reference one. Our tests ensure that both PostgreSQL and in-memory implementation, through the beautiful abstractions of rust, arrive to the same result. Any additional implementation can be added to the same test suite.

#### Database schema versions and upgrades

The scanner uses storage schema **32**. Version 31 (Core 1.5.0–1.5.2) has a targeted upgrade. Versions below 31 still require a full rescan: the scanner drops and recreates the `ml` schema, including dependent objects. It refuses to reset versions above 32.

To upgrade from 31:

1. Stop the old scanner. Back up the database, including custom objects. Prefer upgrading a separate copy, keeping the original available for rollback. Run only one scanner per database. Do not serve the new API against a partially upgraded database.
2. Start the new scanner with the same chain and database settings. Before syncing, it checks genesis, then reads the stored canonical blocks at order-update heights. Each transaction processes up to 128 such heights. It records conclusions from commands, not balances. The final transaction rebuilds the latest-order cache and owner index and publishes version 32. Allow space for the new index. Startup version and genesis checks use the regular 60-second statement limit. After those checks, migration DDL, backfill and cache publication use a 5-second lock timeout and a 15-minute per-statement timeout. These settings end with each migration transaction. If a lock times out, clear competing database activity before restarting the scanner. This does not require a node or wallet rescan.
3. If interrupted, restart the **new** scanner on the same database. A missing block, inconsistent order update or genesis mismatch stops the upgrade. Check the network configuration and restore a consistent backup or rescan into a fresh database if necessary. Never edit the version or fill in missing flags by hand.
4. Once the scanner has caught up, start the matching web server. Verify `/api/v2/chain/genesis` and `/api/v2/chain/tip` against the node and check order reads before switching traffic. To roll back, use the old binaries with the preserved **version 31** database. **An old scanner pointed at version 32 can drop the schema.**

## Order state and owner discovery

`GET /api/v2/order/{id}` returns one order or 404. `GET /api/v2/order` and `GET /api/v2/order/pair/{pair}` retain their offset-paginated arrays. All three include concluded orders. Each row adds:

- `frozen` and `concluded`: independent booleans. A fully filled order can still be unconcluded, with or without a residual give balance. These fields do not prove eligibility to trade or control of the destination.
- `ask_decimals` and `give_decimals`: 11 for native coins, the known scale for tokens (including 0), or `null` when no issuance is known. Use the exact `atoms` strings. Legacy `decimal` strings retain their display-only zero-scale fallback when precision is unknown.

The numeric `nonce` is the scanner's next counter, not the optional last nonce returned by `chainstate_order_info`. V0 account commands require the next nonce. V1 order commands do **not** take a nonce. Parse `nonce` as a lossless unsigned 64-bit integer, not a JavaScript floating-point number. See the [Mainnet and Babbage wire fixtures](stack-test-suite/tests/v2/orders/rows.json).

`GET /api/v2/address/{address}/orders?items=50&cursor=…` returns unconcluded orders whose decoded conclusion destination exactly matches the address. A public key and its public-key hash are distinct destinations. Frozen and fully filled orders are included. No matches is a successful empty page:

```json
{"block_id":"<indexed block hash>","block_height":123,"orders":[],"next_cursor":null,"complete":true}
```

Omit `cursor` or use an empty value to start. `items` defaults to 10 and accepts 1–100. Rows use the same format as the single-order endpoint, sorted by creation height descending, then encoded order ID descending in byte order. Pass `next_cursor` unchanged until `complete` is true. Unknown or duplicate parameters, invalid addresses and wrong-scope cursors return 400. A changed indexed tip, including a replacement at the same height, returns `409 {"error":"stale_cursor"}`. Discard the entire walk and restart. While the index version is unavailable, discovery returns 503 rather than reporting a partial set. Clients combining multiple addresses must verify the same chain and tip across **all** pages and addresses.

## Real-time event stream

The API web server exposes a real-time event stream for block explorer clients, based on Server-Sent Events (SSE). Any standard SSE client works: the connection stays open, and the server pushes events as they happen.

### Endpoint

```
GET /api/v2/stream
```

The endpoint requires no authentication, consistent with the other `/api/v2` GET endpoints, and responds with the `text/event-stream` content type.

An optional `types` query parameter restricts the streamed event kinds to a comma-separated subset of `tx_seen`, `block`, `reorg`, and `lag`; by default, all kinds are streamed. Invalid values are rejected with HTTP 400. For example, to receive only block and reorganization events:

```
GET /api/v2/stream?types=block,reorg
```

### Event format

Events are *named* SSE events, so clients can subscribe to specific kinds with `EventSource.addEventListener("block", ...)` and so on. Every payload is a JSON object of the form `{"type": <event name>, "content": {...}}`. A `block` event looks like this on the wire:

```
event: block
data: {"type":"block","content":{"block_id":"<hex>","height":3,"timestamp":1639975460,"tx_ids":["<hex>"]}}
```

The content per event kind:

| Event | Content fields |
| ----- | -------------- |
| `tx_seen` | `tx_id` (hex); `origin`, which is `local` when the transaction was submitted through this node and `remote` when it was observed coming from the network |
| `block` | `block_id` (hex); `height`; `timestamp` (unix seconds); `tx_ids`, the list of the block's transaction ids (hex) |
| `reorg` | `common_ancestor_height`; `removed_block_ids`, the blocks disconnected by the reorganization (hex); `new_tip_height` |
| `lag` | `skipped`, the number of events known to have been missed (zero when unknown) |

A few additional frames to be aware of:

- The first frame is a `retry:` hint of 3 seconds, telling conforming clients how long to wait before reconnecting.
- Keepalive comment lines (`: keepalive`) are sent while the stream is idle, every 30 seconds by default, so that proxies and clients can tell the connection is alive.
- The response carries an `x-accel-buffering: no` header to keep reverse proxies from buffering the stream. If you operate a reverse proxy in front of the web server, make sure response buffering stays disabled, or the events will not reach the clients in real time.
- If a client falls further behind than the server's per-client event buffer (1024 events by default), it receives a `lag` advisory event, `data: {"skipped": N}`, instead of the missed events. When this happens, reconcile the current state through the regular REST endpoints.
- A `lag` advisory with `skipped: 0` is also broadcast when the node's mempool subscription is lost (the `tx_seen` events seen during the outage cannot be replayed), and when a single persisted event cannot be decoded and had to be skipped.

A minimal browser client:

```js
const source = new EventSource("http://127.0.0.1:3000/api/v2/stream?types=block,reorg");
source.addEventListener("block", (e) => console.log("block:", JSON.parse(e.data).content));
source.addEventListener("reorg", (e) => console.log("reorg:", JSON.parse(e.data).content));
```

### Semantics and limitations

- There is **no replay**: events missed while disconnected, or skipped on lag, are not re-sent, and the `Last-Event-ID` header is not supported. Recover missed data through the regular REST endpoints.
- `tx_seen` events refer to transactions currently in the node's mempool; such a transaction may never be mined. Only successfully processed transactions are streamed.
- A `block` event means the block has been fully indexed: the block and its transactions are immediately available through the REST endpoints.

## How to run

In the following we present the minimal requirements to run the API server in action. In this example, we will be using the testnet. Replace every `testnet` with `mainnet` for the mainnet.

### Make sure you have a node running

If you don't have a node running, the API server won't have a source, from which it can read block data. To run the node, please consult the [main readme file of the repo](/README.md).

### How to run the database

To run the database, you can use use docker or podman. For simplicity, so that root isn't needed, podman can be used:

```
podman run --detach --rm --name MintlayerAPIServerDB -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=mintlayer-testnet -p 127.0.0.1:5432:5432 docker.io/library/postgres
```

Notice a few things:

1. This command doesn't need root
2. The database is running in trust mode, which means no username or password required
3. The command line argument `--rm` is used, so that the container will be deleted on exit
4. The database name is `mintlayer-testnet`. This is the default database name that the API server will use for testnet. In general, the default database name is `mintlayer-`, followed by the network name (mainnet, testnet, etc).
5. The port binding `127.0.0.1:5432:5432` doesn't allow external computers in the network to connect. Binding to `0.0.0.0` has security implications that are out of the scope of this documentation. Please make sure to have proper network security when running a database.
6. There's no volume set. Meaning: Once the container is stopped and removed, all the data in the database may be lost (based on this container's volume policy, it will be stored in the common volume storage of the OS). Please consult the documentation of the container to learn how to preserve the database data.

Please understand that this is just a minimal example, and for real infrastructure, proper security must be considered.

### How to run the blockchain scanner daemon

Assuming the database works as described earlier, the blockchain scanner daemon can be run from the source code using:

```
cargo run --bin api-blockchain-scanner-daemon --release -- --network testnet
```

or if you want to run using the executable directly:

```
api-blockchain-scanner-daemon --network testnet
```

And this should immediately work. The blockchain scanner daemon will communicate with the default network RPC network port of the node (13030 for testnet, 3030 for mainnet), and it will also communicate with the database and write the data it finds in the blockchain.

If you need to configure extra options, such as the postgres username, just add `--help` to the commands above, and the options will be shown. The postgres password is not accepted as a command line option, because a password given on the command line is visible to every local process through process listings; instead, set the environment variable of the daemon being run: `ML_API_SCANNER_DAEMON_POSTGRES_PASSWORD` for the blockchain scanner daemon, or `ML_API_WEB_SRV_POSTGRES_PASSWORD` for the API web server.

### How to run the API web server

After having filled the database with information, the API web server can use this information to respond to http requests, whether for requests from the public, or your internal infrastructure for other purposes.

Assuming the database server is setup on the same machine and is reachable via `127.0.0.1:5432`, you can use the following command to run the API web server, compiled from the source code:

```
cargo run --bin api-web-server --release -- --network testnet --bind-address 127.0.0.1:3000
```

Or, you can just run the executable if you have the binary `api-web-server` and use it directly:

```
api-web-server --network testnet --bind-address 127.0.0.1:3000
```

The API web server will immediately start and connect to the database locally. A specific remote database can be specified using command line arguments. Add `--help` to the previously mentioned commands to see how to do this.

The [real-time event stream](#real-time-event-stream) works out of the box, with no configuration changes needed for existing deployments. Four options are available for tuning:

- `--stream-events-broadcast-capacity` (default 1024): how many events are buffered per connected client before the client receives a `lag` advisory event instead of the missed events.
- `--stream-events-max-subscribers` (default 128): the maximum number of concurrently served stream connections; further clients are rejected with `429 Too Many Requests`. In addition to this global cap, a single client IP address can hold at most 16 subscriber slots.
- `--stream-events-poll-interval-secs` (default 30): how often the event pump polls the database for new events, as a safety net for missed notifications.
- `--stream-events-keepalive-interval-secs` (default 30): how often keepalive comments are sent to connected stream clients.

Note that the event pump behind the stream uses the PostgreSQL LISTEN/NOTIFY mechanism on a dedicated connection, so the real-time stream requires the PostgreSQL backend.

#### Browser access and cross-origin requests

The API serves no web pages of its own, so a request that carries an `Origin` header is a browser request issued by some other site. To protect the default localhost-bound deployment against drive-by requests from visited web pages (and against DNS rebinding), the web server rejects such requests:

- By default, requests with an `Origin` header are only accepted from the origin of the server itself (derived from `--bind-address`) or from other loopback addresses (local tools running on the same machine). Requests naming any other origin are answered with `403 Forbidden`.
- When the server is bound to a loopback address, the `Host` header must name a loopback host on the listening port (`127.0.0.1:3000`, `localhost:3000`, `[::1]:3000` for the default binding), which defeats DNS rebinding. On other bindings the operator's domain names are accepted (the server cannot know them), but a `Host` header naming a loopback host is rejected, since the server is not reachable through a loopback name there (a wildcard bind `0.0.0.0`/`::` is reachable through them, so no `Host` restriction applies there).

Requests that carry no `Origin` header (curl, server-to-server clients, same-origin tools) are not affected.

#### Optional security configuration

The web server accepts a TOML file via `--security-config /path/to/security.toml`.
Without it, the request budget, browser origin policy and Host checks are unchanged.
For Nexus Desktop using its default UI port, for example:

```toml
allowed_origins = ["http://localhost:14321"]

[rate_limit]
burst = 1200
refill_per_second = 200
```

Use the exact origin launched by Nexus if it selects another port. The launcher
can pass the config path as `ML_API_WEB_SRV_SECURITY_CONFIG` or via the flag.
The list replaces the default allowance for other loopback origins, but any
origin derived from the API's own listen address remains allowed. On a wildcard
bind (`0.0.0.0` or `::`), list each browser-facing origin explicitly, including
`localhost` if clients use it. Use an empty list to allow
only the API's own origins. Requests without an `Origin` header still follow the
existing Host policy. Wildcards, paths and credentials are not accepted in the list.
The allowlist does not disable Host validation or enable any POST endpoints.

Both rate values must be positive. Omit the section to keep the standard per-client
budget of 600 requests in a burst and 100 per second. A higher value requires a
loopback bind. Do not expose a relaxed listener through a public proxy.

#### Request rate limiting

When a security policy is configured, permitted browser origins can read
`Retry-After` on rate-limited requests. Browsers report a rejected CORS
preflight as a network error instead, so clients should also back off on that
error without relying on response headers.

Every client IP address is served with its own token-bucket request budget: a burst of 600 requests, refilled at 100 requests per second. A request that finds the budget spent is answered with `429 Too Many Requests` (with a `Retry-After` hint) without being processed. The limits are sized so that an explorer (including one whose traffic arrives through a reverse proxy, sharing the proxy's address) is unaffected in normal use, while a flood of requests from a single address — for example, hammering the transaction submission endpoint where it is enabled, or the expensive listings — is rejected once the budget is spent.

The limiter tracks at most 65536 client addresses at a time; a client cannot grow its memory by connecting from many addresses at once (addresses idle for over an hour can be evicted when the bound is hit, and while the bound stays exhausted, further new addresses are not served).

If you serve the API behind a reverse proxy, add the browser-facing origin to the
allowlist whenever the proxy forwards it in the `Origin` header. Browsers can send
this header even on same-origin POST requests, so serving the API and front end
under one public origin does not, by itself, satisfy the backend's origin check.

### Testing the API web server

Once the previous steps are complete, you're ready to communicate with the API web server. The following curl command should work (or you can put the link in your browser directly):

```
curl http://127.0.0.1:3000/api/v2/chain/tip
```

which will return the best block information in the blockchain. Or:

```
curl http://127.0.0.1:3000/api/v2/chain/10
```

to get the id of the block at height 10.

Make sure the scanner is fully synced to get correct information about the current state of the blockchain.

### Logging

The same logging rules [in the main readme file](/README.md) apply here as well. By default, all our programs use INFO level logging.
