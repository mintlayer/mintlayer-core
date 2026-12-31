# Changelog

All notable changes to this project will be documented in this file.\
Exceptions are the API server and WASM bindings, which have their own changelogs.

[API server changelog](api-server/CHANGELOG.md)

[WASM bindings changelog](wasm-wrappers/CHANGELOG.md)

The format is loosely based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [1.5.3]

### Fixed
- After a node RPC disconnect, `wallet-rpc-daemon` and the local hot wallet CLI
  reconnect automatically to the configured node, verify its genesis block, and
  resume block and mempool synchronization without reopening the wallet. Calls
  interrupted by an outage can still fail. The reconnect does not replay them;
  check transaction status before retrying a submission whose response was lost.

## [1.5.2]

### Added
- The wallet RPC method `staking_list_created_block_ids_paginated` returns staking block
  history in pages. The existing method is unchanged.
- Node RPC request limits can be configured independently in the node TOML file:

  ```toml
  [rpc.http_rate_limit]
  burst = 512
  refill_per_second = 128

  [rpc.method_rate_limit]
  burst = 1024
  refill_per_second = 512
  ```

  Omit either section to keep its existing behavior. Both buckets default to a burst of
  512 and refill at 128 per second. The HTTP bucket counts requests before authentication;
  the method bucket also counts WebSocket calls and batch elements. Raising either value
  above its default requires an authenticated loopback listener. Do not proxy such a
  listener to other hosts. An explicit method budget overrides the scanner catch-up
  preset. Both values must be positive. The protocol allows up to 16 methods
  per batch, but a batch is charged all at once, so set the method burst to
  at least 16 if clients need the full batch size.

### Fixed
- The wallet CLI no longer saves commands containing seed phrases, passphrases,
  passwords, private keys, or HTLC secrets to its optional history file. It also
  omits raw transaction and block arguments, which can carry secrets. Existing history
  entries are not removed; treat older history files as sensitive.
- The wallet rejects new Classic Multisig registrations containing repeated signer
  keys. This does not change how wallets load saved registrations or how nodes
  validate spends of existing outputs.
- The wallet refuses to build ordinary payments to unsupported script-hash
  destinations, which cannot currently be spent. Existing transaction decoding
  and consensus rules are unchanged.

## [1.5.1]

### Fixed
- Babbage testnet now starts from a genesis timestamp of 2026-12-10 21:50:00 UTC
  instead of the inherited Lovelace timestamp. This changes the Babbage genesis
  ID, not the network magic, premine, or initial pool keys. Use fresh testnet
  data and wallet files, and don't reuse bootstrap files from the old chain.
  Preserve the old files separately. The first producer needs its configured
  minimum of connected peers (three by default). Make sure it produces and
  accepts block 1 before 2026-12-11 21:50 UTC, when a genesis-only tip reaches
  the default 24-hour age limit. Before changing public seed records, verify
  that a fresh v1.5.1 node with default tip-age and IBD settings syncs from
  the intended new peers, reaches the expected genesis and a current
  post-genesis tip, and reports `is_initial_block_download=false`. A
  successful handshake alone does not confirm the genesis because the
  network magic has not changed.
- For the Babbage explorer, preserve the old PostgreSQL database and configure
  the scanner and API server to use a fresh database. Before switching API
  traffic, verify the new genesis and compare the block ID returned by
  `/api/v2/chain/1` with block 1 on a verified new Babbage node. Mainnet data and
  the API storage schema version are unchanged; mainnet does not need a reindex.
- A scanner rebuilding its index can opt into a larger JSON-RPC method budget
  on a dedicated, authenticated loopback node with `--rpc-local-scanner-catch-up true`
  or the following TOML:

  ```toml
  [rpc]
  local_scanner_catch_up = true
  ```

  The method bucket allows 512 calls per second with a burst of 1,024. The HTTP
  pre-authentication limit, batch size cap and default method limits are
  unchanged. Do not proxy this listener to other hosts. Disable the profile
  after catch-up, and remove the configuration key before downgrading.

## [1.5.0]

### Added
  - Node:
    - logging: the log file location and format are configurable with `--log-file-path`
      (relative paths are resolved against the data directory) and `--log-file-format`
      (`text` or `json`), the rotation limits with `--log-file-max-size-bytes` and
      `--log-file-max-files`, and the stderr format with `--log-format` (when unset, the
      `ML_LOG_STYLE` env variable keeps applying as before).
    - logging: `--log-source-location` and `--log-thread-info` add the source file name
      and line number, or the thread id and name, to every log line; `--log-fields` adds
      static `key=value` fields to the log lines that carry the node fields (next item).
    - logging: the log lines of the node manager and its subsystems (and, in `node-daemon`,
      the startup lines as well) carry the node version, the chain type and the process
      id: in the json output as the `node` entry of `spans`, in the text output as a
      `node{...}` prefix in front of the target. The json file can therefore be consumed
      line by line by external tools. An invocation without the new options is otherwise
      unchanged (text on stderr, optional text file in the default location).
    - p2p: an outbound connection whose handshake fails is reported by `p2p_connect` (and
      the wallet's `node_connect_to_peer`) as `Connection closed before the handshake
      completed` instead of the generic `Connection refused or timed out`.
    - logging: the new `[logging]` section of `config.toml` holds the equivalents of the
      logging command line options, with the command line taking precedence over the
      `ML_NODE_*` environment variables, which take precedence over the file. An older
      node rejects a config file that contains the section.
    - chainstate: an optional `pos_seal_activation_gate` chainstate config setting:
      when enabled, the node will not activate a chain whose newly activated segment
      consists entirely of blocks whose PoS consensus proofs are duplicates of proofs
      already seen on other known blocks. The gate requires at least one fresh proof per
      activated segment; it does not discount the trust of duplicate-seal blocks within a
      mixed segment. The reorgs of the user-initiated block invalidation path are the only
      activations that are never gated. The default depends on the chain type: enabled on
      the testnet, disabled elsewhere; an explicit setting always overrides the default.
      Enabling the gate while the seal duplication tracking is disabled is rejected at
      chainstate initialization.
    - chainstate: a new `chainstate_dex_subscribe_to_trades` WebSocket subscription delivering
      the DEX trades (order fills) of the blocks that become the best chain, one event per
      fill-order input, with the pair (base = the currency the maker gives, quote = the currency
      the maker asks for), the amounts in atoms, the maker order id, the block and the position
      of the trade in the block. An optional list of up to 256 trading pairs filters the events
      per subscriber; absent or empty delivers all trades. The events reflect the best chain at
      connect time and are not compensated on reorgs; use `chainstate_subscribe_to_events` to
      detect reorgs. Trades are announced only once the initial block download is complete;
      subscribers that fall behind are closed by the node with an error notification (at most
      32 are served at a time).

### Removed
  - Node:
    - the `node-gui` desktop application, its `node-gui-backend` support crate and
      the `iced`-based GUI dependencies; desktop node management continues in the
      Nexus wallet. The node daemon, wallet-cli, wallet-rpc-daemon and all other
      executables are unaffected. GUI packages (deb/rpm/arch, Windows installer and
      zip) are no longer built or released.

### Changed
  - dns-server: the crawler logs at most a couple of unsolicited address-list-response
    messages per peer (and demotes the rest to the debug level), so a hostile peer can
    no longer flood the crawler log with one line per message.
  - node: failed RPC authentication attempts (unauthorized or malformed requests) are
    logged at the debug level instead of the error level, so a hostile client cannot
    flood the log with one line per request.
  - node: the RPC server rate-limits requests with a global token bucket (burst of 512
    requests, refilled at 128 requests per second); a request that finds the bucket empty
    is answered with `429 Too Many Requests` without being processed. This bounds the
    rate at which authentication attempts can be driven at the cost of the server, in
    particular against deployments with operator-chosen RPC credentials exposed beyond
    the loopback (the default cookie password is a random 32-character string and is not
    guessable regardless). Legitimate bursts of the local clients (web server, wallet,
    api-server) stay far below the limits.
  - node: the RPC password hashing (Argon2id) now uses a memory cost of 8192 KiB (was
    200 KiB, iterations unchanged), making every online authentication attempt far more
    expensive for the guessing client; deployments exposing the RPC beyond the loopback
    with a chosen password must keep it high-entropy, as documented.
  - node: the `mempool_subscribe_to_events` RPC subscription is now bounded: at most 8
    subscriptions are served at a time (a further one is rejected; try again later), and
    at most 1024 events are buffered per subscriber. A subscriber that falls behind by a
    full buffer loses its subscription (closed with the "subscription closed by the node:
    the subscriber fell behind or the stream ended" error, like the DEX trades
    subscriptions), instead of making the node buffer every event for a client that
    stopped reading. Well-behaved subscribers are unaffected: a client that keeps up
    still receives every event.
  - Consensus:
    - the mainnet activation height of the consensus tightening rules (kernel
      utxo and PoS data pool id mismatch, zero-amount token transfers, and
      invalid characters in `ChangeTokenMetadataUri` URIs) is scheduled at
      block height 806,500. Early March 2027 is an estimate; activation is
      determined by block height, not the calendar.
    - mainnet checkpoints are extended through height 744,000.
    - Babbage replaces the Lovelace testnet with a new genesis and network magic.
      All consensus and chainstate upgrades, including the tightening rules, are
      active from the first block. Lovelace activated the tightening rules at
      height 787,640; that height does not apply to Babbage. The initial supply is
      40 trillion TML and the minimum staking pledge is 40,000 TML. Start Babbage
      with a fresh testnet data directory. If you point the new node at a Lovelace
      data directory, it replaces the incompatible chainstate database. Keep a
      separate backup if you need the old chain data. Lovelace checkpoints and
      bootstrap files are not compatible. Keep your Lovelace wallet file and use
      a separate wallet file for Babbage. Lovelace balances and transaction
      history do not carry over, and forcing a wallet-type conversion does not
      migrate a wallet between chains. The reset does not affect mainnet.

  - Storage:
    - the internal storage iteration APIs (`prefix_iter`, `greater_equal_iter`) now
      take the key prefix by reference and return iterators that no longer borrow it,
      making the borrow contract explicit for backend implementors.
  - Build:
    - internal `is-empty` utility crate (plus its derive macro) consolidates the
      `is_empty` checks over aggregate types; `PoSAccountingData::is_empty` is now
      derived instead of hand-written, with no behavior change.
    - the workspace no longer depends on `chrono` (unmaintained per RUSTSEC-2026-0543):
      first-party code now uses `jiff`, and the remaining transitive uses are served by
      temporary overlay forks (file-rotate, reedline, serde_with) that make `chrono`
      optional or drop it; the overlays are tracked for removal once upstream releases
      allow it.

  - Wallet CLI:
    - `until_time(...)` output timelocks are now parsed as zero-padded, RFC 3339-style
      timestamps (e.g. `2027-01-31T12:00:00Z`). Several lenient variants that were
      accepted before (non-zero-padded fields such as `2027-1-31T12:0:0Z`) are now
      rejected, while some extensions (space separator, omitted seconds, short
      offsets, zone annotations) remain accepted. The `Bad time` error message now
      renders timestamps in RFC 3339 form (e.g. `2024-01-12T12:54:52Z`) instead of the
      previous `2024-01-12 12:54:52 UTC`.

  - Wallet:
    - decoded partially signed transactions (e.g. passed to the `signrawtransaction`
      and `transactioninspect` RPC calls) are now checked for consistency right after
      decoding, so a PSBT whose per-input vectors do not match the transaction shape
      is rejected with a detailed `Invalid raw transaction` error instead of failing
      later or panicking during signing.
    - coin selection leaves out redundant UTXOs: the selection algorithms stop as soon
      as the target is met, and among equally economical solutions the one spending
      fewer inputs is preferred, so default sends spend fewer UTXOs and produce smaller
      change.
    - coin selection now prefers confirmed UTXOs, reducing the chance that a
      send is rejected for forming an oversized mempool cluster; the full UTXO set
      is still used when the confirmed UTXOs cannot cover the payment.

    - coin selection itself now leaves out inputs that aren't worth more than the fee of
      spending them, instead of relying on its caller to filter them out first, so such
      an input can no longer make it panic.


  - Node:
    - `node-daemon` enables "reckless" chainstate database mode by default during
      initial block download or bootstrapping. The node skips database syncs to
      speed up import and restores normal operation when import finishes. It
      warns at startup because a crash during import can corrupt the database.
      Pass `--enable-db-reckless-mode-in-ibd false` to opt out.
    - the timestamp search request parameters are now capped: besides the height range
      length and `seconds_to_check_for_height` caps, the distance from the chain tip to
      the requested range is capped as well, because collecting the search data rewinds
      the chain in memory down to the oldest requested height while holding the
      chainstate lock. Oversized requests fail with `Timestamp search height range is
      too large` or `Too many seconds to check for height` errors instead of stalling
      the node.
    - the `TimestampSearchData` structure returned by
      `blockprod_collect_timestamp_search_data_e2e` now carries the block height of
      every entry and uses a new encoding. Upgrade the node and wallet together
      if you use timestamp search; versions on different sides of the encoding
      change cannot exchange search data.
    - p2p: the data served in response to block and header requests is metered per peer:
      requests beyond the serving budget are served once the budget refills (throttled,
      not punished), and only a request that exceeds the whole budget bucket is refused
      with a ban score. A peer that stops reading from its socket is punished and
      disconnected when the node's socket writes to it time out, and a peer whose egress
      backlog exceeds the pipeline capacity is disconnected without punishment. The
      serving budget of a fresh peer now starts partially filled (one full request's
      worth instead of the whole bucket), the queued egress data of all peers is
      additionally bounded by a node-wide byte budget (256 MiB by default), and a peer
      whose egress queue overflows now accrues a ban score, so a peer that repeatedly
      requests data without reading it eventually gets discouraged. The default maximum
      size of a p2p message is reduced from 10 MiB to 4 MiB, roughly twice the size of
      the largest legitimate message (a block response carrying a maximum-size block).
    - p2p: inbound peer eviction no longer lets a single network group consume the whole
      netgroup protection: at most half of the protected slots (rounded up) can go to
      the peers of one netgroup, with the remaining slots given to the other netgroups.

  - Node CLI:
    - the help text now documents the accepted values and defaults of the constrained
      options (`--storage-backend`, `--node-type`, `--rpc-bind-address`, `--rpc-enabled`).
    - boolean node options now require an explicit `true`/`false` value (e.g.
      `--enable-db-reckless-mode-in-ibd true`) instead of working as value-less flags; the
      corresponding environment variables (`ML_NODE_*` for top-level options and
      `ML_MAINNET_NODE_*` / `ML_TESTNET_NODE_*` / `ML_REGTEST_NODE_*` for per-network ones)
      likewise now require an explicit `true`/`false` value. This makes the absence of an
      option distinguishable from an explicit opt-out, so a value from the configuration
      file is no longer silently overridden by the command line or the environment.

### Fixed
  - Node:
    - the timestamp search (`node_find_timestamps_for_staking` and
      `blockprod_collect_timestamp_search_data_e2e`) no longer panics on pools that have
      no balance at some of the requested heights (e.g. pools that were decommissioned
      within the range or didn't exist yet at its start); such heights are skipped and
      the resulting timestamps are keyed by the actual block heights.

## [1.4.5] - 2026-11-10

### Added
  - Node:
    - Per-peer fork download budget in the block sync manager: after initial
      sync, each peer may download a bounded number of header lists per refill
      interval (defaults: 2000 downloads, 600 seconds), tip-anchored lists
      included and initial sync exempt. Requests beyond the budget are deferred
      without punishment and retried at the next refill, which bounds the cost
      of adversarial fork announcements.

  - Wallet:
    - A read-only MCP server for the wallet RPC daemon (new `mcp-server` crate,
      stdio transport), allowing MCP clients to inspect wallets. The server
      validates the MCP protocol envelope and tool arguments, bounds requests
      with a timeout, and resynchronizes the stream after an oversized message.

  - Wallet CLI:
    - Commands are reorganized into a nested grammar (for example
      `wallet create`, `staking pool create`). The previous flat command names
      keep working, but are hidden from help and tab completion.
    - Command results carry a machine-readable payload alongside the
      human-readable text; `wallet-cli exec` JSON output reflects the command
      payload.
    - Interactive wizards for complex commands, gated on an interactive terminal.
    - Destructive commands go through a confirmation gate.
    - The choice to store or only display the seed phrase at wallet creation is
      now an optional flag.
    - Block generation asks for confirmation first.

### Security
  - Wallet:
    - Password file handling hardened: the file size cap is enforced before
      reads, the size race between stat and read is closed, and unverifiable
      password sources fail closed instead of falling back silently.

## [1.4.4] - 2026-10-31

### Added
  - Node:
    - The orphan pool now enforces a per-peer capacity limit for remote
      orphans: peers reached through outbound connections get a larger orphan
      quota, eviction honors per-peer reservations, occupancy is tracked per
      origin, and the new quota fields are exposed through the mempool
      config RPC.

### Fixed
  - Node:
    - Orphan pool hardening: stale orphans are rejected before insertion and
      expiry takes priority over capacity during admission, the
      first-recorded origin class stays authoritative, the outbound tier is
      honored by eviction reservations, quota configuration is validated,
      and zero-count origin statistics are purged on teardown.
  - Wallet:
    - Remote orphan quota rejections are classified as transient errors
      instead of permanent failures.

### Security
  - Node:
    - Advisory-exposed dependencies were patched (rustls-webpki,
      webpki-root-certs, tokio) and the cargo-vet imports refreshed.

### Fixed
  - Node:
    - the `chainstate_dex_subscribe_to_trades` subscription is now rejected
      explicitly (with an error notification to the client) also when the
      chainstate handle call fails, e.g. while the node is shutting down;
      previously the client's subscription was left hanging in that case. The
      failure is reported with an internal-error code, since it is not a
      mistake of the client.
    - a DEX trades subscription whose pair list exceeds the 256 distinct pairs
      cap is now rejected while the list is being parsed, instead of after the
      whole list has been parsed, and a raw list longer than four times the cap
      is rejected before any of it is parsed, so an over-long list no longer
      does the full parse work before the rejection.
    - the subscription forwarder now reports a failed event send the same way
      as a client disconnect, so both close paths produce the same server-side
      outcome.
  - Wallet:
    - the echoed offending value of a rejected DEX trades pair is truncated
      loudly: the 64-character echo cap no longer silently degrades to echoing
      the full value.

### Changed
  - Node:
    - DEX trades events are shared by reference with the subscribers of a
      `chainstate_dex_subscribe_to_trades` subscription: each trade is allocated
      once, so the fan-out cost per trade no longer grows with the subscriber
      count.

## [1.4.1] - 2026-09-25

### Added
  - Node:
    - Added PoS seal indexing infrastructure: duplicate-proof evidence storage for
      block seals, active by default, with a chainstate configuration option to disable it.

### Fixed
  - Wallet:
    - Fixed an issue where `standalone-add-watch-only-address`, `standalone-add-private-key-from-hex` and
      `standalone-add-multisig` (and the corresponding RPC methods) would reset the wallet to genesis but never
      perform the announced rescan; the rescan is now done before the command returns. Previously, in `wallet-cli`
      non-interactive mode the process would exit before the background rescan could run, leaving the wallet
      stuck at genesis so that every subsequent wallet open had to rescan the whole blockchain.


## [1.4.0] - 2026-07-09

### Added
  - Wallet:
    - Added support for Ledger hardware wallets (beta).

  - Wallet RPC:
    - New value `ledger` in the `hardware_wallet` option for `wallet_create`, `wallet_recover` and `wallet_open` methods.

  - Wallet CLI:
    - `wallet-create`/`wallet-recover`/`wallet-open` support the `ledger` subcommand, in addition to the existing
      `software` and `trezor`, which specifies the type of the wallet to operate on.

  - Node:
    - New options to control the newly introduced mempool cluster limits: `--mempool-max-cluster-transaction-count`
      and `--mempool-max-cluster-size-bytes`.
    - New RPC method `mempool_get_config`, which returns the current mempool configuration.

### Changed
  - P2p:
    - Various improvements to transaction announcement:
      - Local transactions that were already announced but never sent to any peer will now be re-announced
        after a few minutes.
      - Adding an already existing relayable local transaction to the mempool will cause p2p to re-announce it.
      - Transactions are now announced in batches at irregular intervals (previously, a random delay was added
        before each individual transaction announcement).
    - Security improvements:
      - The number of pending inbound connections is now limited.

  - Mempool:
    - Various optimizations were made.
    - There are now limits on how big a single mempool transaction cluster can be (a cluster is a set of unconfirmed
      transactions that depend on each other); the mempool will reject transactions that would result in the formation
      of a cluster that exceeds the limits. The default cluster limits are: max 64 transactions, max 100'000 bytes
      in total.

  - Consensus:
    - Tightening of certain consensus rules have been implemented, in particular:
      - When changing token metadata URI, the URI can no longer contain arbitrary characters (the restrictions are
        the same as when a token is created).
      - Transferring or burning zero amount of a token is no longer allowed.

      The actual consensus tightening will happen after a soft fork.
      **The testnet fork height was set to 787640.**
      The mainnet fork height is yet to be decided.

  - Node RPC:
    - The method `mempool_transactions` now returns transactions in the same order in which they were originally inserted
      into the mempool, rather than sorting them by descendant score.

### Fixed
  - Mempool:
    - Fixed an issue where the mempool wouldn't track non-UTXO dependencies between transactions, which could
      prevent e.g. several token management transactions from being included in the same block.

  - Wallet:
    - Fixed an issue where wallet transactions would remain marked as in-mempool after reopening the wallet when they are
      actually no longer in the mempool.

## [1.3.1] - 2026-06-03

### Fixed
  - Wallet:
    - Fixed wallet handling of V1 order command conflicts, allowing confirmed ConcludeOrder and FreezeOrder transactions
      to replace conflicting unconfirmed order transactions correctly.
    - Fixed an issue where the wallet in cold mode would always use input commitments v0, thus producing signatures
      that may no longer be valid at the current height.
    - Fixed an issue where the wallet in cold mode would still try to access the mempool, which would cause `wallet-cli`
      to print lots of error messages like "Method is not available in cold wallet mode".

## [1.3.0] - 2026-04-09

### Added
  - Node RPC: new methods added - `chainstate_tokens_info`, `chainstate_orders_info_by_currencies`.

  - Wallet RPC:
    - new methods added: `node_get_tokens_info`, `order_list_own`, `order_list_all_active`, `utxo_spend`.

  - Wallet CLI:
    - the commands `order-create`, `order-fill`, `order-freeze`, `order-conclude`, `htlc-create-transaction` were added,
      mirroring their existing RPC counterparts.
    - other new commands added: `order-list-own`, `order-list-all-active`, `utxo-spend`, `htlc-generate-secret`,
      `htlc-calc-secret-hash`.

  - Wallet:
    - Now the wallet subscribes to events from the Mempool to include not yet confirmed transactions
      relevant to this wallet.

  - Node:
    - new options added:
      - `node-daemon`:
        - `--import-bootstrap-file` - import a bootstrap file on start (previously bootstrapping
          was only available via node RPC).

      `node-daemon` and `node-gui`:
        - `--enable-db-reckless-mode-in-ibd` - this enables the "reckless" mode of the chainstate
          database during initial block download or bootstrapping, which significantly increases
          its speed at the cost of a potential db corruption if the system crashes in the meantime.

### Changed
  - Wallet RPC:
    - `wallet_info`: the structure of the returned field `extra_info` was changed.
    - `create_order`, `conclude_order`, `fill_order`, `freeze_order` were renamed to
      `order_create`, `order_conclude`, `order_fill`, `order_freeze`.

  - The format of `PartiallySignedTransaction` was changed again.

  - Node RPC:
    - The result of `chainstate_order_info` now also indicates whether the order is frozen.

    - `chainstate_pool_decommission_destination` now returns a bech32 string instead of a hexified
      destination (note that in the generated documentation its result was already incorrectly
      designated as "bech32 string"; now the description is correct).

    - Documentation-only changes:
      - Certain parameters that were designated as "string" are now designated as "bech32 string".

  - Node:
    - The now redundant option `min_max_bootstrap_import_buffer_sizes` was removed from chainstate config.
    - The option `--clean-data` is now a top-level option, i.e. instead of writing
      `node-daemon testnet --clean-data` you have to write `node-daemon --clean-data testnet`.

  - Node bootstrapping:
    - The format of the bootstrap file was changed and the legacy format is no longer supported.

  - P2p:
    - The logic of initiating new outbound connections has been improved to prevent the node from
      constantly attempting to re-establish a connection with a peer that has banned it.

### Fixed
  - P2p:
    - When a peer sends a message that can't be decoded, it will now be discouraged (which is what
      is normally done for misbehaving peers) and the node won't try connecting to it again.\
      Also, the peer will be sent an appropriate `WillDisconnect` message prior to disconnection.

    - Fixed a potential indefinite stalling of a particular connection when both nodes start sending
      large amounts of data to each other.

    - Fixed a potential indefinite exchange of the same header list requests and responses if
      the node and the peer are on different branches of a deep fork (such as the one happened
      due to the recent hard fork).

  - Wallet CLI and RPC: the commands `account-utxos` and `standalone-multisig-utxos` and their RPC
    counterparts now return correct decimal amounts for tokens with non-default number of decimals.

  - Node RPC:
    - `chainstate_order_info` will no longer fail if one of the order's balances became zero.

    - Documentation-only changes:
      - Certain parameters and/or returned values that were previously (incorrectly) designated as
        "hex string" are now designated as "hexified xxx id".

      - Parameters and/or returned values having the "plain" `Destination` type were incorrectly
        designated as "bech32 string", while in reality they are "hexified destination".

  - Node bootstrapping:
    - Fixed a bug where importing a bootstrap file would truncate the file to zero length
      instead of actually importing it.

    - Importing a bootstrap file will no longer fail if some of the blocks already exist in the
      chainstate.

    - Bootstrapping can now be interrupted via Ctrl-C.

    - The speed of the import was improved.

  - General
    - Fixed a bug that could lead to indefinite stalling of the node during initial sync when there
      are many peers and the host machine is slow.

## [1.2.1] - 2026-02-28

### Fixed
  - Fixed a Windows-specific crash in `node-daemon` and `node-gui` that occurred when the chainstate DB reached 2 GB.

## [1.2.0] - 2025-10-27

### Changed
  - **A Mainnet fork is scheduled at height 517700** with the same consensus changes that previously
    happened on Testnet, namely:

    - Orders V1.
    - Change in the token id generation.
    - Transaction input commitments V1.
    - Prohibit updating staker's destination in `ProduceBlockFromStake` outputs.

    See the changelog for v1.1.0 below for extra details.

## [1.1.0] - 2025-08-21

### Added
  - Wallet:
    - Added a new `wallet-cli` command to undiscourage a previously discouraged peer - `node-undiscourage-peer-address`.

    - Added a new `wallet-cli` command to return the account's extended public key - `account-extended-public-key-as-hex`.

    - Added new `wallet-cli` command `config-broadcast`. When `config-broadcast no` is called, it prevents all
      commands that create transactions from automatically broadcasting them to the network.

    - `wallet-cli` gained a new option `--no-qr`, which disables QR code output for wallet commands.

    - Added support for Trezor hardware wallets (beta).

      Because of this, `wallet-cli` and `wallet-rpc-daemon` gained an additional parameter, `--hardware-wallet`,
      which must be used together with `--wallet-file` to indicate that the wallet file being opened corresponds to
      a hardware wallet.

  - Wallet RPC:
    - New methods: `account_extended_public_key`, `node_undiscourage_peer_address` (similar to the corresponding commands
      in `wallet-cli`) and `token_make_tx_to_send_with_intent`.

  - Node RPC: new methods - `chainstate_pool_decommission_destination`, `p2p_undiscourage`.

  - `node-gui` and `node-daemon` now can store info-level logs to the data directory, regardless of what is
    printed to the console. This is controlled by the `--log-to-file` option, which is enabled by default
    for `node-gui`.

### Changed
  - **A Testnet fork is scheduled at height 566060** with the following consensus changes:

    - Orders V1. The previous (V0) order inputs will no longer be supported, and the new (V1) ones will have
      to be used instead.\
      The main difference is that the new order commands don't use nonces. Also, an additional order-related input
      will be available - `FreezeOrder`.

    - Change in the token id generation.

      Previously, when a new token was being issued, its token id would be generated from the first input
      of the issuing transaction (which can be UTXO-based or account-based).\
      Now the token id will always be generated from the first UTXO input of the issuing transaction.

    - Transaction input commitments V1.

      Transaction signatures will now commit to additional information about the transaction (i.e. the information
      will become a part of what is being signed), namely:

      - In transactions that decommission a pool the signatures will commit to the current staker balance.
      - In transactions that fill or conclude an order the signatures will commit to the order balances.

    - Updating staker's destination in `ProduceBlockFromStake` outputs will no longer be possible.

  - `ChainstateStorageVersion` was increased, full node resync is required.

  - Wallet CLI commands:
    - `wallet-create` was split into 2 commands - `wallet-create` and `wallet-recover`. They both create a new wallet
      file and the difference is that `wallet-recover` rescans the blockchain upon creation and `wallet-create` doesn't.

    - `wallet-create`/`wallet-recover`/`wallet-open` now have a mandatory subcommand, which can be either `software` or
      `trezor`, which specifies the type of the wallet to operate on.

    - `staking-create-pool` now accepts two optional additional parameters - the staker address and the VRF public key.
      This allows to create a pool from a wallet other than the one that will be used for staking.

    - `transaction-list-by-address` and `transaction-list-pending` now print their output in paginated mode.

    - `address-show` now has the option `--include-change`, which makes it include the change addresses in the output.
      The command will now also print the coin balances of shown addresses.

    - `address-sweep-spendable` now has the option `--all`, which makes it sweep all addresses of the selected account.

  - Wallet RPC:
    - Most of the methods that create transactions, such as `address_send`, now accept an additional field in their
      `options` parameter - `broadcast_to_mempool`, which specifies whether the transaction should be sent to the mempool
      upon creation. The default is `true` (which is the old behavior).

    - Methods that create transactions now also return extra information in addition to the transaction id -
      the transaction itself (in the hex-encoded form), the info about fees paid by the transaction, whether it was
      broadcast to mempool or not.

    - `address_sweep_spendable` gained an additional boolean parameter - `all`, which may be used to force it to
      sweep all addresses from the given account.

    - `staking_create_pool` gained additional optional parameters - `staker_address` and `vrf_public_key`,
      same as the corresponding `wallet-cli` command.

    - `wallet_create` was split into `wallet_create` and `wallet_recover`, same as the corresponding `wallet-cli` command.

    - `wallet_create`, `wallet_recover` and `wallet_open` gained an additional optional parameter - `hardware_wallet`.
      This specifies the type of the hardware wallet to use (currently only trezor wallets are supported); if not set,
      the wallet is meant to be a software wallet.

      The results of `wallet_create`, `wallet_recover` and `wallet_open` now may contain additional data, to indicate
      a situation when creating/recovering/opening a hardware wallet could not be completed due to multiple potentially
      suitable devices being available.

      Also, `wallet_create` and `wallet_recover`'s result will no longer include the passphrase.

    - `wallet_info` returns an additional field `extra_info`, which specifies whether it's a software or hardware wallet;
      in the latter case the field will also contain additional information, such as the device name.

    - `address_show` gained an additional parameter - `include_change_addresses`, similar to the corresponding command
      in `wallet-cli`.

      Also, the result of the call now contains additional info - the purpose of each address ("Receive" or "Change")
      and its coins balance.

  - The format of `PartiallySignedTransaction was changed.

    Note that `PartiallySignedTransaction` is returned or accepted in the hex-encoded form by certain `wallet-cli`
    commands and their wallet RPC counterparts, such as `transaction-compose` or `account-sign-raw-transaction`.

### Fixed
  - Fixed issues in the wallet related to a transaction with an outdated nonce not being marked as conflicted.

  - `node-gui` no longer ignores the network type (i.e. "mainnet" ot "testnet") passed via the command line.

  - Fixed an issue where `node-gui` would appear stuck when opening a wallet that wasn't synced in a long time.

  - Fixed an issue in the wallet where a text summary for a token-issuing transaction would show its "freezable"
    status incorrectly.

  - Fixed issues with transaction fee calculation in the wallet.

  - Fixes related to standalone private keys in the wallet:
    - Fixed encryption of standalone private keys when a new password is set or the existing one is changed.
    - Fixed watching/scanning for relevant public key destinations belonging to standalone private keys
      (only public key hash destinations used to work before).
    - Fixed wallet balance to show spendable UTXOs belonging to standalone private keys.

  - Various minor visual fixes in `node-gui`.

  - `wallet-cli` help output was prettified.

## [1.0.2] - 2025-01-19

No changes except for the API server, see the corresponding `CHANGELOG.md`.

## [1.0.1] - 2024-12-11

### Fixed

- Fix erroneous peer discouragement after mempool reorg.

## [1.0.0] - 2024-11-15

First major release.
