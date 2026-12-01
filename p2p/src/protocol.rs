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

use enum_iterator::Sequence;
use num_derive::FromPrimitive;
use num_traits::FromPrimitive;

use serialization::{Decode, Encode};
use utils::make_config_setting;

/// Network protocol version
///
/// When two nodes connect, they exchange protocol versions,
/// and the minimum version is selected as the negotiated network protocol version.
/// This type represents the "raw" version number that we receive from the peer.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Encode, Decode)]
pub struct ProtocolVersion(u32);

impl ProtocolVersion {
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    pub const fn inner(&self) -> u32 {
        self.0
    }
}

/// The validated network protocol version.
#[derive(Copy, Clone, Debug, FromPrimitive, PartialEq, Eq, PartialOrd, Ord, Sequence)]
pub enum SupportedProtocolVersion {
    V2 = 2,
    V3 = 3,
}

lazy_static::lazy_static! {
    pub static ref MIN_SUPPORTED_PROTOCOL_VERSION: SupportedProtocolVersion = {
        enum_iterator::all::<SupportedProtocolVersion>()
            .min()
            .expect("SupportedProtocolVersion must have at least one element")
    };
}

impl SupportedProtocolVersion {
    pub const fn into_raw_version(&self) -> ProtocolVersion {
        ProtocolVersion::new(*self as u32)
    }
}

impl From<SupportedProtocolVersion> for ProtocolVersion {
    fn from(value: SupportedProtocolVersion) -> Self {
        value.into_raw_version()
    }
}

impl From<ProtocolVersion> for Option<SupportedProtocolVersion> {
    fn from(value: ProtocolVersion) -> Self {
        SupportedProtocolVersion::from_u32(value.inner())
    }
}

/// Given this node's and peer's protocol versions (in any order), choose the best version
/// that is supported by both.
pub fn choose_common_protocol_version(
    version1: ProtocolVersion,
    version2: ProtocolVersion,
) -> Option<SupportedProtocolVersion> {
    let min_version = std::cmp::min(version1, version2);
    min_version.into()
}

make_config_setting!(HeaderLimit, usize, 2000);
make_config_setting!(MaxLocatorSize, usize, 101);
make_config_setting!(RequestedBlocksLimit, usize, 500);
make_config_setting!(MaxMessageSize, usize, 4 * 1024 * 1024);
make_config_setting!(MaxPeerTxAnnouncements, usize, 5000);
make_config_setting!(MaxUnconnectedHeaders, usize, 10);
make_config_setting!(MaxAddrListResponseAddressCount, usize, 1000);
make_config_setting!(ForkDownloadLimit, usize, 2000);

// The maximum number of egress bytes that can be simultaneously queued for all peers.
//
// The egress path buffers the data waiting to be written to the peers' sockets in the
// per-peer backend event queues (see `BACKEND_PEER_EVENT_CHAN_BUF_SIZE`) and socket
// writer queues (see `WRITER_MSG_QUEUE_CAPACITY`); every queued message can be as large
// as `MaxMessageSize`. With the bounds in message counts alone, the buffered egress data
// would scale linearly with the number of peer slots and could reach tens of gigabytes
// when many peers request large responses without reading them. This budget accounts the
// encoded size of every queued message node-wide; a peer whose message doesn't fit into
// the remaining budget is disconnected, which releases everything queued for it.
//
// The default caps the buffered egress at 256 MiB, which is a few times more than what
// honest synchronization produces: the per-peer serving budget starts partially filled
// (see the `SyncServing*` settings) and the serving pace keeps the queues of a reading
// peer small, so the budget is only exhausted by peers that don't read what they asked
// for (or by a malfunctioning node). When it happens, the peer holding more than its
// fair share of the budget is disconnected with a ban score, while a peer holding no
// more than its fair share is disconnected unscored, since it isn't necessarily the one
// at fault (see `Backend::send_message` for the exact handling).
make_config_setting!(NodeEgressByteBudget, u64, 256 * 1024 * 1024);
make_config_setting!(
    ForkDownloadRefillInterval,
    std::time::Duration,
    std::time::Duration::from_secs(600)
);

// The constants below define the per-peer token bucket that limits the amount of header and
// block data this node serves in response to the peers' HeaderListRequest and BlockListRequest
// messages. The purpose is to stop bandwidth amplification and egress memory growth caused by
// peers that spam such requests without reading the responses (a request costs the peer almost
// nothing, while the response can be orders of magnitude larger). One token roughly represents
// one served header (a few hundred bytes); a served block costs `SyncServingBlockCost` tokens,
// since blocks are typically orders of magnitude larger than headers.
//
// The bucket starts partially filled: with one full request's worth of data
// (`max_request_blocks_count` blocks, i.e. up to 500 blocks or 50000 headers with the default
// values, but never less than the refill rate), so that a freshly connected peer cannot
// instantly draw the whole bucket of data into its egress queues without reading it.
// Afterwards, up to 100 blocks or 10000 headers per second (`SyncServingRefillRate`) are
// served on a sustained basis, and the whole bucket (`SyncServingBucketSize`) is only
// reachable by a peer that keeps reading and requesting over time. These amounts are far
// above the needs of honest synchronization (a peer can only request data it intends to
// store, and its own processing limits its request rate). Once the budget is exhausted,
// further responses are delayed (paced) until enough budget accrues, which throttles peers
// that honestly synchronize faster than the refill rate instead of punishing them, while
// still bounding the sustained serving rate. Only a request whose serving weight exceeds
// the whole bucket can never be served; it's refused with a ban score, eventually leading
// to the peer's discouragement.
make_config_setting!(SyncServingBucketSize, u32, 200_000);
make_config_setting!(SyncServingRefillRate, u32, 10_000);
make_config_setting!(SyncServingBlockCost, u32, 100);

// The constants below extend the amplification protection of the `SyncServing*` settings
// to transaction serving: they define the per-peer token bucket that limits the amount of
// transaction data this node serves in response to the peers' TransactionRequest messages.
// A transaction request costs the peer almost nothing (37 bytes), while the response
// carries the whole transaction (which can be up to about a block size with the default
// chain config values), so an unrestricted request loop yields an amplification of several
// orders of magnitude. Unlike the `SyncServing*` tokens, which abstractly represent a
// served header or block, the tokens here are bytes: a response costs its encoded size.
//
// The bucket starts with at most the sustained rate's worth of data (`TxServingRefillRate`
// bytes), so a freshly connected peer cannot instantly draw the whole bucket into its
// egress queues without reading it. Once the budget is exhausted, further responses are
// delayed (paced) until enough budget accrues, which throttles peers that honestly relay
// transactions faster than the refill rate instead of punishing them, while still bounding
// the sustained serving rate. These amounts are far above the needs of honest transaction
// relay (peers only request transactions that were announced to them, and they read the
// responses promptly). Only a response whose size exceeds the whole bucket can never be
// served; it's refused with a ban score (see
// `ProtocolError::SyncServingRateLimitExceeded`).
make_config_setting!(TxServingBucketSize, u32, 32 * 1024 * 1024);
make_config_setting!(TxServingRefillRate, u32, 2 * 1024 * 1024);

/// Protocol configuration. These values are supposed to be modified in tests only.
///
/// Note that there are basically two kinds of values here:
/// 1) The "hard" limits, which are essential parts of the protocol. Modifying such a value
///    even slightly will break the protocol. E.g. sending a `msg_header_count_limit` number of
///    headers signifies that the node may have more headers; modifying this limit even by 1 may
///    cause the peers not to understand each other properly anymore.
/// 2) "Soft" limits, which are intended to control weird behavior. Most peers operate under these
///    limits anyway, so changing them slightly should not lead to protocol incompatibility.
#[derive(Debug, Default)]
pub struct ProtocolConfig {
    // "Hard" limits:
    /// The maximum number of headers that can be sent in one message.
    pub msg_header_count_limit: HeaderLimit,
    /// The maximum number of blocks that can be requested from a single peer.
    pub max_request_blocks_count: RequestedBlocksLimit,
    /// The maximum number of addresses that a single AddrListResponse may contain.
    pub max_addr_list_response_address_count: MaxAddrListResponseAddressCount,

    // "Soft" limits:
    /// The maximum number of elements in a locator.
    pub msg_max_locator_count: MaxLocatorSize,
    /// The maximum size of a p2p message in bytes.
    ///
    /// The default covers the largest legitimate message with a roughly twofold margin: a
    /// block response carries a single block, whose encoded size the consensus limits to
    /// `max_block_header_size` + `max_block_size_from_std_scripts` +
    /// `max_block_size_from_smart_contracts` (about 2 MiB with the default chain config
    /// values), and a header list announcement is bounded by `HeaderLimit` headers of up
    /// to `max_block_header_size` each. A chain config with larger block size limits
    /// needs a correspondingly larger value.
    pub max_message_size: MaxMessageSize,
    /// The maximum number of announcements (hashes) for which we haven't received transactions.
    pub max_peer_tx_announcements: MaxPeerTxAnnouncements,
    /// The maximum number of blocks that a peer can make us download for the header lists
    /// it announces, before further announced header lists are deferred until the budget
    /// is refilled.
    pub max_fork_downloads_per_peer: ForkDownloadLimit,
    /// How often the per-peer fork download budget is refilled.
    pub fork_download_refill_interval: ForkDownloadRefillInterval,
    /// The size of the per-peer token bucket limiting the amount of header and block data
    /// served in response to the peers' requests. See the explanation of the
    /// `SyncServing*` settings above.
    pub sync_serving_bucket_size: SyncServingBucketSize,
    /// How many tokens of served header/block data per second a peer earns back.
    pub sync_serving_refill_rate: SyncServingRefillRate,
    /// The token cost of serving a single block. Serving a header costs 1 token.
    pub sync_serving_block_cost: SyncServingBlockCost,
    /// The size (in bytes) of the per-peer token bucket limiting the amount of transaction
    /// data served in response to the peers' TransactionRequest messages. See the
    /// explanation of the `TxServing*` settings above.
    pub tx_serving_bucket_size: TxServingBucketSize,
    /// How many bytes of served transaction data per second a peer earns back.
    pub tx_serving_refill_rate: TxServingRefillRate,
    /// The maximum number of egress bytes that can be simultaneously queued for all
    /// peers. See the explanation of the `NodeEgressByteBudget` setting above.
    pub node_egress_byte_budget: NodeEgressByteBudget,
}
