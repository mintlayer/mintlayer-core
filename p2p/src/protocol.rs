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
make_config_setting!(MaxMessageSize, usize, 10 * 1024 * 1024);
make_config_setting!(MaxPeerTxAnnouncements, usize, 5000);
make_config_setting!(MaxUnconnectedHeaders, usize, 10);
make_config_setting!(MaxAddrListResponseAddressCount, usize, 1000);
make_config_setting!(ForkDownloadLimit, usize, 2000);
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
// With the default values, a peer can instantly receive up to 2000 blocks or 200000 headers
// (`SyncServingBucketSize`) and then up to 100 blocks or 10000 headers per second
// (`SyncServingRefillRate`) on a sustained basis. These amounts are far above the needs of
// honest synchronization (a peer can only request data it intends to store, and its own
// processing limits its request rate). Once the budget is exhausted, further responses are
// delayed (paced) until enough budget accrues, which throttles peers that honestly
// synchronize faster than the refill rate instead of punishing them, while still bounding
// the sustained serving rate. Only a request whose serving weight exceeds the whole bucket
// can never be served; it's refused with a ban score, eventually leading to the peer's
// discouragement.
make_config_setting!(SyncServingBucketSize, u32, 200_000);
make_config_setting!(SyncServingRefillRate, u32, 10_000);
make_config_setting!(SyncServingBlockCost, u32, 100);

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
}
