// Copyright (c) 2021-2022 RBB S.r.l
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

use chainstate::Locator;
use common::{
    chain::{
        SignedTransaction, Transaction,
        block::{Block, signed_block_header::SignedBlockHeader},
    },
    primitives::Id,
};
use serialization::{Decode, Encode};

use crate::types::peer_address::PeerAddress;

#[derive(Debug, Clone, PartialEq, Eq, strum::EnumDiscriminants)]
#[strum_discriminants(name(BlockSyncMessageTag), derive(strum::EnumIter))]
pub enum BlockSyncMessage {
    HeaderListRequest(HeaderListRequest),
    BlockListRequest(BlockListRequest),
    HeaderList(HeaderList),
    BlockResponse(BlockResponse),

    // A "sentinel" message for testing purposes that allows to ensure that all block sync messages
    // that were sent into a channel have been processed by the receiver.
    // When the sync manager receives it, it should simply send it "back" via MessagingService.
    // TODO: it would be nice to refactor tests that depend on this, so that it can be removed.
    #[cfg(test)]
    TestSentinel(Id<()>),
}

#[derive(Debug, Clone, PartialEq, Eq, strum::EnumDiscriminants)]
#[strum_discriminants(name(TransactionSyncMessageTag), derive(strum::EnumIter))]
pub enum TransactionSyncMessage {
    NewTransaction(Id<Transaction>),
    TransactionRequest(Id<Transaction>),
    TransactionResponse(TransactionResponse),
}

#[derive(Debug, Clone, PartialEq, Eq, strum::EnumDiscriminants)]
#[strum_discriminants(name(PeerManagerMessageTag), derive(strum::EnumIter))]
pub enum PeerManagerMessage {
    AddrListRequest(AddrListRequest),
    AnnounceAddrRequest(AnnounceAddrRequest),
    PingRequest(PingRequest),
    AddrListResponse(AddrListResponse),
    PingResponse(PingResponse),
    WillDisconnect(WillDisconnectMessage),
}

#[derive(Debug, Encode, Decode, Clone, PartialEq, Eq)]
pub struct HeaderListRequest {
    locator: Locator,
}

impl HeaderListRequest {
    pub fn new(locator: Locator) -> Self {
        HeaderListRequest { locator }
    }

    pub fn locator(&self) -> &Locator {
        &self.locator
    }

    pub fn into_locator(self) -> Locator {
        self.locator
    }
}

#[derive(Debug, Encode, Decode, Clone, PartialEq, Eq)]
pub struct BlockListRequest {
    block_ids: Vec<Id<Block>>,
}

impl BlockListRequest {
    pub fn new(block_ids: Vec<Id<Block>>) -> Self {
        Self { block_ids }
    }

    pub fn block_ids(&self) -> &[Id<Block>] {
        &self.block_ids
    }

    pub fn into_block_ids(self) -> Vec<Id<Block>> {
        self.block_ids
    }
}

#[derive(Debug, Encode, Decode, Clone, PartialEq, Eq)]
pub struct AddrListRequest {}

#[derive(Debug, Encode, Decode, Clone, PartialEq, Eq)]
pub struct AnnounceAddrRequest {
    pub address: PeerAddress,
}

#[derive(Debug, Encode, Decode, Clone, PartialEq, Eq)]
pub struct PingRequest {
    pub nonce: u64,
}

/// A list of block headers.
///
/// This messages is sent as a response to the the `HeaderListRequest` message or as a new block
/// announcement.
#[derive(Debug, Encode, Decode, Clone, PartialEq, Eq)]
pub struct HeaderList {
    headers: Vec<SignedBlockHeader>,
}

impl HeaderList {
    pub fn new(headers: Vec<SignedBlockHeader>) -> Self {
        Self { headers }
    }

    pub fn headers(&self) -> &[SignedBlockHeader] {
        &self.headers
    }

    pub fn into_headers(self) -> Vec<SignedBlockHeader> {
        self.headers
    }
}

#[derive(Debug, Encode, Decode, Clone, PartialEq, Eq)]
pub struct BlockResponse {
    block: Box<Block>,
}

impl BlockResponse {
    pub fn new(block: Block) -> Self {
        Self {
            block: Box::new(block),
        }
    }

    pub fn block(&self) -> &Block {
        &self.block
    }

    pub fn into_block(self) -> Block {
        *self.block
    }
}

#[derive(Debug, Encode, Decode, Clone, PartialEq, Eq)]
pub enum TransactionResponse {
    #[codec(index = 0)]
    NotFound(Id<Transaction>),
    #[codec(index = 1)]
    Found(SignedTransaction),
}

#[derive(Debug, Encode, Decode, Clone, PartialEq, Eq)]
pub struct AddrListResponse {
    pub addresses: Vec<PeerAddress>,
}

#[derive(Debug, Encode, Decode, Clone, PartialEq, Eq)]
pub struct PingResponse {
    pub nonce: u64,
}

// Note: 'reason' is a string here, because we want to be able to add more reasons without upping
// the protocol version.
#[derive(Debug, Encode, Decode, Clone, PartialEq, Eq)]
pub struct WillDisconnectMessage {
    pub reason: String,
}

impl WillDisconnectMessage {
    /// The protocol bound on the length (in characters) of the peer-supplied disconnection
    /// reason. The string is otherwise only bounded by the message size limit, while its
    /// purpose is to carry a short human-readable note (see `DisconnectionReason`, whose
    /// representations are all far shorter than this bound), so a longer reason is treated
    /// as a protocol abuse: it accrues a ban score (see
    /// `PeerManager::handle_will_disconnect_message` and the outbound handshake handler in
    /// `net/default_backend/peer/handshake_handler.rs`) and is truncated for logging.
    pub const REASON_MAX_CHARS: usize = 200;

    /// Whether the reason exceeds the protocol bound.
    pub fn oversized_reason(&self) -> bool {
        self.reason.chars().count() > Self::REASON_MAX_CHARS
    }

    /// The reason truncated to the protocol bound for logging, with the dropped tail
    /// summarized, so that a peer-supplied string can't produce an oversized log entry.
    pub fn reason_for_log(&self) -> String {
        let char_count = self.reason.chars().count();
        if char_count <= Self::REASON_MAX_CHARS {
            return self.reason.clone();
        }
        format!(
            "{} ({} characters truncated)",
            self.reason.chars().take(Self::REASON_MAX_CHARS).collect::<String>(),
            char_count - Self::REASON_MAX_CHARS,
        )
    }
}

#[cfg(test)]
mod will_disconnect_message_tests {
    use super::WillDisconnectMessage;

    const REASON_MAX_CHARS: usize = WillDisconnectMessage::REASON_MAX_CHARS;

    fn will_disconnect_message(reason: String) -> WillDisconnectMessage {
        WillDisconnectMessage { reason }
    }

    #[test]
    fn reason_within_the_bound_is_logged_in_full() {
        let msg = will_disconnect_message("Your address is discouraged".to_owned());
        assert!(!msg.oversized_reason());
        assert_eq!(msg.reason_for_log(), "Your address is discouraged");
    }

    #[test]
    fn reason_of_exactly_the_bound_size_is_logged_in_full() {
        let msg = will_disconnect_message("a".repeat(REASON_MAX_CHARS));
        assert!(!msg.oversized_reason());
        assert_eq!(msg.reason_for_log(), "a".repeat(REASON_MAX_CHARS));
    }

    #[test]
    fn oversized_reason_is_truncated_for_logging() {
        let msg = will_disconnect_message("a".repeat(REASON_MAX_CHARS + 1));
        assert!(msg.oversized_reason());

        // The log entry carries the bound-sized prefix plus the fixed-size truncation
        // note, so it stays bounded no matter how long the peer-supplied string was.
        assert_eq!(
            msg.reason_for_log(),
            format!("{} (1 characters truncated)", "a".repeat(REASON_MAX_CHARS))
        );
    }

    #[test]
    fn oversized_multibyte_reason_is_truncated_on_char_boundaries() {
        let msg = will_disconnect_message("é🦀".repeat(REASON_MAX_CHARS));
        assert!(msg.oversized_reason());

        // The truncation must not panic on a multi-byte string and must drop whole chars.
        let logged = msg.reason_for_log();
        assert_eq!(
            logged.chars().take(REASON_MAX_CHARS).count(),
            REASON_MAX_CHARS
        );
    }
}
