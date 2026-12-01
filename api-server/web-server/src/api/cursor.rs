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

//! Opaque keyset pagination cursors.
//!
//! A cursor marks the position of the last item of a page within the sorted result
//! set of a listing endpoint: the next page consists of the items strictly following
//! that position. A cursor carries the sort keys of the item as strings plus a
//! tie-break id and is rendered as an URL-safe, unpadded base64 encoding of its JSON
//! form, so that the internal sort order of the endpoint does not leak to the clients
//! and stays free to change.

use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::error::ApiServerWebServerClientError;

/// The largest accepted encoded cursor length. Legitimate cursors carry a handful of
/// short keys (well under this bound); the cap rejects oversized unauthenticated input
/// before the base64 decode.
const MAX_CURSOR_LEN: usize = 1024;

/// The largest number of sort keys accepted in a decoded cursor. Every endpoint
/// validates its own key count after decoding (transactions, pools and holders carry
/// exactly one key, the order book exactly two); this bound additionally rejects
/// payloads carrying arbitrary numbers of keys for ANY tag at decode time, so a
/// fabricated cursor cannot smuggle an unbounded key vector past the shared
/// entry point.
const MAX_CURSOR_KEYS: usize = 16;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    /// Identifier of the endpoint (and sort schema) the cursor belongs to; a cursor
    /// minted by another endpoint is rejected instead of silently misread.
    tag: String,
    /// Sort keys of the item the cursor points to.
    keys: Vec<String>,
    /// Unique tie-break id of the item.
    id: String,
}

impl Cursor {
    pub fn new(tag: &str, keys: Vec<String>, id: String) -> Self {
        Self {
            tag: tag.to_owned(),
            keys,
            id,
        }
    }

    /// Checks the endpoint tag and returns the sort keys and the tie-break id.
    pub fn into_parts(
        self,
        tag: &str,
    ) -> Result<(Vec<String>, String), ApiServerWebServerClientError> {
        if self.tag != tag {
            return Err(ApiServerWebServerClientError::InvalidCursor);
        }
        Ok((self.keys, self.id))
    }

    pub fn encode(&self) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_string(self).expect("serialization must not fail"))
    }

    pub fn decode(encoded: &str) -> Result<Self, ApiServerWebServerClientError> {
        // a cursor carries a handful of short keys; reject oversized payloads before
        // the base64 decode as a cheap guard against unauthenticated input bloat
        if encoded.len() > MAX_CURSOR_LEN {
            return Err(ApiServerWebServerClientError::InvalidCursor);
        }
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| ApiServerWebServerClientError::InvalidCursor)?;
        serde_json::from_slice::<Cursor>(&decoded)
            .map_err(|_| ApiServerWebServerClientError::InvalidCursor)?
            .validate_keys()
    }

    /// Rejects cursors with an implausibly large key vector before any endpoint
    /// logic inspects the keys; each endpoint still checks its own exact key count
    /// after decoding, which keeps a cursor minted for one endpoint's schema from
    /// being silently misread with the keys it was not minted with.
    fn validate_keys(self) -> Result<Self, ApiServerWebServerClientError> {
        if self.keys.len() > MAX_CURSOR_KEYS {
            return Err(ApiServerWebServerClientError::InvalidCursor);
        }
        Ok(self)
    }

    /// Decodes a cursor request parameter. An empty value starts the listing from the
    /// beginning, so that a client can walk all the pages of a result set uniformly.
    pub fn decode_start(encoded: &str) -> Result<Option<Self>, ApiServerWebServerClientError> {
        if encoded.is_empty() {
            Ok(None)
        } else {
            Self::decode(encoded).map(Some)
        }
    }
}

/// Renders the listing response of a cursor-based request: the items of the page plus
/// the cursor of the last returned item, `null` when the result set is exhausted.
pub fn paged_response(
    items: Vec<serde_json::Value>,
    next_cursor: Option<Cursor>,
) -> serde_json::Value {
    serde_json::json!({
        "items": items,
        "next_cursor": next_cursor.map(|cursor| cursor.encode()),
    })
}
