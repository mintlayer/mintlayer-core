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

// Note: bumping this version invalidates the stored data, forcing a full
// drop-and-rescan; do it whenever a change alters how already-indexed rows
// are derived (schema changes, new derived columns or statistics), so that
// databases written by older builds do not keep serving stale derived data.
pub const CURRENT_STORAGE_VERSION: u32 = 30;

pub mod in_memory;
pub mod postgres;
