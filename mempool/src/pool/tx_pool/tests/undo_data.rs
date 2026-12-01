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

//! Tests for the undo-data reporting of the mempool's chainstate handle.

use std::sync::Arc;

use chainstate::tx_verifier::{TransactionSource, TransactionVerifierStorageRef};

use crate::pool::tx_pool::{
    tests::utils::start_chainstate_with_config,
    tx_verifier::{ChainstateHandle, Error},
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mempool_chainstate_handle_reports_unsupported_undo_data_source() {
    let chain_config = Arc::new(common::chain::config::create_unit_test_config());
    let chainstate_handle = start_chainstate_with_config(Arc::clone(&chain_config));
    let handle = ChainstateHandle::new(chainstate_handle);

    // The mempool never stores undo data in the chainstate; a query for it must produce a
    // typed error (driving the mempool's refresh-on-disconnect-failure recovery) instead of
    // a panic.
    let res = handle.get_undo_data(TransactionSource::Mempool);
    assert_eq!(
        res,
        Err(Error::UnsupportedUndoDataSource(TransactionSource::Mempool))
    );
}
