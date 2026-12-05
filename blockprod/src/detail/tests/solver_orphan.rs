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

//! Tests for the block solver's behavior when the task that waits for its result is gone.

use std::sync::Arc;

use tokio::sync::oneshot;

use common::chain::block::block_body::BlockBody;
use utils::atomics::{AcqRelAtomicU64, RelaxedAtomicBool};
use utils::once_destructor::OnceDestructor;

use crate::{detail::GenerateBlockInputData, tests::helpers::BlockprodTestSetupBuilder};

// The receiver of the solver's result is dropped when the task that waits for it is dropped
// or aborted before completion, e.g. during runtime teardown. The solver must then exit its
// thread cleanly instead of panicking on the send failure, which, with panic=abort, would
// bring down the whole node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn solver_exits_cleanly_when_result_receiver_is_dropped() {
    let (blockprod_setup, manager) = BlockprodTestSetupBuilder::new().build();

    let join_handle = tokio::spawn({
        let shutdown_trigger = manager.make_shutdown_trigger();
        async move {
            // Ensure a shutdown signal will be sent by the end of the scope
            let _shutdown_signal = OnceDestructor::new(move || {
                shutdown_trigger.initiate();
            });

            let block_production = blockprod_setup.make_blockprod_builder().build();

            let (
                consensus_data,
                block_reward,
                current_tip_index,
                _median_time_past,
                finalize_block_data,
            ) = block_production
                .pull_consensus_data(
                    GenerateBlockInputData::None,
                    blockprod_setup.time_getter.clone(),
                )
                .await
                .unwrap();

            let block_body = BlockBody::new(block_reward, vec![]);

            let (result_sender, result_receiver) = oneshot::channel();
            // Simulate the task that waits for the solver's result being aborted mid-search.
            drop(result_receiver);

            let stop_flag = Arc::new(RelaxedAtomicBool::new(false));
            let (ended_sender, ended_receiver) = std::sync::mpsc::channel::<()>();

            block_production
                .spawn_block_solver(
                    &current_tip_index,
                    Arc::clone(&stop_flag),
                    &block_body,
                    Arc::new(AcqRelAtomicU64::new(1)),
                    finalize_block_data,
                    consensus_data,
                    ended_sender,
                    result_sender,
                )
                .unwrap();

            // The solver signals the end of its thread via the ended channel, whose sender
            // is destroyed when the solver's closure exits. Receiving is done on a blocking
            // thread, since the solver runs independently of the async tasks.
            tokio::task::spawn_blocking(move || ended_receiver.recv().unwrap())
                .await
                .unwrap();

            // The send failure must have been handled by treating the solver as orphaned:
            // the stop flag must be set and the thread must have exited without a panic
            // (which would have skipped the flag and failed this test).
            assert!(stop_flag.load());
        }
    });

    manager.main().await;
    join_handle.await.unwrap();
}
