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

use std::collections::{BTreeMap, btree_map::Entry};

use crate::detail::CustomId;
use common::{
    chain::{GenBlock, block::timestamp::BlockTimestamp},
    primitives::Id,
};
use logging::log;
use tokio::sync::{mpsc::UnboundedSender, oneshot};

use super::{JobKey, JobManagerError, NewJobEvent};

/// The maximum number of entries in `last_used_block_timestamps`.
///
/// The map is reset on every new tip, but between tip events every block production attempt
/// adds an entry keyed by the job's custom id. Stakers reuse their ids, but nothing prevents
/// a caller from generating a fresh id per attempt (e.g. proof-of-work mining), which would
/// grow the map without bound until the next tip event; the cap bounds that growth.
/// Evicting an entry is harmless: the next attempt for that id merely re-checks some
/// already-searched timestamps, and the search start is clamped to the tip timestamp anyway
/// (see `produce_block_with_custom_id`).
const MAX_LAST_USED_BLOCK_TIMESTAMPS: usize = 1024;

#[derive(Default)]
pub struct JobsContainer {
    jobs: BTreeMap<JobKey, JobData>,
    last_used_block_timestamps: BTreeMap<CustomId, BlockTimestamp>,
}

impl JobsContainer {
    pub fn handle_job_count(&self, result_sender: oneshot::Sender<usize>) {
        _ = result_sender.send(self.jobs.len());
    }

    pub fn handle_add_job(&mut self, event: NewJobEvent) {
        let NewJobEvent {
            custom_id,
            expected_tip_id,
            cancel_sender,
            result_sender,
        } = event;

        let job_key = JobKey::new(custom_id.clone());

        if self.jobs.contains_key(&job_key) {
            if let Err(e) = result_sender.send(Err(JobManagerError::JobAlreadyExists)) {
                log::error!("Error sending new job exists error: {e:?}");
            }
        } else {
            self.jobs.insert(
                job_key.clone(),
                JobData {
                    cancel_sender,
                    expected_tip_id,
                },
            );

            let last_used_block_timestamp =
                self.last_used_block_timestamps.get(&custom_id).copied();

            if let Err(e) = result_sender.send(Ok((job_key, last_used_block_timestamp))) {
                log::error!("Error sending new job event: {e:?}");
            }
        }
    }

    pub fn handle_chainstate_event(&mut self, new_tip_id: Id<GenBlock>) {
        let jobs_to_stop: Vec<JobKey> = self
            .jobs
            .iter()
            .filter_map(|(job_key, job_data)| {
                job_data.expected_tip_id.and_then(|expected_tip_id| {
                    (expected_tip_id != new_tip_id).then(|| job_key.clone())
                })
            })
            .collect();

        for job_key in jobs_to_stop {
            self.remove_job(job_key, true);
        }

        self.last_used_block_timestamps = BTreeMap::new();
    }

    /// Remove a job by its key
    ///
    /// If `and_stop` is true, the job will be stopped.
    ///
    /// Returns true if the job was removed, false if it was not found.
    fn remove_job(&mut self, job_key: JobKey, and_stop: bool) -> bool {
        match self.jobs.entry(job_key) {
            Entry::Vacant(_) => false,
            Entry::Occupied(entry) => {
                let removed_job = entry.remove();

                if and_stop {
                    _ = removed_job.cancel_sender.send(())
                }

                true
            }
        }
    }

    fn stop_all(&mut self) -> usize {
        let taken_jobs = std::mem::take(&mut self.jobs);
        let count = taken_jobs.len();
        let stop_results = taken_jobs
            .into_keys()
            .map(|job_key| self.remove_job(job_key, true))
            .filter(|stopped| *stopped)
            .collect::<Vec<_>>();

        if !stop_results.is_empty() {
            log::info!(
                "Sending stop jobs for block production failed for {}",
                stop_results.len()
            );
        }

        // We don't do `count - send_fail_count` because the failures
        // are in sending, not in stopping. The jobs are assumed to
        // have been stopped already.
        count
    }

    pub fn handle_stop_job(&mut self, event: (Option<JobKey>, oneshot::Sender<usize>)) {
        let (job_key, result_sender) = event;

        let stopped_count = match job_key {
            Some(job_key) => self.remove_job(job_key, true) as usize,
            None => self.stop_all(),
        };

        _ = result_sender.send(stopped_count);
    }

    pub fn handle_shutdown(&mut self, result_sender: oneshot::Sender<usize>) {
        log::info!("Stopping block production job manager");
        self.handle_stop_job((None, result_sender));
    }

    pub fn handle_update_last_used_block_timestamp(
        &mut self,
        event: (CustomId, BlockTimestamp, oneshot::Sender<()>),
    ) {
        let (custom_id, last_used_block_timestamp, result_sender) = event;
        self.last_used_block_timestamps.insert(custom_id, last_used_block_timestamp);

        if self.last_used_block_timestamps.len() > MAX_LAST_USED_BLOCK_TIMESTAMPS {
            // Evict the entry with the smallest timestamp: it is the least useful one, since
            // the next search for it would start from the tip timestamp regardless.
            let oldest_custom_id = self
                .last_used_block_timestamps
                .iter()
                .min_by_key(|(_, timestamp)| *timestamp)
                .map(|(custom_id, _)| custom_id.clone());

            if let Some(oldest_custom_id) = oldest_custom_id {
                self.last_used_block_timestamps.remove(&oldest_custom_id);
            }
        }

        _ = result_sender.send(());
    }
}

struct JobData {
    cancel_sender: UnboundedSender<()>,
    expected_tip_id: Option<Id<GenBlock>>,
}

#[cfg(test)]
mod tests {
    use common::chain::block::timestamp::BlockTimestamp;
    use tokio::sync::oneshot;

    use crate::detail::CustomId;

    use super::*;

    fn update_last_used_block_timestamp(
        jobs: &mut JobsContainer,
        custom_id: CustomId,
        timestamp: u64,
    ) {
        let (result_sender, _result_receiver) = oneshot::channel();
        jobs.handle_update_last_used_block_timestamp((
            custom_id,
            BlockTimestamp::from_int_seconds(timestamp),
            result_sender,
        ));
    }

    fn make_custom_id(i: usize) -> CustomId {
        CustomId::new_from_value(i.to_be_bytes().to_vec())
    }

    // The last-used timestamps map must not grow without bound between tip events: a fresh
    // custom id per production attempt would otherwise add an entry per attempt.
    #[test]
    fn last_used_block_timestamps_is_bounded() {
        let mut jobs = JobsContainer::default();

        for i in 0..MAX_LAST_USED_BLOCK_TIMESTAMPS {
            update_last_used_block_timestamp(&mut jobs, make_custom_id(i), 1000 + i as u64);
        }
        assert_eq!(
            jobs.last_used_block_timestamps.len(),
            MAX_LAST_USED_BLOCK_TIMESTAMPS
        );

        // Updating an existing entry must not evict anything.
        update_last_used_block_timestamp(
            &mut jobs,
            make_custom_id(MAX_LAST_USED_BLOCK_TIMESTAMPS - 1),
            5000,
        );
        assert_eq!(
            jobs.last_used_block_timestamps.len(),
            MAX_LAST_USED_BLOCK_TIMESTAMPS
        );

        // Pushing the map over the cap evicts the entry with the smallest timestamp, which
        // is the least useful one (the search for it starts from the tip timestamp anyway).
        update_last_used_block_timestamp(
            &mut jobs,
            make_custom_id(MAX_LAST_USED_BLOCK_TIMESTAMPS),
            1000 + MAX_LAST_USED_BLOCK_TIMESTAMPS as u64,
        );

        assert_eq!(
            jobs.last_used_block_timestamps.len(),
            MAX_LAST_USED_BLOCK_TIMESTAMPS
        );
        assert!(!jobs.last_used_block_timestamps.contains_key(&make_custom_id(0)));
        assert!(
            jobs.last_used_block_timestamps
                .contains_key(&make_custom_id(MAX_LAST_USED_BLOCK_TIMESTAMPS))
        );
        assert!(jobs.last_used_block_timestamps.contains_key(&make_custom_id(1)));
    }
}
