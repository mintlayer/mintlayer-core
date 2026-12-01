// Copyright (c) 2022 RBB S.r.l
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

use std::time::Duration;

use common::primitives::{Amount, time::Time};
use logging::log;

use super::FeeRate;
use crate::config;

#[derive(Clone, Copy, Debug)]
pub struct RollingFeeRate {
    block_since_last_rolling_fee_bump: bool,
    rolling_minimum_fee_rate: FeeRate,
    last_rolling_fee_update: Time,
}

impl RollingFeeRate {
    pub fn new(creation_time: Time) -> Self {
        Self {
            block_since_last_rolling_fee_bump: false,
            rolling_minimum_fee_rate: FeeRate::from_amount_per_kb(Amount::from_atoms(0)),
            last_rolling_fee_update: creation_time,
        }
    }

    #[allow(clippy::float_arithmetic)]
    pub fn decay_fee(mut self, halflife: Duration, current_time: Time) -> Self {
        log::debug!(
            "decay_fee: old fee rate:  {:?}\nCurrent time: {:?}\nLast Rolling Fee Update: {:?}\nHalflife: {:?}",
            self.rolling_minimum_fee_rate,
            self.last_rolling_fee_update,
            current_time,
            halflife,
        );

        // Saturating time deltas keep the decay immune to wall-clock anomalies: a
        // step backwards (NTP correction, VM pause/resume, clock skew) clamps the
        // decay window to zero so no decay is applied instead of underflowing, and
        // a large forward step is clamped to config::ROLLING_FEE_MAX_DECAY_WINDOW
        // so one event cannot collapse the rolling minimum fee rate.
        let time_diff = current_time
            .saturating_sub(self.last_rolling_fee_update)
            .min(config::ROLLING_FEE_MAX_DECAY_WINDOW);
        if current_time < self.last_rolling_fee_update {
            log::warn!(
                "Mempool rolling fee decay window clamped to zero: current time {:?} precedes last rolling fee update {:?}",
                current_time,
                self.last_rolling_fee_update,
            );
        }
        let divisor = (time_diff.as_secs() as f64 / (halflife.as_secs() as f64)).exp2();
        self.rolling_minimum_fee_rate = FeeRate::from_amount_per_kb(Amount::from_atoms(
            (self.rolling_minimum_fee_rate.atoms_per_kb() as f64 / divisor) as u128,
        ));

        log::debug!(
            "decay_fee: new fee rate:  {:?}",
            self.rolling_minimum_fee_rate
        );
        self.last_rolling_fee_update = current_time;
        self
    }

    pub fn rolling_minimum_fee_rate(&self) -> FeeRate {
        self.rolling_minimum_fee_rate
    }

    pub fn set_rolling_minimum_fee_rate(&mut self, rolling_minimum_fee_rate: FeeRate) {
        self.rolling_minimum_fee_rate = rolling_minimum_fee_rate
    }

    pub fn set_block_since_last_rolling_fee_bump(
        &mut self,
        block_since_last_rolling_fee_bump: bool,
    ) {
        self.block_since_last_rolling_fee_bump = block_since_last_rolling_fee_bump
    }

    pub fn block_since_last_rolling_fee_bump(&self) -> bool {
        self.block_since_last_rolling_fee_bump
    }

    pub fn last_rolling_fee_update(&self) -> Time {
        self.last_rolling_fee_update
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rolling_fee_rate_at(atoms_per_kb: u128, last_update: Time) -> RollingFeeRate {
        let mut rolling_fee_rate = RollingFeeRate::new(last_update);
        rolling_fee_rate.set_rolling_minimum_fee_rate(FeeRate::from_atoms_per_kb(atoms_per_kb));
        rolling_fee_rate
    }

    #[test]
    fn decay_fee_backwards_clock_step_applies_no_decay() {
        let last_update = Time::from_secs_since_epoch(10_000);
        let rolling_fee_rate = rolling_fee_rate_at(1_000, last_update);

        // A wall-clock step backwards below the last rolling fee update must not
        // panic and must leave the fee rate untouched (decay window clamped to zero).
        let decayed = rolling_fee_rate.decay_fee(
            config::ROLLING_FEE_BASE_HALFLIFE,
            Time::from_secs_since_epoch(5_000),
        );

        assert_eq!(
            decayed.rolling_minimum_fee_rate(),
            FeeRate::from_atoms_per_kb(1_000)
        );
    }

    #[test]
    fn decay_fee_huge_forward_jump_clamped_to_max_decay_window() {
        let last_update = Time::from_secs_since_epoch(1_000);
        let rolling_fee_rate = rolling_fee_rate_at(1_000, last_update);

        // A forward jump far beyond the maximum decay window is clamped to
        // config::ROLLING_FEE_MAX_DECAY_WINDOW (one base half-life), so the fee
        // rate halves instead of collapsing to zero.
        let decayed = rolling_fee_rate.decay_fee(
            config::ROLLING_FEE_BASE_HALFLIFE,
            (last_update + Duration::from_secs(u64::MAX / 2)).unwrap(),
        );

        assert_eq!(
            decayed.rolling_minimum_fee_rate(),
            FeeRate::from_atoms_per_kb(500)
        );
    }

    #[test]
    fn decay_fee_within_half_life_window_is_unchanged() {
        let last_update = Time::from_secs_since_epoch(1_000);
        let halflife = Duration::from_secs(4_320);
        let rolling_fee_rate = rolling_fee_rate_at(1_000, last_update);

        // One half-life forward still decays the rate by exactly half, so the
        // clamps do not alter normal decay behavior.
        let decayed = rolling_fee_rate.decay_fee(halflife, (last_update + halflife).unwrap());

        assert_eq!(
            decayed.rolling_minimum_fee_rate(),
            FeeRate::from_atoms_per_kb(500)
        );
    }
}
