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

use std::fmt;
use std::ops::{Add, Sub};

use serialization::{Decode, Encode};

type HeightIntType = u64;
type DistanceIntType = i64;

#[derive(
    Debug,
    Copy,
    Clone,
    PartialOrd,
    Ord,
    PartialEq,
    Eq,
    Encode,
    Decode,
    serde::Serialize,
    serde::Deserialize,
    rpc_description::HasValueHint,
)]
pub struct BlockHeight(#[codec(compact)] HeightIntType);

// Display should be defined for thiserror crate
impl fmt::Display for BlockHeight {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::str::FromStr for BlockHeight {
    type Err = std::num::ParseIntError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse().map(BlockHeight::new)
    }
}

impl From<BlockHeight> for HeightIntType {
    fn from(block_height: BlockHeight) -> HeightIntType {
        block_height.0
    }
}

impl From<HeightIntType> for BlockHeight {
    fn from(w: HeightIntType) -> BlockHeight {
        BlockHeight(w)
    }
}

impl Add<BlockDistance> for BlockHeight {
    type Output = Option<BlockHeight>;

    fn add(self, other: BlockDistance) -> Option<BlockHeight> {
        // TODO: The BlockHeight type can be constructed from u64 and there is no check if that does not exceed u64::MAX/2.
        //       We should clarify where the enforcement boundary for this is. As with the `Sub` impl above, an overflow
        //       yields `None` instead of a panic.
        let height: i64 = self.0.try_into().ok()?;
        let result = height.checked_add(other.0)?;
        let result: u64 = result.try_into().ok()?;
        Some(Self(result))
    }
}

impl Sub<BlockDistance> for BlockHeight {
    type Output = Option<BlockHeight>;

    fn sub(self, other: BlockDistance) -> Option<BlockHeight> {
        let height: i64 = self.0.try_into().ok()?;

        if height < 0 {
            return None;
        }

        let raw_result: i64 = height.checked_sub(other.0)?;
        if raw_result < 0 {
            return None;
        }

        let raw_result: u64 = raw_result.try_into().ok()?;

        Some(BlockHeight::new(raw_result))
    }
}

impl Add<BlockDistance> for BlockDistance {
    type Output = Option<BlockDistance>;

    fn add(self, other: BlockDistance) -> Option<BlockDistance> {
        Some(BlockDistance(self.0.checked_add(other.0)?))
    }
}

impl Sub<BlockDistance> for BlockDistance {
    type Output = Option<BlockDistance>;

    fn sub(self, other: BlockDistance) -> Option<BlockDistance> {
        Some(BlockDistance(self.0.checked_sub(other.0)?))
    }
}

impl Sub<BlockHeight> for BlockHeight {
    type Output = Option<BlockDistance>;

    fn sub(self, other: BlockHeight) -> Option<BlockDistance> {
        let h1: i64 = self.0.try_into().ok()?;
        let h2: i64 = other.0.try_into().ok()?;

        Some(BlockDistance(h1.checked_sub(h2)?))
    }
}

impl BlockHeight {
    const ZERO: BlockHeight = BlockHeight(0);
    const ONE: BlockHeight = BlockHeight(1);
    const MAX: BlockHeight = BlockHeight(HeightIntType::MAX);

    pub const fn new(height: HeightIntType) -> Self {
        Self(height)
    }

    pub const fn zero() -> BlockHeight {
        BlockHeight::ZERO
    }

    pub const fn one() -> BlockHeight {
        BlockHeight::ONE
    }

    pub const fn max() -> BlockHeight {
        BlockHeight::MAX
    }

    pub fn checked_add(&self, rhs: HeightIntType) -> Option<Self> {
        self.0.checked_add(rhs).map(Self::new)
    }

    pub fn next_height(&self) -> BlockHeight {
        BlockHeight(self.0.checked_add(1).expect("Block height overflow"))
    }

    pub fn prev_height(&self) -> Option<BlockHeight> {
        self.0.checked_sub(1).map(Self)
    }

    pub const fn into_int(self) -> HeightIntType {
        self.0
    }

    pub fn iter_up_to(&self, other: BlockHeight) -> impl Iterator<Item = BlockHeight> {
        (self.0..other.0).map(BlockHeight::new)
    }

    pub fn iter_up_to_including(&self, other: BlockHeight) -> impl Iterator<Item = BlockHeight> {
        (self.0..=other.0).map(BlockHeight::new)
    }
}

/////////////////////////////

#[derive(Debug, Copy, Clone, PartialOrd, Ord, PartialEq, Eq, Encode, Decode)]
pub struct BlockDistance(DistanceIntType);

impl BlockDistance {
    pub const fn new(distance: DistanceIntType) -> Self {
        Self(distance)
    }

    pub fn to_int(&self) -> DistanceIntType {
        self.0
    }
}

// Display should be defined for thiserror crate
impl fmt::Display for BlockDistance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl From<BlockDistance> for DistanceIntType {
    fn from(block_height: BlockDistance) -> DistanceIntType {
        block_height.0
    }
}

impl From<DistanceIntType> for BlockDistance {
    fn from(w: DistanceIntType) -> BlockDistance {
        BlockDistance(w)
    }
}

#[derive(
    Debug,
    Copy,
    Clone,
    PartialOrd,
    Ord,
    PartialEq,
    Eq,
    Encode,
    Decode,
    serde::Serialize,
    serde::Deserialize,
)]
pub struct BlockCount(#[codec(compact)] u64);

impl BlockCount {
    pub const fn new(count: u64) -> Self {
        Self(count)
    }

    pub fn to_int(&self) -> u64 {
        self.0
    }
}

impl Add<BlockCount> for BlockCount {
    type Output = Option<BlockCount>;

    fn add(self, other: BlockCount) -> Option<BlockCount> {
        Some(BlockCount(self.0.checked_add(other.0)?))
    }
}

impl Sub<BlockCount> for BlockCount {
    type Output = Option<BlockCount>;

    fn sub(self, other: BlockCount) -> Option<BlockCount> {
        Some(BlockCount(self.0.checked_sub(other.0)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_arithmetic_low() {
        let h_5 = BlockHeight::new(5);
        let d_4 = BlockDistance::new(4);
        let d_5 = BlockDistance::new(5);
        let d_6 = BlockDistance::new(6);
        assert_eq!((h_5 - d_4).unwrap(), BlockHeight::new(1));
        assert_eq!((h_5 - d_5).unwrap(), BlockHeight::new(0));
        assert!((h_5 - d_6).is_none());

        assert_eq!((d_5 - d_4).unwrap(), BlockDistance::new(1));
        assert_eq!((d_5 - d_5).unwrap(), BlockDistance::new(0));
        assert_eq!((d_5 - d_6).unwrap(), BlockDistance::new(-1));

        assert_eq!((d_5 + d_4).unwrap(), BlockDistance::new(9));
        assert_eq!((d_5 + d_5).unwrap(), BlockDistance::new(10));
        assert_eq!((d_5 + d_6).unwrap(), BlockDistance::new(11));

        assert_eq!(BlockHeight::max() - BlockDistance::new(1), None);
        assert_eq!(BlockHeight::max() + BlockDistance::new(0), None);
        assert_eq!(BlockHeight::max() + BlockDistance::new(1), None);
        // TODO: Add similar asserts but with BlockHeight::new(DistanceIntType::MAX as HeightIntType) in place of BlockHeight::max().
        //       It's the boundary at which the block height arithmetic breaks down.
    }

    #[test]
    fn basic_arithmetic_high() {
        let h_halfmax = BlockHeight::new(HeightIntType::MAX / 2);
        let d_max = BlockDistance::new(DistanceIntType::MAX);
        let d_m1 = BlockDistance::new(-1);
        let d_0 = BlockDistance::new(0);
        let d_p1 = BlockDistance::new(1);
        assert_eq!(
            (h_halfmax + d_m1).unwrap(),
            BlockHeight::new(HeightIntType::MAX / 2 - 1)
        );
        assert_eq!(
            (h_halfmax + d_0).unwrap(),
            BlockHeight::new(HeightIntType::MAX / 2)
        );
        assert_eq!(
            (d_max + d_m1).unwrap(),
            BlockDistance::new(DistanceIntType::MAX - 1)
        );
        assert_eq!(
            (d_max + d_0).unwrap(),
            BlockDistance::new(DistanceIntType::MAX)
        );
        assert!((d_max + d_p1).is_none());
    }

    #[test]
    fn basic_arithmetic_past_halfmax_does_not_panic() {
        // `Add<BlockDistance> for BlockHeight` no longer panics on arithmetic overflow: it
        // returns `None` like the `Sub` impl does. The halfmax height is exactly the
        // boundary at which the i64 intermediate of the `Add` impl breaks down (see the
        // TODO above).
        let h_halfmax = BlockHeight::new(HeightIntType::MAX / 2);
        let d_p1 = BlockDistance::new(1);
        assert!((h_halfmax + d_p1).is_none());

        let d_max = BlockDistance::new(DistanceIntType::MAX);
        assert!((h_halfmax + d_max).is_none());
    }

    #[test]
    fn blockheight_json() {
        fn check(height: BlockHeight) {
            use serde_test::{
                Token::{NewtypeStruct, U64},
                assert_tokens,
            };
            // Block height serializes to just a number, represented by a newtype struct
            assert_tokens(
                &height,
                &[
                    NewtypeStruct {
                        name: "BlockHeight",
                    },
                    U64(height.0),
                ],
            );
            assert_eq!(serde_json::to_value(height).ok(), Some(height.0.into()));
            assert_eq!(
                serde_json::to_string(&height).ok(),
                Some(height.0.to_string())
            );
        }
        check(BlockHeight::new(0));
        check(BlockHeight::new(1));
        check(BlockHeight::new(2));
        check(BlockHeight::new(544221));
        check(BlockHeight::new(u32::MAX as u64));
        check(BlockHeight::new(u32::MAX as u64 + 1));
        check(BlockHeight::new(u64::MAX - 1));
        check(BlockHeight::new(u64::MAX));
    }

    #[test]
    fn iteration() {
        let heights = BlockHeight::new(1).iter_up_to(BlockHeight::new(3)).collect::<Vec<_>>();
        let expected_heights = vec![BlockHeight::new(1), BlockHeight::new(2)];
        assert_eq!(heights, expected_heights);

        let heights = BlockHeight::new(1)
            .iter_up_to_including(BlockHeight::new(3))
            .collect::<Vec<_>>();
        let expected_heights = vec![BlockHeight::new(1), BlockHeight::new(2), BlockHeight::new(3)];
        assert_eq!(heights, expected_heights);
    }
}
