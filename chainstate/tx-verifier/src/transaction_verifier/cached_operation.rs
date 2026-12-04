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

use core::fmt::Debug;

use thiserror::Error;

/// Errors signaling that the cached operations across the verifier hierarchy
/// cannot be combined. These are misuse of the cache rather than runtime
/// conditions: debug builds assert on them, release builds surface them as a
/// typed error instead of aborting the process.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum CacheOperationError {
    #[error("Data cannot change on multiple levels of hierarchy")]
    DataChangedOnMultipleLevels,
    #[error("read after data has been modified")]
    ReadAfterModified,
    #[error("read after data has been erased")]
    ReadAfterErased,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CachedOperation<T> {
    Write(T),
    Read(T),
    Erase,
}

impl<T> CachedOperation<T> {
    pub fn get(&self) -> Option<&T> {
        match self {
            CachedOperation::Write(v) | CachedOperation::Read(v) => Some(v),
            CachedOperation::Erase => None,
        }
    }

    pub fn take(self) -> Option<T> {
        match self {
            CachedOperation::Write(v) | CachedOperation::Read(v) => Some(v),
            CachedOperation::Erase => None,
        }
    }
}

pub fn combine<T: Debug + PartialEq>(
    left: Option<CachedOperation<T>>,
    right: Option<CachedOperation<T>>,
) -> Result<Option<CachedOperation<T>>, CacheOperationError> {
    match (left, right) {
        (None, None) => Ok(None),
        (None, Some(v)) => Ok(Some(v)),
        (Some(v), None) => Ok(Some(v)),
        (Some(left), Some(right)) => {
            let result = match (left, right) {
                (CachedOperation::Write(left), CachedOperation::Write(right)) => {
                    // It is possible to get into Write/Write situation if 2 txs are connected
                    // then verifier is derived and one of the txs is disconnected.
                    // Because in that case derived would fetch block undo there will be unused Write tx
                    // which on flush would lead here.
                    debug_assert_eq!(
                        left, right,
                        "Data cannot change on multiple levels of hierarchy"
                    );
                    if left != right {
                        return Err(CacheOperationError::DataChangedOnMultipleLevels);
                    }
                    CachedOperation::Write(right)
                }
                (CachedOperation::Write(_), CachedOperation::Read(_)) => {
                    debug_assert!(false, "read after data been modified");
                    return Err(CacheOperationError::ReadAfterModified);
                }
                (CachedOperation::Write(_), CachedOperation::Erase) => CachedOperation::Erase,
                (CachedOperation::Read(_), CachedOperation::Write(right)) => {
                    CachedOperation::Write(right)
                }
                (CachedOperation::Read(_), CachedOperation::Read(right)) => {
                    CachedOperation::Read(right)
                }
                (CachedOperation::Read(_), CachedOperation::Erase) => CachedOperation::Erase,
                (CachedOperation::Erase, CachedOperation::Write(right)) => {
                    // it is possible in mempool to disconnect a tx and connect it again,
                    // e.g. if memory limit was raised
                    CachedOperation::Write(right)
                }
                (CachedOperation::Erase, CachedOperation::Read(_)) => {
                    debug_assert!(false, "read after data been erased");
                    return Err(CacheOperationError::ReadAfterErased);
                }
                (CachedOperation::Erase, CachedOperation::Erase) => CachedOperation::Erase,
            };
            Ok(Some(result))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combine_non_conflicting_operations() {
        assert_eq!(combine::<i32>(None, None), Ok(None));
        assert_eq!(
            combine(None, Some(CachedOperation::Write(1))),
            Ok(Some(CachedOperation::Write(1)))
        );
        assert_eq!(
            combine(
                Some(CachedOperation::Read(1)),
                Some(CachedOperation::Write(2))
            ),
            Ok(Some(CachedOperation::Write(2)))
        );
        assert_eq!(
            combine(Some(CachedOperation::Read(1)), Some(CachedOperation::Erase)),
            Ok(Some(CachedOperation::Erase))
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "Data cannot change on multiple levels of hierarchy")]
    fn write_write_conflict_panics_in_debug() {
        let _ = combine(
            Some(CachedOperation::Write(1)),
            Some(CachedOperation::Write(2)),
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "read after data been modified")]
    fn read_after_modified_panics_in_debug() {
        let _ = combine(
            Some(CachedOperation::Write(1)),
            Some(CachedOperation::Read(1)),
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "read after data been erased")]
    fn read_after_erased_panics_in_debug() {
        let _ = combine(Some(CachedOperation::Erase), Some(CachedOperation::Read(1)));
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn write_write_conflict_returns_error_in_release() {
        let result = combine(
            Some(CachedOperation::Write(1)),
            Some(CachedOperation::Write(2)),
        );
        assert_eq!(
            result,
            Err(CacheOperationError::DataChangedOnMultipleLevels)
        );
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn read_after_modified_returns_error_in_release() {
        let result = combine(
            Some(CachedOperation::Write(1)),
            Some(CachedOperation::Read(1)),
        );
        assert_eq!(result, Err(CacheOperationError::ReadAfterModified));
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn read_after_erased_returns_error_in_release() {
        let result = combine(Some(CachedOperation::Erase), Some(CachedOperation::Read(1)));
        assert_eq!(result, Err(CacheOperationError::ReadAfterErased));
    }
}
