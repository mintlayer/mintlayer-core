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

pub use storage::error::Fatal;

/// Blockchain storage error
#[derive(Debug, Ord, PartialOrd, PartialEq, Eq, Clone, thiserror::Error)]
pub enum Error {
    #[error("Storage error: {0}")]
    Storage(storage::error::Recoverable),
    #[error("Fatal storage error: {0}")]
    Fatal(Fatal),
}

impl Error {
    pub fn is_intermittent(&self) -> bool {
        use storage::error::Recoverable as E;
        match self {
            Error::Storage(err) => match err {
                E::TransactionFailed | E::TemporarilyUnavailable | E::MemMapFull => true,
                E::DbInit | E::Io(_, _) => false,
            },
            Error::Fatal(_) => false,
        }
    }
}

impl From<storage::Error> for Error {
    fn from(e: storage::Error) -> Self {
        match e {
            storage::Error::Recoverable(err) => Error::Storage(err),
            storage::Error::Fatal(err) => Error::Fatal(err),
        }
    }
}

impl From<std::convert::Infallible> for Error {
    fn from(inf: std::convert::Infallible) -> Self {
        match inf {}
    }
}

/// Possibly failing result of blockchain storage query
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_fatal_storage_error_preserves_fatal_without_panicking() {
        let err = Error::from(storage::Error::Fatal(Fatal::DatabaseCorrupted));
        assert_eq!(err, Error::Fatal(Fatal::DatabaseCorrupted));
    }
}
