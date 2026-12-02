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

//! Internal database implementation utils

use std::borrow::Cow;

use crate::schema;
use serialization::{DecodeAll, EncodeLike, encoded::Encoded};
use storage_core::{
    Backend, DbMapId, Error,
    backend::{self, ReadOps},
    error::Fatal,
};

/// Map high-level transaction type to the backend-specific implementation type
pub trait TxImpl {
    /// The implementation type
    type Impl;
}

impl<'tx, B: Backend, Sch> TxImpl for super::TransactionRo<'tx, B, Sch> {
    type Impl = <B::Impl as backend::BackendImpl>::TxRo<'tx>;
}

impl<'tx, B: Backend, Sch> TxImpl for super::TransactionRw<'tx, B, Sch> {
    type Impl = <B::Impl as backend::BackendImpl>::TxRw<'tx>;
}

/// Get a value from the database backend as a SCALE-encoded object
///
/// The stored bytes are verified to be a decodable value of `DbMap::Value`, so a corrupted
/// (undecodable) row is reported as a database-corruption error instead of aborting the
/// process when the caller decodes the value later.
#[allow(clippy::type_complexity)]
pub fn get<DbMap: schema::DbMap, Tx: ReadOps, K: EncodeLike<DbMap::Key>>(
    dbtx: &Tx,
    map_id: DbMapId,
    key: K,
) -> crate::Result<Option<Encoded<Cow<'_, [u8]>, DbMap::Value>>> {
    key.using_encoded(|key| {
        dbtx.get(map_id, key).and_then(|x| {
            x.map(|bytes| {
                Encoded::from_bytes(bytes).map_err(|_| Error::Fatal(Fatal::DatabaseCorrupted))
            })
            .transpose()
        })
    })
}

/// Iterator over DB map entries
pub trait EntryIterator<DbMap: schema::DbMap>:
    Iterator<Item = (DbMap::Key, Encoded<Vec<u8>, DbMap::Value>)>
{
}

impl<DbMap: schema::DbMap, I: Iterator<Item = (DbMap::Key, Encoded<Vec<u8>, DbMap::Value>)>>
    EntryIterator<DbMap> for I
{
}

pub fn prefix_iter<'tx, DbMap: schema::DbMap, Tx: ReadOps>(
    dbtx: &'tx Tx,
    map_id: DbMapId,
    prefix: &'_ [u8],
) -> crate::Result<impl EntryIterator<DbMap> + use<'tx, DbMap, Tx>> {
    dbtx.prefix_iter(map_id, prefix).map(|iter| {
        iter.map(|(k, v)| {
            (
                Encoded::from_bytes_unchecked(k).decode(),
                Encoded::from_bytes_unchecked(v),
            )
        })
    })
}

pub fn prefix_iter_keys<'tx, DbMap: schema::DbMap, Tx: ReadOps>(
    dbtx: &'tx Tx,
    map_id: DbMapId,
    prefix: &'_ [u8],
) -> crate::Result<impl Iterator<Item = DbMap::Key> + use<'tx, DbMap, Tx>> {
    dbtx.prefix_iter(map_id, prefix)
        .map(|iter| iter.map(|(k, _v)| Encoded::from_bytes_unchecked(k).decode()))
}

pub fn greater_equal_iter<'tx, DbMap: schema::DbMap, Tx: ReadOps>(
    dbtx: &'tx Tx,
    map_id: DbMapId,
    key: &'_ [u8],
) -> crate::Result<impl EntryIterator<DbMap> + use<'tx, DbMap, Tx>> {
    dbtx.greater_equal_iter(map_id, key).map(|iter| {
        iter.map(|(k, v)| {
            (
                Encoded::from_bytes_unchecked(k).decode(),
                Encoded::from_bytes_unchecked(v),
            )
        })
    })
}

pub fn greater_equal_iter_keys<'tx, DbMap: schema::DbMap, Tx: ReadOps>(
    dbtx: &'tx Tx,
    map_id: DbMapId,
    key: &'_ [u8],
) -> crate::Result<impl Iterator<Item = DbMap::Key> + use<'tx, DbMap, Tx>> {
    dbtx.greater_equal_iter(map_id, key)
        .map(|iter| iter.map(|(k, _v)| Encoded::from_bytes_unchecked(k).decode()))
}

fn decode_key<K: serialization::Decode>(bytes: Vec<u8>) -> crate::Result<K> {
    K::decode_all(&mut bytes.as_slice()).map_err(|_| Error::Fatal(Fatal::DatabaseCorrupted))
}

pub type TryEncodedEntry<DbMap> = crate::Result<(
    <DbMap as schema::DbMap>::Key,
    Encoded<Vec<u8>, <DbMap as schema::DbMap>::Value>,
)>;

fn decode_entry<DbMap: schema::DbMap>(
    item: crate::Result<(storage_core::Data, storage_core::Data)>,
) -> TryEncodedEntry<DbMap> {
    let (k, v) = item?;
    let k = decode_key::<DbMap::Key>(k)?;
    let v = Encoded::from_bytes(v).map_err(|_| Error::Fatal(Fatal::DatabaseCorrupted))?;
    Ok((k, v))
}

pub fn try_prefix_iter<'tx, DbMap: schema::DbMap, Tx: ReadOps>(
    dbtx: &'tx Tx,
    map_id: DbMapId,
    prefix: &'_ [u8],
) -> crate::Result<impl Iterator<Item = TryEncodedEntry<DbMap>> + use<'tx, DbMap, Tx>> {
    dbtx.try_prefix_iter(map_id, prefix).map(|iter| iter.map(decode_entry::<DbMap>))
}

pub fn try_prefix_iter_keys<'tx, DbMap: schema::DbMap, Tx: ReadOps>(
    dbtx: &'tx Tx,
    map_id: DbMapId,
    prefix: &'_ [u8],
) -> crate::Result<impl Iterator<Item = crate::Result<DbMap::Key>> + use<'tx, DbMap, Tx>> {
    dbtx.try_prefix_iter(map_id, prefix)
        .map(|iter| iter.map(|item| decode_key::<DbMap::Key>(item?.0)))
}

pub fn try_greater_equal_iter<'tx, DbMap: schema::DbMap, Tx: ReadOps>(
    dbtx: &'tx Tx,
    map_id: DbMapId,
    key: &'_ [u8],
) -> crate::Result<impl Iterator<Item = TryEncodedEntry<DbMap>> + use<'tx, DbMap, Tx>> {
    dbtx.try_greater_equal_iter(map_id, key)
        .map(|iter| iter.map(decode_entry::<DbMap>))
}

pub fn try_greater_equal_iter_keys<'tx, DbMap: schema::DbMap, Tx: ReadOps>(
    dbtx: &'tx Tx,
    map_id: DbMapId,
    key: &'_ [u8],
) -> crate::Result<impl Iterator<Item = crate::Result<DbMap::Key>> + use<'tx, DbMap, Tx>> {
    dbtx.try_greater_equal_iter(map_id, key)
        .map(|iter| iter.map(|item| decode_key::<DbMap::Key>(item?.0)))
}
