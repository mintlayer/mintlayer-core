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

//! High-level application-agnostic storage interface

mod internal;
pub mod raw;
pub use raw::StorageContents;

use std::borrow::Cow;

pub use internal::TryEncodedEntry;
use internal::{EntryIterator, TxImpl};
use utils::shallow_clone::ShallowClone;

use crate::schema::{self, Schema};
use serialization::{Encode, EncodeLike, encoded::Encoded};
use storage_core::{
    Backend, DbMapId, SharedBackend,
    backend::{self, TxRw, WriteOps},
};

/// The main storage type
pub struct Storage<B: Backend, Sch> {
    backend: B::Impl,
    _schema: core::marker::PhantomData<Sch>,
}

impl<B: Backend, Sch> Clone for Storage<B, Sch>
where
    B::Impl: ShallowClone,
{
    fn clone(&self) -> Self {
        Self {
            backend: self.backend.clone(),
            _schema: Default::default(),
        }
    }
}

impl<B: Backend, Sch> ShallowClone for Storage<B, Sch>
where
    B::Impl: ShallowClone,
{
    fn shallow_clone(&self) -> Self {
        Self {
            backend: self.backend.shallow_clone(),
            _schema: self._schema.shallow_clone(),
        }
    }
}

impl<B: Backend, Sch: Schema> Storage<B, Sch> {
    /// Create new storage with given backend
    pub fn new(backend: B) -> crate::Result<Self> {
        let backend = backend.open(storage_core::types::construct::db_desc(Sch::desc_iter()))?;
        let _schema = std::marker::PhantomData;
        Ok(Self { backend, _schema })
    }

    pub fn backend_impl(&self) -> &B::Impl {
        &self.backend
    }
}

impl<B: Backend, Sch: Schema> Storage<B, Sch> {
    /// Create new storage with given backend and raw dump
    pub fn new_from_dump(backend: B, dump: raw::StorageContents<Sch>) -> crate::Result<Self> {
        let mut backend =
            backend.open(storage_core::types::construct::db_desc(Sch::desc_iter()))?;
        let _schema = std::marker::PhantomData;
        let mut dbtx = backend::BackendImpl::transaction_rw(&mut backend, None)?;

        for (map_id, map_values) in dump {
            for (key, val) in map_values {
                dbtx.put(map_id.idx(), key, val)?;
            }
        }

        dbtx.commit()?;
        Ok(Self { backend, _schema })
    }

    /// Start a read-only transaction
    pub fn transaction_ro(&self) -> crate::Result<TransactionRo<'_, B, Sch>> {
        let dbtx = backend::BackendImpl::transaction_ro(&self.backend)?;
        let _schema = std::marker::PhantomData;
        Ok(TransactionRo { dbtx, _schema })
    }

    /// Start a read-write transaction
    pub fn transaction_rw(
        &mut self,
        size: Option<usize>,
    ) -> crate::Result<TransactionRw<'_, B, Sch>> {
        let dbtx = backend::BackendImpl::transaction_rw(&mut self.backend, size)?;
        let _schema = std::marker::PhantomData;
        Ok(TransactionRw { dbtx, _schema })
    }
}

pub trait StorageSharedWrite<B: Backend, Sch> {
    fn transaction_rw(&self, size: Option<usize>) -> crate::Result<TransactionRw<'_, B, Sch>>;
}

impl<B: SharedBackend, Sch: Schema> StorageSharedWrite<B, Sch> for Storage<B, Sch> {
    /// Start a read-write transaction from a shared reference to self.
    fn transaction_rw(&self, size: Option<usize>) -> crate::Result<TransactionRw<'_, B, Sch>> {
        let dbtx = backend::SharedBackendImpl::transaction_rw(&self.backend, size)?;
        let _schema = std::marker::PhantomData;
        Ok(TransactionRw { dbtx, _schema })
    }
}

pub trait MakeMapRef<'tx, B: Backend, Sch: Schema>: TxImpl + Sized {
    /// Get key-value map immutably (key-to-single-value only for now)
    fn get<DbMap: schema::DbMap, I>(&self) -> MapRef<'_, Self, DbMap>
    where
        Sch: schema::HasDbMap<DbMap, I>;
}

impl<'tx, B: Backend, Sch: Schema> MakeMapRef<'tx, B, Sch> for TransactionRo<'tx, B, Sch> {
    fn get<DbMap: schema::DbMap, I>(&self) -> MapRef<'_, Self, DbMap>
    where
        Sch: schema::HasDbMap<DbMap, I>,
    {
        MapRef::new(&self.dbtx, <Sch as schema::HasDbMap<DbMap, I>>::INDEX)
    }
}

impl<'tx, B: Backend, Sch: Schema> MakeMapRef<'tx, B, Sch> for TransactionRw<'tx, B, Sch> {
    fn get<DbMap: schema::DbMap, I>(&self) -> MapRef<'_, Self, DbMap>
    where
        Sch: schema::HasDbMap<DbMap, I>,
    {
        MapRef::new(&self.dbtx, <Sch as schema::HasDbMap<DbMap, I>>::INDEX)
    }
}

/// A read-only transaction
pub struct TransactionRo<'tx, B: Backend, Sch> {
    dbtx: <Self as TxImpl>::Impl,
    _schema: core::marker::PhantomData<Sch>,
}

impl<B: Backend, Sch: Schema> TransactionRo<'_, B, Sch> {
    /// Close the read-only transaction early
    pub fn close(self) {
        // Let backend tx destructor do the heavy lifting
    }

    /// Dump raw database contents into a data structure
    pub fn dump_raw(&self) -> crate::Result<raw::StorageContents<Sch>> {
        raw::dump_storage(self)
    }
}

/// A read-write transaction
pub struct TransactionRw<'tx, B: Backend, Sch> {
    dbtx: <Self as TxImpl>::Impl,
    _schema: core::marker::PhantomData<Sch>,
}

impl<B: Backend, Sch: Schema> TransactionRw<'_, B, Sch> {
    /// Get key-value map mutably (key-to-single-value only for now)
    pub fn get_mut<DbMap: schema::DbMap, I>(&mut self) -> MapMut<'_, Self, DbMap>
    where
        Sch: schema::HasDbMap<DbMap, I>,
    {
        MapMut::new(&mut self.dbtx, <Sch as schema::HasDbMap<DbMap, I>>::INDEX)
    }

    /// Commit the transaction
    pub fn commit(self) -> crate::Result<()> {
        backend::TxRw::commit(self.dbtx)
    }

    /// Abort the transaction
    pub fn abort(self) {
        // Let backend tx destructor do the heavy lifting
    }
}

/// Represents an immutable view of a key-value map
pub struct MapRef<'tx, Tx: TxImpl, DbMap: schema::DbMap> {
    dbtx: &'tx Tx::Impl,
    map_id: DbMapId,
    _phantom: std::marker::PhantomData<fn() -> DbMap>,
}

impl<'tx, Tx: TxImpl, DbMap: schema::DbMap> MapRef<'tx, Tx, DbMap> {
    fn new(dbtx: &'tx Tx::Impl, map_id: DbMapId) -> Self {
        let _phantom = Default::default();
        Self {
            dbtx,
            map_id,
            _phantom,
        }
    }
}

impl<'tx, Tx: TxImpl, DbMap: schema::DbMap> MapRef<'tx, Tx, DbMap>
where
    Tx::Impl: backend::ReadOps,
{
    /// Get value associated with given key
    #[allow(clippy::type_complexity)]
    pub fn get<K: EncodeLike<DbMap::Key>>(
        &self,
        key: K,
    ) -> crate::Result<Option<Encoded<Cow<'_, [u8]>, DbMap::Value>>> {
        internal::get::<DbMap, _, _>(self.dbtx, self.map_id, key)
    }

    /// Iterator over entries with key starting with given prefix
    pub fn prefix_iter<Pfx>(&self, prefix: &Pfx) -> crate::Result<impl EntryIterator<DbMap> + 'tx>
    where
        Pfx: Encode,
        DbMap::Key: HasPrefix<Pfx>,
    {
        let prefix = prefix.encode();
        internal::prefix_iter(self.dbtx, self.map_id, &prefix)
    }

    /// Iterator over keys starting with given prefix
    pub fn prefix_iter_keys<Pfx>(
        &self,
        prefix: &Pfx,
    ) -> crate::Result<impl Iterator<Item = DbMap::Key> + 'tx>
    where
        Pfx: Encode,
        DbMap::Key: HasPrefix<Pfx>,
    {
        let prefix = prefix.encode();
        internal::prefix_iter_keys::<DbMap, _>(self.dbtx, self.map_id, &prefix)
    }

    /// Iterator over decoded entries with key starting with given prefix
    pub fn prefix_iter_decoded<Pfx>(
        &self,
        prefix: &Pfx,
    ) -> crate::Result<impl Iterator<Item = (DbMap::Key, DbMap::Value)> + 'tx>
    where
        Pfx: Encode,
        DbMap::Key: HasPrefix<Pfx>,
    {
        self.prefix_iter(prefix).map(|item| item.map(|(k, v)| (k, v.decode())))
    }

    /// Iterator over entries with keys greater than or equal to the specified value.
    ///
    /// Note: only the `Encode`d representations of keys are compared (and `Key` itself
    /// may not implement `Ord` at all). For the search to work correctly, ensure that the
    /// relevant parts of `Key` are wrapped in `OrderPreservingValue`.
    /// If some parts of `Key` are not wrapped in `OrderPreservingValue`, they must come
    /// at the end (assuming that `Encode` is derived for `Key`); when searching, those parts
    /// of the provided key must be zeroed/truncated, so that their `Encode`d representation
    /// is less than or equal to any other possible value.
    pub fn greater_equal_iter(
        &self,
        key: &DbMap::Key,
    ) -> crate::Result<impl EntryIterator<DbMap> + 'tx> {
        let key = key.encode();
        internal::greater_equal_iter(self.dbtx, self.map_id, &key)
    }

    /// Same as `greater_equal_iter`, but only the keys are returned.
    pub fn greater_equal_iter_keys(
        &self,
        key: &DbMap::Key,
    ) -> crate::Result<impl Iterator<Item = DbMap::Key> + 'tx> {
        let key = key.encode();
        internal::greater_equal_iter_keys::<DbMap, _>(self.dbtx, self.map_id, &key)
    }

    /// Same as `greater_equal_iter`, but already decoded valued are returned.
    pub fn greater_equal_iter_decoded(
        &self,
        key: &DbMap::Key,
    ) -> crate::Result<impl Iterator<Item = (DbMap::Key, DbMap::Value)> + 'tx> {
        self.greater_equal_iter(key).map(|item| item.map(|(k, v)| (k, v.decode())))
    }

    /// Fallible iterator over entries with key starting with given prefix.
    pub fn try_prefix_iter<Pfx>(
        &self,
        prefix: &Pfx,
    ) -> crate::Result<impl Iterator<Item = internal::TryEncodedEntry<DbMap>> + 'tx>
    where
        Pfx: Encode,
        DbMap::Key: HasPrefix<Pfx>,
    {
        let prefix = prefix.encode();
        internal::try_prefix_iter::<DbMap, _>(self.dbtx, self.map_id, &prefix)
    }

    /// Fallible iterator over keys starting with given prefix.
    pub fn try_prefix_iter_keys<Pfx>(
        &self,
        prefix: &Pfx,
    ) -> crate::Result<impl Iterator<Item = crate::Result<DbMap::Key>> + 'tx>
    where
        Pfx: Encode,
        DbMap::Key: HasPrefix<Pfx>,
    {
        let prefix = prefix.encode();
        internal::try_prefix_iter_keys::<DbMap, _>(self.dbtx, self.map_id, &prefix)
    }

    /// Fallible iterator over decoded entries with key starting with given prefix.
    pub fn try_prefix_iter_decoded<Pfx>(
        &self,
        prefix: &Pfx,
    ) -> crate::Result<impl Iterator<Item = crate::Result<(DbMap::Key, DbMap::Value)>> + 'tx>
    where
        Pfx: Encode,
        DbMap::Key: HasPrefix<Pfx>,
    {
        self.try_prefix_iter(prefix)
            .map(|iter| iter.map(|item| item.map(|(k, v)| (k, v.decode()))))
    }

    /// Fallible iterator over entries with keys greater than or equal to the specified value.
    pub fn try_greater_equal_iter(
        &self,
        key: &DbMap::Key,
    ) -> crate::Result<impl Iterator<Item = internal::TryEncodedEntry<DbMap>> + 'tx> {
        let key = key.encode();
        internal::try_greater_equal_iter::<DbMap, _>(self.dbtx, self.map_id, &key)
    }

    /// Fallible iterator over keys greater than or equal to the specified value.
    pub fn try_greater_equal_iter_keys(
        &self,
        key: &DbMap::Key,
    ) -> crate::Result<impl Iterator<Item = crate::Result<DbMap::Key>> + 'tx> {
        let key = key.encode();
        internal::try_greater_equal_iter_keys::<DbMap, _>(self.dbtx, self.map_id, &key)
    }

    /// Fallible iterator over decoded entries with keys greater than or equal to the specified value.
    pub fn try_greater_equal_iter_decoded(
        &self,
        key: &DbMap::Key,
    ) -> crate::Result<impl Iterator<Item = crate::Result<(DbMap::Key, DbMap::Value)>> + 'tx> {
        self.try_greater_equal_iter(key)
            .map(|iter| iter.map(|item| item.map(|(k, v)| (k, v.decode()))))
    }
}

/// Represents a mutable view of a key-value map
pub struct MapMut<'tx, Tx: TxImpl, DbMap: schema::DbMap> {
    dbtx: &'tx mut Tx::Impl,
    map_id: DbMapId,
    _phantom: std::marker::PhantomData<fn() -> DbMap>,
}

impl<'tx, Tx: TxImpl, DbMap: schema::DbMap> MapMut<'tx, Tx, DbMap> {
    fn new(dbtx: &'tx mut Tx::Impl, map_id: DbMapId) -> Self {
        let _phantom = Default::default();
        Self {
            dbtx,
            map_id,
            _phantom,
        }
    }
}

impl<Tx: TxImpl, DbMap: schema::DbMap> MapMut<'_, Tx, DbMap>
where
    Tx::Impl: backend::ReadOps,
{
    /// Get value associated with given key
    #[allow(clippy::type_complexity)]
    pub fn get<K: EncodeLike<DbMap::Key>>(
        &self,
        key: K,
    ) -> crate::Result<Option<Encoded<Cow<'_, [u8]>, DbMap::Value>>> {
        internal::get::<DbMap, _, _>(self.dbtx, self.map_id, key)
    }

    /// Iterator over entries with key starting with given prefix
    pub fn prefix_iter<Pfx>(&self, prefix: &Pfx) -> crate::Result<impl EntryIterator<DbMap> + '_>
    where
        Pfx: Encode,
        DbMap::Key: HasPrefix<Pfx>,
    {
        let prefix = prefix.encode();
        internal::prefix_iter(self.dbtx, self.map_id, &prefix)
    }

    /// Fallible iterator over entries with key starting with given prefix.
    /// Returns both storage cursor errors and key-decode errors via `Item`.
    pub fn try_prefix_iter<Pfx>(
        &self,
        prefix: &Pfx,
    ) -> crate::Result<impl Iterator<Item = internal::TryEncodedEntry<DbMap>> + '_>
    where
        Pfx: Encode,
        DbMap::Key: HasPrefix<Pfx>,
    {
        let prefix = prefix.encode();
        internal::try_prefix_iter::<DbMap, _>(self.dbtx, self.map_id, &prefix)
    }
}

impl<Tx: TxImpl, DbMap: schema::DbMap> MapMut<'_, Tx, DbMap>
where
    Tx::Impl: backend::ReadOps + backend::WriteOps,
{
    /// Put a new value associated with given key. Overwrites the previous one.
    pub fn put<K: EncodeLike<DbMap::Key>, V: EncodeLike<DbMap::Value>>(
        &mut self,
        key: K,
        value: V,
    ) -> crate::Result<()> {
        backend::WriteOps::put(self.dbtx, self.map_id, key.encode(), value.encode())
    }

    /// Remove value associated with given key.
    pub fn del<K: EncodeLike<DbMap::Key>>(&mut self, key: K) -> crate::Result<()> {
        key.using_encoded(|key| backend::WriteOps::del(self.dbtx, self.map_id, key))
    }
}

/// Marker asserting type `Pfx` is an encoding prefix of `Self`
pub trait HasPrefix<Pfx: Encode>: Encode {}

// The unit type is a prefix of everything
impl<T: Encode> HasPrefix<()> for T {}
// Tuples can be broken down into parts. Up to 3-tuples for now, can be extended as needed
impl<T: Encode, U: Encode> HasPrefix<(T,)> for (T, U) {}
impl<T: Encode, U: Encode, W: Encode> HasPrefix<(T,)> for (T, U, W) {}
impl<T: Encode, U: Encode, W: Encode> HasPrefix<(T, U)> for (T, U, W) {}
