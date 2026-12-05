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

#[cfg(not(target_pointer_width = "64"))]
compile_error!("LMDB only compiles for 64-bit targets due to the way memory mapping works");

mod error;
pub mod initial_map_size;
pub mod memsize;
pub mod resize_callback;

// Note: we can't use utils::sync::atomic types here at the moment, because certain tests,
// when run with loom, will panic with the message "Model exceeded maximum number of branches".
// Probably we just need to configure loom model with a bigger max_branches value?
use std::sync::atomic::{AtomicBool, Ordering};
use std::{borrow::Cow, path::PathBuf};

use initial_map_size::InitialMapSize;
use lmdb::Cursor;
use resize_callback::MapResizeCallback;
use storage_core::{Data, DbDesc, DbMapDesc, DbMapId, DbMapsData, backend};
use utils::const_value::ConstValue;
use utils::sync::Arc;

pub use lmdb::{DatabaseResizeInfo, DatabaseResizeSettings};

/// LMDB iterator over entries with given key prefix
pub struct PrefixIter<'tx, C> {
    /// Underlying iterator
    iter: lmdb::Iter<'tx, C>,

    /// Prefix to iterate over
    prefix: Data,
}

impl<'tx, C> PrefixIter<'tx, C> {
    fn new(iter: lmdb::Iter<'tx, C>, prefix: Data) -> Self {
        PrefixIter { iter, prefix }
    }
}

impl<'tx, C: Cursor<'tx>> Iterator for PrefixIter<'tx, C> {
    type Item = (Data, Data);

    fn next(&mut self) -> Option<Self::Item> {
        let (k, v) = self.iter.next()?.expect("iteration to proceed");
        utils::ensure!(k.starts_with(&self.prefix));
        Some((k.to_vec(), v.to_vec()))
    }
}

/// Fallible LMDB iterator over entries with given key prefix
pub struct TryPrefixIter<'tx, C> {
    /// Underlying iterator
    iter: lmdb::Iter<'tx, C>,

    /// Prefix to iterate over
    prefix: Data,
}

impl<'tx, C> TryPrefixIter<'tx, C> {
    fn new(iter: lmdb::Iter<'tx, C>, prefix: Data) -> Self {
        TryPrefixIter { iter, prefix }
    }
}

impl<'tx, C: Cursor<'tx>> Iterator for TryPrefixIter<'tx, C> {
    type Item = storage_core::Result<(Data, Data)>;

    fn next(&mut self) -> Option<Self::Item> {
        let next = self.iter.next()?;
        match next {
            Ok((k, v)) => {
                utils::ensure!(k.starts_with(&self.prefix));
                Some(Ok((k.to_vec(), v.to_vec())))
            }
            Err(err) => Some(Err(match error::process_with_err::<()>(err) {
                Err(storage_err) => storage_err,
                Ok(()) => storage_core::error::Fatal::DatabaseCorrupted.into(),
            })),
        }
    }
}

pub struct DbTx<'m, Tx> {
    tx: Tx,
    backend: &'m LmdbImpl,
}

type DbTxRo<'a> = DbTx<'a, lmdb::RoTransaction<'a>>;
type DbTxRw<'a> = DbTx<'a, lmdb::RwTransaction<'a>>;

impl<Tx: lmdb::Transaction> DbTx<'_, Tx> {
    fn greater_equal_iter_impl(
        &self,
        map_id: DbMapId,
        key: &[u8],
    ) -> storage_core::Result<lmdb::Iter<'_, impl Cursor<'_> + use<'_, Tx>>> {
        let cursor = self
            .tx
            .open_ro_cursor(self.backend.dbs[map_id])
            .or_else(error::process_with_err)?;
        let iter = if key.is_empty() {
            cursor.into_iter_start()
        } else {
            cursor.into_iter_from(key)
        };

        Ok(iter)
    }
}

impl<'tx, Tx: lmdb::Transaction> backend::ReadOps for DbTx<'tx, Tx> {
    fn get(&self, map_id: DbMapId, key: &[u8]) -> storage_core::Result<Option<Cow<'_, [u8]>>> {
        self.tx
            .get(self.backend.dbs[map_id], &key)
            .map_or_else(error::process_with_none, |x| Ok(Some(x.into())))
    }

    fn prefix_iter<'a>(
        &'a self,
        map_id: DbMapId,
        prefix: &[u8],
    ) -> storage_core::Result<impl Iterator<Item = (Data, Data)> + use<'a, 'tx, Tx>> {
        let iter = self.greater_equal_iter_impl(map_id, prefix)?;
        Ok(PrefixIter::new(iter, prefix.to_vec()))
    }

    fn greater_equal_iter<'a>(
        &'a self,
        map_id: DbMapId,
        key: &[u8],
    ) -> storage_core::Result<impl Iterator<Item = (Data, Data)> + use<'a, 'tx, Tx>> {
        let iter = self.greater_equal_iter_impl(map_id, key)?.map(|result| {
            let (k, v) = result.expect("iteration to proceed");
            (k.to_vec(), v.to_vec())
        });

        Ok(iter)
    }

    fn try_prefix_iter<'a>(
        &'a self,
        map_id: DbMapId,
        prefix: &[u8],
    ) -> storage_core::Result<
        impl Iterator<Item = storage_core::Result<(Data, Data)>> + use<'a, 'tx, Tx>,
    > {
        let iter = self.greater_equal_iter_impl(map_id, prefix)?;
        Ok(TryPrefixIter::new(iter, prefix.to_vec()))
    }

    fn try_greater_equal_iter<'a>(
        &'a self,
        map_id: DbMapId,
        key: &[u8],
    ) -> storage_core::Result<
        impl Iterator<Item = storage_core::Result<(Data, Data)>> + use<'a, 'tx, Tx>,
    > {
        let iter = self.greater_equal_iter_impl(map_id, key)?.map(|result| {
            result.map(|(k, v)| (k.to_vec(), v.to_vec())).map_err(|err| {
                match error::process_with_err::<()>(err) {
                    Err(storage_err) => storage_err,
                    Ok(()) => storage_core::error::Fatal::DatabaseCorrupted.into(),
                }
            })
        });

        Ok(iter)
    }
}

impl backend::WriteOps for DbTx<'_, lmdb::RwTransaction<'_>> {
    fn put(&mut self, map_id: DbMapId, key: Data, val: Data) -> storage_core::Result<()> {
        let db = self.backend.dbs[map_id];
        self.tx
            .put(db, &key, &val, lmdb::WriteFlags::empty())
            .map_err(|err| self.backend.schedule_map_resize_if_map_full(err))
            .or_else(error::process_with_unit)
    }

    fn del(&mut self, map_id: DbMapId, key: &[u8]) -> storage_core::Result<()> {
        self.tx
            .del(self.backend.dbs[map_id], &key, None)
            .map_err(|err| self.backend.schedule_map_resize_if_map_full(err))
            .or_else(error::process_with_unit)
    }
}

impl backend::TxRo for DbTxRo<'_> {}

impl backend::TxRw for DbTxRw<'_> {
    fn commit(self) -> storage_core::Result<()> {
        lmdb::Transaction::commit(self.tx)
            .map_err(|e| self.backend.resize_if_map_full(e))
            .or_else(error::process_with_unit)
    }
}

#[derive(Clone)]
pub struct LmdbImpl {
    /// Handle to the environment
    env: Arc<lmdb::Environment>,

    /// List of open databases
    dbs: ConstValue<DbMapsData<lmdb::Database>>,

    /// Schedule a database resize of the database map
    map_resize_scheduled: Arc<AtomicBool>,

    /// If true, LMBD transactions will be created with `no_sync` parameter set to true,
    /// which means that filesystem sync will not be performed on commit. This increases performance,
    /// but the db may become corrupted if a system crash occurs before the data is flushed to disk.
    no_sync_on_commit: Arc<AtomicBool>,
}

impl LmdbImpl {
    /// Start a transaction using the low-level method provided
    fn start_transaction<'a, Tx: 'a>(
        &'a self,
        start_tx: impl FnOnce(&'a lmdb::Environment) -> Result<Tx, lmdb::Error>,
    ) -> storage_core::Result<DbTx<'a, Tx>> {
        // Make sure map token is acquired before starting the transaction below
        Ok(DbTx {
            tx: start_tx(&self.env).or_else(error::process_with_err)?,
            backend: self,
        })
    }

    fn schedule_map_resize(&self) {
        self.map_resize_scheduled.store(true, Ordering::Release);
    }

    fn unschedule_map_resize(&self) {
        self.map_resize_scheduled.store(false, Ordering::Release);
    }

    fn resize_if_resize_scheduled(&self) {
        // simulate an atomic test_and_set(), where we check if a resize is scheduled, and we also set it to false
        if self
            .map_resize_scheduled
            .compare_exchange(true, false, Ordering::Acquire, Ordering::Relaxed)
            .unwrap_or(false)
            && let Err(err) = self.env.do_resize(None)
        {
            logging::log::error!("Failed to resize LMDB map after resize trigger: {err}");
        }
    }

    /// If the lmdb map is full, perform a resize. This results in fixing
    /// a recoverable error of MDB_MAP_FULL to work out-of-the-box by just
    /// retrying one or more times
    fn resize_if_map_full(&self, err: lmdb::Error) -> lmdb::Error {
        if err == lmdb::Error::MapFull {
            if let Err(resize_err) = self.env.do_resize(None) {
                logging::log::error!("Failed to resize LMDB map after MDB_MAP_FULL: {resize_err}");
                return err;
            }
            self.unschedule_map_resize();
        }
        err
    }

    fn schedule_map_resize_if_map_full(&self, err: lmdb::Error) -> lmdb::Error {
        if err == lmdb::Error::MapFull {
            self.schedule_map_resize();
        }
        err
    }

    pub fn set_no_sync_on_commit(&self, set: bool) {
        self.no_sync_on_commit.store(set, Ordering::Release);
    }

    pub fn get_no_sync_on_commit(&self) -> bool {
        self.no_sync_on_commit.load(Ordering::Acquire)
    }

    pub fn force_sync(&self) -> storage_core::Result<()> {
        self.env.sync(true).or_else(error::process_with_err)
    }
}

impl utils::shallow_clone::ShallowClone for LmdbImpl {
    fn shallow_clone(&self) -> Self {
        Self {
            env: self.env.shallow_clone(),
            dbs: self.dbs.shallow_clone(),
            map_resize_scheduled: self.map_resize_scheduled.shallow_clone(),
            no_sync_on_commit: self.no_sync_on_commit.shallow_clone(),
        }
    }
}

impl backend::BackendImpl for LmdbImpl {
    type TxRo<'a> = DbTxRo<'a>;

    type TxRw<'a> = DbTxRw<'a>;

    fn transaction_ro(&self) -> storage_core::Result<Self::TxRo<'_>> {
        self.start_transaction(lmdb::Environment::begin_ro_txn)
    }

    fn transaction_rw(&mut self, size: Option<usize>) -> storage_core::Result<Self::TxRw<'_>> {
        <Self as backend::SharedBackendImpl>::transaction_rw(self, size)
    }
}

impl backend::SharedBackendImpl for LmdbImpl {
    fn transaction_rw(&self, size: Option<usize>) -> storage_core::Result<Self::TxRw<'_>> {
        let no_sync_on_commit = self.no_sync_on_commit.load(Ordering::Acquire);
        self.resize_if_resize_scheduled();
        self.start_transaction(|env| {
            lmdb::Environment::begin_rw_txn_generic(env, size, no_sync_on_commit, false)
        })
    }
}

pub struct Lmdb {
    path: PathBuf,
    flags: lmdb::EnvironmentFlags,
    initial_map_size: InitialMapSize,
    resize_settings: DatabaseResizeSettings,
    resize_callback: MapResizeCallback,
}

impl Lmdb {
    /// New LMDB database backend
    pub fn new(
        path: PathBuf,
        initial_map_size: InitialMapSize,
        resize_settings: DatabaseResizeSettings,
        resize_callback: MapResizeCallback,
    ) -> Self {
        Self {
            path,
            flags: lmdb::EnvironmentFlags::default(),
            initial_map_size,
            resize_settings,
            resize_callback,
        }
    }

    /// Use a writable memory map.
    ///
    /// This disables some protections in exchange for better performance.
    /// See [lmdb::EnvironmentFlags::WRITE_MAP] for more detail.
    pub fn with_write_map(mut self) -> Self {
        self.flags |= lmdb::EnvironmentFlags::WRITE_MAP;
        self
    }

    /// Open the db only for reading.
    pub fn make_read_only(mut self) -> Self {
        self.flags |= lmdb::EnvironmentFlags::READ_ONLY;
        self
    }

    fn is_read_only(&self) -> bool {
        !(self.flags & lmdb::EnvironmentFlags::READ_ONLY).is_empty()
    }

    fn open_or_create_db(
        env: &lmdb::Environment,
        desc: &DbMapDesc,
        open_only: bool,
    ) -> storage_core::Result<lmdb::Database> {
        let name = Some(desc.name());

        if open_only {
            env.open_db(name)
        } else {
            let flags = lmdb::DatabaseFlags::default();
            env.create_db(name, flags)
        }
        .or_else(error::process_with_err)
    }
}

impl backend::Backend for Lmdb {
    type Impl = LmdbImpl;

    fn open(self, desc: DbDesc) -> storage_core::Result<Self::Impl> {
        let read_only = self.is_read_only();
        if !read_only {
            // Attempt to create the storage directory
            std::fs::create_dir_all(&self.path).map_err(error::process_io_error)?;
        }

        let initial_map_size = self
            .initial_map_size
            .into_memsize()
            .map(|v| v.as_bytes().try_into().expect("MemSize to usize conversion failed"));

        // Set up LMDB environment
        let environment = lmdb::Environment::new();

        let environment = if let Some(sz) = initial_map_size {
            environment.set_map_size(sz)
        } else {
            environment
        }
        .set_resize_settings(self.resize_settings)
        .set_resize_callback(self.resize_callback.take())
        .set_max_dbs(desc.db_map_count().as_usize() as u32)
        .set_flags(self.flags)
        .open(&self.path)
        .or_else(error::process_with_err)?;

        // Set up all the databases
        let dbs = desc
            .db_maps()
            .try_transform(|desc| Self::open_or_create_db(&environment, desc, read_only))?;
        let dbs = dbs.into();

        Ok(LmdbImpl {
            env: Arc::new(environment),
            dbs,
            map_resize_scheduled: Arc::new(AtomicBool::new(false)),
            no_sync_on_commit: Arc::new(AtomicBool::new(false)),
        })
    }
}

impl backend::SharedBackend for Lmdb {
    type ImplHelper = LmdbImpl;
}

#[cfg(test)]
mod resize_tests;
