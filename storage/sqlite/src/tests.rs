// Copyright (c) 2021-2025 RBB S.r.l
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

use storage::error::Fatal;
use storage_backend_test_suite::prelude::{MAPID, desc};
use storage_core::{
    Backend as _,
    backend::{BackendImpl as _, ReadOps as _, TxRw as _, WriteOps as _},
};
use test_utils::assert_matches_return_val;

use crate::Sqlite;

// Force tx creation to produce an error and check the error.
// This checks for a regression where an error during tx creation would cause a deadlock:
// 1) Inside `start_transaction` the drop order was first db tx, then the mutex lock.
// 2) So, when `DbTx::drop` tried to lock the same mutex, it would deadlock.
// Due to an explicit `drop` call, this was only reproducible on an erroneous execution path.
#[test]
fn test_error_on_tx_opening() {
    let db = Sqlite::new_in_memory();
    let opened_db = db.open(desc(1)).unwrap();

    {
        let conn_lock = opened_db.connection.lock().unwrap();
        conn_lock.connection.execute("BEGIN TRANSACTION", ()).unwrap();
    }

    let res = opened_db.transaction_ro();
    // Note: can't use unwrap_err or assert_matches_return_val on res directly because the tx
    // doesn't implement Debug.
    let err_str = match res {
        Ok(_) => panic!("Got Ok while expecting an error"),
        Err(err) => {
            assert_matches_return_val!(err, storage::Error::Fatal(Fatal::InternalError(err)), err)
        }
    };
    assert!(err_str.contains("cannot start a transaction within a transaction"));
}

// Check that multiple ro txs can co-exist in the same thread.
// Note that this test can't be moved to backend-test-suite, because e.g. LMDB doesn't support
// this (though it does support having multiple ro txs in different threads, for which we have
// separate tests).
#[test]
fn multiple_ro_txs() {
    let db = Sqlite::new_in_memory();
    let mut opened_db = db.open(desc(1)).unwrap();

    // Create an rw transaction, modify storage and commit
    let mut dbtx = opened_db.transaction_rw(None).unwrap();
    dbtx.put(MAPID.0, b"hello".to_vec(), b"world".to_vec()).unwrap();
    dbtx.commit().unwrap();

    // Create 2 ro transactions, check the modification.
    let dbtx1 = opened_db.transaction_ro().unwrap();
    let dbtx2 = opened_db.transaction_ro().unwrap();
    assert_eq!(
        dbtx1.get(MAPID.0, b"hello").unwrap().as_ref().map(|v| v.as_ref()).unwrap(),
        b"world"
    );
    assert_eq!(
        dbtx2.get(MAPID.0, b"hello").unwrap().as_ref().map(|v| v.as_ref()).unwrap(),
        b"world"
    );
    drop(dbtx1);
    drop(dbtx2);
}

// Open a db, commit something, close the db and open again.
// This checks for a regression where `DbTx::commit_transaction` would call `forget` on self
// to avoid a seemingly unnecessary `drop`, which would lead to the underlying collection
// object being leaked, so the db wouldn't be properly closed.
#[test]
fn db_reopen_after_commit() {
    let temp_file = tempfile::NamedTempFile::new().unwrap();

    // Open a db, create an rw transaction, modify the storage and commit.
    {
        let db = Sqlite::new(&temp_file);
        let mut opened_db = db.open(desc(1)).unwrap();

        let mut dbtx = opened_db.transaction_rw(None).unwrap();

        dbtx.put(MAPID.0, b"hello".to_vec(), b"world".to_vec()).unwrap();
        dbtx.commit().unwrap();
    }

    // Open the same db, check the previously written data.
    {
        let db = Sqlite::new(&temp_file);
        let opened_db = db.open(desc(1)).unwrap();

        let dbtx = opened_db.transaction_ro().unwrap();
        assert_eq!(
            dbtx.get(MAPID.0, b"hello").unwrap().as_ref().map(|v| v.as_ref()).unwrap(),
            b"world"
        );
    }
}

// The vacuum must scrub the free pages of the database file, so that the contents of
// deleted records (e.g. a purged seed phrase) cannot be recovered from it.
#[test]
fn vacuum_scrubs_free_pages() {
    let tmp = tempfile::TempDir::new().unwrap();
    let db_path = tmp.path().join("wallet.db");
    let mut opened_db = Sqlite::new(&db_path).open(desc(1)).unwrap();

    let freelist_count = |opened_db: &crate::SqliteImpl| {
        opened_db
            .connection
            .lock()
            .unwrap()
            .connection
            .query_row("PRAGMA freelist_count", [], |row| row.get::<_, usize>(0))
            .unwrap()
    };

    // Write a large value and delete it, so that its pages become free, but remain
    // recoverable from the database file until vacuum runs.
    let mut dbtx = opened_db.transaction_rw(None).unwrap();
    dbtx.put(MAPID.0, b"big".to_vec(), vec![0u8; 128 * 1024]).unwrap();
    dbtx.commit().unwrap();

    let mut dbtx = opened_db.transaction_rw(None).unwrap();
    dbtx.del(MAPID.0, b"big").unwrap();
    dbtx.commit().unwrap();

    assert!(freelist_count(&opened_db) > 0);

    opened_db.vacuum().unwrap();

    assert_eq!(freelist_count(&opened_db), 0);
}

#[test]
fn db_open_in_memory_unnamed() {
    // Create an unnamed in-memory db
    let mut db1 = Sqlite::new_in_memory().open(desc(1)).unwrap();

    // Modify db1.
    {
        let mut dbtx = db1.transaction_rw(None).unwrap();

        dbtx.put(MAPID.0, b"hello".to_vec(), b"world".to_vec()).unwrap();
        dbtx.commit().unwrap();

        // Sanity check - the data is there
        let dbtx = db1.transaction_ro().unwrap();
        assert_eq!(
            dbtx.get(MAPID.0, b"hello").unwrap().as_ref().map(|v| v.as_ref()).unwrap(),
            b"world"
        );
    }

    // Create an unnamed in-memory db again
    let db2 = Sqlite::new_in_memory().open(desc(1)).unwrap();

    // Check that the modification from above is not there.
    {
        let dbtx = db2.transaction_ro().unwrap();
        assert!(dbtx.get(MAPID.0, b"hello").unwrap().is_none());
    }

    // Both objects co-existed all this time
    drop(db1);
    drop(db2);
}

#[test]
fn db_open_in_memory_named() {
    // Create an in-memory db named "foo".
    let mut db_foo1 = Sqlite::new_named_in_memory("foo").open(desc(1)).unwrap();

    // Modify db_foo1.
    {
        let mut dbtx = db_foo1.transaction_rw(None).unwrap();

        dbtx.put(MAPID.0, b"hello".to_vec(), b"foo".to_vec()).unwrap();
        dbtx.commit().unwrap();

        // Sanity check - the data is there
        let dbtx = db_foo1.transaction_ro().unwrap();
        assert_eq!(
            dbtx.get(MAPID.0, b"hello").unwrap().as_ref().map(|v| v.as_ref()).unwrap(),
            b"foo"
        );
    }

    // Create an in-memory db named "bar".
    let mut db_bar1 = Sqlite::new_named_in_memory("bar").open(desc(1)).unwrap();

    // Modify db_bar1 (using different data than in db_foo1).
    {
        let mut dbtx = db_bar1.transaction_rw(None).unwrap();

        dbtx.put(MAPID.0, b"hello".to_vec(), b"bar".to_vec()).unwrap();
        dbtx.commit().unwrap();

        // Sanity check - the data is there
        let dbtx = db_bar1.transaction_ro().unwrap();
        assert_eq!(
            dbtx.get(MAPID.0, b"hello").unwrap().as_ref().map(|v| v.as_ref()).unwrap(),
            b"bar"
        );
    }

    // Create/open an in-memory db named "foo" again.
    let db_foo2 = Sqlite::new_named_in_memory("foo").open(desc(1)).unwrap();

    // Check db_foo2 - the data is there
    {
        let dbtx = db_foo2.transaction_ro().unwrap();
        assert_eq!(
            dbtx.get(MAPID.0, b"hello").unwrap().as_ref().map(|v| v.as_ref()).unwrap(),
            b"foo"
        );
    }

    // Create/open an in-memory db named "bar" again.
    let db_bar2 = Sqlite::new_named_in_memory("bar").open(desc(1)).unwrap();

    // Check db_foo2 - the data is there
    {
        let dbtx = db_bar2.transaction_ro().unwrap();
        assert_eq!(
            dbtx.get(MAPID.0, b"hello").unwrap().as_ref().map(|v| v.as_ref()).unwrap(),
            b"bar"
        );
    }

    // All objects co-existed all this time
    drop(db_foo1);
    drop(db_foo2);
    drop(db_bar1);
    drop(db_bar2);

    // Create an in-memory db named "foo" yet again, after all previous connections have been dropped.
    let db_foo3 = Sqlite::new_named_in_memory("foo").open(desc(1)).unwrap();

    // Check db_foo3 - the data is not there
    {
        let dbtx = db_foo3.transaction_ro().unwrap();
        assert!(dbtx.get(MAPID.0, b"hello").unwrap().is_none());
    }
}

/// Verify that newly created (and pre-existing) wallet databases get owner-only permissions
/// on Unix, protecting the sensitive data (private keys, seed phrase) stored inside.
#[cfg(unix)]
mod permissions_tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use super::Sqlite;
    use storage_backend_test_suite::prelude::desc;
    use storage_core::{DbDesc, backend::Backend};

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn make_desc() -> DbDesc {
        desc(1)
    }

    #[test]
    fn newly_created_db_has_owner_only_permissions() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db_dir = tmp.path().join("subdir");
        let db_path = db_dir.join("wallet.db");

        let db = Sqlite::new(&db_path).open(make_desc()).unwrap();
        drop(db);

        assert_eq!(mode(&db_dir), 0o700, "directory must be 0700");
        assert_eq!(mode(&db_path), 0o600, "database file must be 0600");
    }

    #[test]
    fn insecure_permissions_of_existing_db_are_repaired() {
        let tmp = tempfile::TempDir::new().unwrap();
        let tmp = tmp.path();
        let db_path = tmp.join("wallet.db");

        // Create the database, then weaken the file permissions like a pre-fix installation.
        // Note: the directory here is pre-existing (tempfile), so its permissions are left
        // untouched (it may be shared with unrelated data); only the database file itself
        // must be repaired.
        let db = Sqlite::new(&db_path).open(make_desc()).unwrap();
        drop(db);
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        // Re-open: the file permissions must be repaired.
        let db = Sqlite::new(&db_path).open(make_desc()).unwrap();
        drop(db);

        assert_eq!(
            mode(&db_path),
            0o600,
            "database permissions must be repaired"
        );
    }

    #[test]
    fn pre_existing_directory_permissions_are_left_untouched() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db_dir = tmp.path().join("existing");
        std::fs::create_dir(&db_dir).unwrap();
        std::fs::set_permissions(&db_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let db_path = db_dir.join("wallet.db");

        let db = Sqlite::new(&db_path).open(make_desc()).unwrap();
        drop(db);

        // Document the intentional behavior: a pre-existing (possibly permissive) directory
        // is not modified; only the database file itself is protected.
        assert_eq!(
            mode(&db_dir),
            0o755,
            "pre-existing directory permissions must be left untouched"
        );
        assert_eq!(mode(&db_path), 0o600, "database file must still be 0600");
    }

    #[test]
    fn nested_directories_are_created_private() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db_dir = tmp.path().join("level1").join("level2");
        let db_path = db_dir.join("wallet.db");

        let db = Sqlite::new(&db_path).open(make_desc()).unwrap();
        drop(db);

        // Every directory created by this call must be owner-only, including the
        // intermediate components.
        assert_eq!(
            mode(&tmp.path().join("level1")),
            0o700,
            "intermediate directory must be 0700"
        );
        assert_eq!(mode(&db_dir), 0o700, "leaf directory must be 0700");
        assert_eq!(mode(&db_path), 0o600, "database file must be 0600");
    }

    #[test]
    fn already_private_permissions_are_left_untouched() {
        let tmp = tempfile::TempDir::new().unwrap();
        let tmp = tmp.path();
        let db_path = tmp.join("wallet.db");

        // Create the database, then restrict it to an owner-only, read-only mode, i.e.
        // one that is not exposed to group/other users.
        let db = Sqlite::new(&db_path).open(make_desc()).unwrap();
        drop(db);
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o400)).unwrap();

        // Opening may fail afterwards (Sqlite needs write access), depending on the
        // environment, but the intentionally chosen permissions must be left untouched
        // either way.
        let _ = Sqlite::new(&db_path).open(make_desc());
        assert_eq!(
            mode(&db_path),
            0o400,
            "already private permissions must not be overwritten"
        );
    }

    #[test]
    fn symlinked_database_path_is_rejected() {
        let tmp = tempfile::TempDir::new().unwrap();
        let tmp = tmp.path();
        let target = tmp.join("target.db");
        std::fs::File::create(&target).unwrap();
        let db_path = tmp.join("wallet.db");
        std::os::unix::fs::symlink(&target, &db_path).unwrap();

        // Sensitive wallet data must not end up behind a symlink.
        assert!(Sqlite::new(&db_path).open(make_desc()).is_err());
    }

    #[test]
    fn directory_at_database_path_is_rejected() {
        let tmp = tempfile::TempDir::new().unwrap();
        let db_path = tmp.path().join("wallet.db");
        std::fs::create_dir(&db_path).unwrap();

        // A clear error instead of a confusing failure from inside Sqlite.
        assert!(Sqlite::new(&db_path).open(make_desc()).is_err());
    }
}
