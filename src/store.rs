use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use serde_json::Value;
use stoolap::Database;

pub const DEFAULT_STATE_HISTORY_LIMIT: usize = 50;

#[derive(Debug, Clone)]
pub struct StateRecordSummary {
    pub resource_key: String,
    pub encryption_version: Option<String>,
    pub serial: Option<i64>,
    pub lineage: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct StateVersionSummary {
    pub resource_key: String,
    pub version: i64,
    pub operation: String,
    pub encryption_version: Option<String>,
    pub serial: Option<i64>,
    pub lineage: Option<String>,
    pub created_at: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RollbackResult {
    RolledBack {
        restored_version: i64,
        archived_version: Option<i64>,
    },
    VersionNotFound,
    Locked(String),
}

#[derive(Debug, Clone)]
pub struct LockRecordSummary {
    pub resource_key: String,
    pub lock_id: String,
    pub updated_at: String,
}

#[derive(Debug)]
pub enum AcquireLockResult {
    Acquired,
    AlreadyLocked(String),
}

#[derive(Debug)]
pub enum ReleaseLockResult {
    Released,
    NotLocked,
    LockMismatch(String),
}

#[derive(Debug, PartialEq, Eq)]
pub enum WriteStateResult {
    Written,
    Locked(String),
}

#[derive(thiserror::Error, Debug)]
pub enum StoreError {
    #[error("stoolap error: {0}")]
    Stoolap(#[from] stoolap::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("blocking task join error: {0}")]
    Join(#[from] tokio::task::JoinError),
    #[error("store error: {0}")]
    Other(String),
}

#[async_trait]
pub trait StateStore: Send + Sync {
    /// Returns raw validated JSON string for the state, avoiding unnecessary re-serialization.
    async fn get_state_raw(&self, key: &str) -> Result<Option<String>, StoreError>;
    async fn upsert_state_raw(&self, key: &str, state_json: &str) -> Result<(), StoreError>;
    /// Atomically verifies the lock (if any) matches `lock_id` and upserts the state.
    async fn upsert_state_checked(
        &self,
        key: &str,
        state_json: &str,
        lock_id: Option<&str>,
    ) -> Result<WriteStateResult, StoreError>;
    async fn delete_state(&self, key: &str) -> Result<(), StoreError>;
    /// Atomically verifies the lock (if any) matches `lock_id` and deletes the state.
    async fn delete_state_checked(
        &self,
        key: &str,
        lock_id: Option<&str>,
    ) -> Result<WriteStateResult, StoreError>;
    async fn get_lock_raw(&self, key: &str) -> Result<Option<String>, StoreError>;
    async fn acquire_lock(
        &self,
        key: &str,
        lock_id: &str,
        lock_info_json: &str,
    ) -> Result<AcquireLockResult, StoreError>;
    async fn release_lock(
        &self,
        key: &str,
        expected_lock_id: Option<&str>,
    ) -> Result<ReleaseLockResult, StoreError>;
}

#[derive(Clone)]
pub struct StoolapStore {
    db: Database,
    /// Serializes lock-table and state-version mutations to guarantee deterministic
    /// 423/409 responses and strictly monotonic version numbers without MVCC write-write
    /// serialization failures under heavy contention.
    lock_guard: Arc<Mutex<()>>,
    /// Maximum number of historical versions retained per resource_key (0 disables history).
    history_limit: usize,
}

impl StoolapStore {
    pub fn open(dsn: &str) -> Result<Self, StoreError> {
        Self::open_with_history_limit(dsn, DEFAULT_STATE_HISTORY_LIMIT)
    }

    pub fn open_with_history_limit(dsn: &str, history_limit: usize) -> Result<Self, StoreError> {
        ensure_file_dsn_parent_dir(dsn)?;
        let db = Database::open(dsn)?;
        let store = Self {
            db,
            lock_guard: Arc::new(Mutex::new(())),
            history_limit,
        };
        store.migrate_sync()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::open_in_memory_with_history_limit(DEFAULT_STATE_HISTORY_LIMIT)
    }

    pub fn open_in_memory_with_history_limit(history_limit: usize) -> Result<Self, StoreError> {
        let db = Database::open_in_memory()?;
        let store = Self {
            db,
            lock_guard: Arc::new(Mutex::new(())),
            history_limit,
        };
        store.migrate_sync()?;
        Ok(store)
    }

    pub fn history_limit(&self) -> usize {
        self.history_limit
    }

    pub fn close(&self) -> Result<(), StoreError> {
        self.db.close()?;
        Ok(())
    }

    fn migrate_sync(&self) -> Result<(), StoreError> {
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS tf_http_states (
                id INTEGER PRIMARY KEY AUTO_INCREMENT,
                resource_key TEXT NOT NULL UNIQUE,
                state JSON NOT NULL,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            )",
            (),
        )?;

        self.db.execute(
            "CREATE TABLE IF NOT EXISTS tf_http_locks (
                id INTEGER PRIMARY KEY AUTO_INCREMENT,
                resource_key TEXT NOT NULL UNIQUE,
                lock_id TEXT NOT NULL,
                lock_info JSON NOT NULL,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            )",
            (),
        )?;

        self.db.execute(
            "CREATE TABLE IF NOT EXISTS tf_http_state_versions (
                id INTEGER PRIMARY KEY AUTO_INCREMENT,
                resource_key TEXT NOT NULL,
                version INTEGER NOT NULL,
                operation TEXT NOT NULL,
                state JSON NOT NULL,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            )",
            (),
        )?;

        self.db.execute(
            "CREATE INDEX IF NOT EXISTS idx_tf_http_state_versions_key_ver
             ON tf_http_state_versions (resource_key, version)",
            (),
        )?;

        Ok(())
    }

    /// Inserts a state only if the resource_key does not already exist.
    /// Returns `true` if inserted, `false` if skipped due to existing row.
    pub async fn insert_state_if_absent(
        &self,
        key: String,
        state_json: String,
    ) -> Result<bool, StoreError> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || {
            let affected = db.execute(
                "INSERT INTO tf_http_states (resource_key, state, updated_at)
                 VALUES ($1, $2, CURRENT_TIMESTAMP)
                 ON CONFLICT (resource_key) DO NOTHING",
                (key.as_str(), state_json.as_str()),
            )?;
            Ok(affected > 0)
        })
        .await?
    }

    pub async fn state_exists(&self, key: String) -> Result<bool, StoreError> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || {
            let found: Option<i64> = db.query_opt(
                "SELECT 1 FROM tf_http_states WHERE resource_key = $1",
                (key.as_str(),),
            )?;
            Ok(found.is_some())
        })
        .await?
    }

    /// Lists all states using Stoolap's native JSON_EXTRACT functions.
    pub async fn list_states(&self) -> Result<Vec<StateRecordSummary>, StoreError> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            let rows = db.query(
                "SELECT
                    resource_key,
                    JSON_EXTRACT(state, '$.encryption_version') AS encryption_version,
                    JSON_EXTRACT(state, '$.serial') AS serial,
                    JSON_EXTRACT(state, '$.lineage') AS lineage,
                    updated_at
                 FROM tf_http_states
                 ORDER BY resource_key ASC",
                (),
            )?;

            for row in rows {
                let row = row?;
                let resource_key: String = row.get(0)?;
                let encryption_version: Option<String> = row.get(1)?;
                let serial: Option<i64> = row.get(2).ok().flatten();
                let lineage: Option<String> = row.get(3)?;
                let updated_at: String = row.get(4)?;
                out.push(StateRecordSummary {
                    resource_key,
                    encryption_version: clean_json_str(encryption_version),
                    serial,
                    lineage: clean_json_str(lineage),
                    updated_at,
                });
            }
            Ok(out)
        })
        .await?
    }

    pub async fn list_locks(&self) -> Result<Vec<LockRecordSummary>, StoreError> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            let rows = db.query(
                "SELECT resource_key, lock_id, updated_at
                 FROM tf_http_locks
                 ORDER BY resource_key ASC",
                (),
            )?;
            for row in rows {
                let row = row?;
                out.push(LockRecordSummary {
                    resource_key: row.get(0)?,
                    lock_id: row.get(1)?,
                    updated_at: row.get(2)?,
                });
            }
            Ok(out)
        })
        .await?
    }

    pub async fn get_state_value(&self, key: &str) -> Result<Option<Value>, StoreError> {
        match self.get_state_raw(key).await? {
            Some(raw) => Ok(Some(serde_json::from_str(&raw)?)),
            None => Ok(None),
        }
    }

    pub async fn get_state_summary(
        &self,
        key: &str,
    ) -> Result<Option<StateRecordSummary>, StoreError> {
        let db = self.db.clone();
        let key = key.to_string();
        tokio::task::spawn_blocking(move || {
            let mut rows = db.query(
                "SELECT
                    resource_key,
                    JSON_EXTRACT(state, '$.encryption_version') AS encryption_version,
                    JSON_EXTRACT(state, '$.serial') AS serial,
                    JSON_EXTRACT(state, '$.lineage') AS lineage,
                    updated_at
                 FROM tf_http_states
                 WHERE resource_key = $1",
                (key.as_str(),),
            )?;
            if let Some(row) = rows.next() {
                let row = row?;
                let resource_key: String = row.get(0)?;
                let encryption_version: Option<String> = row.get(1)?;
                let serial: Option<i64> = row.get(2).ok().flatten();
                let lineage: Option<String> = row.get(3)?;
                let updated_at: String = row.get(4)?;
                return Ok(Some(StateRecordSummary {
                    resource_key,
                    encryption_version: clean_json_str(encryption_version),
                    serial,
                    lineage: clean_json_str(lineage),
                    updated_at,
                }));
            }
            Ok(None)
        })
        .await?
    }

    /// Lists historical state versions (newest first), optionally filtered by `resource_key` and `limit`.
    pub async fn list_state_versions(
        &self,
        key: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<StateVersionSummary>, StoreError> {
        let db = self.db.clone();
        let key = key.map(ToOwned::to_owned);
        tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            let rows = match key.as_deref() {
                Some(k) => db.query(
                    "SELECT
                        resource_key,
                        version,
                        operation,
                        JSON_EXTRACT(state, '$.encryption_version') AS encryption_version,
                        JSON_EXTRACT(state, '$.serial') AS serial,
                        JSON_EXTRACT(state, '$.lineage') AS lineage,
                        created_at
                     FROM tf_http_state_versions
                     WHERE resource_key = $1
                     ORDER BY version DESC",
                    (k,),
                )?,
                None => db.query(
                    "SELECT
                        resource_key,
                        version,
                        operation,
                        JSON_EXTRACT(state, '$.encryption_version') AS encryption_version,
                        JSON_EXTRACT(state, '$.serial') AS serial,
                        JSON_EXTRACT(state, '$.lineage') AS lineage,
                        created_at
                     FROM tf_http_state_versions
                     ORDER BY resource_key ASC, version DESC",
                    (),
                )?,
            };

            for row in rows {
                if let Some(max) = limit
                    && out.len() >= max
                {
                    break;
                }
                let row = row?;
                let resource_key: String = row.get(0)?;
                let version: i64 = row.get(1)?;
                let operation: String = row.get(2)?;
                let encryption_version: Option<String> = row.get(3)?;
                let serial: Option<i64> = row.get(4).ok().flatten();
                let lineage: Option<String> = row.get(5)?;
                let created_at: String = row.get(6)?;
                out.push(StateVersionSummary {
                    resource_key,
                    version,
                    operation,
                    encryption_version: clean_json_str(encryption_version),
                    serial,
                    lineage: clean_json_str(lineage),
                    created_at,
                });
            }
            Ok(out)
        })
        .await?
    }

    pub async fn get_state_version_raw(
        &self,
        key: &str,
        version: i64,
    ) -> Result<Option<String>, StoreError> {
        let db = self.db.clone();
        let key = key.to_string();
        tokio::task::spawn_blocking(move || {
            let row: Option<String> = db.query_opt(
                "SELECT state FROM tf_http_state_versions
                 WHERE resource_key = $1 AND version = $2",
                (key.as_str(), version),
            )?;
            Ok(row)
        })
        .await?
    }

    pub async fn latest_state_version(&self, key: &str) -> Result<Option<i64>, StoreError> {
        let db = self.db.clone();
        let key = key.to_string();
        tokio::task::spawn_blocking(move || {
            let mut rows = db.query(
                "SELECT version FROM tf_http_state_versions
                 WHERE resource_key = $1
                 ORDER BY version DESC",
                (key.as_str(),),
            )?;
            if let Some(row) = rows.next() {
                let row = row?;
                let version: i64 = row.get(0)?;
                return Ok(Some(version));
            }
            Ok(None)
        })
        .await?
    }

    /// Restores a historical version of `key` into `tf_http_states`.
    /// Archives the current live state (if any) before overwriting unless `history_limit == 0`.
    /// Refuses if an active lock exists for `key` unless `force` is `true`.
    pub async fn rollback_state_version(
        &self,
        key: &str,
        version: i64,
        force: bool,
    ) -> Result<RollbackResult, StoreError> {
        let db = self.db.clone();
        let guard = self.lock_guard.clone();
        let history_limit = self.history_limit;
        let key = key.to_string();
        tokio::task::spawn_blocking(move || {
            let _lock = guard
                .lock()
                .map_err(|_| StoreError::Other("lock mutex poisoned".into()))?;

            if !force && let Some(current_lock) = check_lock_allows_write_sync(&db, &key, None)? {
                return Ok(RollbackResult::Locked(current_lock));
            }

            let Some(target_state) = db.query_opt::<String, _>(
                "SELECT state FROM tf_http_state_versions
                 WHERE resource_key = $1 AND version = $2",
                (key.as_str(), version),
            )?
            else {
                return Ok(RollbackResult::VersionNotFound);
            };

            let archived_version =
                archive_current_state_sync(&db, &key, "rollback", history_limit)?;

            db.execute(
                "INSERT INTO tf_http_states (resource_key, state, updated_at)
                 VALUES ($1, $2, CURRENT_TIMESTAMP)
                 ON CONFLICT (resource_key)
                 DO UPDATE SET state = EXCLUDED.state, updated_at = CURRENT_TIMESTAMP",
                (key.as_str(), target_state.as_str()),
            )?;

            Ok(RollbackResult::RolledBack {
                restored_version: version,
                archived_version,
            })
        })
        .await?
    }

    /// Upserts a lock directly (used only by explicit `--include-locks` migration).
    pub async fn upsert_lock_raw(
        &self,
        key: String,
        lock_id: String,
        lock_info_json: String,
    ) -> Result<(), StoreError> {
        let db = self.db.clone();
        let guard = self.lock_guard.clone();
        tokio::task::spawn_blocking(move || {
            let _lock = guard
                .lock()
                .map_err(|_| StoreError::Other("lock mutex poisoned".into()))?;
            db.execute(
                "INSERT INTO tf_http_locks (resource_key, lock_id, lock_info, updated_at)
                 VALUES ($1, $2, $3, CURRENT_TIMESTAMP)
                 ON CONFLICT (resource_key)
                 DO UPDATE SET lock_id = EXCLUDED.lock_id,
                               lock_info = EXCLUDED.lock_info,
                               updated_at = CURRENT_TIMESTAMP",
                (key.as_str(), lock_id.as_str(), lock_info_json.as_str()),
            )?;
            Ok(())
        })
        .await?
    }

    /// Inserts a lock only if the resource_key does not already have one.
    /// Returns `true` if inserted, `false` if skipped due to existing lock.
    pub async fn insert_lock_if_absent(
        &self,
        key: String,
        lock_id: String,
        lock_info_json: String,
    ) -> Result<bool, StoreError> {
        let db = self.db.clone();
        let guard = self.lock_guard.clone();
        tokio::task::spawn_blocking(move || {
            let _lock = guard
                .lock()
                .map_err(|_| StoreError::Other("lock mutex poisoned".into()))?;
            let affected = db.execute(
                "INSERT INTO tf_http_locks (resource_key, lock_id, lock_info, updated_at)
                 VALUES ($1, $2, $3, CURRENT_TIMESTAMP)
                 ON CONFLICT (resource_key) DO NOTHING",
                (key.as_str(), lock_id.as_str(), lock_info_json.as_str()),
            )?;
            Ok(affected > 0)
        })
        .await?
    }
}

fn archive_current_state_sync(
    db: &Database,
    key: &str,
    operation: &str,
    history_limit: usize,
) -> Result<Option<i64>, StoreError> {
    if history_limit == 0 {
        return Ok(None);
    }

    let Some(existing_state) = db.query_opt::<String, _>(
        "SELECT state FROM tf_http_states WHERE resource_key = $1",
        (key,),
    )?
    else {
        return Ok(None);
    };

    let mut max_rows = db.query(
        "SELECT version FROM tf_http_state_versions
         WHERE resource_key = $1
         ORDER BY version DESC",
        (key,),
    )?;
    let next_version = match max_rows.next() {
        Some(row) => row?.get::<i64>(0)? + 1,
        None => 1,
    };

    db.execute(
        "INSERT INTO tf_http_state_versions (resource_key, version, operation, state, created_at)
         VALUES ($1, $2, $3, $4, CURRENT_TIMESTAMP)",
        (key, next_version, operation, existing_state.as_str()),
    )?;

    // Prune older versions beyond `history_limit`
    let mut versions = Vec::new();
    let ver_rows = db.query(
        "SELECT version FROM tf_http_state_versions
         WHERE resource_key = $1
         ORDER BY version DESC",
        (key,),
    )?;
    for row in ver_rows {
        let row = row?;
        versions.push(row.get::<i64>(0)?);
    }
    if versions.len() > history_limit {
        let cutoff = versions[history_limit - 1];
        db.execute(
            "DELETE FROM tf_http_state_versions
             WHERE resource_key = $1 AND version < $2",
            (key, cutoff),
        )?;
    }

    Ok(Some(next_version))
}

fn check_lock_allows_write_sync(
    db: &Database,
    key: &str,
    expected_lock_id: Option<&str>,
) -> Result<Option<String>, StoreError> {
    let mut rows = db.query(
        "SELECT lock_id, lock_info FROM tf_http_locks WHERE resource_key = $1",
        (key,),
    )?;
    if let Some(row) = rows.next() {
        let row = row?;
        let current_lock_id: String = row.get(0)?;
        let current_lock_info: String = row.get(1)?;
        if expected_lock_id != Some(current_lock_id.as_str()) {
            return Ok(Some(current_lock_info));
        }
    }
    Ok(None)
}

#[async_trait]
impl StateStore for StoolapStore {
    async fn get_state_raw(&self, key: &str) -> Result<Option<String>, StoreError> {
        let db = self.db.clone();
        let key = key.to_string();
        tokio::task::spawn_blocking(move || {
            let row: Option<String> = db.query_opt(
                "SELECT state FROM tf_http_states WHERE resource_key = $1",
                (key.as_str(),),
            )?;
            Ok(row)
        })
        .await?
    }

    async fn upsert_state_raw(&self, key: &str, state_json: &str) -> Result<(), StoreError> {
        let db = self.db.clone();
        let guard = self.lock_guard.clone();
        let history_limit = self.history_limit;
        let key = key.to_string();
        let state_json = state_json.to_string();
        tokio::task::spawn_blocking(move || {
            serde_json::from_str::<serde::de::IgnoredAny>(&state_json)?;
            let _lock = guard
                .lock()
                .map_err(|_| StoreError::Other("lock mutex poisoned".into()))?;
            archive_current_state_sync(&db, &key, "upsert", history_limit)?;
            db.execute(
                "INSERT INTO tf_http_states (resource_key, state, updated_at)
                 VALUES ($1, $2, CURRENT_TIMESTAMP)
                 ON CONFLICT (resource_key)
                 DO UPDATE SET state = EXCLUDED.state, updated_at = CURRENT_TIMESTAMP",
                (key.as_str(), state_json.as_str()),
            )?;
            Ok(())
        })
        .await?
    }

    async fn upsert_state_checked(
        &self,
        key: &str,
        state_json: &str,
        lock_id: Option<&str>,
    ) -> Result<WriteStateResult, StoreError> {
        let db = self.db.clone();
        let guard = self.lock_guard.clone();
        let history_limit = self.history_limit;
        let key = key.to_string();
        let state_json = state_json.to_string();
        let expected_lock_id = lock_id.map(ToOwned::to_owned);
        tokio::task::spawn_blocking(move || {
            serde_json::from_str::<serde::de::IgnoredAny>(&state_json)?;
            let _lock = guard
                .lock()
                .map_err(|_| StoreError::Other("lock mutex poisoned".into()))?;
            if let Some(current_lock) =
                check_lock_allows_write_sync(&db, &key, expected_lock_id.as_deref())?
            {
                return Ok(WriteStateResult::Locked(current_lock));
            }
            archive_current_state_sync(&db, &key, "upsert", history_limit)?;
            db.execute(
                "INSERT INTO tf_http_states (resource_key, state, updated_at)
                 VALUES ($1, $2, CURRENT_TIMESTAMP)
                 ON CONFLICT (resource_key)
                 DO UPDATE SET state = EXCLUDED.state, updated_at = CURRENT_TIMESTAMP",
                (key.as_str(), state_json.as_str()),
            )?;
            Ok(WriteStateResult::Written)
        })
        .await?
    }

    async fn delete_state(&self, key: &str) -> Result<(), StoreError> {
        let db = self.db.clone();
        let guard = self.lock_guard.clone();
        let history_limit = self.history_limit;
        let key = key.to_string();
        tokio::task::spawn_blocking(move || {
            let _lock = guard
                .lock()
                .map_err(|_| StoreError::Other("lock mutex poisoned".into()))?;
            archive_current_state_sync(&db, &key, "delete", history_limit)?;
            db.execute(
                "DELETE FROM tf_http_states WHERE resource_key = $1",
                (key.as_str(),),
            )?;
            Ok(())
        })
        .await?
    }

    async fn delete_state_checked(
        &self,
        key: &str,
        lock_id: Option<&str>,
    ) -> Result<WriteStateResult, StoreError> {
        let db = self.db.clone();
        let guard = self.lock_guard.clone();
        let history_limit = self.history_limit;
        let key = key.to_string();
        let expected_lock_id = lock_id.map(ToOwned::to_owned);
        tokio::task::spawn_blocking(move || {
            let _lock = guard
                .lock()
                .map_err(|_| StoreError::Other("lock mutex poisoned".into()))?;
            if let Some(current_lock) =
                check_lock_allows_write_sync(&db, &key, expected_lock_id.as_deref())?
            {
                return Ok(WriteStateResult::Locked(current_lock));
            }
            archive_current_state_sync(&db, &key, "delete", history_limit)?;
            db.execute(
                "DELETE FROM tf_http_states WHERE resource_key = $1",
                (key.as_str(),),
            )?;
            Ok(WriteStateResult::Written)
        })
        .await?
    }

    async fn get_lock_raw(&self, key: &str) -> Result<Option<String>, StoreError> {
        let db = self.db.clone();
        let key = key.to_string();
        tokio::task::spawn_blocking(move || {
            let row: Option<String> = db.query_opt(
                "SELECT lock_info FROM tf_http_locks WHERE resource_key = $1",
                (key.as_str(),),
            )?;
            Ok(row)
        })
        .await?
    }

    async fn acquire_lock(
        &self,
        key: &str,
        lock_id: &str,
        lock_info_json: &str,
    ) -> Result<AcquireLockResult, StoreError> {
        let db = self.db.clone();
        let guard = self.lock_guard.clone();
        let key = key.to_string();
        let lock_id = lock_id.to_string();
        let lock_info_json = lock_info_json.to_string();

        tokio::task::spawn_blocking(move || {
            let _lock = guard
                .lock()
                .map_err(|_| StoreError::Other("lock mutex poisoned".into()))?;

            let inserted = db.execute(
                "INSERT INTO tf_http_locks (resource_key, lock_id, lock_info, updated_at)
                 VALUES ($1, $2, $3, CURRENT_TIMESTAMP)
                 ON CONFLICT (resource_key) DO NOTHING",
                (key.as_str(), lock_id.as_str(), lock_info_json.as_str()),
            )?;

            if inserted > 0 {
                return Ok(AcquireLockResult::Acquired);
            }

            let current: String = db.query_one(
                "SELECT lock_info FROM tf_http_locks WHERE resource_key = $1",
                (key.as_str(),),
            )?;
            Ok(AcquireLockResult::AlreadyLocked(current))
        })
        .await?
    }

    async fn release_lock(
        &self,
        key: &str,
        expected_lock_id: Option<&str>,
    ) -> Result<ReleaseLockResult, StoreError> {
        let db = self.db.clone();
        let guard = self.lock_guard.clone();
        let key = key.to_string();
        let expected_lock_id = expected_lock_id.map(ToOwned::to_owned);

        tokio::task::spawn_blocking(move || {
            let _lock = guard
                .lock()
                .map_err(|_| StoreError::Other("lock mutex poisoned".into()))?;

            if let Some(expected_id) = expected_lock_id {
                let deleted = db.execute(
                    "DELETE FROM tf_http_locks
                     WHERE resource_key = $1 AND lock_id = $2",
                    (key.as_str(), expected_id.as_str()),
                )?;

                if deleted > 0 {
                    return Ok(ReleaseLockResult::Released);
                }

                let current: Option<String> = db.query_opt(
                    "SELECT lock_info FROM tf_http_locks WHERE resource_key = $1",
                    (key.as_str(),),
                )?;

                return Ok(match current {
                    Some(current_lock) => ReleaseLockResult::LockMismatch(current_lock),
                    None => ReleaseLockResult::NotLocked,
                });
            }

            let deleted = db.execute(
                "DELETE FROM tf_http_locks WHERE resource_key = $1",
                (key.as_str(),),
            )?;

            Ok(if deleted > 0 {
                ReleaseLockResult::Released
            } else {
                ReleaseLockResult::NotLocked
            })
        })
        .await?
    }
}

fn clean_json_str(raw: Option<String>) -> Option<String> {
    raw.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() || trimmed == "null" {
            return None;
        }
        // JSON_EXTRACT in Stoolap may return raw JSON string literals or unquoted strings
        if trimmed.starts_with('"') && trimmed.ends_with('"') {
            serde_json::from_str::<String>(trimmed)
                .ok()
                .filter(|v| !v.is_empty())
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn ensure_file_dsn_parent_dir(dsn: &str) -> Result<(), StoreError> {
    let Some(rest) = dsn.strip_prefix("file://") else {
        return Ok(());
    };
    let path_str = rest.split('?').next().unwrap_or(rest);
    if path_str.is_empty() {
        return Ok(());
    }
    let path = Path::new(path_str);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn stoolap_json_state_crud_and_extract_summary() {
        let store = StoolapStore::open_in_memory().unwrap();
        let key = "/state/prod";
        let state = json!({
            "version": 4,
            "serial": 7,
            "lineage": "lin-123",
            "encryption_version": "v0"
        });

        assert!(store.get_state_raw(key).await.unwrap().is_none());

        store
            .upsert_state_raw(key, &state.to_string())
            .await
            .unwrap();
        let fetched = store.get_state_value(key).await.unwrap().unwrap();
        assert_eq!(fetched, state);

        // insert_state_if_absent must not overwrite existing state
        let inserted = store
            .insert_state_if_absent(key.to_string(), json!({"serial": 99}).to_string())
            .await
            .unwrap();
        assert!(!inserted);
        assert_eq!(store.get_state_value(key).await.unwrap().unwrap(), state);

        // list_states uses native JSON_EXTRACT
        let summaries = store.list_states().await.unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].resource_key, key);
        assert_eq!(summaries[0].encryption_version.as_deref(), Some("v0"));
        assert_eq!(summaries[0].serial, Some(7));
        assert_eq!(summaries[0].lineage.as_deref(), Some("lin-123"));

        // Update existing state
        let updated = json!({"version": 4, "serial": 8, "lineage": "lin-123"});
        store
            .upsert_state_raw(key, &updated.to_string())
            .await
            .unwrap();
        assert_eq!(store.get_state_value(key).await.unwrap().unwrap(), updated);

        // Delete
        store.delete_state(key).await.unwrap();
        assert!(store.get_state_raw(key).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn stoolap_rejects_invalid_json_at_db_level() {
        let store = StoolapStore::open_in_memory().unwrap();
        let err = store.upsert_state_raw("/state/bad", "{not-json").await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn concurrent_lock_acquisition_allows_exactly_one_winner() {
        let store = Arc::new(StoolapStore::open_in_memory().unwrap());
        let mut handles = Vec::new();

        for i in 0..32 {
            let store = store.clone();
            handles.push(tokio::spawn(async move {
                let id = format!("lock-{i}");
                let info = json!({"ID": id, "Who": format!("worker-{i}")}).to_string();
                store.acquire_lock("/state/race", &id, &info).await.unwrap()
            }));
        }

        let mut acquired = 0usize;
        let mut already_locked = 0usize;
        for h in handles {
            match h.await.unwrap() {
                AcquireLockResult::Acquired => acquired += 1,
                AcquireLockResult::AlreadyLocked(_) => already_locked += 1,
            }
        }

        assert_eq!(acquired, 1);
        assert_eq!(already_locked, 31);
    }

    #[tokio::test]
    async fn file_persistence_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("nested").join("tf-state-db");
        let dsn = format!("file://{}?sync=full", db_path.display());

        let state = json!({"version": 4, "serial": 11, "lineage": "persist-1"});
        {
            let store = StoolapStore::open(&dsn).unwrap();
            store
                .upsert_state_raw("/state/persist", &state.to_string())
                .await
                .unwrap();
            store.close().unwrap();
        }

        let reopened = StoolapStore::open(&dsn).unwrap();
        let fetched = reopened
            .get_state_value("/state/persist")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fetched, state);
        reopened.close().unwrap();
    }

    #[tokio::test]
    async fn atomic_lock_checked_write_and_delete() {
        let store = StoolapStore::open_in_memory().unwrap();
        let key = "/state/atomic";
        let lock_info = json!({"ID": "lock-1", "Who": "tester"}).to_string();

        assert!(matches!(
            store.acquire_lock(key, "lock-1", &lock_info).await.unwrap(),
            AcquireLockResult::Acquired
        ));

        // Write without lock ID or wrong lock ID must be rejected
        assert!(matches!(
            store
                .upsert_state_checked(key, r#"{"serial":1}"#, None)
                .await
                .unwrap(),
            WriteStateResult::Locked(_)
        ));
        assert!(matches!(
            store
                .upsert_state_checked(key, r#"{"serial":1}"#, Some("wrong"))
                .await
                .unwrap(),
            WriteStateResult::Locked(_)
        ));
        assert!(store.get_state_raw(key).await.unwrap().is_none());

        // Write with matching lock ID succeeds
        assert_eq!(
            store
                .upsert_state_checked(key, r#"{"serial":1}"#, Some("lock-1"))
                .await
                .unwrap(),
            WriteStateResult::Written
        );
        assert!(store.get_state_raw(key).await.unwrap().is_some());

        // Delete with wrong lock ID fails, matching lock ID succeeds
        assert!(matches!(
            store
                .delete_state_checked(key, Some("wrong"))
                .await
                .unwrap(),
            WriteStateResult::Locked(_)
        ));
        assert_eq!(
            store
                .delete_state_checked(key, Some("lock-1"))
                .await
                .unwrap(),
            WriteStateResult::Written
        );
        assert!(store.get_state_raw(key).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn state_version_history_archives_and_prunes_to_limit() {
        let store = StoolapStore::open_in_memory_with_history_limit(3).unwrap();
        let key = "/state/versioned";

        // Initial write creates no historical version
        store
            .upsert_state_raw(
                key,
                &json!({"version": 4, "serial": 1, "lineage": "l1"}).to_string(),
            )
            .await
            .unwrap();
        assert!(
            store
                .list_state_versions(Some(key), None)
                .await
                .unwrap()
                .is_empty()
        );

        // Overwrites archive previous versions and prune beyond limit=3
        for serial in 2..=5 {
            store
                .upsert_state_raw(
                    key,
                    &json!({"version": 4, "serial": serial, "lineage": "l1"}).to_string(),
                )
                .await
                .unwrap();
        }

        let versions = store.list_state_versions(Some(key), None).await.unwrap();
        assert_eq!(versions.len(), 3);
        assert_eq!(versions[0].version, 4);
        assert_eq!(versions[0].serial, Some(4));
        assert_eq!(versions[0].operation, "upsert");
        assert_eq!(versions[1].version, 3);
        assert_eq!(versions[1].serial, Some(3));
        assert_eq!(versions[2].version, 2);
        assert_eq!(versions[2].serial, Some(2));

        // Delete archives the live state (serial 5) as v5 and prunes v2
        store.delete_state(key).await.unwrap();
        assert!(store.get_state_raw(key).await.unwrap().is_none());

        let versions = store.list_state_versions(Some(key), None).await.unwrap();
        assert_eq!(versions.len(), 3);
        assert_eq!(versions[0].version, 5);
        assert_eq!(versions[0].serial, Some(5));
        assert_eq!(versions[0].operation, "delete");
        assert_eq!(versions[2].version, 3);
        assert_eq!(store.latest_state_version(key).await.unwrap(), Some(5));

        // Raw version lookup
        let v5_raw = store.get_state_version_raw(key, 5).await.unwrap().unwrap();
        let v5_json: Value = serde_json::from_str(&v5_raw).unwrap();
        assert_eq!(v5_json["serial"], 5);
        assert!(store.get_state_version_raw(key, 1).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn state_history_disabled_when_limit_is_zero() {
        let store = StoolapStore::open_in_memory_with_history_limit(0).unwrap();
        let key = "/state/no-history";

        store
            .upsert_state_raw(key, &json!({"serial": 1}).to_string())
            .await
            .unwrap();
        store
            .upsert_state_raw(key, &json!({"serial": 2}).to_string())
            .await
            .unwrap();
        store.delete_state(key).await.unwrap();

        assert!(
            store
                .list_state_versions(Some(key), None)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn rollback_restores_version_archives_current_and_respects_lock() {
        let store = StoolapStore::open_in_memory().unwrap();
        let key = "/state/rollback";

        for serial in 1..=3 {
            store
                .upsert_state_raw(
                    key,
                    &json!({"version": 4, "serial": serial, "lineage": "lin-rb"}).to_string(),
                )
                .await
                .unwrap();
        }
        // Live is serial 3; history has v1 (serial 1) and v2 (serial 2)

        // Active lock blocks non-forced rollback
        let lock_info = json!({"ID": "lock-rb"}).to_string();
        assert!(matches!(
            store
                .acquire_lock(key, "lock-rb", &lock_info)
                .await
                .unwrap(),
            AcquireLockResult::Acquired
        ));
        assert!(matches!(
            store.rollback_state_version(key, 1, false).await.unwrap(),
            RollbackResult::Locked(_)
        ));
        assert_eq!(
            store.get_state_value(key).await.unwrap().unwrap()["serial"],
            3
        );

        // Forced rollback succeeds and archives serial 3 as v3
        assert_eq!(
            store.rollback_state_version(key, 1, true).await.unwrap(),
            RollbackResult::RolledBack {
                restored_version: 1,
                archived_version: Some(3),
            }
        );
        assert_eq!(
            store.get_state_value(key).await.unwrap().unwrap()["serial"],
            1
        );

        // Release lock and roll back to v3 (undoing the rollback)
        assert!(matches!(
            store.release_lock(key, Some("lock-rb")).await.unwrap(),
            ReleaseLockResult::Released
        ));
        assert_eq!(
            store.rollback_state_version(key, 3, false).await.unwrap(),
            RollbackResult::RolledBack {
                restored_version: 3,
                archived_version: Some(4),
            }
        );
        assert_eq!(
            store.get_state_value(key).await.unwrap().unwrap()["serial"],
            3
        );

        let versions = store.list_state_versions(Some(key), None).await.unwrap();
        assert_eq!(versions[0].version, 4);
        assert_eq!(versions[0].operation, "rollback");
        assert_eq!(versions[0].serial, Some(1));

        // Nonexistent version returns VersionNotFound
        assert_eq!(
            store.rollback_state_version(key, 999, false).await.unwrap(),
            RollbackResult::VersionNotFound
        );
    }

    #[tokio::test]
    async fn invalid_json_upsert_does_not_archive_existing_state() {
        let store = StoolapStore::open_in_memory().unwrap();
        let key = "/state/invalid-write";

        store
            .upsert_state_raw(key, &json!({"serial": 1}).to_string())
            .await
            .unwrap();
        assert!(store.upsert_state_raw(key, "{not-json").await.is_err());

        assert_eq!(
            store.get_state_value(key).await.unwrap().unwrap()["serial"],
            1
        );
        assert!(
            store
                .list_state_versions(Some(key), None)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn version_history_persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("version-persist-db");
        let dsn = format!("file://{}?sync=full", db_path.display());
        let key = "/state/persist-ver";

        {
            let store = StoolapStore::open_with_history_limit(&dsn, 10).unwrap();
            store
                .upsert_state_raw(key, &json!({"serial": 1}).to_string())
                .await
                .unwrap();
            store
                .upsert_state_raw(key, &json!({"serial": 2}).to_string())
                .await
                .unwrap();
            store.close().unwrap();
        }

        let reopened = StoolapStore::open_with_history_limit(&dsn, 10).unwrap();
        let versions = reopened.list_state_versions(Some(key), None).await.unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version, 1);
        assert_eq!(versions[0].serial, Some(1));

        assert_eq!(
            reopened
                .rollback_state_version(key, 1, false)
                .await
                .unwrap(),
            RollbackResult::RolledBack {
                restored_version: 1,
                archived_version: Some(2),
            }
        );
        assert_eq!(
            reopened.get_state_value(key).await.unwrap().unwrap()["serial"],
            1
        );
        reopened.close().unwrap();
    }
}
