use std::{sync::Arc, time::Instant};

use anyhow::{Context, Result, anyhow, bail};
use clap::ValueEnum;
use serde_json::Value;
use sqlx::{Row, postgres::PgPoolOptions};
use tokio::task::JoinSet;
use tracing::{info, warn};

use crate::{
    crypto::{EncryptionConfig, decrypt_state, encrypt_state, is_encrypted_state},
    store::{StateStore, StoolapStore},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum OnExisting {
    /// Keep existing state in Stoolap and skip importing this key.
    Skip,
    /// Overwrite existing state in Stoolap with the migrated state.
    Overwrite,
    /// Abort migration if a key already exists in Stoolap.
    Fail,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum AlreadyEncryptedPolicy {
    /// Import already-encrypted states as-is without re-encrypting.
    Passthrough,
    /// Skip states that are already encrypted.
    Skip,
    /// Abort migration if an already-encrypted state is encountered.
    Fail,
}

#[derive(Clone, Debug)]
pub struct PgStateRow {
    pub resource_key: String,
    pub state: Value,
}

#[derive(Clone, Debug)]
pub struct PgLockRow {
    pub resource_key: String,
    pub lock_id: String,
    pub lock_info: Value,
}

#[derive(Clone, Debug)]
pub struct MigrateOptions {
    pub encryption: Option<EncryptionConfig>,
    pub on_existing: OnExisting,
    pub already_encrypted: AlreadyEncryptedPolicy,
    pub include_locks: bool,
    pub dry_run: bool,
    pub verify: bool,
    pub concurrency: usize,
}

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    pub states_scanned: usize,
    pub states_encrypted_imported: usize,
    pub states_passthrough_imported: usize,
    pub states_plain_imported: usize,
    pub states_skipped_existing: usize,
    pub states_skipped_already_encrypted: usize,
    pub states_verified: usize,
    pub locks_imported: usize,
    pub elapsed_ms: u128,
}

pub async fn migrate_from_postgres(
    pg_url: &str,
    store: &StoolapStore,
    prefix: Option<&str>,
    opts: MigrateOptions,
) -> Result<MigrationReport> {
    if let Some(ref enc) = opts.encryption {
        enc.validate()
            .context("invalid OpenTofu encryption settings")?;
    }

    info!("connecting to source PostgreSQL database");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(pg_url)
        .await
        .context("failed to connect to PostgreSQL source database")?;

    let states = fetch_pg_states(&pool, prefix).await?;
    let locks = if opts.include_locks {
        fetch_pg_locks(&pool, prefix).await?
    } else {
        Vec::new()
    };

    pool.close().await;

    info!(
        states = states.len(),
        locks = locks.len(),
        dry_run = opts.dry_run,
        encrypted = opts.encryption.is_some(),
        "fetched source records from PostgreSQL"
    );

    migrate_records(states, locks, store, opts).await
}

async fn fetch_pg_states(pool: &sqlx::PgPool, prefix: Option<&str>) -> Result<Vec<PgStateRow>> {
    let rows = match prefix {
        Some(p) => {
            let pattern = format!("{}%", escape_like(p));
            sqlx::query(
                "SELECT resource_key, state
                 FROM tf_http_states
                 WHERE resource_key LIKE $1 ESCAPE '\\'
                 ORDER BY resource_key ASC",
            )
            .bind(pattern)
            .fetch_all(pool)
            .await
            .context("failed to query tf_http_states from PostgreSQL")?
        }
        None => sqlx::query(
            "SELECT resource_key, state
             FROM tf_http_states
             ORDER BY resource_key ASC",
        )
        .fetch_all(pool)
        .await
        .context("failed to query tf_http_states from PostgreSQL")?,
    };

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let resource_key: String = row.try_get("resource_key")?;
        let state: Value = row.try_get("state")?;
        out.push(PgStateRow {
            resource_key,
            state,
        });
    }
    Ok(out)
}

async fn fetch_pg_locks(pool: &sqlx::PgPool, prefix: Option<&str>) -> Result<Vec<PgLockRow>> {
    let rows = match prefix {
        Some(p) => {
            let pattern = format!("{}%", escape_like(p));
            sqlx::query(
                "SELECT resource_key, lock_id, lock_info
                 FROM tf_http_locks
                 WHERE resource_key LIKE $1 ESCAPE '\\'
                 ORDER BY resource_key ASC",
            )
            .bind(pattern)
            .fetch_all(pool)
            .await
            .context("failed to query tf_http_locks from PostgreSQL")?
        }
        None => sqlx::query(
            "SELECT resource_key, lock_id, lock_info
             FROM tf_http_locks
             ORDER BY resource_key ASC",
        )
        .fetch_all(pool)
        .await
        .context("failed to query tf_http_locks from PostgreSQL")?,
    };

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let resource_key: String = row.try_get("resource_key")?;
        let lock_id: String = row.try_get("lock_id")?;
        let lock_info: Value = row.try_get("lock_info")?;
        out.push(PgLockRow {
            resource_key,
            lock_id,
            lock_info,
        });
    }
    Ok(out)
}

enum StateOutcome {
    SkippedExisting,
    SkippedAlreadyEncrypted,
    EncryptedImported { verified: bool },
    PassthroughImported,
    PlainImported,
}

fn apply_outcome(report: &mut MigrationReport, outcome: StateOutcome) {
    match outcome {
        StateOutcome::SkippedExisting => report.states_skipped_existing += 1,
        StateOutcome::SkippedAlreadyEncrypted => report.states_skipped_already_encrypted += 1,
        StateOutcome::EncryptedImported { verified } => {
            report.states_encrypted_imported += 1;
            if verified {
                report.states_verified += 1;
            }
        }
        StateOutcome::PassthroughImported => report.states_passthrough_imported += 1,
        StateOutcome::PlainImported => report.states_plain_imported += 1,
    }
}

/// Core bounded-concurrency migration pipeline (source-agnostic for full unit testability).
///
/// Streams encrypt -> write -> verify per state with at most `concurrency` tasks in flight,
/// keeping memory usage O(concurrency) and parallelizing both PBKDF2 encryption and `--verify`.
pub async fn migrate_records(
    states: Vec<PgStateRow>,
    locks: Vec<PgLockRow>,
    store: &StoolapStore,
    opts: MigrateOptions,
) -> Result<MigrationReport> {
    let started = Instant::now();
    if let Some(ref enc) = opts.encryption {
        enc.validate()
            .context("invalid OpenTofu encryption settings")?;
    }

    let mut report = MigrationReport {
        states_scanned: states.len(),
        ..Default::default()
    };

    let concurrency = opts.concurrency.max(1);
    let enc_cfg = opts.encryption.clone().map(Arc::new);
    let mut join_set: JoinSet<Result<StateOutcome>> = JoinSet::new();

    for row in states {
        while join_set.len() >= concurrency {
            if let Some(res) = join_set.join_next().await {
                apply_outcome(&mut report, res??);
            }
        }

        let store = store.clone();
        let enc_cfg = enc_cfg.clone();
        let on_existing = opts.on_existing;
        let already_encrypted = opts.already_encrypted;
        let dry_run = opts.dry_run;
        let verify = opts.verify;

        join_set.spawn(async move {
            process_state_row(
                row,
                store,
                enc_cfg,
                on_existing,
                already_encrypted,
                dry_run,
                verify,
            )
            .await
        });
    }

    while let Some(res) = join_set.join_next().await {
        apply_outcome(&mut report, res??);
    }

    for lock in locks {
        let lock_info_json = serde_json::to_string(&lock.lock_info)?;
        let imported = write_lock_with_policy(
            store,
            lock.resource_key,
            lock.lock_id,
            lock_info_json,
            opts.on_existing,
            opts.dry_run,
        )
        .await?;
        if imported {
            report.locks_imported += 1;
        }
    }

    report.elapsed_ms = started.elapsed().as_millis();
    Ok(report)
}

async fn process_state_row(
    row: PgStateRow,
    store: StoolapStore,
    enc_cfg: Option<Arc<EncryptionConfig>>,
    on_existing: OnExisting,
    already_encrypted: AlreadyEncryptedPolicy,
    dry_run: bool,
    verify: bool,
) -> Result<StateOutcome> {
    let key = row.resource_key;
    let exists = store.state_exists(key.clone()).await?;
    if exists {
        match on_existing {
            OnExisting::Skip => return Ok(StateOutcome::SkippedExisting),
            OnExisting::Fail => {
                bail!(
                    "destination key '{key}' already exists in Stoolap (use --on-existing overwrite|skip)"
                );
            }
            OnExisting::Overwrite => {}
        }
    }

    if is_encrypted_state(&row.state) {
        return match already_encrypted {
            AlreadyEncryptedPolicy::Skip => Ok(StateOutcome::SkippedAlreadyEncrypted),
            AlreadyEncryptedPolicy::Fail => {
                bail!(
                    "state '{key}' is already encrypted (use --already-encrypted passthrough|skip)"
                )
            }
            AlreadyEncryptedPolicy::Passthrough => {
                let payload_json = serde_json::to_string(&row.state)?;
                if !dry_run
                    && !write_state_with_policy(&store, &key, &payload_json, on_existing).await?
                {
                    return Ok(StateOutcome::SkippedExisting);
                }
                warn!(
                    resource_key = %key,
                    dry_run,
                    "imported already-encrypted state as-is (passthrough)"
                );
                Ok(StateOutcome::PassthroughImported)
            }
        };
    }

    match enc_cfg {
        Some(cfg) => {
            let cfg_for_enc = cfg.clone();
            let key_for_enc = key.clone();
            let (original_plain, payload_json) = tokio::task::spawn_blocking(move || {
                let encrypted = encrypt_state(&row.state, &cfg_for_enc)
                    .with_context(|| format!("failed to encrypt state '{key_for_enc}'"))?;
                let payload_json = serde_json::to_string(&encrypted)?;
                Ok::<_, anyhow::Error>((row.state, payload_json))
            })
            .await??;

            if !dry_run
                && !write_state_with_policy(&store, &key, &payload_json, on_existing).await?
            {
                return Ok(StateOutcome::SkippedExisting);
            }

            let verified = if verify {
                let stored_value: Value = if dry_run {
                    serde_json::from_str(&payload_json)?
                } else {
                    store.get_state_value(&key).await?.ok_or_else(|| {
                        anyhow!("verification failed: key '{key}' missing after write")
                    })?
                };
                let decrypted =
                    tokio::task::spawn_blocking(move || decrypt_state(&stored_value, &cfg))
                        .await??;
                if decrypted != original_plain {
                    bail!("verification failed for '{key}': decrypted JSON mismatch");
                }
                true
            } else {
                false
            };

            info!(resource_key = %key, dry_run, "migrated encrypted state");
            Ok(StateOutcome::EncryptedImported { verified })
        }
        None => {
            let payload_json = serde_json::to_string(&row.state)?;
            if !dry_run
                && !write_state_with_policy(&store, &key, &payload_json, on_existing).await?
            {
                return Ok(StateOutcome::SkippedExisting);
            }
            info!(resource_key = %key, dry_run, "migrated plaintext state");
            Ok(StateOutcome::PlainImported)
        }
    }
}

/// Returns `true` if the state was written, or `false` if skipped due to `OnExisting::Skip`.
async fn write_state_with_policy(
    store: &StoolapStore,
    key: &str,
    payload_json: &str,
    on_existing: OnExisting,
) -> Result<bool> {
    match on_existing {
        OnExisting::Overwrite => {
            store.upsert_state_raw(key, payload_json).await?;
            Ok(true)
        }
        OnExisting::Skip => Ok(store
            .insert_state_if_absent(key.to_string(), payload_json.to_string())
            .await?),
        OnExisting::Fail => {
            let inserted = store
                .insert_state_if_absent(key.to_string(), payload_json.to_string())
                .await?;
            if !inserted {
                bail!("destination key '{key}' already exists in Stoolap");
            }
            Ok(true)
        }
    }
}

async fn write_lock_with_policy(
    store: &StoolapStore,
    key: String,
    lock_id: String,
    lock_info_json: String,
    on_existing: OnExisting,
    dry_run: bool,
) -> Result<bool> {
    if dry_run {
        let exists = store.get_lock_raw(&key).await?.is_some();
        return match (exists, on_existing) {
            (true, OnExisting::Skip) => Ok(false),
            (true, OnExisting::Fail) => {
                bail!("destination lock '{key}' already exists in Stoolap");
            }
            _ => Ok(true),
        };
    }

    match on_existing {
        OnExisting::Overwrite => {
            store.upsert_lock_raw(key, lock_id, lock_info_json).await?;
            Ok(true)
        }
        OnExisting::Skip => Ok(store
            .insert_lock_if_absent(key, lock_id, lock_info_json)
            .await?),
        OnExisting::Fail => {
            let inserted = store
                .insert_lock_if_absent(key.clone(), lock_id, lock_info_json)
                .await?;
            if !inserted {
                bail!("destination lock '{key}' already exists in Stoolap");
            }
            Ok(true)
        }
    }
}

fn escape_like(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use zeroize::Zeroizing;

    use super::*;
    use crate::crypto::{
        DEFAULT_KEY_LENGTH, DEFAULT_SALT_LENGTH, MIN_PBKDF2_ITERATIONS, Pbkdf2Hash,
    };

    fn enc_cfg() -> EncryptionConfig {
        EncryptionConfig {
            passphrase: Zeroizing::new("correct-horse-battery-staple".to_string()),
            key_provider_name: "default".to_string(),
            encrypted_metadata_alias: None,
            iterations: MIN_PBKDF2_ITERATIONS,
            salt_length: DEFAULT_SALT_LENGTH,
            key_length: DEFAULT_KEY_LENGTH,
            hash_function: Pbkdf2Hash::Sha512,
            aad: Vec::new(),
        }
    }

    #[tokio::test]
    async fn migrates_encrypts_and_verifies_multiple_states_in_parallel() {
        let store = StoolapStore::open_in_memory().unwrap();
        let rows = vec![
            PgStateRow {
                resource_key: "/state/prod".into(),
                state: json!({
                    "version": 4,
                    "terraform_version": "1.13.9",
                    "serial": 10,
                    "lineage": "lin-prod",
                    "outputs": {"db": {"value": "secret-prod", "type": "string"}},
                    "resources": []
                }),
            },
            PgStateRow {
                resource_key: "/state/staging".into(),
                state: json!({
                    "version": 4,
                    "terraform_version": "1.13.9",
                    "serial": 3,
                    "lineage": "lin-staging",
                    "outputs": {},
                    "resources": []
                }),
            },
            PgStateRow {
                resource_key: "/state/already-enc".into(),
                state: json!({
                    "encryption_version": "v0",
                    "serial": 1,
                    "lineage": "lin-enc",
                    "meta": {},
                    "encrypted_data": "AAAA"
                }),
            },
        ];

        let cfg = enc_cfg();
        let report = migrate_records(
            rows.clone(),
            vec![PgLockRow {
                resource_key: "/state/prod".into(),
                lock_id: "lock-abc".into(),
                lock_info: json!({"ID": "lock-abc", "Who": "ci"}),
            }],
            &store,
            MigrateOptions {
                encryption: Some(cfg.clone()),
                on_existing: OnExisting::Skip,
                already_encrypted: AlreadyEncryptedPolicy::Passthrough,
                include_locks: true,
                dry_run: false,
                verify: true,
                concurrency: 4,
            },
        )
        .await
        .unwrap();

        assert_eq!(report.states_scanned, 3);
        assert_eq!(report.states_encrypted_imported, 2);
        assert_eq!(report.states_passthrough_imported, 1);
        assert_eq!(report.states_verified, 2);
        assert_eq!(report.locks_imported, 1);

        // Stored state in Stoolap must be encrypted and decrypt back to original
        let stored_prod = store.get_state_value("/state/prod").await.unwrap().unwrap();
        assert!(is_encrypted_state(&stored_prod));
        assert_eq!(decrypt_state(&stored_prod, &cfg).unwrap(), rows[0].state);

        // Re-running with OnExisting::Skip is idempotent
        let rerun = migrate_records(
            rows,
            vec![],
            &store,
            MigrateOptions {
                encryption: Some(cfg),
                on_existing: OnExisting::Skip,
                already_encrypted: AlreadyEncryptedPolicy::Passthrough,
                include_locks: false,
                dry_run: false,
                verify: false,
                concurrency: 2,
            },
        )
        .await
        .unwrap();
        assert_eq!(rerun.states_skipped_existing, 3);
        assert_eq!(rerun.states_encrypted_imported, 0);
    }

    #[tokio::test]
    async fn dry_run_does_not_write_to_stoolap() {
        let store = StoolapStore::open_in_memory().unwrap();
        let report = migrate_records(
            vec![PgStateRow {
                resource_key: "/state/dry".into(),
                state: json!({"version": 4, "serial": 1, "lineage": "l1"}),
            }],
            vec![],
            &store,
            MigrateOptions {
                encryption: Some(enc_cfg()),
                on_existing: OnExisting::Skip,
                already_encrypted: AlreadyEncryptedPolicy::Passthrough,
                include_locks: false,
                dry_run: true,
                verify: true,
                concurrency: 2,
            },
        )
        .await
        .unwrap();

        assert_eq!(report.states_encrypted_imported, 1);
        assert_eq!(report.states_verified, 1);
        assert!(store.get_state_raw("/state/dry").await.unwrap().is_none());
    }
}
