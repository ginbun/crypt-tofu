use std::{
    io::{self, Read},
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Parser, Subcommand};
use serde_json::Value;
use tracing::info;
use zeroize::Zeroizing;

use crate::{
    app::{AppState, DEFAULT_MAX_BODY_BYTES, build_router},
    config::{BasicAuth, ServerConfig},
    crypto::{
        DEFAULT_KEY_LENGTH, DEFAULT_PBKDF2_ITERATIONS, DEFAULT_SALT_LENGTH, EncryptionConfig,
        Pbkdf2Hash, decrypt_state, encrypt_state, is_encrypted_state,
    },
    migrate::{AlreadyEncryptedPolicy, MigrateOptions, OnExisting, migrate_from_postgres},
    store::{DEFAULT_STATE_HISTORY_LIMIT, RollbackResult, StateStore, StoolapStore},
};

const DEFAULT_STOOLAP_DSN: &str = "file://./data/tf-backend?sync=full";

#[derive(Parser, Debug)]
#[command(
    name = "crypt-tofu",
    version,
    about = "CryptTofu: Terraform/OpenTofu HTTP state backend on Stoolap with OpenTofu-encrypted PG migration",
    args_conflicts_with_subcommands = true
)]
pub struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    #[command(flatten)]
    serve: ServeArgs,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the Terraform/OpenTofu HTTP state backend server (default when no subcommand is given)
    Serve(ServeArgs),
    /// Migrate states (and optionally locks) from PostgreSQL (tf-http-mysql-backend) into Stoolap with OpenTofu encryption
    Migrate(MigrateArgs),
    /// Inspect stored states and locks in Stoolap (optionally verify decryption with passphrase)
    Inspect(InspectArgs),
    /// List historical versions of stored states (or dump a specific version's JSON)
    Versions(VersionsArgs),
    /// Roll back a state to a previous historical version
    Rollback(RollbackArgs),
    /// Encrypt a plaintext state JSON file (or stdin) into OpenTofu v0 encrypted format
    Encrypt(CryptoIoArgs),
    /// Decrypt an OpenTofu v0 encrypted state JSON file (or stdin) into plaintext JSON
    Decrypt(CryptoIoArgs),
}

#[derive(Args, Debug, Clone)]
struct ServeArgs {
    /// Listen address for the HTTP backend
    #[arg(long, env = "LISTEN_ADDR", default_value = "0.0.0.0:8080")]
    listen_addr: SocketAddr,

    /// Stoolap DSN (e.g. file://./data/tf-backend?sync=full or memory://)
    #[arg(long, env = "STOOLAP_DSN", default_value = DEFAULT_STOOLAP_DSN)]
    stoolap_dsn: String,

    /// Optional HTTP Basic Auth username (must be set together with password)
    #[arg(long, env = "HTTP_BASIC_USERNAME")]
    basic_username: Option<String>,

    /// Optional HTTP Basic Auth password (must be set together with username)
    #[arg(long, env = "HTTP_BASIC_PASSWORD")]
    basic_password: Option<String>,

    /// Maximum HTTP request body size in bytes (default 64 MiB)
    #[arg(long, env = "MAX_BODY_BYTES", default_value_t = DEFAULT_MAX_BODY_BYTES)]
    max_body_bytes: usize,

    /// Reject plaintext state uploads lacking OpenTofu `encryption_version`
    #[arg(long, env = "ENFORCE_ENCRYPTED_STATE", default_value_t = false)]
    enforce_encrypted_state: bool,

    /// Maximum number of historical versions retained per state key (0 disables history)
    #[arg(
        long,
        env = "STATE_HISTORY_LIMIT",
        default_value_t = DEFAULT_STATE_HISTORY_LIMIT
    )]
    state_history_limit: usize,
}

#[derive(Args, Debug, Clone)]
struct CryptoArgs {
    /// Passphrase for OpenTofu pbkdf2 key_provider (min 16 characters)
    #[arg(long, env = "TOFU_ENCRYPTION_PASSPHRASE")]
    passphrase: Option<String>,

    /// Name of the pbkdf2 key_provider in OpenTofu HCL (`key_provider.pbkdf2.<name>`)
    #[arg(long, env = "TOFU_KEY_PROVIDER_NAME", default_value = "default")]
    key_provider_name: String,

    /// Optional `encrypted_metadata_alias` matching OpenTofu configuration
    #[arg(long, env = "TOFU_METADATA_ALIAS")]
    metadata_alias: Option<String>,

    /// PBKDF2 iterations (OpenTofu min: 200000, default: 600000)
    #[arg(long, env = "TOFU_PBKDF2_ITERATIONS", default_value_t = DEFAULT_PBKDF2_ITERATIONS)]
    iterations: u32,

    /// PBKDF2 salt length in bytes (default: 32)
    #[arg(long, env = "TOFU_PBKDF2_SALT_LENGTH", default_value_t = DEFAULT_SALT_LENGTH)]
    salt_length: usize,

    /// Derived AES-GCM key length in bytes: 16, 24, or 32 (default: 32)
    #[arg(long, env = "TOFU_PBKDF2_KEY_LENGTH", default_value_t = DEFAULT_KEY_LENGTH)]
    key_length: usize,

    /// PBKDF2 hash function: sha256 or sha512 (default: sha512)
    #[arg(long, env = "TOFU_PBKDF2_HASH", default_value = "sha512")]
    hash_function: Pbkdf2Hash,

    /// Optional Additional Authenticated Data (UTF-8 string) for AES-GCM
    #[arg(long, env = "TOFU_AES_GCM_AAD")]
    aad: Option<String>,
}

impl CryptoArgs {
    fn into_config(self) -> Result<EncryptionConfig> {
        let passphrase = self.passphrase.ok_or_else(|| {
            anyhow!("passphrase is required (pass --passphrase or set TOFU_ENCRYPTION_PASSPHRASE)")
        })?;
        let cfg = EncryptionConfig {
            passphrase: Zeroizing::new(passphrase),
            key_provider_name: self.key_provider_name,
            encrypted_metadata_alias: self.metadata_alias,
            iterations: self.iterations,
            salt_length: self.salt_length,
            key_length: self.key_length,
            hash_function: self.hash_function,
            aad: self.aad.map(String::into_bytes).unwrap_or_default(),
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

#[derive(Args, Debug)]
struct MigrateArgs {
    /// Source PostgreSQL connection URL from tf-http-mysql-backend
    #[arg(long, env = "PG_DATABASE_URL")]
    pg_url: String,

    /// Target Stoolap DSN
    #[arg(long, env = "STOOLAP_DSN", default_value = DEFAULT_STOOLAP_DSN)]
    stoolap_dsn: String,

    #[command(flatten)]
    crypto: CryptoArgs,

    /// Import states without encrypting (plaintext migration)
    #[arg(long, default_value_t = false)]
    no_encrypt: bool,

    /// Only migrate resource keys starting with this prefix (e.g. /state/prod)
    #[arg(long)]
    prefix: Option<String>,

    /// Policy when a resource key already exists in Stoolap
    #[arg(long, value_enum, default_value_t = OnExisting::Skip)]
    on_existing: OnExisting,

    /// Policy when a source PG state is already OpenTofu-encrypted
    #[arg(long, value_enum, default_value_t = AlreadyEncryptedPolicy::Passthrough)]
    already_encrypted: AlreadyEncryptedPolicy,

    /// Also migrate active locks from tf_http_locks
    #[arg(long, default_value_t = false)]
    include_locks: bool,

    /// Simulate migration & encryption without writing to Stoolap
    #[arg(long, default_value_t = false)]
    dry_run: bool,

    /// Read back and decrypt every encrypted state to verify round-trip integrity
    #[arg(long, default_value_t = false)]
    verify: bool,

    /// Parallel workers for CPU-intensive PBKDF2 key derivation (default: CPU count)
    #[arg(long)]
    concurrency: Option<usize>,

    /// OpenTofu aes_gcm method name for the printed HCL snippet
    #[arg(long, default_value = "default")]
    method_name: String,
}

#[derive(Args, Debug)]
struct InspectArgs {
    /// Stoolap DSN to inspect
    #[arg(long, env = "STOOLAP_DSN", default_value = DEFAULT_STOOLAP_DSN)]
    stoolap_dsn: String,

    #[command(flatten)]
    crypto: CryptoArgs,
}

#[derive(Args, Debug)]
struct VersionsArgs {
    /// Resource key to inspect history for (e.g. /state/prod). Lists all keys if omitted.
    #[arg(value_name = "RESOURCE_KEY")]
    resource_key: Option<String>,

    /// Stoolap DSN
    #[arg(long, env = "STOOLAP_DSN", default_value = DEFAULT_STOOLAP_DSN)]
    stoolap_dsn: String,

    /// Maximum number of historical versions to display
    #[arg(long)]
    limit: Option<usize>,

    /// Print the raw JSON payload of a specific version number to stdout
    #[arg(long, requires = "resource_key")]
    show: Option<i64>,
}

#[derive(Args, Debug)]
struct RollbackArgs {
    /// Resource key to roll back (e.g. /state/prod)
    #[arg(value_name = "RESOURCE_KEY")]
    resource_key: String,

    /// Version number to restore (defaults to the latest historical version)
    #[arg(long, short = 'v')]
    version: Option<i64>,

    /// Stoolap DSN
    #[arg(long, env = "STOOLAP_DSN", default_value = DEFAULT_STOOLAP_DSN)]
    stoolap_dsn: String,

    /// Maximum number of historical versions retained per state key (0 disables history)
    #[arg(
        long,
        env = "STATE_HISTORY_LIMIT",
        default_value_t = DEFAULT_STATE_HISTORY_LIMIT
    )]
    state_history_limit: usize,

    /// Allow rollback even if the resource key currently holds an active lock
    #[arg(long, default_value_t = false)]
    force: bool,

    /// Preview which version would be restored without modifying Stoolap
    #[arg(long, default_value_t = false)]
    dry_run: bool,
}

#[derive(Args, Debug)]
struct CryptoIoArgs {
    /// Input JSON file path (reads from stdin if omitted or '-')
    #[arg(short, long)]
    input: Option<PathBuf>,

    /// Output JSON file path (writes to stdout if omitted or '-')
    #[arg(short, long)]
    output: Option<PathBuf>,

    #[command(flatten)]
    crypto: CryptoArgs,
}

pub async fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        None => run_serve(cli.serve).await,
        Some(Command::Serve(args)) => run_serve(args).await,
        Some(Command::Migrate(args)) => run_migrate(args).await,
        Some(Command::Inspect(args)) => run_inspect(args).await,
        Some(Command::Versions(args)) => run_versions(args).await,
        Some(Command::Rollback(args)) => run_rollback(args).await,
        Some(Command::Encrypt(args)) => run_crypto_io(args, true),
        Some(Command::Decrypt(args)) => run_crypto_io(args, false),
    }
}

async fn run_serve(args: ServeArgs) -> Result<()> {
    let basic_auth = BasicAuth::from_options(args.basic_username, args.basic_password)?;
    let cfg = ServerConfig {
        listen_addr: args.listen_addr,
        stoolap_dsn: args.stoolap_dsn,
        basic_auth,
        max_body_bytes: args.max_body_bytes,
        enforce_encrypted_state: args.enforce_encrypted_state,
        state_history_limit: args.state_history_limit,
    };

    let store = Arc::new(
        StoolapStore::open_with_history_limit(&cfg.stoolap_dsn, cfg.state_history_limit)
            .with_context(|| format!("failed to open Stoolap database '{}'", cfg.stoolap_dsn))?,
    );

    let app = build_router(
        AppState {
            store: store.clone() as Arc<dyn StateStore>,
            basic_auth: cfg.basic_auth,
            enforce_encrypted_state: cfg.enforce_encrypted_state,
        },
        cfg.max_body_bytes,
    );

    let listener = tokio::net::TcpListener::bind(cfg.listen_addr).await?;
    info!(
        listen_addr = %cfg.listen_addr,
        stoolap_dsn = %cfg.stoolap_dsn,
        enforce_encrypted_state = cfg.enforce_encrypted_state,
        state_history_limit = cfg.state_history_limit,
        "crypt-tofu listening",
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    info!("shutting down Stoolap engine cleanly");
    if let Err(err) = store.close() {
        tracing::warn!(%err, "failed to close Stoolap database cleanly");
    }
    Ok(())
}

async fn run_migrate(args: MigrateArgs) -> Result<()> {
    let encryption = if args.no_encrypt {
        None
    } else {
        Some(args.crypto.into_config()?)
    };

    let store = StoolapStore::open(&args.stoolap_dsn)
        .with_context(|| format!("failed to open Stoolap database '{}'", args.stoolap_dsn))?;

    let default_concurrency = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4);

    let report = migrate_from_postgres(
        &args.pg_url,
        &store,
        args.prefix.as_deref(),
        MigrateOptions {
            encryption: encryption.clone(),
            on_existing: args.on_existing,
            already_encrypted: args.already_encrypted,
            include_locks: args.include_locks,
            dry_run: args.dry_run,
            verify: args.verify,
            concurrency: args.concurrency.unwrap_or(default_concurrency),
        },
    )
    .await?;

    store.close()?;

    println!("\nMigration Summary ({}ms):", report.elapsed_ms);
    if args.dry_run {
        println!("  Mode:                       DRY RUN (no changes written)");
    }
    println!("  States scanned (PG):        {}", report.states_scanned);
    println!(
        "  States encrypted & imported:{}",
        report.states_encrypted_imported
    );
    println!(
        "  States passthrough:         {}",
        report.states_passthrough_imported
    );
    println!(
        "  States plaintext imported:  {}",
        report.states_plain_imported
    );
    println!(
        "  States skipped (existing):  {}",
        report.states_skipped_existing
    );
    println!(
        "  States skipped (encrypted): {}",
        report.states_skipped_already_encrypted
    );
    if args.verify {
        println!("  States verified (decrypt):  {}", report.states_verified);
    }
    if args.include_locks {
        println!("  Locks imported:             {}", report.locks_imported);
    }

    if let Some(cfg) = encryption {
        println!("\nMatching OpenTofu encryption configuration:\n");
        println!("{}", cfg.render_tofu_hcl(&args.method_name));
    }

    Ok(())
}

async fn run_inspect(args: InspectArgs) -> Result<()> {
    let store = StoolapStore::open(&args.stoolap_dsn)
        .with_context(|| format!("failed to open Stoolap database '{}'", args.stoolap_dsn))?;

    let states = store.list_states().await?;
    let locks = store.list_locks().await?;

    let verify_cfg = if args.crypto.passphrase.is_some() {
        Some(Arc::new(args.crypto.into_config()?))
    } else {
        None
    };

    println!("States ({}):", states.len());
    for s in &states {
        let enc_label = s.encryption_version.as_deref().unwrap_or("plaintext");
        let serial_label = s
            .serial
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".to_string());
        let lineage_label = s.lineage.as_deref().unwrap_or("-");

        let verify_suffix = if let Some(ref cfg) = verify_cfg {
            if s.encryption_version.is_some() {
                match store.get_state_value(&s.resource_key).await? {
                    Some(raw) => {
                        let cfg = cfg.clone();
                        match tokio::task::spawn_blocking(move || decrypt_state(&raw, &cfg)).await?
                        {
                            Ok(_) => " [decrypt: OK]",
                            Err(_) => " [decrypt: FAIL]",
                        }
                    }
                    None => " [missing]",
                }
            } else {
                " [plaintext]"
            }
        } else {
            ""
        };

        println!(
            "  {}  mode={}  serial={}  lineage={}  updated_at={}{}",
            s.resource_key, enc_label, serial_label, lineage_label, s.updated_at, verify_suffix
        );
    }

    println!("\nLocks ({}):", locks.len());
    for l in &locks {
        println!(
            "  {}  lock_id={}  updated_at={}",
            l.resource_key, l.lock_id, l.updated_at
        );
    }

    store.close()?;
    Ok(())
}

async fn run_versions(args: VersionsArgs) -> Result<()> {
    let store = StoolapStore::open(&args.stoolap_dsn)
        .with_context(|| format!("failed to open Stoolap database '{}'", args.stoolap_dsn))?;

    if let Some(version) = args.show {
        let key = args
            .resource_key
            .as_deref()
            .ok_or_else(|| anyhow!("resource key is required when using --show"))?;
        let raw = store.get_state_version_raw(key, version).await?;
        store.close()?;
        match raw {
            Some(json_str) => {
                println!("{json_str}");
                return Ok(());
            }
            None => bail!("version {version} not found for resource key '{key}'"),
        }
    }

    if let Some(ref key) = args.resource_key {
        match store.get_state_summary(key).await? {
            Some(cur) => {
                let mode = cur.encryption_version.as_deref().unwrap_or("plaintext");
                let serial = cur
                    .serial
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".to_string());
                let lineage = cur.lineage.as_deref().unwrap_or("-");
                println!(
                    "Current state for {}:\n  mode={}  serial={}  lineage={}  updated_at={}\n",
                    cur.resource_key, mode, serial, lineage, cur.updated_at
                );
            }
            None => {
                println!("Current state for {key}: <none>\n");
            }
        }
    }

    let versions = store
        .list_state_versions(args.resource_key.as_deref(), args.limit)
        .await?;
    store.close()?;

    println!("Historical versions ({}):", versions.len());
    for v in &versions {
        let mode = v.encryption_version.as_deref().unwrap_or("plaintext");
        let serial = v
            .serial
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".to_string());
        let lineage = v.lineage.as_deref().unwrap_or("-");
        println!(
            "  {}  v{}  op={}  mode={}  serial={}  lineage={}  created_at={}",
            v.resource_key, v.version, v.operation, mode, serial, lineage, v.created_at
        );
    }

    Ok(())
}

async fn run_rollback(args: RollbackArgs) -> Result<()> {
    let store = StoolapStore::open_with_history_limit(&args.stoolap_dsn, args.state_history_limit)
        .with_context(|| format!("failed to open Stoolap database '{}'", args.stoolap_dsn))?;

    let target_version = match args.version {
        Some(v) => v,
        None => match store.latest_state_version(&args.resource_key).await? {
            Some(v) => v,
            None => {
                store.close()?;
                bail!(
                    "no historical versions found for resource key '{}'",
                    args.resource_key
                );
            }
        },
    };

    if args.dry_run {
        if !args.force
            && let Some(lock_info) = store.get_lock_raw(&args.resource_key).await?
        {
            store.close()?;
            bail!(
                "resource key '{}' is currently locked ({}); pass --force to override",
                args.resource_key,
                lock_info
            );
        }
        let exists = store
            .get_state_version_raw(&args.resource_key, target_version)
            .await?
            .is_some();
        store.close()?;
        if !exists {
            bail!(
                "version {target_version} not found for resource key '{}'",
                args.resource_key
            );
        }
        println!(
            "DRY RUN: would roll back '{}' to version v{}",
            args.resource_key, target_version
        );
        return Ok(());
    }

    let result = store
        .rollback_state_version(&args.resource_key, target_version, args.force)
        .await?;
    store.close()?;

    match result {
        RollbackResult::RolledBack {
            restored_version,
            archived_version,
        } => match archived_version {
            Some(prev) => println!(
                "Rolled back '{}' to version v{} (previous live state archived as v{})",
                args.resource_key, restored_version, prev
            ),
            None => println!(
                "Rolled back '{}' to version v{}",
                args.resource_key, restored_version
            ),
        },
        RollbackResult::VersionNotFound => bail!(
            "version {target_version} not found for resource key '{}'",
            args.resource_key
        ),
        RollbackResult::Locked(lock_info) => bail!(
            "resource key '{}' is currently locked ({}); pass --force to override",
            args.resource_key,
            lock_info
        ),
    }

    Ok(())
}

fn run_crypto_io(args: CryptoIoArgs, do_encrypt: bool) -> Result<()> {
    let cfg = args.crypto.into_config()?;

    let input_str = match args.input.as_deref() {
        Some(p) if p.as_os_str() != "-" => std::fs::read_to_string(p)
            .with_context(|| format!("failed to read input file '{}'", p.display()))?,
        _ => {
            let mut buf = String::new();
            io::stdin().read_to_string(&mut buf)?;
            buf
        }
    };

    let value: Value = serde_json::from_str(&input_str).context("input is not valid JSON")?;

    let result = if do_encrypt {
        if is_encrypted_state(&value) {
            bail!("input state is already encrypted");
        }
        encrypt_state(&value, &cfg)?
    } else {
        if !is_encrypted_state(&value) {
            bail!("input state is not an OpenTofu encrypted payload");
        }
        decrypt_state(&value, &cfg)?
    };

    let rendered = serde_json::to_string_pretty(&result)?;
    match args.output.as_deref() {
        Some(p) if p.as_os_str() != "-" => std::fs::write(p, format!("{rendered}\n"))
            .with_context(|| format!("failed to write output file '{}'", p.display()))?,
        _ => println!("{rendered}"),
    }

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_rejects_serve_flags_placed_before_subcommand() {
        // Valid: default serve without subcommand
        let default_cli =
            Cli::try_parse_from(["crypt-tofu", "--listen-addr", "127.0.0.1:9000"]).unwrap();
        assert!(default_cli.command.is_none());
        assert_eq!(default_cli.serve.listen_addr.port(), 9000);

        // Valid: explicit serve subcommand with flags after subcommand
        let sub_cli =
            Cli::try_parse_from(["crypt-tofu", "serve", "--listen-addr", "127.0.0.1:9001"])
                .unwrap();
        match sub_cli.command {
            Some(Command::Serve(args)) => assert_eq!(args.listen_addr.port(), 9001),
            other => panic!("expected Serve subcommand, got {other:?}"),
        }

        // Invalid: flags before `serve` must error rather than being silently ignored
        let conflict =
            Cli::try_parse_from(["crypt-tofu", "--listen-addr", "127.0.0.1:9002", "serve"]);
        assert!(conflict.is_err());
    }

    #[test]
    fn cli_parses_history_limit_versions_and_rollback_subcommands() {
        let serve_cli =
            Cli::try_parse_from(["crypt-tofu", "serve", "--state-history-limit", "25"]).unwrap();
        match serve_cli.command {
            Some(Command::Serve(args)) => assert_eq!(args.state_history_limit, 25),
            other => panic!("expected Serve subcommand, got {other:?}"),
        }

        let versions_cli = Cli::try_parse_from([
            "crypt-tofu",
            "versions",
            "/state/prod",
            "--limit",
            "10",
            "--show",
            "2",
        ])
        .unwrap();
        match versions_cli.command {
            Some(Command::Versions(args)) => {
                assert_eq!(args.resource_key.as_deref(), Some("/state/prod"));
                assert_eq!(args.limit, Some(10));
                assert_eq!(args.show, Some(2));
            }
            other => panic!("expected Versions subcommand, got {other:?}"),
        }

        // --show requires a resource key
        let show_without_key = Cli::try_parse_from(["crypt-tofu", "versions", "--show", "2"]);
        assert!(show_without_key.is_err());

        let rollback_cli = Cli::try_parse_from([
            "crypt-tofu",
            "rollback",
            "/state/prod",
            "--version",
            "3",
            "--force",
            "--dry-run",
            "--state-history-limit",
            "15",
        ])
        .unwrap();
        match rollback_cli.command {
            Some(Command::Rollback(args)) => {
                assert_eq!(args.resource_key, "/state/prod");
                assert_eq!(args.version, Some(3));
                assert!(args.force);
                assert!(args.dry_run);
                assert_eq!(args.state_history_limit, 15);
            }
            other => panic!("expected Rollback subcommand, got {other:?}"),
        }
    }
}
