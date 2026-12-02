use std::{process::Command, sync::Arc};

use serde_json::json;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use crypt_tofu::{
    app::{AppState, DEFAULT_MAX_BODY_BYTES, build_router},
    config::BasicAuth,
    crypto::{
        DEFAULT_KEY_LENGTH, DEFAULT_SALT_LENGTH, EncryptionConfig, MIN_PBKDF2_ITERATIONS,
        Pbkdf2Hash, decrypt_state, is_encrypted_state,
    },
    migrate::{AlreadyEncryptedPolicy, MigrateOptions, OnExisting, PgStateRow, migrate_records},
    store::{StateStore, StoolapStore},
};

#[tokio::test]
async fn real_opentofu_reads_and_updates_migrated_encrypted_state_over_http() {
    if Command::new("tofu").arg("--version").output().is_err() {
        eprintln!("skipping tofu E2E test: `tofu` binary not found on PATH");
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("stoolap-db");
    let dsn = format!("file://{}?sync=full", db_path.display());
    let store = Arc::new(StoolapStore::open(&dsn).unwrap());

    let passphrase = "correct-horse-battery-staple-e2e";
    let enc_cfg = EncryptionConfig {
        passphrase: Zeroizing::new(passphrase.to_string()),
        key_provider_name: "migrated_kp".to_string(),
        encrypted_metadata_alias: None,
        iterations: MIN_PBKDF2_ITERATIONS,
        salt_length: DEFAULT_SALT_LENGTH,
        key_length: DEFAULT_KEY_LENGTH,
        hash_function: Pbkdf2Hash::Sha512,
        aad: Vec::new(),
    };

    // Simulate an unencrypted state migrated out of tf-http-mysql-backend's PostgreSQL table
    let pg_plain_state = json!({
        "version": 4,
        "terraform_version": "1.13.9",
        "serial": 1,
        "lineage": "e2e-lineage-0000-1111-2222-333344445555",
        "outputs": {
            "greeting": {
                "value": "hello-from-pg",
                "type": "string"
            }
        },
        "resources": [],
        "check_results": null
    });

    let report = migrate_records(
        vec![PgStateRow {
            resource_key: "/state/prod".to_string(),
            state: pg_plain_state,
        }],
        vec![],
        &store,
        MigrateOptions {
            encryption: Some(enc_cfg.clone()),
            on_existing: OnExisting::Overwrite,
            already_encrypted: AlreadyEncryptedPolicy::Fail,
            include_locks: false,
            dry_run: false,
            verify: true,
            concurrency: 2,
        },
    )
    .await
    .unwrap();
    assert_eq!(report.states_encrypted_imported, 1);
    assert_eq!(report.states_verified, 1);

    // Start the real HTTP backend with Basic Auth + enforce_encrypted_state = true
    let app = build_router(
        AppState {
            store: store.clone() as Arc<dyn StateStore>,
            basic_auth: Some(BasicAuth::new("tofu", "e2e-password")),
            enforce_encrypted_state: true,
        },
        DEFAULT_MAX_BODY_BYTES,
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
    });

    let tf_dir = dir.path().join("tf-work");
    std::fs::create_dir_all(&tf_dir).unwrap();
    let main_tf = format!(
        r#"
terraform {{
  backend "http" {{
    address        = "http://{addr}/state/prod"
    lock_address   = "http://{addr}/state/prod"
    unlock_address = "http://{addr}/state/prod"
    username       = "tofu"
    password       = "e2e-password"
  }}

  encryption {{
    key_provider "pbkdf2" "migrated_kp" {{
      passphrase = "{passphrase}"
      iterations = {MIN_PBKDF2_ITERATIONS}
    }}

    method "aes_gcm" "main" {{
      keys = key_provider.pbkdf2.migrated_kp
    }}

    state {{
      method   = method.aes_gcm.main
      enforced = true
    }}
  }}
}}

output "greeting" {{
  value = "updated-by-opentofu"
}}
"#
    );
    std::fs::write(tf_dir.join("main.tf"), main_tf).unwrap();

    // 1) tofu init against our Stoolap HTTP backend
    let tf_dir_clone = tf_dir.clone();
    let init_out = tokio::task::spawn_blocking(move || {
        Command::new("tofu")
            .args(["init", "-no-color", "-input=false"])
            .current_dir(&tf_dir_clone)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        init_out.status.success(),
        "tofu init failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&init_out.stdout),
        String::from_utf8_lossy(&init_out.stderr)
    );

    // 2) tofu output must decrypt the migrated PG state and return "hello-from-pg"
    let tf_dir_clone = tf_dir.clone();
    let output_out = tokio::task::spawn_blocking(move || {
        Command::new("tofu")
            .args(["output", "-raw", "-no-color", "greeting"])
            .current_dir(&tf_dir_clone)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        output_out.status.success(),
        "tofu output failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output_out.stdout),
        String::from_utf8_lossy(&output_out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output_out.stdout), "hello-from-pg");

    // 3) tofu apply must LOCK, update encrypted state in Stoolap, and UNLOCK
    let tf_dir_clone = tf_dir.clone();
    let apply_out = tokio::task::spawn_blocking(move || {
        Command::new("tofu")
            .args(["apply", "-auto-approve", "-no-color", "-input=false"])
            .current_dir(&tf_dir_clone)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        apply_out.status.success(),
        "tofu apply failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&apply_out.stdout),
        String::from_utf8_lossy(&apply_out.stderr)
    );

    // 4) Verify Stoolap holds the newly encrypted state written by OpenTofu and no stale lock remains
    assert!(store.get_lock_raw("/state/prod").await.unwrap().is_none());
    let stored = store.get_state_value("/state/prod").await.unwrap().unwrap();
    assert!(is_encrypted_state(&stored));
    let decrypted = decrypt_state(&stored, &enc_cfg).unwrap();
    assert_eq!(decrypted["serial"], 2);
    assert_eq!(
        decrypted["outputs"]["greeting"]["value"],
        "updated-by-opentofu"
    );

    let _ = shutdown_tx.send(());
    let _ = server.await;
    store.close().unwrap();
}
