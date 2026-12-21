# CryptTofu

> Rust package name `crypt-tofu`, crate path `crypt_tofu`, executable `crypt-tofu`.

A small, fast Terraform / OpenTofu HTTP state backend. It stores state and locks in the embedded SQL database [Stoolap](https://stoolap.io/docs/data-types/json-support/) using its native `JSON` type, and it can migrate `tf-http-mysql-backend` (PostgreSQL) in one step, encrypting rows in parallel into the [OpenTofu state encryption](https://opentofu.org/docs/language/state/encryption/) `v0` format (PBKDF2 + AES-GCM).

## Features

- **No external database.** An embedded Stoolap MVCC engine validates native `JSON` fields and serves `JSON_EXTRACT` queries, with WAL durability (`sync=full`) and an automatic checkpoint on graceful shutdown.
- **Full HTTP backend semantics.** `GET` / `POST` / `PUT` / `PATCH` / `DELETE` / `LOCK` / `UNLOCK` plus `/healthz`, including `?ID=<lock-id>`, `423 Locked`, and `409 Conflict`. A path that ends in `/lock` locks the parent state: `POST` acquires the lock and `DELETE` releases it, so existing `lock_method = "POST"` / `unlock_method = "DELETE"` configs keep working. The lock payload is not a state document and is not subject to encryption enforcement.
- **No extra serialization on the hot path.** `GET` returns the JSON bytes already validated in Stoolap, which keeps memory and CPU lower for large state files.
- **Server-side encryption guard.** Set `ENFORCE_ENCRYPTED_STATE=true` to reject plaintext state writes.
- **State version history & CLI rollback.** Overwrites and deletes automatically archive the previous state in `tf_http_state_versions` (configurable via `STATE_HISTORY_LIMIT`, default `50`; set `0` to disable). Use `crypt-tofu versions` and `crypt-tofu rollback` to inspect history and restore prior versions.
- **Encrypted PostgreSQL to Stoolap migration.** Reads `tf_http_states` from `tf-http-mysql-backend` (and optionally `tf_http_locks`), runs PBKDF2 + AES-GCM in parallel, and writes OpenTofu-compatible `v0` ciphertext. Supports `--dry-run`, `--verify`, `--prefix`, and skip/overwrite policies, then prints the matching OpenTofu HCL.
- **Security details.** Basic auth uses a constant-time compare (`subtle`). Derived keys and passphrases are cleared with `zeroize`. The default maximum state body is 64 MiB.

## Quick start

### 1. Run the HTTP backend

```bash
# Persist to file://./data/tf-backend?sync=full and listen on 0.0.0.0:8080
cargo run --release -- serve

# Enable Basic auth, require encrypted state writes, and keep up to 50 historical versions per key
HTTP_BASIC_USERNAME=tofu \
HTTP_BASIC_PASSWORD=change-me \
ENFORCE_ENCRYPTED_STATE=true \
STATE_HISTORY_LIMIT=50 \
STOOLAP_DSN="file://./data/tf-backend?sync=full" \
cargo run --release -- serve
```

Running `crypt-tofu` with no subcommand is the same as `crypt-tofu serve`.

### 2. Migrate `tf-http-mysql-backend` (PostgreSQL) into encrypted Stoolap state

```bash
# Dry run (does not write to Stoolap)
crypt-tofu migrate \
  --pg-url "postgres://tf_backend:secret@localhost:5432/tf_backend" \
  --stoolap-dsn "file://./data/tf-backend?sync=full" \
  --passphrase "replace-with-strong-passphrase-at-least-16-chars" \
  --key-provider-name default \
  --dry-run \
  --verify

# Migrate, then read each row back and confirm it decrypts to the original state
TOFU_ENCRYPTION_PASSPHRASE="replace-with-strong-passphrase-at-least-16-chars" \
crypt-tofu migrate \
  --pg-url "postgres://tf_backend:secret@localhost:5432/tf_backend" \
  --stoolap-dsn "file://./data/tf-backend?sync=full" \
  --key-provider-name default \
  --on-existing skip \
  --already-encrypted passthrough \
  --verify
```

Migration flags:

| Flag | Environment variable | Default | Description |
| --- | --- | --- | --- |
| `--pg-url` | `PG_DATABASE_URL` | required | PostgreSQL URL for `tf-http-mysql-backend` |
| `--stoolap-dsn` | `STOOLAP_DSN` | `file://./data/tf-backend?sync=full` | Destination Stoolap DSN |
| `--passphrase` | `TOFU_ENCRYPTION_PASSPHRASE` | required when encrypting | PBKDF2 passphrase (OpenTofu requires at least 16 characters) |
| `--key-provider-name` | `TOFU_KEY_PROVIDER_NAME` | `default` | Matches `key_provider.pbkdf2.<name>` |
| `--metadata-alias` | `TOFU_METADATA_ALIAS` | none | Optional OpenTofu `encrypted_metadata_alias` |
| `--iterations` | `TOFU_PBKDF2_ITERATIONS` | `600000` | PBKDF2 iterations (minimum `200000`) |
| `--hash-function` | `TOFU_PBKDF2_HASH` | `sha512` | `sha256` or `sha512` |
| `--key-length` | `TOFU_PBKDF2_KEY_LENGTH` | `32` | `16` / `24` / `32` (AES-128/192/256-GCM) |
| `--aad` | `TOFU_AES_GCM_AAD` | none | Optional AES-GCM additional authenticated data |
| `--prefix` | - | none | Migrate only `resource_key` values with this prefix (for example `/state/prod`) |
| `--on-existing` | - | `skip` | When the destination already exists: `skip` / `overwrite` / `fail` |
| `--already-encrypted` | - | `passthrough` | When the source state is already encrypted: `passthrough` / `skip` / `fail` |
| `--include-locks` | - | `false` | Also migrate `tf_http_locks` |
| `--no-encrypt` | - | `false` | Migrate plaintext and skip encryption |
| `--dry-run` | - | `false` | Simulate the migration and skip writes |
| `--verify` | - | `false` | After writing, read back and confirm the decrypted state matches the source |
| `--concurrency` | - | CPU count | Parallel PBKDF2 workers |

### 3. OpenTofu configuration

After a migration, configure the OpenTofu project with the same parameters. The CLI also prints this HCL when the migration finishes.

```hcl
variable "state_passphrase" {
  type      = string
  sensitive = true
}

terraform {
  backend "http" {
    address        = "http://127.0.0.1:8080/state/prod"
    lock_address   = "http://127.0.0.1:8080/state/prod"
    unlock_address = "http://127.0.0.1:8080/state/prod"
    username       = "tofu"
    password       = "change-me"
  }

  encryption {
    key_provider "pbkdf2" "default" {
      passphrase = var.state_passphrase
    }

    method "aes_gcm" "default" {
      keys = key_provider.pbkdf2.default
    }

    state {
      method   = method.aes_gcm.default
      enforced = true
    }
  }
}
```

### 4. Inspect, versions, rollback, encrypt, and decrypt

```bash
# List every state in Stoolap (encryption version, serial, and lineage via JSON_EXTRACT) and every lock
crypt-tofu inspect --stoolap-dsn "file://./data/tf-backend?sync=full"

# Also check that every encrypted state decrypts with the passphrase
TOFU_ENCRYPTION_PASSPHRASE="..." \
crypt-tofu inspect --stoolap-dsn "file://./data/tf-backend?sync=full"

# List historical versions for one key (or omit the key to list all keys)
crypt-tofu versions /state/prod --stoolap-dsn "file://./data/tf-backend?sync=full"

# Print a specific historical version's raw JSON (can be piped to `crypt-tofu decrypt`)
crypt-tofu versions /state/prod --show 2 --stoolap-dsn "file://./data/tf-backend?sync=full"

# Roll back to the latest historical version (or pass --version N; --dry-run previews without writing)
crypt-tofu rollback /state/prod --stoolap-dsn "file://./data/tf-backend?sync=full"
crypt-tofu rollback /state/prod --version 2 --stoolap-dsn "file://./data/tf-backend?sync=full"

# Encrypt or decrypt one state JSON file (files, or stdin/stdout)
TOFU_ENCRYPTION_PASSPHRASE="..." crypt-tofu encrypt -i plain.tfstate -o enc.tfstate
TOFU_ENCRYPTION_PASSPHRASE="..." crypt-tofu decrypt -i enc.tfstate -o plain.tfstate
```

## Docker

```bash
docker compose up --build -d
```

Stoolap is an embedded file database. Stop the running `backend` container before an offline migration or inspect against the same data volume:

```bash
docker compose stop backend
docker compose run --rm \
  -e PG_DATABASE_URL="postgres://tf_backend:secret@host.docker.internal:5432/tf_backend" \
  -e TOFU_ENCRYPTION_PASSPHRASE="replace-with-strong-passphrase-at-least-16-chars" \
  backend migrate --verify
docker compose start backend
```

> `docker-compose.yml` binds `127.0.0.1:8080` by default. In production, enable Basic auth and terminate HTTPS at a reverse proxy (Nginx, Caddy, or Traefik).

## Quadlet

`quadlet/` runs the same backend as a system service. It starts `serve` only.

```bash
sudo cp quadlet/crypt-tofu.container quadlet/crypt-tofu.volume /etc/containers/systemd/
sudo systemctl daemon-reload
sudo systemctl enable --now crypt-tofu.service
```

`systemctl status crypt-tofu` and `journalctl -u crypt-tofu` follow the container. State lives in the Podman volume `crypt-tofu`, mounted at `/data`. The service listens on `127.0.0.1:8080`. To require Basic auth, put `HTTP_BASIC_USERNAME` and `HTTP_BASIC_PASSWORD` in `/etc/crypt-tofu.env` and uncomment `EnvironmentFile=` in the container unit.

## Development

```bash
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

> When `tofu` is installed, `tests/tofu_e2e.rs` starts the Stoolap HTTP backend, migrates an encrypted state as if it came from PostgreSQL, and runs real `tofu init`, `tofu output`, and `tofu apply` to check compatibility.
