# CryptTofu

> Rust 包名 `crypt-tofu`，crate 路径 `crypt_tofu`，可执行文件 `crypt-tofu`。

精简、高效的 Terraform / OpenTofu HTTP State Backend，基于嵌入式 SQL 数据库 [Stoolap](https://stoolap.io/docs/data-types/json-support/) 原生 `JSON` 类型存储状态与锁，并内置从 `tf-http-mysql-backend`（PostgreSQL）一键迁移、按 [OpenTofu State Encryption](https://opentofu.org/docs/language/state/encryption/) (`v0`, PBKDF2 + AES-GCM) 格式并行加密导入的能力。

## 核心特性

- **零外部数据库依赖**：内嵌 Stoolap MVCC 引擎，原生 `JSON` 字段校验与 `JSON_EXTRACT` 查询，支持 WAL 持久化（`sync=full`）与优雅退出自动 Checkpoint。
- **完整 HTTP Backend 语义**：`GET` / `POST` / `PUT` / `PATCH` / `DELETE` / `LOCK` / `UNLOCK` + `/healthz`，严格遵守 `?ID=<lock-id>`、`423 Locked`、`409 Conflict` 规范。
- **零多余序列化热路径**：`GET` 直接透传 Stoolap 中已校验的 JSON 字节，降低大状态文件内存与 CPU 开销。
- **服务端加密强制护栏**：可选 `ENFORCE_ENCRYPTED_STATE=true`，拒绝未加密的明文 State 写入。
- **PG -> Stoolap 加密迁移**：直接读取 `tf-http-mysql-backend` 的 `tf_http_states`（及可选 `tf_http_locks`），多核并行执行 PBKDF2 + AES-GCM 加密，输出 100% 兼容 OpenTofu 的 `v0` 密文状态，支持 `--dry-run`、`--verify`、`--prefix`、幂等跳过/覆盖策略，并自动打印匹配的 OpenTofu HCL 配置。
- **安全细节**：Basic Auth 使用恒定时间比较（`subtle`）；派生密钥与口令使用 `zeroize` 自动清零；默认支持最大 64 MiB State 请求体。

## 快速开始

### 1. 启动 HTTP Backend 服务

```bash
# 默认以 file://./data/tf-backend?sync=full 持久化存储并监听 0.0.0.0:8080
cargo run --release -- serve

# 启用 Basic Auth 与强制加密状态写入
HTTP_BASIC_USERNAME=tofu \
HTTP_BASIC_PASSWORD=change-me \
ENFORCE_ENCRYPTED_STATE=true \
STOOLAP_DSN="file://./data/tf-backend?sync=full" \
cargo run --release -- serve
```

不带子命令直接运行 `crypt-tofu` 等价于 `crypt-tofu serve`。

### 2. 从 `tf-http-mysql-backend` (PostgreSQL) 加密迁移导入 Stoolap

```bash
# 先试跑（不写入 Stoolap）
crypt-tofu migrate \
  --pg-url "postgres://tf_backend:secret@localhost:5432/tf_backend" \
  --stoolap-dsn "file://./data/tf-backend?sync=full" \
  --passphrase "replace-with-strong-passphrase-at-least-16-chars" \
  --key-provider-name default \
  --dry-run \
  --verify

# 正式迁移 + 写入后逐条回读解密校验
TOFU_ENCRYPTION_PASSPHRASE="replace-with-strong-passphrase-at-least-16-chars" \
crypt-tofu migrate \
  --pg-url "postgres://tf_backend:secret@localhost:5432/tf_backend" \
  --stoolap-dsn "file://./data/tf-backend?sync=full" \
  --key-provider-name default \
  --on-existing skip \
  --already-encrypted passthrough \
  --verify
```

迁移参数说明：

| 参数 | 环境变量 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--pg-url` | `PG_DATABASE_URL` | 必填 | `tf-http-mysql-backend` 的 PostgreSQL 连接串 |
| `--stoolap-dsn` | `STOOLAP_DSN` | `file://./data/tf-backend?sync=full` | 目标 Stoolap DSN |
| `--passphrase` | `TOFU_ENCRYPTION_PASSPHRASE` | 加密时必填 | PBKDF2 口令（OpenTofu 要求至少 16 字符） |
| `--key-provider-name` | `TOFU_KEY_PROVIDER_NAME` | `default` | 对应 `key_provider.pbkdf2.<name>` |
| `--metadata-alias` | `TOFU_METADATA_ALIAS` | 无 | 可选，对应 OpenTofu `encrypted_metadata_alias` |
| `--iterations` | `TOFU_PBKDF2_ITERATIONS` | `600000` | PBKDF2 迭代次数（最小 `200000`） |
| `--hash-function` | `TOFU_PBKDF2_HASH` | `sha512` | `sha256` 或 `sha512` |
| `--key-length` | `TOFU_PBKDF2_KEY_LENGTH` | `32` | `16` / `24` / `32`（对应 AES-128/192/256-GCM） |
| `--aad` | `TOFU_AES_GCM_AAD` | 无 | 可选 AES-GCM Additional Authenticated Data |
| `--prefix` | - | 无 | 仅迁移指定前缀的 `resource_key`（如 `/state/prod`） |
| `--on-existing` | - | `skip` | 目标已存在时策略：`skip` / `overwrite` / `fail` |
| `--already-encrypted` | - | `passthrough` | 源状态已加密时策略：`passthrough` / `skip` / `fail` |
| `--include-locks` | - | `false` | 是否同时迁移 `tf_http_locks` |
| `--no-encrypt` | - | `false` | 明文迁移（不加密） |
| `--dry-run` | - | `false` | 仅试跑不落盘 |
| `--verify` | - | `false` | 写入后回读解密核对与原始状态完全一致 |
| `--concurrency` | - | CPU 核心数 | PBKDF2 并行计算并发数 |

### 3. OpenTofu 配置示例

迁移完成后，在 OpenTofu 项目中配置匹配参数（迁移结束时 CLI 也会自动打印对应 HCL）：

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

### 4. 检查与加解密辅助命令

```bash
# 查看 Stoolap 中所有 State（通过 Stoolap JSON_EXTRACT 提取加密版本/serial/lineage）与 Lock
crypt-tofu inspect --stoolap-dsn "file://./data/tf-backend?sync=full"

# 同时校验所有加密 State 能否使用口令正常解密
TOFU_ENCRYPTION_PASSPHRASE="..." \
crypt-tofu inspect --stoolap-dsn "file://./data/tf-backend?sync=full"

# 单个 State JSON 加密 / 解密（支持文件或 stdin/stdout）
TOFU_ENCRYPTION_PASSPHRASE="..." crypt-tofu encrypt -i plain.tfstate -o enc.tfstate
TOFU_ENCRYPTION_PASSPHRASE="..." crypt-tofu decrypt -i enc.tfstate -o plain.tfstate
```

## Docker 部署

```bash
docker compose up --build -d
```

容器内执行迁移示例（Stoolap 为嵌入式文件数据库，请先停止正在运行的 `backend` 服务容器再对同一数据卷执行离线迁移或检查）：

```bash
docker compose stop backend
docker compose run --rm \
  -e PG_DATABASE_URL="postgres://tf_backend:secret@host.docker.internal:5432/tf_backend" \
  -e TOFU_ENCRYPTION_PASSPHRASE="replace-with-strong-passphrase-at-least-16-chars" \
  backend migrate --verify
docker compose start backend
```

> 安全提示：`docker-compose.yml` 默认仅绑定 `127.0.0.1:8080`，生产环境建议启用 Basic Auth 并在反向代理层（Nginx / Caddy / Traefik）终结 HTTPS。

## 开发与测试

```bash
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

> `tests/tofu_e2e.rs` 在本机安装 `tofu` 时会自动启动真实 Stoolap HTTP Backend，模拟 PG 状态加密迁移并调用真实 `tofu init` / `tofu output` / `tofu apply` 验证全链路兼容性。
