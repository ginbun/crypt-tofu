use std::collections::BTreeMap;

use aes::{Aes128, Aes192, Aes256};
use aes_gcm::{
    AesGcm, KeyInit,
    aead::{Aead, Payload, consts::U12},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use hmac::Hmac;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

pub const ENCRYPTION_VERSION: &str = "v0";
pub const MIN_PASSPHRASE_LEN: usize = 16;
pub const MIN_PBKDF2_ITERATIONS: u32 = 200_000;
pub const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 600_000;
pub const DEFAULT_SALT_LENGTH: usize = 32;
pub const DEFAULT_KEY_LENGTH: usize = 32;
const GCM_NONCE_LEN: usize = 12;

type Aes128Gcm12 = AesGcm<Aes128, U12>;
type Aes192Gcm12 = AesGcm<Aes192, U12>;
type Aes256Gcm12 = AesGcm<Aes256, U12>;

#[derive(thiserror::Error, Debug)]
pub enum CryptoError {
    #[error("invalid encryption configuration: {0}")]
    InvalidConfig(String),
    #[error("random number generation failed: {0}")]
    Random(String),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("encryption failed")]
    EncryptFailed,
    #[error("decryption failed: {0}")]
    DecryptFailed(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Pbkdf2Hash {
    Sha256,
    Sha512,
}

impl Pbkdf2Hash {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }
}

impl std::str::FromStr for Pbkdf2Hash {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "sha256" => Ok(Self::Sha256),
            "sha512" => Ok(Self::Sha512),
            other => Err(CryptoError::InvalidConfig(format!(
                "unsupported pbkdf2 hash_function '{other}', expected 'sha256' or 'sha512'"
            ))),
        }
    }
}

#[derive(Clone)]
pub struct EncryptionConfig {
    pub passphrase: Zeroizing<String>,
    pub key_provider_name: String,
    pub encrypted_metadata_alias: Option<String>,
    pub iterations: u32,
    pub salt_length: usize,
    pub key_length: usize,
    pub hash_function: Pbkdf2Hash,
    pub aad: Vec<u8>,
}

impl std::fmt::Debug for EncryptionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptionConfig")
            .field("passphrase", &"[REDACTED]")
            .field("key_provider_name", &self.key_provider_name)
            .field("encrypted_metadata_alias", &self.encrypted_metadata_alias)
            .field("iterations", &self.iterations)
            .field("salt_length", &self.salt_length)
            .field("key_length", &self.key_length)
            .field("hash_function", &self.hash_function)
            .field("aad_len", &self.aad.len())
            .finish()
    }
}

impl EncryptionConfig {
    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.passphrase.len() < MIN_PASSPHRASE_LEN {
            return Err(CryptoError::InvalidConfig(format!(
                "passphrase must be at least {MIN_PASSPHRASE_LEN} characters (OpenTofu pbkdf2 requirement)"
            )));
        }
        if self.iterations < MIN_PBKDF2_ITERATIONS || self.iterations > MAX_PBKDF2_ITERATIONS {
            return Err(CryptoError::InvalidConfig(format!(
                "iterations must be between {MIN_PBKDF2_ITERATIONS} and {MAX_PBKDF2_ITERATIONS} (got {})",
                self.iterations
            )));
        }
        if self.salt_length == 0 {
            return Err(CryptoError::InvalidConfig(
                "salt_length must be at least 1".to_string(),
            ));
        }
        if !matches!(self.key_length, 16 | 24 | 32) {
            return Err(CryptoError::InvalidConfig(format!(
                "key_length must be 16, 24, or 32 for aes_gcm (got {})",
                self.key_length
            )));
        }
        if self.encrypted_metadata_alias.is_none() && self.key_provider_name.trim().is_empty() {
            return Err(CryptoError::InvalidConfig(
                "key_provider_name must not be empty".to_string(),
            ));
        }
        Ok(())
    }

    /// Metadata storage key matching OpenTofu's `key_provider.pbkdf2.<name>` or `encrypted_metadata_alias`.
    pub fn meta_storage_key(&self) -> String {
        match &self.encrypted_metadata_alias {
            Some(alias) if !alias.is_empty() => alias.clone(),
            _ => format!("key_provider.pbkdf2.{}", self.key_provider_name),
        }
    }

    /// Renders a matching OpenTofu `terraform { encryption { ... } }` HCL snippet.
    pub fn render_tofu_hcl(&self, method_name: &str) -> String {
        let mut kp_lines = vec![
            "      passphrase    = var.state_passphrase # or env / secret manager".to_string(),
        ];
        if let Some(alias) = &self.encrypted_metadata_alias {
            kp_lines.push(format!(
                "      encrypted_metadata_alias = \"{}\"",
                escape_hcl_string(alias)
            ));
        }
        if self.key_length != DEFAULT_KEY_LENGTH {
            kp_lines.push(format!("      key_length    = {}", self.key_length));
        }
        if self.iterations != DEFAULT_PBKDF2_ITERATIONS {
            kp_lines.push(format!("      iterations    = {}", self.iterations));
        }
        if self.salt_length != DEFAULT_SALT_LENGTH {
            kp_lines.push(format!("      salt_length   = {}", self.salt_length));
        }
        if self.hash_function != Pbkdf2Hash::Sha512 {
            kp_lines.push(format!(
                "      hash_function = \"{}\"",
                self.hash_function.as_str()
            ));
        }

        let aad_line = if self.aad.is_empty() {
            String::new()
        } else {
            let bytes_list = self
                .aad
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            format!("\n      aad  = [{bytes_list}]")
        };

        format!(
            r#"terraform {{
  encryption {{
    key_provider "pbkdf2" "{kp}" {{
{kp_body}
    }}

    method "aes_gcm" "{method}" {{
      keys = key_provider.pbkdf2.{kp}{aad}
    }}

    state {{
      method   = method.aes_gcm.{method}
      enforced = true
    }}
  }}
}}"#,
            kp = self.key_provider_name,
            kp_body = kp_lines.join("\n"),
            method = method_name,
            aad = aad_line,
        )
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Pbkdf2Metadata {
    salt: String,
    iterations: u32,
    hash_function: Pbkdf2Hash,
    key_length: usize,
}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedStateEnvelope {
    #[serde(skip_serializing_if = "Option::is_none")]
    serial: Option<i64>,
    lineage: String,
    meta: BTreeMap<String, String>,
    encrypted_data: String,
    encryption_version: String,
}

/// Checks whether a state JSON value is a valid OpenTofu encrypted payload.
///
/// Requires `encryption_version == "v0"`, a non-empty `encrypted_data` string,
/// a `meta` object, and the absence of plaintext `resources` / `outputs` fields.
pub fn is_encrypted_state(state: &Value) -> bool {
    let Some(obj) = state.as_object() else {
        return false;
    };
    let version_ok = obj
        .get("encryption_version")
        .and_then(Value::as_str)
        .is_some_and(|v| v == ENCRYPTION_VERSION);
    let data_ok = obj
        .get("encrypted_data")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    let meta_ok = obj.get("meta").is_some_and(Value::is_object);
    let has_plaintext_fields = obj.contains_key("resources") || obj.contains_key("outputs");

    version_ok && data_ok && meta_ok && !has_plaintext_fields
}

fn escape_hcl_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out
}

/// Encrypts a plaintext Terraform/OpenTofu state JSON into OpenTofu `v0` encrypted state format.
///
/// The output JSON is directly readable by OpenTofu with matching `pbkdf2` + `aes_gcm` configuration.
pub fn encrypt_state(plain_state: &Value, cfg: &EncryptionConfig) -> Result<Value, CryptoError> {
    cfg.validate()?;

    let serial = plain_state.get("serial").and_then(Value::as_i64);
    let lineage = plain_state
        .get("lineage")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();

    let plain_bytes = serde_json::to_vec(plain_state)?;

    let mut salt = vec![0u8; cfg.salt_length];
    getrandom::getrandom(&mut salt).map_err(|e| CryptoError::Random(e.to_string()))?;

    let key = derive_pbkdf2_key(
        cfg.passphrase.as_bytes(),
        &salt,
        cfg.iterations,
        cfg.key_length,
        cfg.hash_function,
    );

    let mut nonce = [0u8; GCM_NONCE_LEN];
    getrandom::getrandom(&mut nonce).map_err(|e| CryptoError::Random(e.to_string()))?;

    let ciphertext = aes_gcm_encrypt(&key, &nonce, &plain_bytes, &cfg.aad)?;

    let mut payload = Vec::with_capacity(GCM_NONCE_LEN + ciphertext.len());
    payload.extend_from_slice(&nonce);
    payload.extend_from_slice(&ciphertext);

    let pbkdf2_meta = Pbkdf2Metadata {
        salt: BASE64.encode(&salt),
        iterations: cfg.iterations,
        hash_function: cfg.hash_function,
        key_length: cfg.key_length,
    };
    let meta_json_bytes = serde_json::to_vec(&pbkdf2_meta)?;

    let mut meta = BTreeMap::new();
    meta.insert(cfg.meta_storage_key(), BASE64.encode(&meta_json_bytes));

    let envelope = EncryptedStateEnvelope {
        serial,
        lineage,
        meta,
        encrypted_data: BASE64.encode(&payload),
        encryption_version: ENCRYPTION_VERSION.to_string(),
    };

    Ok(serde_json::to_value(envelope)?)
}

/// Decrypts an OpenTofu `v0` encrypted state JSON using the provided passphrase and config.
///
/// Validates passthrough `serial` and `lineage` fields just like OpenTofu's `DecryptState`.
pub fn decrypt_state(
    encrypted_state: &Value,
    cfg: &EncryptionConfig,
) -> Result<Value, CryptoError> {
    let envelope: EncryptedStateEnvelope = serde_json::from_value(encrypted_state.clone())?;

    if envelope.encryption_version != ENCRYPTION_VERSION {
        return Err(CryptoError::DecryptFailed(format!(
            "unsupported encryption_version '{}'",
            envelope.encryption_version
        )));
    }

    let meta_key = cfg.meta_storage_key();
    let encoded_meta = envelope.meta.get(&meta_key).ok_or_else(|| {
        let available: Vec<&str> = envelope.meta.keys().map(String::as_str).collect();
        CryptoError::DecryptFailed(format!(
            "metadata key '{meta_key}' not found (available: {available:?})"
        ))
    })?;

    let meta_bytes = BASE64.decode(encoded_meta)?;
    let pbkdf2_meta: Pbkdf2Metadata = serde_json::from_slice(&meta_bytes)?;

    if !matches!(pbkdf2_meta.key_length, 16 | 24 | 32) {
        return Err(CryptoError::DecryptFailed(format!(
            "unsupported key_length {} in metadata",
            pbkdf2_meta.key_length
        )));
    }
    let salt = BASE64.decode(&pbkdf2_meta.salt)?;
    if salt.is_empty() || pbkdf2_meta.iterations == 0 {
        return Err(CryptoError::DecryptFailed(
            "invalid pbkdf2 salt or iterations in metadata".to_string(),
        ));
    }
    if pbkdf2_meta.iterations > MAX_PBKDF2_ITERATIONS {
        return Err(CryptoError::DecryptFailed(format!(
            "pbkdf2 iterations {} exceeds safety limit {MAX_PBKDF2_ITERATIONS}",
            pbkdf2_meta.iterations
        )));
    }

    let key = derive_pbkdf2_key(
        cfg.passphrase.as_bytes(),
        &salt,
        pbkdf2_meta.iterations,
        pbkdf2_meta.key_length,
        pbkdf2_meta.hash_function,
    );

    let raw = BASE64.decode(&envelope.encrypted_data)?;
    if raw.len() < GCM_NONCE_LEN + 16 {
        return Err(CryptoError::DecryptFailed(
            "encrypted_data too short".to_string(),
        ));
    }

    let (nonce, ciphertext) = raw.split_at(GCM_NONCE_LEN);
    let plain_bytes = aes_gcm_decrypt(&key, nonce, ciphertext, &cfg.aad)?;
    let plain_state: Value = serde_json::from_slice(&plain_bytes)?;

    // Mirror OpenTofu passthrough metadata integrity checks
    if let (Some(enc_serial), Some(dec_serial)) = (
        envelope.serial,
        plain_state.get("serial").and_then(Value::as_i64),
    ) && enc_serial != dec_serial
    {
        return Err(CryptoError::DecryptFailed(format!(
            "serial mismatch: envelope={enc_serial}, decrypted={dec_serial}"
        )));
    }

    if !envelope.lineage.is_empty()
        && let Some(dec_lineage) = plain_state.get("lineage").and_then(Value::as_str)
        && envelope.lineage != dec_lineage
    {
        return Err(CryptoError::DecryptFailed(format!(
            "lineage mismatch: envelope={}, decrypted={dec_lineage}",
            envelope.lineage
        )));
    }

    Ok(plain_state)
}

fn derive_pbkdf2_key(
    passphrase: &[u8],
    salt: &[u8],
    iterations: u32,
    key_length: usize,
    hash: Pbkdf2Hash,
) -> Zeroizing<Vec<u8>> {
    let mut key = Zeroizing::new(vec![0u8; key_length]);
    match hash {
        Pbkdf2Hash::Sha256 => {
            pbkdf2::pbkdf2::<Hmac<Sha256>>(passphrase, salt, iterations, &mut key)
                .expect("HMAC-SHA256 accepts any key length");
        }
        Pbkdf2Hash::Sha512 => {
            pbkdf2::pbkdf2::<Hmac<Sha512>>(passphrase, salt, iterations, &mut key)
                .expect("HMAC-SHA512 accepts any key length");
        }
    }
    key
}

fn aes_gcm_encrypt(
    key: &[u8],
    nonce: &[u8; GCM_NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    let nonce = nonce.into();
    match key.len() {
        16 => Aes128Gcm12::new_from_slice(key)
            .map_err(|_| CryptoError::EncryptFailed)?
            .encrypt(nonce, payload)
            .map_err(|_| CryptoError::EncryptFailed),
        24 => Aes192Gcm12::new_from_slice(key)
            .map_err(|_| CryptoError::EncryptFailed)?
            .encrypt(nonce, payload)
            .map_err(|_| CryptoError::EncryptFailed),
        32 => Aes256Gcm12::new_from_slice(key)
            .map_err(|_| CryptoError::EncryptFailed)?
            .encrypt(nonce, payload)
            .map_err(|_| CryptoError::EncryptFailed),
        _ => Err(CryptoError::EncryptFailed),
    }
}

fn aes_gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let payload = Payload {
        msg: ciphertext,
        aad,
    };
    let nonce = aes_gcm::Nonce::from_slice(nonce);
    let auth_err = |_| CryptoError::DecryptFailed("AES-GCM authentication failed".to_string());
    let key_err = |_| CryptoError::DecryptFailed("invalid key length".to_string());
    match key.len() {
        16 => Aes128Gcm12::new_from_slice(key)
            .map_err(key_err)?
            .decrypt(nonce, payload)
            .map_err(auth_err),
        24 => Aes192Gcm12::new_from_slice(key)
            .map_err(key_err)?
            .decrypt(nonce, payload)
            .map_err(auth_err),
        32 => Aes256Gcm12::new_from_slice(key)
            .map_err(key_err)?
            .decrypt(nonce, payload)
            .map_err(auth_err),
        _ => Err(CryptoError::DecryptFailed("invalid key length".to_string())),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn test_config() -> EncryptionConfig {
        EncryptionConfig {
            passphrase: Zeroizing::new("correct-horse-battery-staple".to_string()),
            key_provider_name: "my_passphrase".to_string(),
            encrypted_metadata_alias: None,
            iterations: MIN_PBKDF2_ITERATIONS,
            salt_length: DEFAULT_SALT_LENGTH,
            key_length: DEFAULT_KEY_LENGTH,
            hash_function: Pbkdf2Hash::Sha512,
            aad: Vec::new(),
        }
    }

    #[test]
    fn round_trip_aes_128_192_256_and_hashes() {
        let state = json!({
            "version": 4,
            "terraform_version": "1.13.9",
            "serial": 42,
            "lineage": "f1da6d00-aaaf-f345-8ab5-a46519f4dc10",
            "outputs": { "hello": { "value": "world", "type": "string" } },
            "resources": []
        });

        for key_length in [16, 24, 32] {
            for hash_function in [Pbkdf2Hash::Sha256, Pbkdf2Hash::Sha512] {
                let mut cfg = test_config();
                cfg.key_length = key_length;
                cfg.hash_function = hash_function;
                cfg.aad = b"tofu-aad-canary".to_vec();

                let encrypted = encrypt_state(&state, &cfg).unwrap();
                assert!(is_encrypted_state(&encrypted));
                assert_eq!(encrypted["encryption_version"], "v0");
                assert_eq!(encrypted["serial"], 42);
                assert_eq!(encrypted["lineage"], "f1da6d00-aaaf-f345-8ab5-a46519f4dc10");
                assert!(encrypted["meta"]["key_provider.pbkdf2.my_passphrase"].is_string());

                let decrypted = decrypt_state(&encrypted, &cfg).unwrap();
                assert_eq!(decrypted, state);

                // Wrong AAD must fail decryption
                let mut bad_aad = cfg.clone();
                bad_aad.aad = b"wrong-aad".to_vec();
                assert!(decrypt_state(&encrypted, &bad_aad).is_err());
            }
        }
    }

    #[test]
    fn decrypts_real_opentofu_generated_payload() {
        // Real payload captured from `tofu apply` v1.13.9
        let tofu_state = json!({
            "serial": 1,
            "lineage": "f1da6d00-aaaf-f345-8ab5-a46519f4dc10",
            "meta": {
                "key_provider.pbkdf2.my_passphrase": "eyJzYWx0IjoiR0xOQ1BSQXNiNW5TUHNjUFhTckRJTGJNanJFWCtIdWpjTDAvcWI5Rko3ND0iLCJpdGVyYXRpb25zIjo2MDAwMDAsImhhc2hfZnVuY3Rpb24iOiJzaGE1MTIiLCJrZXlfbGVuZ3RoIjozMn0="
            },
            "encrypted_data": "AOhOhDPgyuH+78W220XKEj/bR+p+tUuEn0uDf4Q8kHd7eBjVOfdo6RNBYOyLQ58Nr6YcjEQ44/+MIqU1Rsi1+VCnAq/ujwMx6m81Ukm6m4bCBDAhTTmL2toAZMOf3oFQC1ogz2RP0w8OMD16pQF4PQH2ffah/pU7cPVld5VKbcCe2TYZ2N0DuS/QQovot9RzE8thqY0oD5CeOVL6ZZu90UxcuuYzu1fUfaOLi/Gy/7DMxi8KFX11zzskJ0vUEA0jFdjlZ8hc+ErTmj7ZRnkZTO4h5MrSAS5HYQkHSCVTIZ/wnV8Y0DjVRKEC0ryXetEmvPHptBnjXEwpHd24cHgOE0qVj4ugcTkI1CeqAYcCAsV2c3hLAiEM8g==",
            "encryption_version": "v0"
        });

        let cfg = test_config();
        let plain = decrypt_state(&tofu_state, &cfg).unwrap();
        assert_eq!(plain["version"], 4);
        assert_eq!(plain["serial"], 1);
        assert_eq!(plain["lineage"], "f1da6d00-aaaf-f345-8ab5-a46519f4dc10");
        assert_eq!(plain["outputs"]["hello"]["value"], "world");
    }

    #[test]
    fn metadata_alias_overrides_key_provider_name() {
        let mut cfg = test_config();
        cfg.encrypted_metadata_alias = Some("custom_alias".to_string());
        let state = json!({"version": 4, "serial": 3, "lineage": "abc"});
        let encrypted = encrypt_state(&state, &cfg).unwrap();
        assert!(encrypted["meta"]["custom_alias"].is_string());
        assert!(encrypted["meta"]["key_provider.pbkdf2.my_passphrase"].is_null());
        assert_eq!(decrypt_state(&encrypted, &cfg).unwrap(), state);
    }

    #[test]
    fn rejects_short_passphrase() {
        let mut cfg = test_config();
        cfg.passphrase = Zeroizing::new("too-short".to_string());
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn is_encrypted_state_rejects_spoofed_or_incomplete_payloads() {
        assert!(!is_encrypted_state(&json!({"encryption_version": "v0"})));
        assert!(!is_encrypted_state(&json!({
            "encryption_version": "fake",
            "encrypted_data": "abc",
            "meta": {}
        })));
        assert!(!is_encrypted_state(&json!({
            "encryption_version": "v0",
            "encrypted_data": "abc",
            "meta": {},
            "resources": []
        })));
        assert!(!is_encrypted_state(&json!({
            "encryption_version": "v0",
            "encrypted_data": "",
            "meta": {}
        })));
        assert!(is_encrypted_state(&json!({
            "encryption_version": "v0",
            "encrypted_data": "abc",
            "meta": {}
        })));
    }

    #[test]
    fn decrypt_rejects_excessive_pbkdf2_iterations() {
        let cfg = test_config();
        let meta = serde_json::to_vec(&json!({
            "salt": BASE64.encode([1u8; 32]),
            "iterations": MAX_PBKDF2_ITERATIONS + 1,
            "hash_function": "sha512",
            "key_length": 32
        }))
        .unwrap();
        let malicious = json!({
            "serial": 1,
            "lineage": "lin",
            "meta": {
                "key_provider.pbkdf2.my_passphrase": BASE64.encode(meta)
            },
            "encrypted_data": BASE64.encode([0u8; 40]),
            "encryption_version": "v0"
        });
        let err = decrypt_state(&malicious, &cfg).unwrap_err();
        assert!(err.to_string().contains("exceeds safety limit"));
    }
}
