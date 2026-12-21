use std::net::SocketAddr;

use anyhow::{Result, anyhow};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct BasicAuth {
    pub username: String,
    pub password: Zeroizing<String>,
}

impl std::fmt::Debug for BasicAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BasicAuth")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl BasicAuth {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: Zeroizing::new(password.into()),
        }
    }

    pub fn from_options(
        username: Option<String>,
        password: Option<String>,
    ) -> Result<Option<Self>> {
        match (username, password) {
            (Some(username), Some(password)) => Ok(Some(Self::new(username, password))),
            (None, None) => Ok(None),
            _ => Err(anyhow!(
                "Set both HTTP_BASIC_USERNAME and HTTP_BASIC_PASSWORD, or neither"
            )),
        }
    }

    /// Constant-time credential verification using fixed-length SHA-256 digests
    /// so neither content nor length leaks through timing side channels.
    pub fn verify(&self, username: &str, password: &str) -> bool {
        let user_ok = Sha256::digest(username.as_bytes())
            .as_slice()
            .ct_eq(Sha256::digest(self.username.as_bytes()).as_slice());
        let pass_ok = Sha256::digest(password.as_bytes())
            .as_slice()
            .ct_eq(Sha256::digest(self.password.as_bytes()).as_slice());
        bool::from(user_ok & pass_ok)
    }
}

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listen_addr: SocketAddr,
    pub stoolap_dsn: String,
    pub basic_auth: Option<BasicAuth>,
    pub max_body_bytes: usize,
    pub enforce_encrypted_state: bool,
    pub state_history_limit: usize,
}
