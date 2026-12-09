use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use vultrite_proxy::db::{Database, DbError, DbValue};

pub const ACCOUNTS_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS accounts (
    username_lower  TEXT PRIMARY KEY,
    username        TEXT NOT NULL,
    uuid            TEXT NOT NULL,
    premium         INTEGER NOT NULL DEFAULT 0,
    password_hash   TEXT,
    registered_ip   TEXT NOT NULL,
    last_ip         TEXT NOT NULL,
    last_login_unix INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_accounts_registered_ip ON accounts(registered_ip);
";

const WEAK_PASSWORDS: &[&str] = &[
    "123456",
    "1234567",
    "12345678",
    "123456789",
    "password",
    "qwerty",
    "senha",
    "senha123",
    "minecraft",
    "admin123",
    "000000",
    "111111",
    "abc123",
];

/// Persistent account record shared by both Proxy and Server SQLite/pluggable DB backends.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountRecord {
    pub username: String,
    pub uuid: Uuid,
    pub premium: bool,
    pub password_hash: Option<String>,
    pub registered_ip: String,
    pub last_ip: String,
    pub last_login_unix: u64,
}

impl AccountRecord {
    pub(crate) fn can_restore_password_session(
        &self,
        uuid: Uuid,
        ip: &str,
        now: u64,
        timeout_secs: u64,
    ) -> bool {
        self.password_hash.is_some()
            && self.uuid == uuid
            && self.last_ip == ip
            && now.saturating_sub(self.last_login_unix) <= timeout_secs
    }
}

#[derive(Default)]
pub(crate) struct OriginalReconnects(DashMap<(String, String), Instant>);

impl OriginalReconnects {
    pub(crate) fn request(&self, username_lower: String, ip: String) {
        let now = Instant::now();
        self.0.retain(|_, deadline| *deadline > now);
        self.0.insert((username_lower, ip), now + Duration::from_secs(120));
    }

    pub(crate) fn take(&self, username_lower: String, ip: String) -> bool {
        self.0
            .remove(&(username_lower, ip))
            .is_some_and(|(_, deadline)| deadline > Instant::now())
    }
}

pub(crate) fn create_account(db: &Database, account: &AccountRecord) -> Result<bool, DbError> {
    db.execute(
        "INSERT INTO accounts (username_lower, username, uuid, premium, password_hash, registered_ip, last_ip, last_login_unix)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(username_lower) DO NOTHING",
        &[
            DbValue::from(account.username.to_ascii_lowercase()),
            DbValue::from(account.username.as_str()),
            DbValue::from(account.uuid.to_string()),
            DbValue::from(account.premium),
            DbValue::from(account.password_hash.clone()),
            DbValue::from(account.registered_ip.as_str()),
            DbValue::from(account.last_ip.as_str()),
            DbValue::from(account.last_login_unix),
        ],
    )
    .map(|rows| rows == 1)
}

/// Auth decision forwarded from Vultrite Proxy to Vultrite Server via signed `vlogin_auth` property.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthDecision {
    Premium,
    Session,
    Required,
}

impl AuthDecision {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Premium => "premium",
            Self::Session => "session",
            Self::Required => "required",
        }
    }
}

/// Hashes a plaintext password with **Argon2id** (memory-hard, GPU/ASIC-resistant, 128-bit CSPRNG salt).
pub fn hash_password(password: &str) -> Result<String, String> {
    let salt_bytes = *Uuid::new_v4().as_bytes();
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|e| format!("Argon2id salt error: {e}"))?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("Argon2id hash failed: {e}"))
}

/// Verifies a plaintext password against a stored Argon2id PHC hash in constant time.
pub fn verify_password(password: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Validates password strength against length bounds, username match, and common weak passwords.
pub fn validate_password(
    username: &str,
    password: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), String> {
    if password.len() < min_len {
        return Err(format!("Password too short! Minimum {min_len} characters."));
    }
    if password.len() > max_len {
        return Err(format!("Password too long! Maximum {max_len} characters."));
    }
    let lower = password.to_ascii_lowercase();
    if lower == username.to_ascii_lowercase() || WEAK_PASSWORDS.contains(&lower.as_str()) {
        return Err("That password is too weak! Choose a stronger password.".to_string());
    }
    Ok(())
}

/// Computes an offline v3 UUID for cracked/offline players.
pub fn offline_uuid(username: &str) -> Uuid {
    let input = format!("OfflinePlayer:{username}");
    Uuid::new_v3(&Uuid::NAMESPACE_OID, input.as_bytes())
}

/// Returns `true` for Mojang online-mode UUID v4 (vs offline UUID v3 / nil).
pub fn is_mojang_v4_uuid(uuid: Uuid) -> bool {
    uuid.get_version_num() == 4
}

/// Strict Minecraft username validation (`^[a-zA-Z0-9_]{min..=max}$`).
pub fn is_valid_nickname(name: &str, min_len: usize, max_len: usize) -> bool {
    let len = name.len();
    len >= min_len
        && len <= max_len
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
