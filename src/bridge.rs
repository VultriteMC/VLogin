//! Authenticated local TCP JSON bridge between `vLogin [Proxy Mode]` (central database owner)
//! and `vLogin [Server Mode]` (lobby/backend), mirroring nLogin's Proxy ↔ Spigot architecture.

use crate::common::AccountRecord;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize)]
pub struct BridgeRequest {
    pub secret: String,
    pub op: BridgeOp,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BridgeOp {
    Ping,
    GetAccount { username_lower: String },
    CreateAccount { account: WireAccount },
    UpsertAccount { account: WireAccount },
    DeleteAccount { username_lower: String },
    CountOfflineForIp { ip: String },
    CheckOriginalReconnect,
    RequestOriginalReconnect { username_lower: String, ip: String },
    TakeOriginalReconnect { username_lower: String, ip: String },
    Stats,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireAccount {
    pub username: String,
    pub uuid: String,
    pub premium: bool,
    pub password_hash: Option<String>,
    pub registered_ip: String,
    pub last_ip: String,
    pub last_login_unix: u64,
}

impl From<&AccountRecord> for WireAccount {
    fn from(a: &AccountRecord) -> Self {
        Self {
            username: a.username.clone(),
            uuid: a.uuid.to_string(),
            premium: a.premium,
            password_hash: a.password_hash.clone(),
            registered_ip: a.registered_ip.clone(),
            last_ip: a.last_ip.clone(),
            last_login_unix: a.last_login_unix,
        }
    }
}

impl WireAccount {
    pub fn into_record(self) -> Option<AccountRecord> {
        let uuid = Uuid::parse_str(&self.uuid).ok()?;
        Some(AccountRecord {
            username: self.username,
            uuid,
            premium: self.premium,
            password_hash: self.password_hash,
            registered_ip: self.registered_ip,
            last_ip: self.last_ip,
            last_login_unix: self.last_login_unix,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BridgeResponse {
    Pong,
    Account { account: Option<WireAccount> },
    Created { created: bool },
    Ok,
    Deleted { deleted: bool },
    Count { count: usize },
    OriginalReconnect { pending: bool },
    Stats { total: usize, premium: usize, offline: usize },
    Error { message: String },
}

/// Spawns the Proxy-side bridge TCP server in a dedicated background thread.
pub fn spawn_bridge_server<F>(bind_addr: String, secret: String, handler: F) -> Result<(), String>
where
    F: Fn(BridgeOp) -> BridgeResponse + Send + Sync + 'static,
{
    let listener = TcpListener::bind(&bind_addr)
        .map_err(|e| format!("Failed to bind vLogin proxy bridge on {bind_addr}: {e}"))?;
    let handler = Arc::new(handler);

    std::thread::Builder::new()
        .name("vlogin-proxy-bridge".to_string())
        .spawn(move || {
            for stream in listener.incoming().flatten() {
                let secret = secret.clone();
                let handler = Arc::clone(&handler);
                std::thread::spawn(move || {
                    handle_bridge_client(stream, &secret, &*handler);
                });
            }
        })
        .map_err(|e| format!("Failed to spawn bridge thread: {e}"))?;
    Ok(())
}

fn handle_bridge_client<F>(mut stream: TcpStream, expected_secret: &str, handler: &F)
where
    F: Fn(BridgeOp) -> BridgeResponse,
{
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let mut line = String::new();
    let read_ok = {
        let mut reader = BufReader::new(&stream);
        reader.read_line(&mut line).is_ok()
    };
    if !read_ok || line.trim().is_empty() {
        return;
    }

    let response = match serde_json::from_str::<BridgeRequest>(line.trim()) {
        Ok(req) if req.secret == expected_secret => handler(req.op),
        Ok(_) => BridgeResponse::Error {
            message: "Invalid vLogin bridge secret".to_string(),
        },
        Err(e) => BridgeResponse::Error {
            message: format!("Malformed bridge request: {e}"),
        },
    };

    if let Ok(mut json) = serde_json::to_string(&response) {
        json.push('\n');
        let _ = stream.write_all(json.as_bytes());
        let _ = stream.flush();
    }
}

/// Client used by `vLogin [Server Mode]` when running behind Vultrite Proxy.
#[derive(Clone)]
pub struct BridgeClient {
    addr: String,
    secret: String,
}

impl BridgeClient {
    pub fn new(addr: String, secret: String) -> Self {
        Self { addr, secret }
    }

    pub fn call(&self, op: BridgeOp) -> Result<BridgeResponse, String> {
        let mut stream = TcpStream::connect(&self.addr)
            .map_err(|e| format!("Could not reach vLogin Proxy bridge at {}: {e}", self.addr))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

        let req = BridgeRequest {
            secret: self.secret.clone(),
            op,
        };
        let mut payload =
            serde_json::to_string(&req).map_err(|e| format!("Serialize error: {e}"))?;
        payload.push('\n');
        stream
            .write_all(payload.as_bytes())
            .map_err(|e| format!("Write error: {e}"))?;
        stream.flush().map_err(|e| format!("Flush error: {e}"))?;

        let mut resp_line = String::new();
        let mut reader = BufReader::new(stream);
        reader
            .read_line(&mut resp_line)
            .map_err(|e| format!("Read error: {e}"))?;
        serde_json::from_str(resp_line.trim()).map_err(|e| format!("Deserialize error: {e}"))
    }

    pub fn ping(&self) -> bool {
        matches!(self.call(BridgeOp::Ping), Ok(BridgeResponse::Pong))
    }

    pub fn get_account(&self, username_lower: &str) -> Result<Option<AccountRecord>, String> {
        match self.call(BridgeOp::GetAccount {
            username_lower: username_lower.to_string(),
        })? {
            BridgeResponse::Account { account } => account
                .map(|account| {
                    account
                        .into_record()
                        .ok_or_else(|| "Invalid account UUID".to_string())
                })
                .transpose(),
            BridgeResponse::Error { message } => Err(message),
            _ => Err("Unexpected response from vLogin Proxy bridge".to_string()),
        }
    }

    pub fn create_account(&self, account: &AccountRecord) -> Result<bool, String> {
        match self.call(BridgeOp::CreateAccount {
            account: WireAccount::from(account),
        })? {
            BridgeResponse::Created { created } => Ok(created),
            BridgeResponse::Error { message } => Err(message),
            _ => Err("Unexpected response from vLogin Proxy bridge".to_string()),
        }
    }

    pub fn upsert_account(&self, acc: &AccountRecord) -> bool {
        matches!(
            self.call(BridgeOp::UpsertAccount {
                account: WireAccount::from(acc)
            }),
            Ok(BridgeResponse::Ok)
        )
    }

    pub fn delete_account(&self, username_lower: &str) -> Result<bool, String> {
        match self.call(BridgeOp::DeleteAccount {
            username_lower: username_lower.to_string(),
        })? {
            BridgeResponse::Deleted { deleted } => Ok(deleted),
            BridgeResponse::Error { message } => Err(message),
            _ => Err("Unexpected response from vLogin Proxy bridge".to_string()),
        }
    }

    pub fn count_offline_for_ip(&self, ip: &str) -> usize {
        match self.call(BridgeOp::CountOfflineForIp { ip: ip.to_string() }) {
            Ok(BridgeResponse::Count { count }) => count,
            _ => 0,
        }
    }

    pub fn supports_original_reconnect(&self) -> bool {
        matches!(self.call(BridgeOp::CheckOriginalReconnect), Ok(BridgeResponse::Ok))
    }

    pub fn request_original_reconnect(
        &self,
        username_lower: String,
        ip: String,
    ) -> Result<(), String> {
        match self.call(BridgeOp::RequestOriginalReconnect { username_lower, ip })? {
            BridgeResponse::Ok => Ok(()),
            BridgeResponse::Error { message } => Err(message),
            _ => Err("Unexpected response from vLogin Proxy bridge".to_string()),
        }
    }

    pub fn take_original_reconnect(
        &self,
        username_lower: String,
        ip: String,
    ) -> Result<bool, String> {
        match self.call(BridgeOp::TakeOriginalReconnect { username_lower, ip })? {
            BridgeResponse::OriginalReconnect { pending } => Ok(pending),
            BridgeResponse::Error { message } => Err(message),
            _ => Err("Unexpected response from vLogin Proxy bridge".to_string()),
        }
    }
}
