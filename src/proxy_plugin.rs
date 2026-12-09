//! Pure C-ABI Vultrite Proxy entrypoint for universal `vlogin.dll` (nLogin architecture).
//!
//! - Owns the centralized `accounts.db` (SQLite WAL / pluggable DB) when running in Proxy mode.
//! - Runs a local authenticated TCP JSON bridge (`bridge_bind` + `bridge_secret`) so backend
//!   Vultrite Servers query/update accounts directly in the Proxy database instead of creating
//!   duplicate server databases.
//! - Registers Velocity-style console admin commands (`vlogin`, `unregister`).
//! - Does NOT run `i18n` (translations are handled exclusively by server-side plugins).

use crate::bridge::{BridgeOp, BridgeResponse, WireAccount, spawn_bridge_server};
use crate::common::{
    ACCOUNTS_SCHEMA_SQL, AccountRecord, AuthDecision, OriginalReconnects, create_account,
    hash_password, is_valid_nickname, now_unix,
};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::slice;
use std::sync::{Arc, OnceLock, RwLock};
use tracing::{error, info, warn};
use uuid::Uuid;
use vultrite_proxy::db::{Database, DatabaseConfig, DatabaseDriver, DbValue};
use vultrite_proxy::plugin::events::{
    EventPriority, PlayerDisconnectEvent, PreLoginEvent, ServerPreConnectEvent,
};
use vultrite_proxy::plugin::native::{
    NativePluginMetadata, ProxyPluginCallbacks, ProxyPluginHostApi,
};
use vultrite_proxy::plugin::{PLUGIN_API_VERSION, PluginContext, ProxyPlugin};

static PROXY_INSTANCE: OnceLock<VLoginProxyPlugin> = OnceLock::new();
static C_ABI_PROXY_STATE: OnceLock<(ProxyPluginHostApi, Arc<ProxySharedState>)> = OnceLock::new();

#[unsafe(no_mangle)]
pub static VULTRITE_PROXY_API_VERSION: u32 = PLUGIN_API_VERSION;

#[unsafe(no_mangle)]
pub static PROXY_METADATA: NativePluginMetadata = NativePluginMetadata {
    name: "vLogin",
    version: env!("CARGO_PKG_VERSION"),
    authors: "ZNRiver / Vultrite",
    description: "Universal Argon2id + SQLite authentication plugin (Proxy + Server, nLogin-style).",
};

unsafe fn read_c_str<'a>(ptr: *const u8, len: usize) -> &'a str {
    if ptr.is_null() || len == 0 {
        return "";
    }
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(bytes).unwrap_or("")
}

fn host_log(host: &ProxyPluginHostApi, level: u8, msg: &str) {
    (host.log_message)(host.ctx, level, msg.as_ptr(), msg.len());
}

extern "C" fn cabi_on_pre_login(
    ev_ptr: *mut c_void,
    username: *const u8,
    username_len: usize,
    uuid: *const u8,
    uuid_len: usize,
    ip: *const u8,
    ip_len: usize,
    protocol_version: i32,
) {
    let Some((host, state)) = C_ABI_PROXY_STATE.get() else {
        return;
    };
    let user_s = unsafe { read_c_str(username, username_len) };
    let uuid_s = unsafe { read_c_str(uuid, uuid_len) };
    let ip_s = unsafe { read_c_str(ip, ip_len) };
    let Ok(parsed_uuid) = Uuid::parse_str(uuid_s) else {
        return;
    };
    let Ok(parsed_ip) = ip_s.parse::<IpAddr>() else {
        return;
    };

    let mut local_ev = PreLoginEvent {
        username: user_s.to_string(),
        uuid: parsed_uuid,
        peer_ip: parsed_ip,
        protocol_version,
        server_address: String::new(),
        cancelled: false,
        kick_reason: String::new(),
        forwarding_properties: Vec::new(),
    };
    state.evaluate_pre_login(&mut local_ev);

    if local_ev.cancelled {
        (host.pre_login_cancel)(
            ev_ptr,
            local_ev.kick_reason.as_ptr(),
            local_ev.kick_reason.len(),
        );
    } else {
        for (k, v, _) in &local_ev.forwarding_properties {
            (host.pre_login_add_property)(ev_ptr, k.as_ptr(), k.len(), v.as_ptr(), v.len());
        }
    }
}

extern "C" fn cabi_on_server_pre_connect(
    ev_ptr: *mut c_void,
    username: *const u8,
    username_len: usize,
    _target_server: *const u8,
    _target_server_len: usize,
) {
    let Some((host, state)) = C_ABI_PROXY_STATE.get() else {
        return;
    };
    let user_s = unsafe { read_c_str(username, username_len) };
    let lower = user_s.to_ascii_lowercase();
    let auth_srv = state.cfg().auth_server;
    if let Some((_, decision)) = state.pending_decisions.remove(&lower)
        && decision == AuthDecision::Required
        && let Some(auth_srv) = auth_srv
    {
        (host.pre_connect_set_target)(ev_ptr, auth_srv.as_ptr(), auth_srv.len());
    }
}

extern "C" fn cabi_on_player_disconnect(username: *const u8, username_len: usize) {
    let Some((_, state)) = C_ABI_PROXY_STATE.get() else {
        return;
    };
    let user_s = unsafe { read_c_str(username, username_len) };
    state
        .pending_decisions
        .remove(&user_s.to_ascii_lowercase());
}

extern "C" fn cabi_on_console_command(cmd: *const u8, cmd_len: usize) -> u8 {
    let Some((host, state)) = C_ABI_PROXY_STATE.get() else {
        return 0;
    };
    let line = unsafe { read_c_str(cmd, cmd_len) };
    u8::from(state.handle_console_command(host, line))
}

#[unsafe(no_mangle)]
pub extern "C" fn proxy_plugin_init(host: ProxyPluginHostApi) -> i32 {
    let mut buf = [0u8; 4096];
    let len = (host.get_data_folder)(host.ctx, buf.as_mut_ptr(), buf.len());
    let folder_str = std::str::from_utf8(&buf[..len]).unwrap_or("plugins/vLogin");
    let data_folder = PathBuf::from(folder_str);

    let state = match ProxySharedState::load_from_dir(&data_folder) {
        Ok(s) => s,
        Err(err) => {
            host_log(&host, 2, &format!("Failed to initialize: {err}"));
            return 1;
        }
    };
    let driver = state.db.driver_name();
    let cfg = state.cfg();

    // Start local authenticated bridge for backend Vultrite Servers (nLogin-style central DB)
    if cfg.bridge_enabled {
        let bridge_state = Arc::clone(&state);
        match spawn_bridge_server(
            cfg.bridge_bind.clone(),
            cfg.bridge_secret.clone(),
            move |op| bridge_state.handle_bridge_op(op),
        ) {
            Ok(()) => {
                host_log(
                    &host,
                    0,
                    &format!("Central DB bridge listening on {}", cfg.bridge_bind),
                );
            }
            Err(err) => {
                host_log(&host, 1, &format!("Bridge startup warning: {err}"));
            }
        }
    }

    let _ = C_ABI_PROXY_STATE.set((host, state));

    (host.register_callbacks)(
        host.ctx,
        ProxyPluginCallbacks {
            on_pre_login: Some(cabi_on_pre_login),
            on_server_pre_connect: Some(cabi_on_server_pre_connect),
            on_player_disconnect: Some(cabi_on_player_disconnect),
            on_console_command: Some(cabi_on_console_command),
        },
    );

    host_log(
        &host,
        0,
        &format!("Proxy mode ready (central DB: {driver}, console commands: vlogin, unregister)."),
    );
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn plugin_on_load(ctx: &PluginContext) -> i32 {
    let plugin = PROXY_INSTANCE.get_or_init(VLoginProxyPlugin::new);
    if plugin.on_load(ctx).is_ok() { 0 } else { 1 }
}

#[unsafe(no_mangle)]
pub extern "C" fn plugin_on_unload() {
    if let Some(plugin) = PROXY_INSTANCE.get() {
        plugin.on_unload();
    }
}

/// Configuration for vLogin Proxy (`plugins/vLogin/config.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyVLoginConfig {
    pub database: DatabaseConfig,
    pub bridge_enabled: bool,
    pub bridge_bind: String,
    pub bridge_secret: String,
    pub session_timeout_secs: u64,
    pub max_accounts_per_ip: usize,
    pub max_failed_attempts: u32,
    pub lockout_secs: u64,
    pub auth_server: Option<String>,
    pub min_nick_len: usize,
    pub max_nick_len: usize,
}

impl Default for ProxyVLoginConfig {
    fn default() -> Self {
        Self {
            database: DatabaseConfig {
                driver: DatabaseDriver::Sqlite,
                sqlite_path: "accounts.db".to_string(),
                url: None,
                max_connections: 8,
            },
            bridge_enabled: true,
            bridge_bind: "127.0.0.1:25578".to_string(),
            bridge_secret: "vlogin-local-bridge-secret".to_string(),
            session_timeout_secs: 300,
            max_accounts_per_ip: 3,
            max_failed_attempts: 5,
            lockout_secs: 300,
            auth_server: None,
            min_nick_len: 3,
            max_nick_len: 16,
        }
    }
}

struct ProxySharedState {
    data_folder: PathBuf,
    config: RwLock<ProxyVLoginConfig>,
    db: Database,
    lockouts: DashMap<IpAddr, (u32, u64)>,
    pending_decisions: DashMap<String, AuthDecision>,
    original_reconnects: OriginalReconnects,
}

impl ProxySharedState {
    fn load(_ctx: &PluginContext, data_folder: &Path) -> Result<Arc<Self>, String> {
        Self::load_from_dir(data_folder)
    }

    fn load_from_dir(data_folder: &Path) -> Result<Arc<Self>, String> {
        let _ = fs::create_dir_all(data_folder);
        let config_path = data_folder.join("config.toml");
        let config = if config_path.exists() {
            fs::read_to_string(&config_path)
                .ok()
                .and_then(|s| toml::from_str(&s).ok())
                .unwrap_or_default()
        } else {
            let cfg = ProxyVLoginConfig::default();
            if let Ok(s) = toml::to_string_pretty(&cfg) {
                let _ = fs::write(&config_path, s);
            }
            cfg
        };

        let db = Database::connect(&config.database, data_folder)
            .map_err(|e| format!("Failed to open vLogin proxy database: {e}"))?;
        db.execute_batch(ACCOUNTS_SCHEMA_SQL)
            .map_err(|e| format!("Failed to initialize vLogin schema: {e}"))?;

        Ok(Arc::new(Self {
            data_folder: data_folder.to_path_buf(),
            config: RwLock::new(config),
            db,
            lockouts: DashMap::new(),
            pending_decisions: DashMap::new(),
            original_reconnects: OriginalReconnects::default(),
        }))
    }

    fn cfg(&self) -> ProxyVLoginConfig {
        self.config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn reload_config(&self) {
        let config_path = self.data_folder.join("config.toml");
        if let Ok(s) = fs::read_to_string(&config_path)
            && let Ok(parsed) = toml::from_str::<ProxyVLoginConfig>(&s)
        {
            *self
                .config
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = parsed;
        }
    }

    fn get_account(&self, username_lower: &str) -> Result<Option<AccountRecord>, String> {
        let Some(row) = self
            .db
            .query_one(
                "SELECT username, uuid, premium, password_hash, registered_ip, last_ip, last_login_unix
                 FROM accounts WHERE username_lower = ?1",
                &[DbValue::from(username_lower)],
            )
            .map_err(|err| err.to_string())?
        else {
            return Ok(None);
        };
        let text = |column| {
            row.get_text(column)
                .ok_or_else(|| format!("Invalid account field: {column}"))
        };
        let uuid = Uuid::parse_str(text("uuid")?).map_err(|err| err.to_string())?;
        Ok(Some(AccountRecord {
            username: text("username")?.to_string(),
            uuid,
            premium: row.get_i64("premium").unwrap_or(0) != 0,
            password_hash: row.get_text("password_hash").map(ToString::to_string),
            registered_ip: row.get_text("registered_ip").unwrap_or("").to_string(),
            last_ip: row.get_text("last_ip").unwrap_or("").to_string(),
            last_login_unix: row.get_i64("last_login_unix").unwrap_or(0).max(0) as u64,
        }))
    }

    fn upsert_account(&self, acc: &AccountRecord) {
        let lower = acc.username.to_ascii_lowercase();
        let pass_val = match &acc.password_hash {
            Some(h) => DbValue::Text(h.clone()),
            None => DbValue::Null,
        };
        if let Err(err) = self.db.execute(
            "INSERT INTO accounts (username_lower, username, uuid, premium, password_hash, registered_ip, last_ip, last_login_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(username_lower) DO UPDATE SET
                 username = excluded.username,
                 uuid = excluded.uuid,
                 premium = excluded.premium,
                 password_hash = excluded.password_hash,
                 registered_ip = excluded.registered_ip,
                 last_ip = excluded.last_ip,
                 last_login_unix = excluded.last_login_unix",
            &[
                DbValue::from(lower),
                DbValue::from(acc.username.clone()),
                DbValue::from(acc.uuid.to_string()),
                DbValue::from(i64::from(acc.premium)),
                pass_val,
                DbValue::from(acc.registered_ip.clone()),
                DbValue::from(acc.last_ip.clone()),
                DbValue::from(acc.last_login_unix as i64),
            ],
        ) {
            error!("vLogin proxy DB upsert error: {err}");
        }
    }

    fn delete_account(&self, username_lower: &str) -> Result<bool, String> {
        self.db
            .execute(
                "DELETE FROM accounts WHERE username_lower = ?1",
                &[DbValue::from(username_lower)],
            )
            .map(|n| n > 0)
            .map_err(|err| err.to_string())
    }

    fn unregister_from_console(&self, host: &ProxyPluginHostApi, target: &str) {
        let (level, message) = match self.delete_account(&target.to_ascii_lowercase()) {
            Ok(true) => (0, format!("Unregistered account '{target}' from Proxy DB.")),
            Ok(false) => (1, format!("Account '{target}' not found.")),
            Err(err) => (2, format!("Could not unregister account '{target}': {err}")),
        };
        host_log(host, level, &message);
    }

    fn count_offline_accounts_for_ip(&self, ip: &str) -> usize {
        self.db
            .query_one(
                "SELECT COUNT(*) AS cnt FROM accounts WHERE premium = 0 AND registered_ip = ?1",
                &[DbValue::from(ip)],
            )
            .ok()
            .flatten()
            .and_then(|r| r.get_i64("cnt"))
            .unwrap_or(0)
            .max(0) as usize
    }

    fn account_stats(&self) -> (usize, usize, usize) {
        let total = self
            .db
            .query_one("SELECT COUNT(*) AS cnt FROM accounts", &[])
            .ok()
            .flatten()
            .and_then(|r| r.get_i64("cnt"))
            .unwrap_or(0)
            .max(0) as usize;
        let premium = self
            .db
            .query_one("SELECT COUNT(*) AS cnt FROM accounts WHERE premium = 1", &[])
            .ok()
            .flatten()
            .and_then(|r| r.get_i64("cnt"))
            .unwrap_or(0)
            .max(0) as usize;
        (total, premium, total.saturating_sub(premium))
    }

    fn handle_bridge_op(&self, op: BridgeOp) -> BridgeResponse {
        match op {
            BridgeOp::Ping => BridgeResponse::Pong,
            BridgeOp::CheckOriginalReconnect => BridgeResponse::Ok,
            BridgeOp::RequestOriginalReconnect { username_lower, ip } => {
                self.original_reconnects.request(username_lower, ip);
                BridgeResponse::Ok
            }
            BridgeOp::TakeOriginalReconnect { username_lower, ip } => {
                BridgeResponse::OriginalReconnect {
                    pending: self.original_reconnects.take(username_lower, ip),
                }
            }
            BridgeOp::GetAccount { username_lower } => match self.get_account(&username_lower) {
                Ok(account) => BridgeResponse::Account {
                    account: account.as_ref().map(WireAccount::from),
                },
                Err(message) => BridgeResponse::Error { message },
            },
            BridgeOp::CreateAccount { account } => {
                let Some(account) = account.into_record() else {
                    return BridgeResponse::Error {
                        message: "Invalid UUID in account payload".to_string(),
                    };
                };
                match create_account(&self.db, &account) {
                    Ok(created) => BridgeResponse::Created { created },
                    Err(err) => BridgeResponse::Error {
                        message: err.to_string(),
                    },
                }
            }
            BridgeOp::UpsertAccount { account } => {
                if let Some(rec) = account.into_record() {
                    self.upsert_account(&rec);
                    BridgeResponse::Ok
                } else {
                    BridgeResponse::Error {
                        message: "Invalid UUID in account payload".to_string(),
                    }
                }
            }
            BridgeOp::DeleteAccount { username_lower } => match self.delete_account(&username_lower) {
                Ok(deleted) => BridgeResponse::Deleted { deleted },
                Err(message) => BridgeResponse::Error { message },
            },
            BridgeOp::CountOfflineForIp { ip } => BridgeResponse::Count {
                count: self.count_offline_accounts_for_ip(&ip),
            },
            BridgeOp::Stats => {
                let (total, premium, offline) = self.account_stats();
                BridgeResponse::Stats {
                    total,
                    premium,
                    offline,
                }
            }
        }
    }

    fn handle_console_command(&self, host: &ProxyPluginHostApi, raw: &str) -> bool {
        let trimmed = raw.trim().trim_start_matches('/');
        let mut parts = trimmed.split_whitespace();
        let Some(cmd) = parts.next() else {
            return false;
        };
        let cmd_lower = cmd.to_ascii_lowercase();
        let args: Vec<&str> = parts.collect();

        match cmd_lower.as_str() {
            "unregister" | "unreg" => {
                let Some(target) = args.first() else {
                    host_log(host, 1, "Usage: unregister <player>");
                    return true;
                };
                self.unregister_from_console(host, target);
                true
            }
            "vlogin" => {
                match args.first().map(|s| s.to_ascii_lowercase()).as_deref() {
                    Some("reload") => {
                        self.reload_config();
                        host_log(host, 0, "vLogin Proxy configuration reloaded.");
                    }
                    Some("list") | Some("stats") => {
                        let (total, premium, offline) = self.account_stats();
                        host_log(
                            host,
                            0,
                            &format!("Accounts: {total} total ({premium} original/premium, {offline} offline)."),
                        );
                    }
                    Some("info") if args.len() >= 2 => {
                        if let Ok(Some(acc)) = self.get_account(&args[1].to_ascii_lowercase()) {
                            host_log(
                                host,
                                0,
                                &format!(
                                    "Account '{}' | UUID: {} | Premium: {} | Last IP: {} | Reg IP: {}",
                                    acc.username, acc.uuid, acc.premium, acc.last_ip, acc.registered_ip
                                ),
                            );
                        } else {
                            host_log(host, 1, &format!("Account '{}' not found.", args[1]));
                        }
                    }
                    Some("unregister") if args.len() >= 2 => {
                        self.unregister_from_console(host, args[1]);
                    }
                    Some("changepassword") if args.len() >= 3 => {
                        let lower = args[1].to_ascii_lowercase();
                        if let Ok(Some(mut acc)) = self.get_account(&lower) {
                            match hash_password(args[2]) {
                                Ok(new_hash) => {
                                    acc.password_hash = Some(new_hash);
                                    self.upsert_account(&acc);
                                    host_log(
                                        host,
                                        0,
                                        &format!("Changed password for '{}'.", acc.username),
                                    );
                                }
                                Err(e) => host_log(host, 2, &format!("Hash error: {e}")),
                            }
                        } else {
                            host_log(host, 1, &format!("Account '{}' not found.", args[1]));
                        }
                    }
                    _ => {
                        host_log(
                            host,
                            0,
                            "vLogin Proxy Admin Commands: vlogin <reload|list|info <player>|unregister <player>|changepassword <player> <newpass>> | unregister <player>",
                        );
                    }
                }
                true
            }
            _ => false,
        }
    }

    fn evaluate_pre_login(&self, ev: &mut PreLoginEvent) {
        let cfg = self.cfg();
        if !is_valid_nickname(&ev.username, cfg.min_nick_len, cfg.max_nick_len) {
            ev.cancel("§cInvalid nickname! Use 3-16 letters, numbers, or underscores.");
            return;
        }

        let now = now_unix();
        if let Some(entry) = self.lockouts.get(&ev.peer_ip) {
            let (attempts, until) = *entry.value();
            if attempts >= cfg.max_failed_attempts && now < until {
                let remaining = until - now;
                ev.cancel(format!(
                    "§cToo many failed login attempts! Try again in {remaining}s."
                ));
                return;
            }
        }

        let lower = ev.username.to_ascii_lowercase();
        let ip_str = ev.peer_ip.to_string();
        let Ok(existing) = self.get_account(&lower) else {
            ev.cancel("§cThe vLogin account service is unavailable.");
            return;
        };
        let decision = if let Some(existing) = existing {
            if existing.username != ev.username {
                let message = if existing.premium {
                    "§cThis account is already registered as Original. Use the exact capitalization:"
                } else {
                    "§cUse the exact capitalization of your account:"
                };
                ev.cancel(format!("{message} §e{}", existing.username));
                return;
            }
            if existing.can_restore_password_session(ev.uuid, &ip_str, now, cfg.session_timeout_secs) {
                AuthDecision::Session
            } else {
                AuthDecision::Required
            }
        } else {
            let count_for_ip = self.count_offline_accounts_for_ip(&ip_str);
            if cfg.max_accounts_per_ip > 0 && count_for_ip >= cfg.max_accounts_per_ip {
                ev.cancel(format!(
                    "§cMaximum accounts per IP ({}) reached.",
                    cfg.max_accounts_per_ip
                ));
                return;
            }
            AuthDecision::Required
        };

        self.pending_decisions.insert(lower, decision);
        ev.forwarding_properties.push((
            "vlogin_auth".to_string(),
            decision.as_str().to_string(),
            None,
        ));
        ev.forwarding_properties.push(("vlogin_backend_auth".to_string(), "1".to_string(), None));
    }
}

pub struct VLoginProxyPlugin {
    state: RwLock<Option<Arc<ProxySharedState>>>,
}

impl VLoginProxyPlugin {
    pub const fn new() -> Self {
        Self {
            state: RwLock::new(None),
        }
    }
}

impl Default for VLoginProxyPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyPlugin for VLoginProxyPlugin {
    fn on_load(&self, ctx: &PluginContext) -> Result<(), String> {
        let data_folder = ctx.data_folder();
        let state = ProxySharedState::load(ctx, &data_folder)?;
        let driver = state.db.driver_name();
        *self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::clone(&state));

        let pre_login_state = Arc::clone(&state);
        ctx.on_pre_login(EventPriority::Highest, move |ev: &mut PreLoginEvent| {
            pre_login_state.evaluate_pre_login(ev);
        });

        let route_state = Arc::clone(&state);
        ctx.on_server_pre_connect(
            EventPriority::High,
            move |ev: &mut ServerPreConnectEvent| {
                let lower = ev.username.to_ascii_lowercase();
                if let Some((_, decision)) = route_state.pending_decisions.remove(&lower)
                    && decision == AuthDecision::Required
                    && let Some(auth_srv) = route_state.cfg().auth_server
                {
                    ev.target_server = auth_srv;
                }
            },
        );

        let disconnect_state = Arc::clone(&state);
        ctx.on_player_disconnect(
            EventPriority::Normal,
            move |ev: &PlayerDisconnectEvent| {
                disconnect_state
                    .pending_decisions
                    .remove(&ev.username.to_ascii_lowercase());
            },
        );

        info!(
            db_driver = driver,
            "vLogin [Proxy Mode] loaded (central DB + Argon2id)"
        );
        Ok(())
    }

    fn on_unload(&self) {
        warn!("vLogin [Proxy Mode] unloaded cleanly.");
    }
}
