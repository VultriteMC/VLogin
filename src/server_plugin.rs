//! Pure C-ABI Vultrite Server / Lobby entrypoint for universal `vlogin.dll`.
//!
//! Uses `SERVER_METADATA` + `server_plugin_init(ServerPluginHostApi)` so there is ZERO
//! Rust struct layout coupling and ZERO cross-allocator heap corruption on Windows!

use crate::bridge::BridgeClient;
use crate::common::{
    ACCOUNTS_SCHEMA_SQL, AccountRecord, OriginalReconnects, create_account, hash_password, now_unix,
    validate_password, verify_password,
};
use crate::i18n::{I18nConfig, TranslationProviderKind, Translator};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::slice;
use std::sync::{Arc, OnceLock, RwLock};
use std::thread;
use std::time::{Duration, Instant};
use tracing::{error, info, warn};
use uuid::Uuid;
use vultrite_proxy::db::{Database, DatabaseConfig, DatabaseDriver, DbValue};

/// Must match `vultrite_core::plugin::PLUGIN_API_VERSION`.
pub const VULTRITE_SERVER_API_VERSION: u32 = 11;

#[unsafe(no_mangle)]
pub static VULTRITE_API_VERSION: u32 = VULTRITE_SERVER_API_VERSION;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NativeServerPluginMetadata {
    pub name: *const u8,
    pub name_len: usize,
    pub version: *const u8,
    pub version_len: usize,
    pub authors: *const u8,
    pub authors_len: usize,
    pub description: *const u8,
    pub description_len: usize,
}

unsafe impl Send for NativeServerPluginMetadata {}
unsafe impl Sync for NativeServerPluginMetadata {}

const NAME_STR: &str = "vLogin";
const VERSION_STR: &str = env!("CARGO_PKG_VERSION");
const AUTHORS_STR: &str = "ZNRiver, Vultrite";
const DESC_STR: &str = "Universal Argon2id + SQLite authentication plugin (Proxy + Server) with nLogin-style WELCOME! UI.";

#[unsafe(no_mangle)]
pub static SERVER_METADATA: NativeServerPluginMetadata = NativeServerPluginMetadata {
    name: NAME_STR.as_ptr(),
    name_len: NAME_STR.len(),
    version: VERSION_STR.as_ptr(),
    version_len: VERSION_STR.len(),
    authors: AUTHORS_STR.as_ptr(),
    authors_len: AUTHORS_STR.len(),
    description: DESC_STR.as_ptr(),
    description_len: DESC_STR.len(),
};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ServerPluginCallbacks {
    pub on_player_join: Option<
        extern "C" fn(
            player: *const c_void,
            name: *const u8,
            name_len: usize,
            uuid: *const u8,
            uuid_len: usize,
            ip: *const u8,
            ip_len: usize,
            online_mode: u8,
            op_level: u8,
        ),
    >,
    pub on_player_leave: Option<extern "C" fn(uuid: *const u8, uuid_len: usize)>,
    pub on_player_move: Option<extern "C" fn(uuid: *const u8, uuid_len: usize) -> u8>,
    pub on_player_chat:
        Option<extern "C" fn(player: *const c_void, uuid: *const u8, uuid_len: usize) -> u8>,
    pub on_player_command: Option<
        extern "C" fn(
            player: *const c_void,
            name: *const u8,
            name_len: usize,
            uuid: *const u8,
            uuid_len: usize,
            ip: *const u8,
            ip_len: usize,
            op_level: u8,
            cmd: *const u8,
            cmd_len: usize,
        ) -> u8,
    >,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ServerPluginHostApi {
    pub ctx: *const c_void,
    pub get_data_folder: extern "C" fn(ctx: *const c_void, out_buf: *mut u8, out_cap: usize) -> usize,
    pub send_title: extern "C" fn(
        player: *const c_void,
        title: *const u8,
        title_len: usize,
        subtitle: *const u8,
        subtitle_len: usize,
        stay_ticks: i32,
    ),
    pub send_message:
        extern "C" fn(player: *const c_void, msg: *const u8, msg_len: usize, color: u8),
    pub kick_player: extern "C" fn(player: *const c_void, msg: *const u8, msg_len: usize),
    pub kick_player_by_uuid: extern "C" fn(
        ctx: *const c_void,
        uuid: *const u8,
        uuid_len: usize,
        msg: *const u8,
        msg_len: usize,
    ),
    pub register_callbacks: extern "C" fn(ctx: *const c_void, callbacks: ServerPluginCallbacks),
    pub get_player_locale:
        extern "C" fn(player: *const c_void, out_buf: *mut u8, out_cap: usize) -> usize,
    pub log_message: extern "C" fn(ctx: *const c_void, level: u8, msg: *const u8, msg_len: usize),
    pub register_command: extern "C" fn(
        ctx: *const c_void,
        name: *const u8,
        name_len: usize,
        desc: *const u8,
        desc_len: usize,
        aliases: *const u8,
        aliases_len: usize,
        op_only: u8,
    ),
}

unsafe impl Send for ServerPluginHostApi {}
unsafe impl Sync for ServerPluginHostApi {}

const COLOR_WHITE: u8 = 0;
const COLOR_GREEN: u8 = 1;
const COLOR_RED: u8 = 2;
const COLOR_YELLOW: u8 = 3;
const COLOR_AQUA: u8 = 4;

unsafe fn read_str<'a>(ptr: *const u8, len: usize) -> &'a str {
    if ptr.is_null() || len == 0 {
        return "";
    }
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(bytes).unwrap_or("")
}

const WELCOME_TITLE: &str = "Welcome!";
const ORIGINAL_QUESTION: &str = "Are you playing with an Original Minecraft account?";
const ORIGINAL_CHOICES: &str = "Yes: {original} | No: {cracked}";
const ORIGINAL_VERIFY_RECONNECT: &str =
    "Reconnect now using your Original Minecraft account to verify it.";
const AUTH_COUNTDOWN: &str = "You have {seconds} seconds to authenticate.";
const AUTH_COUNTDOWN_LAST_SECOND: &str = "You have 1 second to authenticate.";
const REGISTER_PROMPT: &str = "Please register using";
const ORIGINAL_UNAVAILABLE: &str =
    "Original login is unavailable. Ask an administrator to check the vLogin startup log.";
const ORIGINAL_REGISTERED: &str = "» This account is already registered as Original on this server.";
const ORIGINAL_AUTO_LOGIN: &str = "✔ Signed in with your verified Original account.";
const ORIGINAL_IDENTITY_REQUIRED: &str =
    "✖ This account is already registered as Original. Reconnect with a verified login.";
const BEDROCK_AUTH_REQUIRED: &str = "✖ Sign in to a verified Xbox account to join on Bedrock.";
const CRACKED_NAME_RESERVED: &str =
    "✖ This name is already registered as Original on this server. Reconnect with another name to register as Cracked.";

const VLOGIN_PRELOAD_MESSAGES: &[&str] = &[
    WELCOME_TITLE,
    ORIGINAL_QUESTION,
    ORIGINAL_CHOICES,
    ORIGINAL_VERIFY_RECONNECT,
    "Yes",
    "No",
    AUTH_COUNTDOWN,
    AUTH_COUNTDOWN_LAST_SECOND,
    REGISTER_PROMPT,
    "password",
    ORIGINAL_UNAVAILABLE,
    ORIGINAL_REGISTERED,
    ORIGINAL_AUTO_LOGIN,
    ORIGINAL_IDENTITY_REQUIRED,
    BEDROCK_AUTH_REQUIRED,
    CRACKED_NAME_RESERVED,
    "Usage: /cracked",
    "✖ Only new accounts can choose an account type.",
    "✖ This account was already registered. Please reconnect to sign in.",
    "Authenticated automatically (Original Account)",
    "Logged in automatically via Premium",
    "Session restored automatically",
    "✔ Session restored automatically.",
    "Type: /login <password>",
    "» Please log in using: /login <your password>",
    "Type: /register <your password> <password confirmation>",
    "✔ You are already authenticated!",
    "Usage: /register <your password> <password confirmation>",
    "✖ Repeat your password to confirm it.",
    "✖ Enter only your password and its confirmation.",
    "✖ Passwords do not match!",
    "✖ Password too short! Minimum {min} characters.",
    "✖ Password too long! Maximum {max} characters.",
    "✖ That password is too weak! Choose a stronger password.",
    "✖ Maximum accounts per IP ({max}) reached.",
    "✖ Internal authentication error.",
    "Registered successfully!",
    "✔ Registered and logged in successfully!",
    "Usage: /login <your password>",
    "✖ Account not registered! Use: /register <your password> <password confirmation>",
    "✖ Account has no password set.",
    "Too many wrong password attempts!",
    "✖ Wrong password! ({remaining} attempt(s) remaining)",
    "Logged in successfully!",
    "✔ Logged in successfully!",
    "✖ You must log in first.",
    "Usage: /changepassword <old password> <new password>",
    "✔ Password changed successfully!",
    "✖ Current password is incorrect.",
    "Usage: /unregister <player>",
    "Your account has been unregistered.",
    "✖ Wrong password!",
    "Usage: /premium <your password>",
    "✔ Your account is already marked as Original (Premium).",
    "✖ No official Mojang (Original) account exists with this username!",
    "✖ Could not contact Mojang API right now. Please try again later.",
    "✔ Premium mode enabled! Reconnect with your Original Minecraft account.",
    "✔ Premium auto-login ENABLED.",
    "✔ Premium auto-login DISABLED.",
    "✖ Operator permission (level 4) required.",
    "✔ vLogin configuration reloaded.",
    "✔ Unregistered '{player}'.",
    "✖ Could not unregister '{player}'. See the server console for details.",
    "✔ Changed password for '{player}'.",
    "✖ Account '{player}' not found.",
    "✖ The vLogin account service is unavailable.",
    "vLogin [{player}] | Premium: {premium} | Last IP: {last_ip} | Reg IP: {reg_ip}",
    "Usage: /vlogin <reload|info <player>|unregister <player>|changepassword <player> <newpass>>",
    "Authentication timed out! Please reconnect.",
    "✖ Please register first using /register <your password> <password confirmation>.",
    "✖ Please log in first using /login <your password>.",
    "/register",
    "/login",
    "/changepassword",
    "/unregister",
    "/premium",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerVLoginConfig {
    pub database: DatabaseConfig,
    pub i18n: I18nConfig,
    /// Local TCP address of `vLogin [Proxy Mode]` central DB bridge (used automatically when proxy is enabled in `vultrite.toml`).
    pub proxy_bridge_addr: String,
    /// Shared secret matching `bridge_secret` in the Proxy's `plugins/vLogin/config.toml`.
    pub proxy_bridge_secret: String,
    /// Skip password login for migrated accounts after successful Mojang verification.
    pub auto_login_premium: bool,
    pub session_timeout_secs: u64,
    pub login_timeout_secs: u64,
    pub min_password_len: usize,
    pub max_password_len: usize,
    pub max_failed_attempts: u32,
    pub max_accounts_per_ip: usize,
}

impl Default for ServerVLoginConfig {
    fn default() -> Self {
        Self {
            database: DatabaseConfig {
                driver: DatabaseDriver::Sqlite,
                sqlite_path: "accounts.db".to_string(),
                url: None,
                max_connections: 8,
            },
            i18n: I18nConfig {
                enabled: true,
                default_locale: "en_us".to_string(),
                fallback_locale: "en_us".to_string(),
                auto_detect_player_locale: true,
                directory: "lang".to_string(),
                auto_translate: true,
                provider: TranslationProviderKind::Google,
                endpoint: None,
                api_key: None,
                timeout_ms: 3000,
                preload_locales: vec!["all".to_string()],
                block_on_cache_miss: false,
                translate_commands: true,
            },
            proxy_bridge_addr: "127.0.0.1:25578".to_string(),
            proxy_bridge_secret: "vlogin-local-bridge-secret".to_string(),
            auto_login_premium: true,
            session_timeout_secs: 300,
            login_timeout_secs: 60,
            min_password_len: 6,
            max_password_len: 32,
            max_failed_attempts: 5,
            max_accounts_per_ip: 3,
        }
    }
}

enum AccountStore {
    Local(Database),
    ProxyBridge(BridgeClient),
}

impl AccountStore {
    fn label(&self) -> &'static str {
        match self {
            Self::Local(db) => db.driver_name(),
            Self::ProxyBridge(_) => "proxy-bridge",
        }
    }
}

fn proxy_enabled(networking: Option<&toml::Value>) -> bool {
    let Some(proxy) = networking.and_then(|n| n.get("proxy")) else {
        return false;
    };
    if proxy.get("enabled").and_then(toml::Value::as_bool) == Some(true) {
        return true;
    }
    for sub in ["velocity", "bungeecord", "vultrite_proxy", "vine"] {
        if proxy
            .get(sub)
            .and_then(|s| s.get("enabled"))
            .and_then(toml::Value::as_bool)
            == Some(true)
        {
            return true;
        }
    }
    false
}

fn offers_java_account_choice(networking: Option<&toml::Value>, proxy_mode: bool) -> bool {
    let enabled = |kind| {
        networking
            .and_then(|config| config.get("proxy"))
            .and_then(|proxy| proxy.get(kind))
            .and_then(|proxy| proxy.get("enabled"))
            .and_then(toml::Value::as_bool)
            == Some(true)
    };
    !proxy_mode || enabled("vultrite_proxy") || (enabled("velocity") && !enabled("vine"))
}

fn host_verifies_java_identity(
    networking: Option<&toml::Value>,
    proxy_mode: bool,
    distinguishes_bedrock: bool,
) -> bool {
    let setting = |key| networking.and_then(|n| n.get(key));
    if proxy_mode || setting("encryption").and_then(toml::Value::as_bool) == Some(false) {
        return false;
    }

    // Older hosts report the Java online-mode flag for every edition.
    distinguishes_bedrock
        || (setting("bedrock_online_mode").and_then(toml::Value::as_bool) != Some(false)
            && setting("bedrock_authentication")
                .and_then(|auth| auth.get("enabled"))
                .and_then(toml::Value::as_bool)
                != Some(false))
}

/// Queries the official Mojang API to verify that an Original (Premium) Minecraft account
/// actually exists for `username` before allowing a cracked account to migrate via `/premium`.
fn verify_mojang_original_account(username: &str) -> Result<Uuid, &'static str> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(4))
        .timeout_read(Duration::from_secs(4))
        .build();
    let url = format!("https://api.mojang.com/users/profiles/minecraft/{username}");
    match agent.get(&url).call() {
        Ok(resp) => {
            if resp.status() == 204 {
                return Err("not_found");
            }
            let val: serde_json::Value = resp.into_json().map_err(|_| "api_error")?;
            let id_hex = val.get("id").and_then(|v| v.as_str()).ok_or("not_found")?;
            Uuid::parse_str(id_hex).map_err(|_| "api_error")
        }
        Err(ureq::Error::Status(404 | 204, _)) => Err("not_found"),
        Err(_) => Err("api_error"),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthStep {
    ChooseAccount,
    ReservedOriginalName,
    RegisterCracked,
    Login,
}

struct PendingAuth {
    attempt: Uuid,
    step: AuthStep,
    failed_attempts: u32,
}

struct ServerSharedState {
    host: ServerPluginHostApi,
    data_dir: PathBuf,
    config: RwLock<ServerVLoginConfig>,
    proxy_mode: bool,
    host_verifies_identity: bool,
    java_account_choice: bool,
    mixed_java_login: bool,
    store: AccountStore,
    i18n: Translator,
    pending: DashMap<Uuid, PendingAuth>,
    original_reconnects: OriginalReconnects,
}

static SERVER_STATE: OnceLock<Arc<ServerSharedState>> = OnceLock::new();
type SendJavaChatComponentFn = extern "C" fn(*const c_void, *const u8, usize) -> u8;
static SEND_JAVA_CHAT_COMPONENT: OnceLock<SendJavaChatComponentFn> = OnceLock::new();
type SendTitleComponentsFn =
    extern "C" fn(*const c_void, *const u8, usize, *const u8, usize, i32) -> u8;
static SEND_TITLE_COMPONENTS: OnceLock<SendTitleComponentsFn> = OnceLock::new();
type SendActionBarFn =
    extern "C" fn(*const c_void, usize, *const u8, usize, *const u8, usize, u8);
static SEND_ACTION_BAR: OnceLock<SendActionBarFn> = OnceLock::new();
type GetBedrockAuthFn = extern "C" fn(*const c_void) -> u8;
static GET_BEDROCK_AUTH: OnceLock<GetBedrockAuthFn> = OnceLock::new();
type GetJavaAuthFn = extern "C" fn(*const c_void) -> u8;
static JAVA_LOGIN_API: OnceLock<(bool, GetJavaAuthFn)> = OnceLock::new();
type ConsoleCommandFn = extern "C" fn(*const u8, usize) -> u8;
type RegisterConsoleCommandFn = extern "C" fn(
    *const c_void,
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
    u8,
    ConsoleCommandFn,
);
static REGISTER_CONSOLE_COMMAND: OnceLock<RegisterConsoleCommandFn> = OnceLock::new();

impl ServerSharedState {
    fn load(host: ServerPluginHostApi, data_dir: &Path) -> Result<Arc<Self>, String> {
        let _ = fs::create_dir_all(data_dir);
        let config_path = data_dir.join("config.toml");
        let config = if config_path.exists() {
            fs::read_to_string(&config_path)
                .ok()
                .and_then(|s| toml::from_str(&s).ok())
                .unwrap_or_default()
        } else {
            let cfg = ServerVLoginConfig::default();
            if let Ok(s) = toml::to_string_pretty(&cfg) {
                let _ = fs::write(&config_path, s);
            }
            cfg
        };

        let server_config = fs::read_to_string("vultrite.toml")
            .ok()
            .and_then(|raw| toml::from_str::<toml::Value>(&raw).ok());
        let networking = server_config
            .as_ref()
            .and_then(|config| config.get("networking"));
        let proxy_mode = proxy_enabled(networking);
        let host_verifies_identity =
            host_verifies_java_identity(networking, proxy_mode, GET_BEDROCK_AUTH.get().is_some());
        let java_account_choice = offers_java_account_choice(networking, proxy_mode);
        let store = if proxy_mode {
            let client = BridgeClient::new(
                config.proxy_bridge_addr.clone(),
                config.proxy_bridge_secret.clone(),
            );
            if client.ping() {
                let msg = format!(
                    "Proxy mode active — using centralized Proxy DB at {}.",
                    config.proxy_bridge_addr
                );
                (host.log_message)(host.ctx, 0, msg.as_ptr(), msg.len());
            } else {
                let msg = format!(
                    "Proxy mode active in vultrite.toml, waiting for vLogin on Proxy ({}). Players require vLogin on the Proxy!",
                    config.proxy_bridge_addr
                );
                (host.log_message)(host.ctx, 1, msg.as_ptr(), msg.len());
            }
            AccountStore::ProxyBridge(client)
        } else {
            let db = Database::connect(&config.database, data_dir)
                .map_err(|e| format!("Failed to open vLogin server database: {e}"))?;
            db.execute_batch(ACCOUNTS_SCHEMA_SQL)
                .map_err(|e| format!("Failed to initialize vLogin schema: {e}"))?;
            let db_msg = format!(
                "Standalone mode active — local DB connected (driver: {}).",
                db.driver_name()
            );
            (host.log_message)(host.ctx, 0, db_msg.as_ptr(), db_msg.len());
            AccountStore::Local(db)
        };

        let mixed_java_login =
            java_account_choice && JAVA_LOGIN_API.get().is_some_and(|(supported, _)| *supported);
        let i18n = Translator::open(&config.i18n, data_dir)
            .map_err(|e| format!("Failed to open vLogin i18n translator: {e}"))?;
        if config.i18n.enabled && config.i18n.auto_translate {
            let prep = "Preparing translations for all Minecraft languages...";
            (host.log_message)(host.ctx, 0, prep.as_ptr(), prep.len());
            let t0 = std::time::Instant::now();
            i18n.warm_up(VLOGIN_PRELOAD_MESSAGES);
            let done = format!(
                "Translations ready ({} locale(s) loaded in {}ms).",
                i18n.available_locales().len(),
                t0.elapsed().as_millis()
            );
            (host.log_message)(host.ctx, 0, done.as_ptr(), done.len());
        }

        Ok(Arc::new(Self {
            host,
            data_dir: data_dir.to_path_buf(),
            config: RwLock::new(config),
            proxy_mode,
            host_verifies_identity,
            java_account_choice,
            mixed_java_login,
            store,
            i18n,
            pending: DashMap::new(),
            original_reconnects: OriginalReconnects::default(),
        }))
    }

    fn player_locale(&self, player: *const c_void) -> Option<String> {
        let mut buf = [0u8; 32];
        let len = (self.host.get_player_locale)(player, buf.as_mut_ptr(), buf.len());
        if len == 0 {
            return None;
        }
        std::str::from_utf8(&buf[..len])
            .ok()
            .map(ToString::to_string)
    }

    fn send_welcome_title(&self, player: *const c_void, subtitle: &str, stay: i32) {
        let locale = self.player_locale(player);
        let t = self.i18n.tr_text(locale.as_deref(), WELCOME_TITLE);
        let s = self.i18n.tr_text(locale.as_deref(), subtitle);
        (self.host.send_title)(player, t.as_ptr(), t.len(), s.as_ptr(), s.len(), stay);
    }

    fn send_msg(&self, player: *const c_void, msg: &str, color: u8) {
        let locale = self.player_locale(player);
        let translated = self.i18n.tr_text(locale.as_deref(), msg);
        (self.host.send_message)(player, translated.as_ptr(), translated.len(), color);
    }

    fn send_msg_args(
        &self,
        player: *const c_void,
        template: &str,
        args: &[(&str, &str)],
        color: u8,
    ) {
        let locale = self.player_locale(player);
        let translated = self.i18n.tr_text_args(locale.as_deref(), template, args);
        (self.host.send_message)(player, translated.as_ptr(), translated.len(), color);
    }

    fn kick(&self, player: *const c_void, msg: &str) {
        let locale = self.player_locale(player);
        let translated = self.i18n.tr_text(locale.as_deref(), msg);
        (self.host.kick_player)(player, translated.as_ptr(), translated.len());
    }

    fn extract_slash_cmd(text: &str) -> Option<String> {
        let pos = text.find('/')?;
        let rest = &text[pos + 1..];
        let token = rest
            .split(|c: char| c.is_whitespace() || c == '<' || c == '>' || c == '.' || c == ',')
            .next()?;
        let cleaned = token.trim().to_lowercase();
        if cleaned.is_empty() {
            None
        } else {
            Some(cleaned)
        }
    }

    fn matches_translated_cmd(&self, locale: Option<&str>, cmd_lower: &str, sources: &[&str]) -> bool {
        for src in sources {
            let translated = self.i18n.tr_text(locale, src);
            if let Some(t_cmd) = Self::extract_slash_cmd(&translated)
                && t_cmd == cmd_lower
            {
                return true;
            }
        }
        false
    }

    fn resolve_command_action(&self, locale: Option<&str>, cmd_lower: &str) -> Option<&'static str> {
        match cmd_lower {
            "register" | "reg" | "registrar" | "cadastro" | "cadastrar" => return Some("register"),
            "login" | "l" | "logar" | "entrar" | "conecte-se" => return Some("login"),
            "changepassword" | "changepass" | "cp" | "trocarsenha" | "mudarsenha"
            | "alterarsenha" => return Some("changepassword"),
            "unregister" | "unreg" | "desregistrar" | "cancelarregistro" => {
                return Some("unregister");
            }
            "premium" | "original" => return Some("premium"),
            "cracked" => return Some("cracked"),
            "vlogin" => return Some("vlogin"),
            _ => {}
        }

        if self.matches_translated_cmd(
            locale,
            cmd_lower,
            &[
                "/register",
                "Type: /register <your password> <password confirmation>",
                "Usage: /register <your password> <password confirmation>",
            ],
        ) {
            return Some("register");
        }
        if self.matches_translated_cmd(
            locale,
            cmd_lower,
            &[
                "/login",
                "Type: /login <your password>",
                "Usage: /login <your password>",
            ],
        ) {
            return Some("login");
        }
        if self.matches_translated_cmd(
            locale,
            cmd_lower,
            &[
                "/changepassword",
                "Usage: /changepassword <old password> <new password>",
            ],
        ) {
            return Some("changepassword");
        }
        if self.matches_translated_cmd(
            locale,
            cmd_lower,
            &["/unregister", "Usage: /unregister <your password>"],
        ) {
            return Some("unregister");
        }
        if self.matches_translated_cmd(locale, cmd_lower, &["/premium"]) {
            return Some("premium");
        }
        None
    }

    fn validate_password_localized(
        &self,
        player: *const c_void,
        username: &str,
        password: &str,
        min_len: usize,
        max_len: usize,
    ) -> bool {
        if password.len() < min_len {
            self.send_msg_args(
                player,
                "✖ Password too short! Minimum {min} characters.",
                &[("min", &min_len.to_string())],
                COLOR_RED,
            );
            return false;
        }
        if password.len() > max_len {
            self.send_msg_args(
                player,
                "✖ Password too long! Maximum {max} characters.",
                &[("max", &max_len.to_string())],
                COLOR_RED,
            );
            return false;
        }
        if validate_password(username, password, min_len, max_len).is_err() {
            self.send_msg(
                player,
                "✖ That password is too weak! Choose a stronger password.",
                COLOR_RED,
            );
            return false;
        }
        true
    }

    fn cfg(&self) -> ServerVLoginConfig {
        self.config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn reload(&self) {
        let config_path = self.data_dir.join("config.toml");
        if let Ok(s) = fs::read_to_string(&config_path)
            && let Ok(cfg) = toml::from_str::<ServerVLoginConfig>(&s)
        {
            *self
                .config
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = cfg;
        }
    }

    fn get_account(&self, username_lower: &str) -> Result<Option<AccountRecord>, String> {
        match &self.store {
            AccountStore::ProxyBridge(client) => client.get_account(username_lower),
            AccountStore::Local(db) => {
                let Some(row) = db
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
                    premium: row.get_bool("premium").unwrap_or(false),
                    password_hash: row.get_opt_text("password_hash"),
                    registered_ip: text("registered_ip")?.to_string(),
                    last_ip: text("last_ip")?.to_string(),
                    last_login_unix: row.get_i64("last_login_unix").unwrap_or(0).max(0) as u64,
                }))
            }
        }
    }

    fn upsert_account(&self, acc: &AccountRecord) {
        match &self.store {
            AccountStore::ProxyBridge(client) => {
                if !client.upsert_account(acc) {
                    error!("vLogin Proxy bridge upsert failed for {}", acc.username);
                }
            }
            AccountStore::Local(db) => {
                let lower = acc.username.to_ascii_lowercase();
                if let Err(err) = db.execute(
                    "INSERT INTO accounts (username_lower, username, uuid, premium, password_hash, registered_ip, last_ip, last_login_unix)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(username_lower) DO UPDATE SET
                       username = excluded.username,
                       uuid = excluded.uuid,
                       premium = excluded.premium,
                       password_hash = excluded.password_hash,
                       last_ip = excluded.last_ip,
                       last_login_unix = excluded.last_login_unix",
                    &[
                        DbValue::from(lower),
                        DbValue::from(acc.username.as_str()),
                        DbValue::from(acc.uuid.to_string()),
                        DbValue::from(acc.premium),
                        DbValue::from(acc.password_hash.clone()),
                        DbValue::from(acc.registered_ip.as_str()),
                        DbValue::from(acc.last_ip.as_str()),
                        DbValue::from(acc.last_login_unix),
                    ],
                ) {
                    error!("vLogin Server DB write failed: {err}");
                }
            }
        }
    }

    fn delete_account(&self, username_lower: &str) -> Result<bool, String> {
        match &self.store {
            AccountStore::ProxyBridge(client) => client.delete_account(username_lower),
            AccountStore::Local(db) => db
                .execute(
                    "DELETE FROM accounts WHERE username_lower = ?1",
                    &[DbValue::from(username_lower)],
                )
                .map(|n| n > 0)
                .map_err(|err| err.to_string()),
        }
    }

    fn unregister_from_player(&self, player: *const c_void, target: &str) {
        let (message, color) = match self.delete_account(&target.to_ascii_lowercase()) {
            Ok(true) => ("✔ Unregistered '{player}'.", COLOR_GREEN),
            Ok(false) => ("✖ Account '{player}' not found.", COLOR_RED),
            Err(err) => {
                error!("Could not unregister vLogin account '{target}': {err}");
                (
                    "✖ Could not unregister '{player}'. See the server console for details.",
                    COLOR_RED,
                )
            }
        };
        self.send_msg_args(player, message, &[("player", target)], color);
    }

    fn count_offline_for_ip(&self, ip: &str) -> usize {
        match &self.store {
            AccountStore::ProxyBridge(client) => client.count_offline_for_ip(ip),
            AccountStore::Local(db) => db
                .query_one(
                    "SELECT COUNT(*) AS cnt FROM accounts WHERE premium = 0 AND registered_ip = ?1",
                    &[DbValue::from(ip)],
                )
                .ok()
                .flatten()
                .and_then(|r| r.get_i64("cnt"))
                .unwrap_or(0)
                .max(0) as usize,
        }
    }

    fn send_auth_prompt(&self, player: *const c_void, step: AuthStep) {
        match step {
            AuthStep::ChooseAccount => self.send_account_choices(player),
            AuthStep::ReservedOriginalName => {
                self.send_msg(player, ORIGINAL_IDENTITY_REQUIRED, COLOR_RED);
            }
            AuthStep::RegisterCracked => self.send_registration_prompt(player),
            AuthStep::Login => self.send_msg(
                player,
                "» Please log in using: /login <your password>",
                COLOR_YELLOW,
            ),
        }
    }

    fn send_account_choices(&self, player: *const c_void) {
        if let Some(send_component) = SEND_JAVA_CHAT_COMPONENT.get() {
            let locale = self.player_locale(player);
            let locale = locale.as_deref();
            let choice = |label, mark, command, color| {
                serde_json::json!({
                    "text": format!("[{mark} {}]", self.i18n.tr_text(locale, label)),
                    "color": color,
                    "bold": true,
                    "click_event": { "action": "run_command", "command": command }
                })
            };
            let component = serde_json::json!({
                "text": format!("{}\n", self.i18n.tr_text(locale, ORIGINAL_QUESTION)),
                "color": "gold",
                "extra": [
                    choice("Yes", "✔", "/original", "green"),
                    { "text": "    " },
                    choice("No", "✖", "/cracked", "red")
                ]
            })
            .to_string();
            if send_component(player, component.as_ptr(), component.len()) != 0 {
                return;
            }
        }
        self.send_msg(player, ORIGINAL_QUESTION, COLOR_YELLOW);
        self.send_msg_args(
            player,
            ORIGINAL_CHOICES,
            &[("original", "/original"), ("cracked", "/cracked")],
            COLOR_YELLOW,
        );
    }

    fn requires_java_auth(&self, name: &str, ip: &str) -> bool {
        if !self.mixed_java_login {
            return false;
        }
        let name = name.to_ascii_lowercase();
        let required = self.get_account(&name).and_then(|account| match account {
            Some(account) => {
                Ok(account.premium && (account.password_hash.is_none() || self.cfg().auto_login_premium))
            }
            None => match &self.store {
                AccountStore::Local(_) => Ok(self.original_reconnects.take(name, ip.to_string())),
                AccountStore::ProxyBridge(client) => {
                    client.take_original_reconnect(name, ip.to_string())
                }
            },
        });
        required.unwrap_or_else(|err| {
            warn!("vLogin could not look up Java authentication mode: {err}");
            false
        })
    }

    fn request_original_reconnect(&self, name: String, ip: &str) -> Result<(), String> {
        match &self.store {
            AccountStore::Local(_) => {
                self.original_reconnects.request(name, ip.to_string());
                Ok(())
            }
            AccountStore::ProxyBridge(client) => {
                client.request_original_reconnect(name, ip.to_string())
            }
        }
    }

    fn send_registration_prompt(&self, player: *const c_void) {
        let locale = self.player_locale(player);
        let locale = locale.as_deref();
        let prompt = self.i18n.tr_text(locale, REGISTER_PROMPT);
        let command = self.registration_command(locale);
        if let Some(send_component) = SEND_JAVA_CHAT_COMPONENT.get() {
            let component = serde_json::json!({
                "text": format!("{prompt} "),
                "color": "white",
                "extra": [{"text": command, "color": "gold"}]
            })
            .to_string();
            if send_component(player, component.as_ptr(), component.len()) != 0 {
                return;
            }
        }
        let message = format!("{prompt} {command}");
        (self.host.send_message)(player, message.as_ptr(), message.len(), COLOR_WHITE);
    }

    fn registration_command(&self, locale: Option<&str>) -> String {
        let password = self.i18n.tr_text(locale, "password");
        format!("/register <{password}> <{password}>")
    }

    fn send_registration_title(&self, player: *const c_void) {
        let locale = self.player_locale(player);
        let locale = locale.as_deref();
        let welcome = self.i18n.tr_text(locale, WELCOME_TITLE);
        let command = self.registration_command(locale);
        let stay_ticks = 80;
        if let Some(send) = SEND_TITLE_COMPONENTS.get() {
            let title = serde_json::json!({
                "text": welcome, "color": "green", "bold": true
            })
            .to_string();
            let subtitle = serde_json::json!({"text": command, "color": "gold"}).to_string();
            if send(
                player,
                title.as_ptr(),
                title.len(),
                subtitle.as_ptr(),
                subtitle.len(),
                stay_ticks,
            ) != 0
            {
                return;
            }
        }
        (self.host.send_title)(
            player,
            welcome.as_ptr(),
            welcome.len(),
            command.as_ptr(),
            command.len(),
            stay_ticks,
        );
    }

    fn create_account(&self, account: &AccountRecord) -> Result<bool, String> {
        match &self.store {
            AccountStore::Local(db) => create_account(db, account).map_err(|err| err.to_string()),
            AccountStore::ProxyBridge(client) => client.create_account(account),
        }
    }

    fn register_password_account(&self, player: *const c_void, account: &AccountRecord) {
        match self.create_account(account) {
            Ok(true) => {
                self.pending.remove(&account.uuid);
                self.send_action_bar(player as usize, &account.uuid.to_string(), "");
                self.send_welcome_title(player, "Registered successfully!", 50);
                self.send_msg(player, "✔ Registered and logged in successfully!", COLOR_GREEN);
            }
            Ok(false) => self.send_msg(
                player,
                "✖ This account was already registered. Please reconnect to sign in.",
                COLOR_RED,
            ),
            Err(err) => {
                warn!("vLogin account registration failed: {err}");
                self.send_msg(player, "✖ Internal authentication error.", COLOR_RED);
            }
        }
    }

    fn send_action_bar(&self, player_address: usize, uuid: &str, message: &str) {
        if let Some(send) = SEND_ACTION_BAR.get() {
            send(
                self.host.ctx,
                player_address,
                uuid.as_ptr(),
                uuid.len(),
                message.as_ptr(),
                message.len(),
                COLOR_RED,
            );
        }
    }

    fn handle_bedrock_join(&self, player: *const c_void, uuid: Uuid, bedrock_auth: u8) -> bool {
        match bedrock_auth {
            1 => {
                self.pending.remove(&uuid);
                true
            }
            2 => {
                self.kick(player, BEDROCK_AUTH_REQUIRED);
                true
            }
            _ => false,
        }
    }

    fn handle_join(
        self: &Arc<Self>,
        player: *const c_void,
        name: &str,
        uuid: Uuid,
        ip_str: &str,
        identity_verified: bool,
    ) {
        let cfg = self.cfg();
        let lower = name.to_ascii_lowercase();
        let now = now_unix();
        let account = self.get_account(&lower).and_then(|existing| {
            if !identity_verified || existing.is_some() {
                return Ok(existing);
            }
            let original = AccountRecord {
                username: name.to_string(),
                uuid,
                premium: true,
                password_hash: None,
                registered_ip: ip_str.to_string(),
                last_ip: ip_str.to_string(),
                last_login_unix: now,
            };
            if self.create_account(&original)? {
                Ok(Some(original))
            } else {
                // Another registration claimed this name after the first lookup.
                self.get_account(&lower)?
                    .ok_or_else(|| "Account changed during original registration".to_string())
                    .map(Some)
            }
        });
        let existing = match account {
            Ok(account) => account,
            Err(err) => {
                warn!("vLogin could not load or create account: {err}");
                self.kick(player, "✖ The vLogin account service is unavailable.");
                return;
            }
        };

        if identity_verified
            && let Some(mut acc) = existing
                .as_ref()
                .filter(|a| {
                    a.premium && a.uuid == uuid
                        && (a.password_hash.is_none() || cfg.auto_login_premium)
                })
                .cloned()
        {
            if acc.last_ip != ip_str || acc.last_login_unix != now {
                acc.last_ip = ip_str.to_string();
                acc.last_login_unix = now;
                self.upsert_account(&acc);
            }

            self.pending.remove(&uuid);
            self.send_welcome_title(
                player,
                "Authenticated automatically (Original Account)",
                60,
            );
            self.send_msg(player, ORIGINAL_AUTO_LOGIN, COLOR_GREEN);
            return;
        }

        let is_registered = existing
            .as_ref()
            .is_some_and(|a| a.password_hash.is_some());
        let reserved_original = existing.as_ref().filter(|a| a.premium && !is_registered);
        if !identity_verified && reserved_original.is_some_and(|account| account.uuid == uuid) {
            self.kick(player, ORIGINAL_IDENTITY_REQUIRED);
            return;
        }
        if existing.as_ref().is_some_and(|account| account.premium) {
            self.send_msg(player, ORIGINAL_REGISTERED, COLOR_YELLOW);
        }
        let session_valid = existing.as_ref().is_some_and(|a| {
            a.can_restore_password_session(uuid, ip_str, now, cfg.session_timeout_secs)
        });

        if session_valid {
            if let Some(mut acc) = existing {
                acc.last_login_unix = now;
                self.upsert_account(&acc);
            }
            self.send_welcome_title(player, "Session restored automatically", 60);
            self.send_msg(player, "✔ Session restored automatically.", COLOR_GREEN);
            return;
        }

        let step = if is_registered {
            AuthStep::Login
        } else if reserved_original.is_some() {
            AuthStep::ReservedOriginalName
        } else if !identity_verified && self.java_account_choice {
            AuthStep::ChooseAccount
        } else {
            AuthStep::RegisterCracked
        };
        let attempt = Uuid::new_v4();
        let started = Instant::now();
        let timeout_secs = cfg.login_timeout_secs.max(15);
        self.pending.insert(
            uuid,
            PendingAuth {
                attempt,
                step,
                failed_attempts: 0,
            },
        );

        let stay_ticks = if SEND_ACTION_BAR.get().is_some() {
            50
        } else {
            timeout_secs.saturating_mul(20).min(i32::MAX as u64) as i32
        };
        match step {
            AuthStep::Login => {
                self.send_welcome_title(player, "Type: /login <password>", stay_ticks);
            }
            AuthStep::ChooseAccount => {
                self.send_welcome_title(player, ORIGINAL_QUESTION, stay_ticks);
            }
            AuthStep::RegisterCracked => self.send_registration_title(player),
            AuthStep::ReservedOriginalName => {}
        }
        self.send_auth_prompt(player, step);

        let state = Arc::downgrade(self);
        let player_locale = self.player_locale(player);
        let player_address = player as usize;
        thread::spawn(move || {
            let uuid_s = uuid.to_string();
            let action_bar_available = SEND_ACTION_BAR.get().is_some();
            loop {
                let Some(state) = state.upgrade() else {
                    return;
                };
                if !state
                    .pending
                    .get(&uuid)
                    .is_some_and(|auth| auth.attempt == attempt)
                {
                    return;
                }
                let remaining = timeout_secs.saturating_sub(started.elapsed().as_secs());
                if remaining == 0 {
                    let msg = state.i18n.tr_text(
                        player_locale.as_deref(),
                        "Authentication timed out! Please reconnect.",
                    );
                    if state
                        .pending
                        .remove_if(&uuid, |_, auth| auth.attempt == attempt)
                        .is_some()
                    {
                        (state.host.kick_player_by_uuid)(
                            state.host.ctx,
                            uuid_s.as_ptr(),
                            uuid_s.len(),
                            msg.as_ptr(),
                            msg.len(),
                        );
                    }
                    return;
                }
                if action_bar_available {
                    let msg = if remaining == 1 {
                        state.i18n.tr_text(player_locale.as_deref(), AUTH_COUNTDOWN_LAST_SECOND)
                    } else {
                        state.i18n.tr_text_args(
                            player_locale.as_deref(),
                            AUTH_COUNTDOWN,
                            &[("seconds", &remaining.to_string())],
                        )
                    };
                    let Some(auth) = state.pending.get(&uuid).filter(|auth| auth.attempt == attempt)
                    else {
                        return;
                    };
                    state.send_action_bar(player_address, &uuid_s, &msg);
                    drop(auth);
                }
                drop(state);
                let sleep_secs = if action_bar_available { 1 } else { remaining };
                thread::sleep(Duration::from_secs(sleep_secs));
            }
        });
    }

    fn handle_command(
        &self,
        player: *const c_void,
        name: &str,
        uuid: Uuid,
        ip_str: &str,
        op_level: u8,
        raw: &str,
    ) -> bool {
        let cfg = self.cfg();
        let trimmed = raw.trim().trim_start_matches('/');
        let mut parts = trimmed.split_whitespace();
        let Some(cmd) = parts.next() else {
            return self.pending.contains_key(&uuid);
        };
        let cmd_lower = cmd.to_lowercase();
        let args: Vec<&str> = parts.collect();
        let lower = name.to_ascii_lowercase();
        let locale = self.player_locale(player);
        let action = self.resolve_command_action(locale.as_deref(), &cmd_lower);
        let pending = self.pending.get(&uuid).map(|p| p.step);

        match action {
            Some("cracked") => {
                if !args.is_empty() {
                    self.send_msg(player, "Usage: /cracked", COLOR_YELLOW);
                    return true;
                }
                if pending == Some(AuthStep::ReservedOriginalName) {
                    self.send_msg(player, CRACKED_NAME_RESERVED, COLOR_RED);
                    return true;
                }
                if let Some(mut auth) = self.pending.get_mut(&uuid)
                    && matches!(auth.step, AuthStep::ChooseAccount | AuthStep::RegisterCracked)
                {
                    auth.step = AuthStep::RegisterCracked;
                    drop(auth);
                    self.send_registration_title(player);
                    self.send_registration_prompt(player);
                } else {
                    self.send_msg(player, "✖ Only new accounts can choose an account type.", COLOR_RED);
                }
                true
            }
            Some("register") => {
                let Some(step) = pending else {
                    self.send_msg(player, "✔ You are already authenticated!", COLOR_YELLOW);
                    return true;
                };
                if step == AuthStep::Login {
                    self.send_auth_prompt(player, AuthStep::Login);
                    return true;
                }
                if step == AuthStep::ReservedOriginalName {
                    self.send_msg(player, CRACKED_NAME_RESERVED, COLOR_RED);
                    return true;
                }
                let [password, confirmation] = args.as_slice() else {
                    match args.len() {
                        0 => self.send_auth_prompt(player, step),
                        1 => self.send_msg(player, "✖ Repeat your password to confirm it.", COLOR_RED),
                        _ => self.send_msg(
                            player,
                            "✖ Enter only your password and its confirmation.",
                            COLOR_RED,
                        ),
                    }
                    return true;
                };
                if password != confirmation {
                    self.send_msg(player, "✖ Passwords do not match!", COLOR_RED);
                    return true;
                }
                if !self.validate_password_localized(
                    player,
                    name,
                    password,
                    cfg.min_password_len,
                    cfg.max_password_len,
                ) {
                    return true;
                }
                if cfg.max_accounts_per_ip > 0
                    && self.count_offline_for_ip(ip_str) >= cfg.max_accounts_per_ip
                {
                    self.send_msg_args(
                        player,
                        "✖ Maximum accounts per IP ({max}) reached.",
                        &[("max", &cfg.max_accounts_per_ip.to_string())],
                        COLOR_RED,
                    );
                    return true;
                }
                let Ok(hash) = hash_password(password) else {
                    self.send_msg(player, "✖ Internal authentication error.", COLOR_RED);
                    return true;
                };
                self.register_password_account(player, &AccountRecord {
                    username: name.to_string(),
                    uuid,
                    premium: false,
                    password_hash: Some(hash),
                    registered_ip: ip_str.to_string(),
                    last_ip: ip_str.to_string(),
                    last_login_unix: now_unix(),
                });
                true
            }
            Some("login") => {
                let Some(step) = pending else {
                    self.send_msg(player, "✔ You are already authenticated!", COLOR_YELLOW);
                    return true;
                };
                if step != AuthStep::Login {
                    self.send_auth_prompt(player, step);
                    return true;
                }
                if args.len() != 1 {
                    self.send_msg(player, "Usage: /login <your password>", COLOR_RED);
                    return true;
                }
                let Ok(Some(mut acc)) = self.get_account(&lower) else {
                    self.send_msg(
                        player,
                        "✖ Account not registered! Use: /register <your password> <password confirmation>",
                        COLOR_RED,
                    );
                    return true;
                };
                let Some(ref hash) = acc.password_hash else {
                    self.send_msg(player, "✖ Account has no password set.", COLOR_RED);
                    return true;
                };
                if !verify_password(args[0], hash) {
                    let mut kick_now = false;
                    let mut remaining = 0;
                    if let Some(mut entry) = self.pending.get_mut(&uuid) {
                        entry.failed_attempts += 1;
                        if entry.failed_attempts >= cfg.max_failed_attempts {
                            kick_now = true;
                        } else {
                            remaining = cfg.max_failed_attempts - entry.failed_attempts;
                        }
                    }
                    if kick_now {
                        self.pending.remove(&uuid);
                        self.kick(player, "Too many wrong password attempts!");
                    } else {
                        self.send_msg_args(
                            player,
                            "✖ Wrong password! ({remaining} attempt(s) remaining)",
                            &[("remaining", &remaining.to_string())],
                            COLOR_RED,
                        );
                    }
                    return true;
                }
                acc.last_ip = ip_str.to_string();
                acc.last_login_unix = now_unix();
                self.upsert_account(&acc);
                self.pending.remove(&uuid);
                self.send_action_bar(player as usize, &uuid.to_string(), "");
                self.send_welcome_title(player, "Logged in successfully!", 50);
                self.send_msg(player, "✔ Logged in successfully!", COLOR_GREEN);
                true
            }
            Some("changepassword") => {
                if self.pending.contains_key(&uuid) {
                    self.send_msg(player, "✖ You must log in first.", COLOR_RED);
                    return true;
                }
                if args.len() != 2 {
                    self.send_msg(
                        player,
                        "Usage: /changepassword <old password> <new password>",
                        COLOR_RED,
                    );
                    return true;
                }
                if !self.validate_password_localized(
                    player,
                    name,
                    args[1],
                    cfg.min_password_len,
                    cfg.max_password_len,
                ) {
                    return true;
                }
                if let Ok(Some(mut acc)) = self.get_account(&lower)
                    && let Some(ref cur) = acc.password_hash
                    && verify_password(args[0], cur)
                    && let Ok(new_hash) = hash_password(args[1])
                {
                    acc.password_hash = Some(new_hash);
                    self.upsert_account(&acc);
                    self.send_msg(player, "✔ Password changed successfully!", COLOR_GREEN);
                } else {
                    self.send_msg(player, "✖ Current password is incorrect.", COLOR_RED);
                }
                true
            }
            Some("unregister") => {
                if self.pending.contains_key(&uuid) {
                    self.send_msg(player, "✖ You must log in first.", COLOR_RED);
                    return true;
                }
                if op_level < 4 {
                    self.send_msg(player, "✖ Operator permission (level 4) required.", COLOR_RED);
                    return true;
                }
                if args.len() != 1 {
                    self.send_msg(player, "Usage: /unregister <player>", COLOR_RED);
                    return true;
                }
                self.unregister_from_player(player, args[0]);
                true
            }
            Some("premium") => {
                if let Some(step) = pending {
                    if matches!(step, AuthStep::ChooseAccount | AuthStep::RegisterCracked)
                        && args.is_empty()
                    {
                        if self.mixed_java_login {
                            match self.request_original_reconnect(lower, ip_str) {
                                Ok(()) => {
                                    self.kick(player, ORIGINAL_VERIFY_RECONNECT);
                                    return true;
                                }
                                Err(err) => warn!("vLogin could not start Original registration: {err}"),
                            }
                        }
                        self.send_msg(player, ORIGINAL_UNAVAILABLE, COLOR_RED);
                    }
                    self.send_auth_prompt(player, step);
                    return true;
                }
                let Ok(Some(mut acc)) = self.get_account(&lower) else {
                    self.send_msg(player, "✖ You must log in first.", COLOR_RED);
                    return true;
                };
                if acc.premium {
                    self.send_msg(
                        player,
                        "✔ Your account is already marked as Original (Premium).",
                        COLOR_YELLOW,
                    );
                    return true;
                }
                if args.len() != 1 {
                    self.send_msg(player, "Usage: /premium <your password>", COLOR_YELLOW);
                    return true;
                }
                let Some(ref cur_hash) = acc.password_hash else {
                    self.send_msg(player, "✖ Account has no password set.", COLOR_RED);
                    return true;
                };
                if !verify_password(args[0], cur_hash) {
                    self.send_msg(player, "✖ Wrong password!", COLOR_RED);
                    return true;
                }
                match verify_mojang_original_account(name) {
                    Ok(mojang_uuid) => {
                        acc.premium = true;
                        acc.uuid = mojang_uuid;
                        self.upsert_account(&acc);
                        self.send_msg(
                            player,
                            "✔ Premium mode enabled! Reconnect with your Original Minecraft account.",
                            COLOR_GREEN,
                        );
                    }
                    Err("not_found") => {
                        self.send_msg(
                            player,
                            "✖ No official Mojang (Original) account exists with this username!",
                            COLOR_RED,
                        );
                    }
                    Err(_) => {
                        self.send_msg(
                            player,
                            "✖ Could not contact Mojang API right now. Please try again later.",
                            COLOR_RED,
                        );
                    }
                }
                true
            }
            Some("vlogin") => {
                if self.pending.contains_key(&uuid) {
                    self.send_msg(player, "✖ You must log in first.", COLOR_RED);
                    return true;
                }
                if op_level < 4 {
                    self.send_msg(player, "✖ Operator permission (level 4) required.", COLOR_RED);
                    return true;
                }
                match args.first().copied() {
                    Some("reload") => {
                        self.reload();
                        self.send_msg(player, "✔ vLogin configuration reloaded.", COLOR_GREEN);
                    }
                    Some("unregister") if args.len() >= 2 => {
                        self.unregister_from_player(player, args[1]);
                    }
                    Some("info") if args.len() >= 2 => {
                        if let Ok(Some(acc)) = self.get_account(&args[1].to_ascii_lowercase()) {
                            self.send_msg_args(
                                player,
                                "vLogin [{player}] | Premium: {premium} | Last IP: {last_ip} | Reg IP: {reg_ip}",
                                &[
                                    ("player", &acc.username),
                                    ("premium", &acc.premium.to_string()),
                                    ("last_ip", &acc.last_ip),
                                    ("reg_ip", &acc.registered_ip),
                                ],
                                COLOR_AQUA,
                            );
                        } else {
                            self.send_msg_args(
                                player,
                                "✖ Account '{player}' not found.",
                                &[("player", args[1])],
                                COLOR_RED,
                            );
                        }
                    }
                    Some("changepassword") if args.len() >= 3 => {
                        let target_lower = args[1].to_ascii_lowercase();
                        if let Ok(Some(mut acc)) = self.get_account(&target_lower) {
                            if let Ok(new_hash) = hash_password(args[2]) {
                                acc.password_hash = Some(new_hash);
                                self.upsert_account(&acc);
                                self.send_msg_args(
                                    player,
                                    "✔ Changed password for '{player}'.",
                                    &[("player", &acc.username)],
                                    COLOR_GREEN,
                                );
                            } else {
                                self.send_msg(
                                    player,
                                    "✖ Internal authentication error.",
                                    COLOR_RED,
                                );
                            }
                        } else {
                            self.send_msg_args(
                                player,
                                "✖ Account '{player}' not found.",
                                &[("player", args[1])],
                                COLOR_RED,
                            );
                        }
                    }
                    _ => {
                        self.send_msg(
                            player,
                            "Usage: /vlogin <reload|info <player>|unregister <player>|changepassword <player> <newpass>>",
                            COLOR_YELLOW,
                        );
                    }
                }
                true
            }
            _ => {
                if let Some(step) = pending {
                    self.send_auth_prompt(player, step);
                    true
                } else {
                    false
                }
            }
        }
    }
}

extern "C" fn cb_join(
    player: *const c_void,
    name: *const u8,
    name_len: usize,
    uuid: *const u8,
    uuid_len: usize,
    ip: *const u8,
    ip_len: usize,
    online_mode: u8,
    _op_level: u8,
) {
    let Some(state) = SERVER_STATE.get() else {
        return;
    };
    let name_s = unsafe { read_str(name, name_len) };
    let uuid_s = unsafe { read_str(uuid, uuid_len) };
    let ip_s = unsafe { read_str(ip, ip_len) };
    if let Ok(parsed_uuid) = Uuid::parse_str(uuid_s) {
        if GET_BEDROCK_AUTH
            .get()
            .is_some_and(|get_auth| state.handle_bedrock_join(player, parsed_uuid, get_auth(player)))
        {
            return;
        }
        let verified = JAVA_LOGIN_API.get().map_or_else(
            || state.host_verifies_identity && online_mode != 0,
            |(_, get_verified)| get_verified(player) != 0,
        );
        state.handle_join(player, name_s, parsed_uuid, ip_s, verified);
    }
}

extern "C" fn cb_leave(uuid: *const u8, uuid_len: usize) {
    let Some(state) = SERVER_STATE.get() else {
        return;
    };
    let uuid_s = unsafe { read_str(uuid, uuid_len) };
    if let Ok(parsed_uuid) = Uuid::parse_str(uuid_s) {
        state.pending.remove(&parsed_uuid);
    }
}

extern "C" fn cb_move(uuid: *const u8, uuid_len: usize) -> u8 {
    let Some(state) = SERVER_STATE.get() else {
        return 0;
    };
    let uuid_s = unsafe { read_str(uuid, uuid_len) };
    let Ok(parsed_uuid) = Uuid::parse_str(uuid_s) else {
        return 0;
    };
    u8::from(state.pending.contains_key(&parsed_uuid))
}

extern "C" fn cb_chat(player: *const c_void, uuid: *const u8, uuid_len: usize) -> u8 {
    let Some(state) = SERVER_STATE.get() else {
        return 0;
    };
    let uuid_s = unsafe { read_str(uuid, uuid_len) };
    let Ok(parsed_uuid) = Uuid::parse_str(uuid_s) else {
        return 0;
    };
    let pending = state.pending.get(&parsed_uuid).map(|auth| auth.step);
    if let Some(step) = pending {
        state.send_auth_prompt(player, step);
        1
    } else {
        0
    }
}

extern "C" fn cb_command(
    player: *const c_void,
    name: *const u8,
    name_len: usize,
    uuid: *const u8,
    uuid_len: usize,
    ip: *const u8,
    ip_len: usize,
    op_level: u8,
    cmd: *const u8,
    cmd_len: usize,
) -> u8 {
    let Some(state) = SERVER_STATE.get() else {
        return 0;
    };
    let name_s = unsafe { read_str(name, name_len) };
    let uuid_s = unsafe { read_str(uuid, uuid_len) };
    let ip_s = unsafe { read_str(ip, ip_len) };
    let cmd_s = unsafe { read_str(cmd, cmd_len) };
    let Ok(parsed_uuid) = Uuid::parse_str(uuid_s) else {
        return 0;
    };
    u8::from(state.handle_command(player, name_s, parsed_uuid, ip_s, op_level, cmd_s))
}

#[unsafe(no_mangle)]
pub extern "C" fn server_plugin_init_chat_api_v1(send_component: SendJavaChatComponentFn) {
    let _ = SEND_JAVA_CHAT_COMPONENT.set(send_component);
}

#[unsafe(no_mangle)]
pub extern "C" fn server_plugin_init_title_api_v1(send_title: SendTitleComponentsFn) {
    let _ = SEND_TITLE_COMPONENTS.set(send_title);
}

#[unsafe(no_mangle)]
pub extern "C" fn server_plugin_init_action_bar_api_v1(send_action_bar: SendActionBarFn) {
    let _ = SEND_ACTION_BAR.set(send_action_bar);
}

#[unsafe(no_mangle)]
pub extern "C" fn server_plugin_init_player_auth_api_v1(get_bedrock_auth: GetBedrockAuthFn) {
    let _ = GET_BEDROCK_AUTH.set(get_bedrock_auth);
}

#[unsafe(no_mangle)]
pub extern "C" fn server_plugin_init_java_login_api_v1(
    encryption_enabled: u8,
    get_verified: GetJavaAuthFn,
) {
    let _ = JAVA_LOGIN_API.set((encryption_enabled != 0, get_verified));
}

#[unsafe(no_mangle)]
pub extern "C" fn server_plugin_require_java_auth_v1(
    name: *const u8,
    name_len: usize,
    ip: *const u8,
    ip_len: usize,
) -> u8 {
    let Some(state) = SERVER_STATE.get() else {
        return 0;
    };
    let name = unsafe { read_str(name, name_len) };
    let ip = unsafe { read_str(ip, ip_len) };
    u8::from(state.requires_java_auth(name, ip))
}

#[unsafe(no_mangle)]
pub extern "C" fn server_plugin_init_console_api_v1(register_command: RegisterConsoleCommandFn) {
    let _ = REGISTER_CONSOLE_COMMAND.set(register_command);
}

extern "C" fn console_unregister(args: *const u8, args_len: usize) -> u8 {
    let Some(state) = SERVER_STATE.get() else {
        return 0;
    };
    let mut args = unsafe { read_str(args, args_len) }.split_whitespace();
    let (level, message) = match (args.next(), args.next()) {
        (Some(target), None) => match state.delete_account(&target.to_ascii_lowercase()) {
            Ok(true) => (
                0,
                format!("Unregistered account '{target}' from {}.", state.store.label()),
            ),
            Ok(false) => (1, format!("Account '{target}' not found.")),
            Err(err) => (2, format!("Could not unregister account '{target}': {err}")),
        },
        _ => (1, "Usage: unregister <player>".to_string()),
    };
    (state.host.log_message)(state.host.ctx, level, message.as_ptr(), message.len());
    u8::from(level == 0)
}

#[unsafe(no_mangle)]
pub extern "C" fn server_plugin_init(host: ServerPluginHostApi) -> i32 {
    let mut buf = [0u8; 4096];
    let len = (host.get_data_folder)(host.ctx, buf.as_mut_ptr(), buf.len());
    let folder_str = std::str::from_utf8(&buf[..len]).unwrap_or("plugins/vLogin");
    let data_dir = PathBuf::from(folder_str);

    let state = match ServerSharedState::load(host, &data_dir) {
        Ok(s) => s,
        Err(err) => {
            let msg = format!("Failed to initialize: {err}");
            (host.log_message)(host.ctx, 2, msg.as_ptr(), msg.len());
            error!("vLogin [Server Mode] failed to initialize: {err}");
            return 1;
        }
    };
    let driver = state.store.label();
    let mode_label = if state.proxy_mode { "proxy-bridge" } else { "standalone" };
    let java_auth = if !state.java_account_choice {
        "unavailable for this forwarding mode"
    } else if JAVA_LOGIN_API.get().is_none() {
        "update the Vultrite server to enable Original login"
    } else if !state.mixed_java_login {
        "enable Java encryption in Vultrite"
    } else if let AccountStore::ProxyBridge(client) = &state.store
        && !client.supports_original_reconnect()
    {
        "check the account bridge and update vLogin on Vultrite Proxy"
    } else {
        "ready"
    };
    let _ = SERVER_STATE.set(state);

    let register_cmd = |name: &str, desc: &str, aliases: &str, op_only: u8| {
        (host.register_command)(
            host.ctx,
            name.as_ptr(),
            name.len(),
            desc.as_ptr(),
            desc.len(),
            aliases.as_ptr(),
            aliases.len(),
            op_only,
        );
    };
    register_cmd("register", "Register your account", "reg,registrar", 0);
    register_cmd("login", "Log in to your account", "l,logar,entrar", 0);
    register_cmd(
        "changepassword",
        "Change your password",
        "changepass,cp,mudarsenha,trocarsenha",
        0,
    );
    let unregister = "unregister";
    let description = "Unregister a player account (Admin)";
    let aliases = "unreg,desregistrar";
    if let Some(register) = REGISTER_CONSOLE_COMMAND.get() {
        register(
            host.ctx,
            unregister.as_ptr(),
            unregister.len(),
            description.as_ptr(),
            description.len(),
            aliases.as_ptr(),
            aliases.len(),
            1,
            console_unregister,
        );
    } else {
        register_cmd(unregister, description, aliases, 1);
    }
    register_cmd(
        "premium",
        "Choose Original registration or migrate a password account",
        "original",
        0,
    );
    register_cmd(
        "cracked",
        "Choose password registration for a Cracked account",
        "",
        0,
    );
    register_cmd("vlogin", "vLogin administration commands", "", 1);

    (host.register_callbacks)(
        host.ctx,
        ServerPluginCallbacks {
            on_player_join: Some(cb_join),
            on_player_leave: Some(cb_leave),
            on_player_move: Some(cb_move),
            on_player_chat: Some(cb_chat),
            on_player_command: Some(cb_command),
        },
    );

    let ready = format!("Server mode ready ({mode_label}, store: {driver}, Java account verification: {java_auth}).");
    (host.log_message)(host.ctx, 0, ready.as_ptr(), ready.len());
    info!(
        db_driver = driver,
        "vLogin [Server Mode] loaded via C-ABI (SQLite + Argon2id + WELCOME! UI)"
    );
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn server_plugin_unload() {
    info!("vLogin [Server Mode] unloaded cleanly.");
}

#[cfg(test)]
mod tests {
    use super::{
        ACCOUNTS_SCHEMA_SQL, AccountStore, AuthStep, I18nConfig, OriginalReconnects,
        ServerPluginCallbacks, ServerPluginHostApi, ServerSharedState, ServerVLoginConfig,
        Translator, WELCOME_TITLE, host_verifies_java_identity, offers_java_account_choice,
    };
    use dashmap::DashMap;
    use std::ffi::c_void;
    use std::fs;
    use std::ptr::null;
    use std::sync::{Arc, RwLock};
    use uuid::Uuid;
    use vultrite_proxy::db::Database;

    fn test_host() -> ServerPluginHostApi {
        extern "C" fn get_text(_: *const c_void, _: *mut u8, _: usize) -> usize {
            0
        }
        extern "C" fn title(_: *const c_void, _: *const u8, _: usize, _: *const u8, _: usize, _: i32) {}
        extern "C" fn message(_: *const c_void, _: *const u8, _: usize, _: u8) {}
        extern "C" fn kick(_: *const c_void, _: *const u8, _: usize) {}
        extern "C" fn kick_by_uuid(_: *const c_void, _: *const u8, _: usize, _: *const u8, _: usize) {}
        extern "C" fn callbacks(_: *const c_void, _: ServerPluginCallbacks) {}
        extern "C" fn log(_: *const c_void, _: u8, _: *const u8, _: usize) {}
        extern "C" fn command(
            _: *const c_void,
            _: *const u8,
            _: usize,
            _: *const u8,
            _: usize,
            _: *const u8,
            _: usize,
            _: u8,
        ) {
        }

        ServerPluginHostApi {
            ctx: null(),
            get_data_folder: get_text,
            send_title: title,
            send_message: message,
            kick_player: kick,
            kick_player_by_uuid: kick_by_uuid,
            register_callbacks: callbacks,
            get_player_locale: get_text,
            log_message: log,
            register_command: command,
        }
    }

    #[test]
    fn java_verification_uses_the_edition_callback_and_still_requires_a_direct_session() {
        let mut networking: toml::Value = toml::from_str(
            r#"
encryption = true
bedrock_online_mode = false

[bedrock_authentication]
enabled = false
"#,
        )
        .unwrap();
        assert!(host_verifies_java_identity(Some(&networking), false, true));
        assert!(!host_verifies_java_identity(Some(&networking), false, false));
        assert!(!host_verifies_java_identity(Some(&networking), true, true));

        networking["encryption"] = toml::Value::Boolean(false);
        assert!(!host_verifies_java_identity(Some(&networking), false, true));
    }

    #[test]
    fn java_account_choice_is_available_with_vultrite_proxy_forwarding() {
        for mode in ["vultrite_proxy", "velocity"] {
            let config: toml::Value = toml::from_str(
                &format!("[proxy.{mode}]\nenabled = true"),
            )
            .unwrap();
            assert!(offers_java_account_choice(Some(&config), true));
        }
        let config: toml::Value = toml::from_str("[proxy.bungeecord]\nenabled = true").unwrap();
        assert!(!offers_java_account_choice(Some(&config), true));
    }

    #[test]
    fn verified_java_joins_create_original_accounts_and_preserve_password_accounts() {
        let data_dir = std::env::temp_dir().join(format!("vlogin-account-choice-{}", Uuid::new_v4()));
        fs::create_dir(&data_dir).unwrap();
        let mut config = ServerVLoginConfig::default();
        config.i18n.enabled = false;
        let db = Database::connect(&config.database, &data_dir).unwrap();
        db.execute_batch(ACCOUNTS_SCHEMA_SQL).unwrap();
        let i18n = Translator::open(&config.i18n, &data_dir).unwrap();
        let state = Arc::new(ServerSharedState {
            host: test_host(),
            config: RwLock::new(config),
            data_dir: data_dir.clone(),
            proxy_mode: false,
            host_verifies_identity: true,
            java_account_choice: true,
            mixed_java_login: true,
            store: AccountStore::Local(db),
            i18n,
            pending: DashMap::new(),
            original_reconnects: OriginalReconnects::default(),
        });

        let cracked = Uuid::new_v4();
        let original = Uuid::new_v4();
        let ip = "127.0.0.1";
        let bedrock = Uuid::new_v4();
        assert!(state.handle_bedrock_join(null(), bedrock, 1));
        assert!(!state.pending.contains_key(&bedrock));

        assert!(!state.handle_bedrock_join(null(), cracked, 0));
        state.handle_join(null(), "CrackedPlayer", cracked, ip, false);
        assert!(state.pending.get(&cracked).unwrap().step == AuthStep::ChooseAccount);
        assert!(state.handle_bedrock_join(null(), cracked, 2));
        assert!(state.pending.contains_key(&cracked));
        state.handle_command(null(), "CrackedPlayer", cracked, ip, 0, "/cracked");
        assert!(state.pending.get(&cracked).unwrap().step == AuthStep::RegisterCracked);
        assert!(!state.requires_java_auth("CrackedPlayer", ip));
        state.handle_command(
            null(),
            "CrackedPlayer",
            cracked,
            ip,
            0,
            "/register TestPassword123! TestPassword123!",
        );
        let account = state.get_account("crackedplayer").unwrap().unwrap();
        assert!(!account.premium && account.password_hash.is_some());
        assert!(!state.pending.contains_key(&cracked));
        state.handle_join(null(), "CrackedPlayer", cracked, "127.0.0.2", true);
        assert!(state.pending.get(&cracked).unwrap().step == AuthStep::Login);

        let same_name_original = Uuid::new_v4();
        state.handle_join(null(), "CrackedPlayer", same_name_original, ip, true);
        assert!(state.pending.get(&same_name_original).unwrap().step == AuthStep::Login);
        let account = state.get_account("crackedplayer").unwrap().unwrap();
        assert_eq!(account.uuid, cracked);
        assert!(!account.premium && account.password_hash.is_some());

        state.handle_join(null(), "OriginalPlayer", original, ip, true);
        let account = state.get_account("originalplayer").unwrap().unwrap();
        assert_eq!(account.uuid, original);
        assert!(account.premium && account.password_hash.is_none());
        assert!(!state.pending.contains_key(&original));
        state.handle_join(null(), "OriginalPlayer", original, ip, true);
        assert!(!state.pending.contains_key(&original));
        assert!(state.requires_java_auth("OriginalPlayer", "127.0.0.2"));

        let unverified = Uuid::new_v4();
        assert!(!state.requires_java_auth("MixedPlayer", ip));
        state.handle_join(null(), "MixedPlayer", unverified, ip, false);
        assert!(state.pending.get(&unverified).unwrap().step == AuthStep::ChooseAccount);
        state.handle_command(null(), "MixedPlayer", unverified, ip, 0, "/original");
        assert!(state.get_account("mixedplayer").unwrap().is_none());
        assert!(!state.requires_java_auth("MixedPlayer", "127.0.0.2"));
        assert!(state.requires_java_auth("mixedplayer", ip));
        assert!(!state.requires_java_auth("MixedPlayer", ip));
        state.pending.remove(&unverified);
        let verified = Uuid::new_v4();
        state.handle_join(null(), "MixedPlayer", verified, ip, true);
        assert_eq!(state.get_account("mixedplayer").unwrap().unwrap().uuid, verified);
        assert!(state.requires_java_auth("MixedPlayer", "127.0.0.2"));

        state.config.write().unwrap().auto_login_premium = false;
        let another_offline = Uuid::new_v4();
        state.handle_join(null(), "AnotherOffline", another_offline, ip, false);
        assert!(state.pending.get(&another_offline).unwrap().step == AuthStep::ChooseAccount);
        let another_verified = Uuid::new_v4();
        state.handle_join(null(), "AnotherVerified", another_verified, ip, true);
        assert!(!state.pending.contains_key(&another_verified));
        assert!(state.get_account("anotherverified").unwrap().unwrap().premium);
        assert!(state.requires_java_auth("AnotherVerified", ip));
        state.config.write().unwrap().auto_login_premium = true;

        let other_identity = Uuid::new_v4();
        state.handle_join(null(), "OriginalPlayer", other_identity, ip, false);
        assert!(
            state.pending.get(&other_identity).unwrap().step == AuthStep::ReservedOriginalName
        );
        state.handle_command(null(), "OriginalPlayer", other_identity, ip, 0, "/cracked");
        state.handle_command(
            null(),
            "OriginalPlayer",
            other_identity,
            ip,
            0,
            "/register TestPassword123! TestPassword123!",
        );
        assert!(
            state.pending.get(&other_identity).unwrap().step == AuthStep::ReservedOriginalName
        );
        let account = state.get_account("originalplayer").unwrap().unwrap();
        assert_eq!(account.uuid, original);
        assert!(account.premium && account.password_hash.is_none());

        state.handle_join(null(), "OriginalPlayer", original, ip, false);
        assert!(!state.pending.contains_key(&original));

        assert!(state.delete_account("originalplayer").unwrap());
        assert!(!state.delete_account("originalplayer").unwrap());
        state.handle_join(null(), "OriginalPlayer", original, ip, false);
        assert!(state.pending.get(&original).unwrap().step == AuthStep::ChooseAccount);

        drop(state);
        fs::remove_file(data_dir.join("accounts.db")).unwrap();
        fs::remove_dir(data_dir).unwrap();
    }

    #[test]
    fn welcome_uses_the_current_translation_catalog_key() {
        let data_dir = std::env::temp_dir().join(format!("vlogin-i18n-{}", Uuid::new_v4()));
        let config = I18nConfig {
            auto_translate: false,
            ..I18nConfig::default()
        };
        let lang_dir = data_dir.join(&config.directory);
        let catalog = lang_dir.join("pt_br.toml");
        fs::create_dir_all(&lang_dir).unwrap();
        fs::write(&catalog, r#""WELCOME!" = "BEM-VINDO NOVAMENTE!""#).unwrap();
        let translator = Translator::open(&config, &data_dir).unwrap();
        let with_old_catalog = translator.tr_text(Some("pt-BR"), WELCOME_TITLE);

        fs::write(&catalog, r#""Welcome!" = "Boas-vindas!""#).unwrap();
        translator.reload().unwrap();
        let with_updated_catalog = translator.tr_text(Some("pt-BR"), WELCOME_TITLE);

        fs::remove_file(catalog).unwrap();
        fs::remove_dir(lang_dir).unwrap();
        fs::remove_dir(data_dir).unwrap();
        assert_eq!(with_old_catalog, "Welcome!");
        assert_eq!(with_updated_catalog, "Boas-vindas!");
    }
}
