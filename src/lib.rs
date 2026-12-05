//! **vLogin** — Universal single-binary authentication plugin for **Vultrite Proxy** AND **Vultrite Server**!
//!
//! Pure C-ABI (`#[repr(C)]`) on both platforms — zero cross-allocator heap corruption and zero
//! Rust struct layout coupling!

pub mod bridge;
pub mod common;
pub mod i18n;
pub mod proxy_plugin;
pub mod server_plugin;

pub use proxy_plugin::{
    PROXY_METADATA, VULTRITE_PROXY_API_VERSION, plugin_on_load, plugin_on_unload,
    proxy_plugin_init,
};
pub use server_plugin::{
    SERVER_METADATA, VULTRITE_API_VERSION, server_plugin_init, server_plugin_unload,
};

#[cfg(test)]
mod tests {
    use crate::common::{hash_password, offline_uuid, validate_password, verify_password};
    use crate::proxy_plugin::{PROXY_METADATA, VLoginProxyPlugin};
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use uuid::Uuid;
    use vultrite_proxy::config::ProxyConfig;
    use vultrite_proxy::db::{Database, DatabaseConfig};
    use vultrite_proxy::plugin::events::PreLoginEvent;
    use vultrite_proxy::plugin::{PluginManager, PluginMetadata};

    #[test]
    fn argon2id_and_password_policy() {
        assert!(validate_password("Player1", "123456", 6, 32).is_err());
        assert!(validate_password("Player1", "Player1", 6, 32).is_err());
        assert!(validate_password("Player1", "short", 6, 32).is_err());
        assert!(validate_password("Player1", "Str0ng!Pass99", 6, 32).is_ok());

        let hash = hash_password("Str0ng!Pass99").expect("hash");
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password("Str0ng!Pass99", &hash));
        assert!(!verify_password("WrongPass", &hash));
    }

    #[test]
    fn proxy_requires_authentication_for_new_accounts_and_preserves_name_casing() {
        let dir = std::env::temp_dir().join(format!("vlogin-universal-{}", Uuid::new_v4()));
        let cfg = Arc::new(ProxyConfig::default());

        {
            let pm = PluginManager::new(Arc::clone(&cfg), &dir);
            pm.register_plugin(
                PluginMetadata::from(PROXY_METADATA),
                Arc::new(VLoginProxyPlugin::new()),
            )
            .expect("register vLogin proxy");

            let mut ev1 = PreLoginEvent {
                username: "Notch".to_string(),
                uuid: Uuid::new_v4(),
                peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                protocol_version: 770,
                server_address: "localhost".to_string(),
                cancelled: false,
                kick_reason: String::new(),
                forwarding_properties: Vec::new(),
            };
            pm.fire_pre_login(&mut ev1);
            assert!(!ev1.cancelled);
            assert!(ev1
                .forwarding_properties
                .iter()
                .any(|(k, v, _)| k == "vlogin_auth" && v == "required"));
            pm.unload_all();
        }

        let data_dir = dir.join("vLogin");
        assert!(data_dir.join("accounts.db").exists());
        {
            let config = DatabaseConfig {
                sqlite_path: "accounts.db".to_string(),
                ..DatabaseConfig::default()
            };
            let db = Database::connect(&config, &data_dir).unwrap();
            db.execute_batch(
                "INSERT INTO accounts (username_lower, username, uuid, premium, registered_ip, last_ip, last_login_unix)
                 VALUES ('notch', 'Notch', '00000000-0000-0000-0000-000000000000', 1, '', '', 0)",
            )
            .unwrap();
        }

        {
            let pm = PluginManager::new(cfg, &dir);
            pm.register_plugin(
                PluginMetadata::from(PROXY_METADATA),
                Arc::new(VLoginProxyPlugin::new()),
            )
            .expect("register vLogin proxy after restart");

            let mut ev2 = PreLoginEvent {
                username: "notch".to_string(),
                uuid: offline_uuid("notch"),
                peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                protocol_version: 770,
                server_address: "localhost".to_string(),
                cancelled: false,
                kick_reason: String::new(),
                forwarding_properties: Vec::new(),
            };
            pm.fire_pre_login(&mut ev2);
            assert!(ev2.cancelled);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
