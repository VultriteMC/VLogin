# vLogin

Universal single-binary authentication plugin for **Vultrite Server** and **Vultrite Proxy**, inspired by **nLogin** and written in Rust with pure C-ABI (`#[repr(C)]`) for crash-free cross-platform loading (`.dll`, `.so`, `.dylib`).

## Features

- **Universal Single Binary**: Drop the exact same `vlogin.dll` / `libvlogin.so` / `libvlogin.dylib` into `Vultrite/plugins/` and/or `Vultrite-Proxy/plugins/`.
- **Server Compatibility**: Requires Vultrite Server native plugin ABI 11.
- **nLogin-style Dual Mode**:
  - **Standalone Mode** (no proxy): stores accounts locally in SQLite WAL (`plugins/data/vLogin/accounts.db`).
  - **Proxy Mode** (behind Vultrite Proxy): centralizes `accounts.db` on the Proxy via an authenticated local TCP JSON bridge (`127.0.0.1:25578`) and enforces that `vLogin` is also installed on the Proxy.
- **Argon2id + SQLite WAL**: Memory-hard password hashing with per-user CSPRNG salts and pluggable SQLite database backend.
- **Original (Premium) & Cracked Support**:
  - Bedrock players verified by Xbox Live enter directly on current Vultrite builds.
  - With Java `online_mode = false` on standalone Vultrite, vLogin asks new players if they use an Original account. **Yes** requests a Mojang session check on the next connection. Reconnect within two minutes to complete registration. **No** starts password registration with `/register`. Update both Vultrite and vLogin, keep Java `encryption = true`, and leave vLogin's `auto_login_premium = true` to enable Original registration.
  - With Java `online_mode = true` and `auto_login_premium = true`, verified Java players with new names are registered as Original and enter directly.
  - Existing accounts keep their registered account type. With ABI 11, a backend behind the proxy uses passwords and saved sessions. Update vLogin on both the proxy and the backend when deploying this version. A previously registered Premium account without a password needs an administrator to set one before it can log in through the proxy.
  - The first registration on this server determines the account type for a name. A Cracked player can register a name that exists on Mojang if it is free here. An Original client joining later under a name registered as Cracked uses the existing password login. Saved password sessions require the same UUID and IP.
  - If a different identity joins with a name reserved by an Original account without a password, the player must reconnect with the verified identity or use a different name.
  - `/premium <password>` lets cracked players who bought Minecraft with the same nickname migrate safely (verified against the official Mojang API + password check).
  - Session persistence, anti-hijack, anti-case-spoofing, IP registration limits, brute-force lockout, movement freeze, and chat/command lock until authenticated.
  - Vultrite builds with the native action-bar extension display the remaining authentication time above the hotbar.
- **Automatic 59-Language Translation (`i18n`) on Server**:
  - Pre-generates all 59 Minecraft language files during startup (PaperMC-style) so runtime lookups take **0ms**.
  - Detects each player's Minecraft client locale automatically and supports translated slash commands.
- **Admin Commands on Both Server & Proxy Console**:
  - **Proxy Console**: `vlogin reload`, `vlogin list`, `vlogin info <player>`, `vlogin unregister <player>`, `vlogin changepassword <player> <newpass>`, `unregister <player>`.
  - **Server (OP Level 4)**: `/vlogin ...` and `/unregister <player>` (registered in Minecraft's Brigadier TAB-complete tree).
  - **Server Console**: `unregister <player>` (alias `unreg`) removes the account from the server's configured store on Vultrite builds with the native console extension. The console reports whether it deleted the account, found no account, or encountered an error.

## Commands

| Command | Aliases | Permission | Description |
| --- | --- | --- | --- |
| `/cracked` | — | New players | Start password registration |
| `/original` | `/premium` | New Java players in offline mode | Verify the Minecraft session on reconnect and register as Original |
| `/register <pass> <pass>` | `/reg`, `/registrar` | New players | Register a Cracked account with a password |
| `/login <pass>` | `/l`, `/logar`, `/entrar` | Everyone | Authenticate your session |
| `/changepassword <old> <new>` | `/changepass`, `/cp`, `/mudarsenha`, `/trocarsenha` | Authenticated | Change your password |
| `/premium <password>` | `/original` | Authenticated | Migrate a cracked account to Original after a Mojang profile lookup |
| `/unregister <player>` | `/unreg`, `/desregistrar` | Admin (OP 4) | Remove a player's account |
| `/vlogin <reload\|info\|unregister\|changepassword>` | — | Admin (OP 4) | Admin management commands |

## Building from Source

```bash
cargo build --release
```

Output binary:
- **Windows**: `target/release/vlogin.dll`
- **Linux**: `target/release/libvlogin.so`
- **macOS**: `target/release/libvlogin.dylib`

## License

Licensed under the **GNU General Public License v3.0 (GPL-3.0)** — see [LICENSE](LICENSE).
