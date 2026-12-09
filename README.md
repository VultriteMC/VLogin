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
  - With Java `online_mode = false`, vLogin asks new Java players if they use an Original account. **Yes** requests a Mojang session check on the next connection. Reconnect within two minutes to complete registration. **No** starts password registration with `/register`.
  - With Java `online_mode = true`, verified new Java players are registered as Original and enter directly.
  - This works on standalone Vultrite and through Vultrite Proxy with `forwarding_mode = "modern"`. Update the Vultrite backend and vLogin, and keep Java `encryption = true`. When using the proxy, install the updated vLogin on both sides and keep the account bridge enabled. The backend startup log reports if Java account verification is ready.
  - `auto_login_premium` controls password bypass for migrated accounts that already have a password. Existing accounts keep their registered account type.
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
