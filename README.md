# LocalPass 🔐

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.22+-00ADD8?logo=go)](https://go.dev)
[![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey.svg)]()

> A secure, lightweight, and local-first password manager, secure notes store, and 2FA (TOTP) authenticator with browser autofill.

**LocalPass** keeps your sensitive credentials strictly on your machine. Everything is saved in a locally encrypted SQLite database and served through a clean localhost web dashboard and a Chromium browser extension.

---

## ✨ Features

- **🔒 Local-First & Zero-Knowledge Architecture:**
  - Key derivation powered by **Argon2id**.
  - Vault payloads encrypted with **XChaCha20-Poly1305**.
  - Local **SQLite** database storage — no cloud sync, no tracking, and zero telemetry.
  - Localhost-only HTTP daemon with short-lived session bearer tokens upon unlocking.

- **🔑 Multi-Account & Site Logins:**
  - Group multiple accounts (e.g., Personal, Work) under the same website domain.
  - Supports username, password, custom labels, and notes.

- **⏱️ Integrated 2FA Authenticator (TOTP):**
  - Built-in TOTP token generator with live countdown progress circles.
  - Seamlessly bound to account credentials or managed standalone.

- **📝 Secure Notes:**
  - Encrypted scratchpad for recovery codes, private notes, and sensitive keys.

- **🧩 Chromium Browser Extension (Manifest V3):**
  - **Metadata-only matching:** the extension sees labels/usernames/has-2FA, never the password or TOTP seed.
  - **One-click fill with a single-use grant:** the password leaves the vault only after a click in the extension popup, bound to the exact origin/tab/frame, with a 45-second grant that can be redeemed once.
  - **One-time pairing:** the dashboard shows an 8-digit code; the extension exchanges it for a scoped credential. The extension never stores the dashboard token.
  - **Read/fill only:** editing and deleting stay in the dashboard (with step-up reauthentication).
  - **Privacy Respecting:** zero telemetry, HTTPS-only fill, instant lock, and no page-injected UI or page storage.

- **📥 Bitwarden Import:**
  - One-click import for unencrypted Bitwarden JSON exports.
  - Automatically merges logins, passwords, and 2FA seeds belonging to the same domain into structured site entries.

- **🚀 Native System Boot / Autostart:**
  - Starts silently on system boot without launching unwanted browser tabs.
  - Supported natively on **macOS** (LaunchAgent), **Linux** (XDG Autostart), and **Windows** (Startup folder).

- **🌐 Multi-Language:**
  - Full interface localization in **English**, **Português**, and **Español** (auto-detected or manually selectable).

---

## 📋 Requirements

- **Go 1.22+** (if building from source)
- Any modern web browser (Chrome, Edge, Brave, Firefox, Safari)

---

## 🚀 Getting Started

### 1. Run from Source
```bash
go run ./cmd/localpass
```

### 2. Build Binary
```bash
# Build for your current OS/architecture
make build
./dist/localpass

# Or build cross-platform binaries (macOS ARM/x64, Linux x64, Windows x64)
make build-all
```

Once running, open your browser at **[http://127.0.0.1:17890](http://127.0.0.1:17890)** to set up your master password and access your vault.

---

## 🧩 Browser Extension Setup

The extension fills logins and 2FA inside Chrome, Brave, Edge, or other Chromium-based browsers. It is **read/fill only**; editing items stays in the dashboard.

1. Ensure the LocalPass daemon is running on your machine and the vault is unlocked.
2. In your browser, navigate to `chrome://extensions/`.
3. Enable **Developer mode** (toggle in the top-right corner).
4. Click **Load unpacked** and select the [`extension/`](extension/) directory from this repository.
5. In the LocalPass dashboard, open **Tools → Connect Chrome extension**. The dashboard shows an **8-digit pairing code** valid for 2 minutes.
6. Click the LocalPass extension icon → **Pair extension** → enter the code.
7. The extension now has its own scoped credential. Click the icon on any HTTPS login page to see matching accounts and fill them.

> **Upgrading from 0.1.x:** the old extension used the master token and `/api/items`; that flow is removed. Reload the unpacked extension (or reinstall it), then pair again with a new code. Old extension versions fail closed and show "update required".

The production extension ID is fixed by the `key` in [`extension/manifest.json`](extension/manifest.json). You can pin it on the server with `LOCALPASS_EXTENSION_ID` (ID or `chrome-extension://<id>`), in which case only that exact origin can pair/call the extension API.

See [`extension/README.md`](extension/README.md) for the full flow and limitations.


---

## 🔄 Run on System Startup (Boot)

LocalPass can run quietly in the background as a daemon when your computer starts.

### Via Web Interface (Recommended)
Open **Tools** (`Ferramentas`) → **Run on system boot** (`Iniciar com o sistema`).

### Via CLI
```bash
./dist/localpass boot on      # Enable autostart on system boot
./dist/localpass boot off     # Disable autostart
./dist/localpass boot status  # Check current autostart status
```

**Installation Paths:**
- **macOS:** `~/Applications/LocalPass/localpass` + LaunchAgent in `~/Library/LaunchAgents/`
- **Linux:** `~/.local/share/LocalPass/` + `~/.config/autostart/localpass.desktop`
- **Windows:** `%LOCALAPPDATA%\LocalPass\` + shortcut in Startup (`Inicializar`)

---

## 📂 Vault Storage & Configuration

The encrypted SQLite database is stored locally by default at:
- **macOS:** `~/Library/Application Support/LocalPass/vault.db`
- **Linux:** `~/.config/LocalPass/vault.db`
- **Windows:** `%AppData%\LocalPass\vault.db`

### Environment Variables

| Variable | Description | Default |
| :--- | :--- | :--- |
| `LOCALPASS_ADDR` | Host and port to bind the server. Non-loopback addresses are refused unless explicitly allowed. | `127.0.0.1:17890` |
| `LOCALPASS_ALLOW_NONLOOPBACK` | Set to `1` to allow a non-loopback `LOCALPASS_ADDR` (not recommended). | unset |
| `LOCALPASS_EXTENSION_ID` | Pin the extension ID/origin allowed to pair (ID or `chrome-extension://<id>`). | unset (pairing code registers it) |
| `LOCALPASS_DB` | Custom path to the SQLite vault database | OS default path |


---

## 🔐 Security Architecture

- **Master Password Derivation:** **Argon2id** with memory-hard parameters configured to resist GPU/ASIC brute-force attacks. New vaults require at least **12 characters**; existing vaults keep opening with their current password.
- **Symmetric Cipher:** **XChaCha20-Poly1305** authenticated encryption with random 192-bit nonces for every encrypted item.
- **Localhost Boundary:** The HTTP server binds exclusively to loopback (`127.0.0.1`) and rejects non-loopback `LOCALPASS_ADDR` unless `LOCALPASS_ALLOW_NONLOOPBACK=1`. `Host` and `Origin` are validated exactly.
- **Session Tokens:** The dashboard token lives only in memory (not `sessionStorage`/`localStorage`). Locking the vault invalidates it and purges keys from memory.
- **Step-up for writes:** every vault mutation requires a short-lived (5 min) step-up token obtained by re-entering the master password: `POST`/`PUT`/`DELETE /api/items`, Bitwarden import, merge-by-domain, dedup, autostart toggle and pairing-code generation. `POST /api/items` only creates: the server generates the ID and rejects an existing ID (updates go through `PUT`, which is a real `updated_at` compare-and-swap). The extension token is **always rejected** by `/api/items` (read and write).
- **Extension isolation:** the extension gets only a scoped credential from a one-time pairing code. `match` is metadata-only; the secret leaves the vault only through `POST /api/extension/fill` + a single-use `redeem` grant (45 s, bound to origin/tab/frame/item). There is no `/api/items` access and no master token in the extension.
- **Dashboard hardening:** strict CSP, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, no inline event handlers, and secrets are never interpolated into `onclick`/attributes.
- **Auto-lock:** 15 minutes of inactivity; `match`, `status` and badge polling do **not** renew activity. Only unlock, fill and explicit dashboard mutations do. Every lock also clears pending fill grants, consumed-grant replay state and any pairing code.
- **HTTP limits:** request bodies are capped (1 MiB globally, 32 MiB for Bitwarden import), the server sets read-header/read/write/idle timeouts, and unlock/step-up/pairing attempts are reserved under a lock before password derivation so parallel bursts cannot bypass the rate limit. Active fill grants are capped per server.


---

## 📄 License

This project is licensed under the [MIT License](LICENSE).
