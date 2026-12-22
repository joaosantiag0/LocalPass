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

- **🧩 Chromium Browser Extension (Manifest V3, Native Messaging):**
  - **Metadata-only matching:** the extension sees labels/usernames/has-2FA, never the password or TOTP seed.
  - **No HTTP for secrets:** the extension talks only to a Native Messaging host that bridges to a 0600 unix socket served by the daemon. `/api/extension/*` is gone (410).
  - **One-click fill with a single-use grant:** the password leaves the vault only after a click in the extension popup, bound to the exact origin/tab/frame, with a 45-second grant that can be redeemed once.
  - **Per-browser pairing (public-key):** the dashboard shows an 8-digit code (with step-up); each browser generates its own Ed25519 keypair in WebCrypto (ECDSA P-256 fallback for older Chrome), sends only the public key, and proves each session by signing a one-time nonce. The daemon never stores a device secret. Devices expire after 90 days without use and must be paired again.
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

## 🧩 Browser Extension Setup (macOS + Chrome, first cut)

The extension fills logins and 2FA inside Chrome. It is **read/fill only**; editing items stays in the dashboard. It uses **Native Messaging** — no password, token or item ever travels over HTTP to the extension.

1. Build both binaries: `make build` → `dist/localpass` and `dist/localpass-nmh`.
2. Install the native host manifest (idempotent):
   ```bash
   ./dist/localpass install-native-host
   ```
   This writes `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.localpass.host.json`, pointing at `localpass-nmh`, with `allowed_origins` fixed to the extension ID.
3. In Chrome, open `chrome://extensions/`, enable **Developer mode**, click **Load unpacked** and select the [`extension/`](extension/) directory.
4. Start LocalPass (`./dist/localpass`) or let the native host start it on demand. Unlock the vault in the dashboard.
5. In the dashboard, open **Tools → Connect Chrome extension**. Copy the **8-digit pairing code** (valid for 2 minutes).
6. Click the LocalPass extension icon → **Pair extension** → enter the code. The extension generates an Ed25519 keypair (Chrome 137+; older Chrome falls back to ECDSA P-256) and sends only the public key. The private key stays non-extractable in the extension's IndexedDB.
7. On any HTTPS login page, click the icon to see matching accounts and fill one.

The extension ID is fixed by the public `key` in [`extension/manifest.json`](extension/manifest.json): **`eciaacfdmnhnhacfloaejhoclgpfnakc`**. The matching private key is **not** in the repository; in this environment it was kept at `~/.localpass/extension-key.pem` (0600). `install-native-host` uses this ID for `allowed_origins`.

> **Upgrading from 0.1.x/0.2.x:** the old HTTP flow is removed; `/api/extension/*` returns 410. Reload the unpacked extension, run `install-native-host`, and **pair again**. Existing pairings are not migrated.
>
> **Upgrading from 0.3.0 (HMAC pairing):** the device protocol changed to public-key signatures (v2). On first open, the database migration deletes every old device row (including the old symmetric secret) and the extension discards the old `lpDeviceSecret`. **Both sides require a new pairing code**; the dashboard may briefly show no paired browsers.

**Manage devices:** **Tools → Manage paired browsers** lists each paired browser (name, algorithm, paired date, last use, **expiration date**) and lets you revoke one without unpairing the others. Revoking **deletes** the device row/key (not just marks it) and kills open sessions/grants. A device unused for **90 days** expires and must be paired again; the dashboard shows the expiration date.

**Forget pairing:** the option page's *Forget pairing on this browser* goes through the service worker and closes the authenticated native session immediately (it does not leave a second browser paired).

See [`extension/README.md`](extension/README.md) for the full flow, deviations (no extra E2E layer yet, no Touch ID) and troubleshooting. Other browsers and Linux are not supported in this cut.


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
| `LOCALPASS_EXTENSION_ID` | Pin the exact extension ID/origin allowed by the native host (ID or `chrome-extension://<id>`). | unset (uses the built-in fixed ID) |
| `LOCALPASS_SOCKET` | Unix socket used by the Native Messaging host. | `~/.localpass/localpass.sock` |
| `LOCALPASS_DAEMON` | Binary the NMH starts when the daemon is offline (defaults to `localpass` next to the NMH). | unset |
| `LOCALPASS_DB` | Custom path to the SQLite vault database | OS default path |


---

## 🔐 Security Architecture

- **Master Password Derivation:** **Argon2id** with memory-hard parameters configured to resist GPU/ASIC brute-force attacks. New vaults require at least **12 characters**; existing vaults keep opening with their current password.
- **Symmetric Cipher:** **XChaCha20-Poly1305** authenticated encryption with random 192-bit nonces for every encrypted item.
- **Localhost Boundary:** The HTTP server binds exclusively to loopback (`127.0.0.1`) and rejects non-loopback `LOCALPASS_ADDR` unless `LOCALPASS_ALLOW_NONLOOPBACK=1`. `Host` and `Origin` are validated exactly.
- **Session Tokens:** The dashboard token lives only in memory (not `sessionStorage`/`localStorage`). Locking the vault invalidates it and purges keys from memory.
- **Step-up for writes:** every vault mutation requires a short-lived (5 min) step-up token obtained by re-entering the master password: `POST`/`PUT`/`DELETE /api/items`, Bitwarden import, merge-by-domain, dedup, autostart toggle and pairing-code generation. `POST /api/items` only creates: the server generates the ID and rejects an existing ID (updates go through `PUT`, which is a real `updated_at` compare-and-swap). `/api/items` requires the dashboard token; the extension has no HTTP credential at all.
- **Extension isolation (P1, Native Messaging):** the extension never holds a vault token and never calls `/api/items`. It talks to `localpass-nmh`, a thin bridge that pipes length-prefixed JSON between Chrome and `~/.localpass/localpass.sock` (0600 in a 0700 directory). The daemon owns all vault state, lock state and grants. `match` is metadata-only; the secret leaves only through a single-use `fill` grant (45 s, bound to origin/tab/frame/item). `/api/extension/*` responds **410**.
- **Per-device pairing (public-key):** an 8-digit one-time code generated by the dashboard (step-up) authorizes pairing. The extension generates an Ed25519 keypair with WebCrypto (`extractable:false`) and stores the private key in IndexedDB; only the public key (SPKI) reaches the daemon, which stores it in the local vault. Every native session gets a one-time 60-second nonce and the extension signs `localpass-nmh-v2\n<nonce>`; the daemon verifies with the public key. If the target Chrome lacks Ed25519, the extension automatically uses ECDSA P-256 and records that algorithm. Devices are listed (with last use and expiration) and revoked individually; revocation deletes the row. A device unused for 90 days expires and requires re-pairing.
- **Generation guard:** lock and device revocation increment an auth generation. An unlock, pairing or fill grant that loses the race is rejected and cannot resurrect a session, credential or grant.
- **Dashboard hardening:** strict CSP, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, no inline event handlers, and secrets are never interpolated into `onclick`/attributes. TOTP seeds are not put in `value=` before an explicit reveal.
- **Auto-lock:** 15 minutes of real inactivity; `match`, `status` and badge polling do **not** renew activity. A process/clock jump over 30 s (macOS sleep) locks immediately. Every lock clears pending fill grants, replay state and any pairing code.
- **HTTP limits:** request bodies are capped (1 MiB globally, 32 MiB for Bitwarden import), the server sets read-header/read/write/idle timeouts, and unlock/step-up/pairing attempts are reserved under a lock before password derivation so parallel bursts cannot bypass the rate limit. Active fill grants are capped per server.

**P1 deviations:** no additional HPKE/Noise layer between extension and daemon yet (device authentication is public-key, but fill secrets still cross Chrome's native messaging + the local 0600 socket); Touch ID requires a signed/cgo app and is deferred to P1.1 (master-password fallback); other browsers and non-macOS platforms are out of scope for this cut.


---

## 📄 License

This project is licensed under the [MIT License](LICENSE).
