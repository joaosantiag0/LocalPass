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
  - **1-Click Autofill:** Automatically detects username, password, and OTP fields.
  - **Inline Dropdown:** Contextual credential picker directly below active login inputs.
  - **Smart Save & Update Prompts:** Top-right banner offers to save newly typed credentials or update modified passwords.
  - **Privacy Respecting:** Zero telemetry, instant lock, and auto-sync with the local vault.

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

The extension enables automatic filling and saving of logins directly inside Chrome, Brave, Edge, or other Chromium-based browsers:

1. Ensure the LocalPass daemon is running on your machine.
2. In your browser, navigate to `chrome://extensions/`.
3. Enable **Developer mode** (toggle in the top-right corner).
4. Click **Load unpacked** and select the [`extension/`](extension/) directory from this repository.
5. Click the LocalPass extension icon in your browser toolbar to unlock your vault and autofill credentials!

See [`extension/README.md`](extension/README.md) for more details.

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
| `LOCALPASS_ADDR` | Host and port to bind the server | `127.0.0.1:17890` |
| `LOCALPASS_DB` | Custom path to the SQLite vault database | OS default path |

---

## 🔐 Security Architecture

- **Master Password Derivation:** **Argon2id** with memory-hard parameters configured to resist GPU/ASIC brute-force attacks.
- **Symmetric Cipher:** **XChaCha20-Poly1305** authenticated encryption with random 192-bit nonces for every encrypted item.
- **Localhost Boundary:** The HTTP server binds exclusively to loopback (`127.0.0.1`). Cross-Origin requests are strictly validated.
- **Session Tokens:** After unlocking, authenticated API endpoints require a cryptographically secure random bearer token. Locking the vault invalidates the token and purges keys from memory.

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).
