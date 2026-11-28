# Crypton

<p align="center">
  <img src="crypton.png" width="128" height="128" alt="Crypton Logo">
</p>

<p align="center">
  <strong>Portable Encrypted USB Vault &amp; Zero-Knowledge Cloud Tool — Written in Rust + egui</strong>
</p>

<p align="center">
  <a href="https://github.com/Fungus12th/crypton/actions/workflows/ci.yml">
    <img src="https://github.com/Fungus12th/crypton/actions/workflows/ci.yml/badge.svg" alt="CI Status">
  </a>
  <img src="https://img.shields.io/badge/Version-v2.1.2-brightgreen" alt="Version">
  <img src="https://img.shields.io/badge/Rust-Cargo-orange" alt="Built with Rust">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-blue" alt="Platform">
  <img src="https://img.shields.io/badge/Security-AES--256--GCM-success" alt="Cipher">
  <img src="https://img.shields.io/badge/KDF-Argon2id-orange" alt="KDF">
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-yellow" alt="License: MIT">
  </a>
</p>

---

## 🌟 Overview

**Crypton** is a portable, zero-installation encrypted vault designed to live directly on generic USB flash drives. Unlock, browse, edit, and stream your private files across Linux and Windows with **zero admin rights** and **zero plaintext leftover files**.

Built completely in native **Rust + `egui` (`eframe`)** (`v2.1.x`), Crypton ships as compact single executables (`~5–7 MB`) with instant startup while staying **100% binary-compatible** with existing `v1.1.x` `.crypton` vaults.

```mermaid
flowchart LR
    USB["USB Drive (.crypton Encrypted Store)"] --> CORE["crypton-core (Argon2id + HKDF + 64 KiB AES-256-GCM)"]
    CORE -->|"Linux (FUSE3)"| FUSE["Vault_Unlocked -> Nautilus / Dolphin / Thunar"]
    CORE -->|"Windows (WebDAV)"| DAV["Z:\\ Virtual Drive + Built-in File Explorer UI"]
    CORE -->|"Optional Backup"| GDRIVE["Google Drive (Zero-Knowledge Ciphertext Only)"]
```

- **Linux (`crypton-linux.exe`)**: Mounts natively as `Vault_Unlocked` via user-space FUSE3 — manage and stream files directly in GNOME Files (Nautilus), Dolphin, Thunar, or your media player with zero size cap and zero temp-file copies on reads.
- **Windows (`crypton-windows.exe`)**: Mounts `Z:\` via an ephemeral localhost WebDAV streaming engine (with `subst` fallback) and includes a Windows 10-style Built-in Crypton Explorer to bypass Windows WebClient's 50 MB cap cleanly.

---

## 🚀 Key Features

- **In-App File Explorer UI**: `Details` and `Tiles` views, VS Code-style collapsible folder tree sidebar, editable `Z:\` path bar (`Ctrl+L` / `Alt+D`), cursor drag-box marquee & `Shift+Click` multi-select, **Copy (`Ctrl+C`)**, **Cut (`Ctrl+X`)**, **Paste (`Ctrl+V`)**, **Rename (`F2`)**, keyboard shortcuts, and **Zero-Footprint In-RAM Preview** for images and text/code.
- **50 MB WebDAV Limit Bypass (Windows)**: Files larger than Windows WebClient's 50 MB limit (`0x800700DF`) upload, open, preview in RAM, or export directly inside Built-in Crypton Explorer with zero size restriction.
- **Linux Native FUSE Dashboard**: Compact control dashboard showing live flush progress while you work inside your native Linux file manager.
- **Read-Only "Paranoia" Mode**: Enforces strict read-only mounts (`EROFS` on Linux FUSE, `HTTP 403` on Windows WebDAV) and disables vault write controls.
- **Real-Time Safe-to-Unplug Telemetry**: Live flush monitor drains asynchronous worker writes before unmounting and tracks active USB chunk encryption.
- **Zero-Knowledge Cloud Sync (Google Drive)**: Encrypts chunks and manifests client-side before upload; OAuth tokens stay strictly in RAM (`ZeroizeOnDrop`) and are wiped on lock/close.
- **Instant Password Rotation (<100 ms)**: Envelope key wrapping rotates your password by re-wrapping only the 256-bit Master Vault Key (`vault.header`), without re-encrypting vault files.

---

## 💾 RAM Write-Back Staging

Budget USB flash drives formatted as FAT32 suffer heavily from fragmented 4 KB random writes and limited NAND write endurance. Crypton shields the drive with RAM-first staging:

1. **Linux**: Small files (`<= ram_limit_mb`, default 32 MB) stage inside a private `0o700` `/dev/shm` tmpfs cache and flush sequentially in 64 KiB AES-256-GCM chunks; larger files spill safely to `.crypton/tmp`.
2. **Windows**: Incoming WebDAV writes buffer in volatile RAM up to `ram_limit_mb` and automatically spool larger payloads to `.crypton/tmp`, streaming encrypted blocks to USB without exhausting host memory.

---

## 🔒 Security Architecture

| Security Layer | Specification | Implementation Detail |
| :--- | :--- | :--- |
| **KDF** | **Argon2id** | Configurable presets: Standard (`64 MB`, `t=3`), High (`128 MB`, `t=4`), Paranoia (`256 MB`, `t=5`) |
| **Master Vault Key** | **256-bit CSPRNG** | Generated via OS CSPRNG (`getrandom`), zeroized on drop (`ZeroizeOnDrop`), wrapped by KEK |
| **Key Wrapping** | **AES-256-GCM** | 96-bit unique nonce + 128-bit authentication tag (`vault.header`, format `CRYPTON1`) |
| **Per-File Keys** | **HKDF-SHA256** | Independent File Encryption Key derived from MVK + file UUID |
| **Block Cipher** | **AES-256-GCM (64 KiB chunks)** | Monotonic chunk nonce + chunk index & EOF flag AAD |
| **Directory Privacy** | **HMAC-SHA256 + Encrypted Index** | Obfuscated disk folders + `manifest.enc` / `dirs.enc` |
| **Local WebDAV Guard** | **Loopback Origin/Host Middleware** | Blocks browser CSRF (`Origin`/`Referer`/`Sec-Fetch-*`) and foreign `Host` headers |

---

## 📥 Getting Started

### Option 1: Portable Binary from Releases
Download the latest release binary directly onto your USB drive:
- **Windows**: Double-click `crypton-windows.exe`.
- **Linux**: Run `./crypton-linux.exe` directly from your USB drive (keeping `.exe` ensures FAT32 `showexec` mounts mark it executable automatically; requires `fuse3` / `libfuse3`).

### Option 2: Build from Source (Rust)

```bash
git clone https://github.com/Fungus12th/crypton.git
cd crypton
```

**Linux prerequisites (Ubuntu / Debian):**
```bash
sudo apt-get update && sudo apt-get install -y libfuse3-dev fuse3 pkg-config libx11-dev libgl1 libegl1
```

**Build & Test:**
```bash
# Run full workspace test suite
cargo test --workspace

# Build optimized release binary
cargo build --release --bin crypton
```
- On **Linux**, the compiled binary is `target/release/crypton`.
- On **Windows**, the compiled binary is `target\release\crypton.exe` (with `crypton.ico` embedded automatically on MSVC/GNU resource toolchains).

---

## ☁️ Google Drive OAuth Setup (`client_secrets.json`)

Because Crypton uses an OAuth Desktop client with the least-privilege `drive.file` scope and ships no hardcoded private secret:

1. Open [Google Cloud Console](https://console.cloud.google.com/) and create a project (e.g., `Crypton Backup`).
2. Under **APIs & Services -> Library**, enable the **Google Drive API**.
3. Under **APIs & Services -> OAuth consent screen**, configure External testing access and add your Google account under **Test users**.
4. Under **Credentials -> Create Credentials -> OAuth client ID -> Desktop app**, download the JSON file (`client_secrets.json`) and load it inside **Sync with Google Drive -> Load client_secrets.json** (or place it alongside the executable / `.crypton/`).

> Alternatively, set `CRYPTON_GDRIVE_CLIENT_ID` and `CRYPTON_GDRIVE_CLIENT_SECRET` (or `CRYPTON_GDRIVE_CLIENT_CONFIG`) in your environment.

---

## 💻 Command-Line Interface

```bash
crypton init /media/user/MY_USB
crypton info /media/user/MY_USB
crypton unlock /media/user/MY_USB
crypton add document.pdf --drive /media/user/MY_USB
crypton list /media/user/MY_USB
crypton extract document.pdf ./restored.pdf --drive /media/user/MY_USB
crypton change-password /media/user/MY_USB
crypton config /media/user/MY_USB --ram-limit 64
crypton sync /media/user/MY_USB --local
```

---

## ⚙️ Workspace Crates & CI/CD

| Crate | Responsibility |
| :--- | :--- |
| `crates/crypton-core` | Vault format (`CRYPTON1`), Argon2id/AES-256-GCM/HKDF primitives, streaming reader, manifest & repair |
| `crates/crypton-fuse` | Linux user-space FUSE3 virtual drive & `/dev/shm` staging (`#[cfg(target_os = "linux")]`) |
| `crates/crypton-win` | Windows localhost WebDAV server, Explorer drive label/icon integration, `subst` fallback |
| `crates/crypton-sync` | Google Drive loopback OAuth2 + chunk-first backup & restore engine |
| `crates/crypton-app` | `egui`/`eframe` desktop GUI, Built-in File Explorer, and `clap` CLI |

GitHub Actions in [.github/workflows/release.yml](.github/workflows/release.yml) automatically tests on both Linux and Windows and builds `crypton-linux.exe` and `crypton-windows.exe` whenever a `v*` tag is pushed.

---

## 📄 License

Released under the [MIT License](LICENSE).
