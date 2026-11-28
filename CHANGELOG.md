# Crypton v2.1.2 — Linux FUSE Streaming & UI Fixes

### Fixes in v2.1.2
- **Instant Zero-Disk FUSE Streaming for Videos & Large Files (`crypton-fuse` + `crypton-core`):** Read-only opens on Linux `Vault_Unlocked` now stream directly on-demand through an 8-chunk LRU `VaultStreamReader` instead of decrypting the whole file synchronously to `.crypton/tmp/` while holding the global FUSE mutex. Seeking/watching large MP4/MKV videos (`450+ MB`) starts instantaneously with zero USB write amplification and zero GUI freezes.
- **Non-Blocking FUSE Handles & Automatic Post-Flush Staging Cleanup:** Moved file I/O (`read`/`write`) and `FlushTracker` polling off the global `FsInner` lock, switched write materialization to 256 KiB buffered atomic staging outside the main mutex, prevented `O_APPEND` from overriding explicit write offsets, and pruned finished write-staging files immediately after background encryption completes.
- **Linux Dashboard Cleanup (`crypton-app`):** Restricted the `Open Built-in Crypton Explorer (RAM Preview / >50 MB Files)` button strictly to Windows (`cfg!(target_os = "windows")`), keeping Linux focused on native FUSE (`Open Vault Folder in OS File Manager`).
- **Live Integrity Verification & Orphan Cleanup Sync:** `Verify Integrity` and `Prune Orphans` now update the live status banner (clearing the stale startup warning immediately), trigger `VaultMountBridge::reload_manifest()`, and purge dead inodes/staging artifacts from `Vault_Unlocked` without needing to lock and unlock.

---

# Crypton v2.1.1 — Full Rust + egui Rewrite

Crypton **v2.1.1** is a complete native rewrite of the entire codebase in **Rust** with an **`egui` (`eframe`)** desktop interface—replacing the legacy Python/Tkinter/PyInstaller runtime while maintaining **100% binary compatibility** with existing `v1.1.x` `.crypton` vaults.

### Highlights

- **~7x Smaller & Instant Startup Binaries:** Single native executables (`~7.1 MB` Linux, `~4.9 MB` Windows) with zero Python runtime or external bundle extraction overhead.
- **100% Vault Format Compatibility (`CRYPTON1`):** Unlocks, mounts, modifies, and syncs existing `v1.1.1` vaults transparently (`Argon2id` KDF, `HKDF-SHA256` per-file keys, `AES-256-GCM` `64 KiB` chunked streams, obfuscated HMAC folder trees, encrypted `manifest.enc` & `dirs.enc`, and `ZeroizeOnDrop` memory clearing).
- **Native Linux FUSE Engine (`crypton-fuse`):** High-speed user-space FUSE3 mount (`Vault_Unlocked`) with private `0o700` `/dev/shm` RAM staging, automatic disk spill at `ram_limit_mb`, live `FlushTracker` telemetry, atomic rename-during-flush safety, and Paranoia Read-Only (`EROFS`) enforcement.
- **Native Windows WebDAV & Explorer Experience (`crypton-win` + `crypton-app`):**
  - Ephemeral localhost WebDAV server (`127.0.0.1:0`) with browser CSRF/`Origin`/`Host` guard, HTTP `Range` streaming, `Expect: 100-continue` chunked uploads, disk spooling, custom `Z:\` drive label & embedded `crypton.ico` icon, and automatic `subst` fallback.
  - Compact-first unlock card + full **Windows 10-style Built-in Crypton Explorer** (ribbon tabs, VS Code-style collapsible folder tree, editable `Z:\` address bar, cursor drag-box marquee & `Shift+Click` selection, `Ctrl+C`/`Ctrl+X`/`Ctrl+V` vault clipboard, **>50 MB WebDAV bypass**, and **zero-footprint In-RAM preview** for images & text).
  - Hidden-console Windows GUI (`windows_subsystem = "windows"`) with parent-console attach (`AttachConsole`) for PowerShell/CMD CLI commands and zero-terminal Win32 `ShellExecuteW` file opening.
- **Google Drive Zero-Knowledge Sync (`crypton-sync`):** Loopback browser OAuth2 with RAM-only tokens (`auth_epoch` revocation), exponential-backoff retries, chunk-first upload integrity, and OS-native TLS (`SChannel` on Windows, `rustls` on Linux).
