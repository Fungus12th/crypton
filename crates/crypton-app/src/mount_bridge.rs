use crypton_core::{FileRecord, FlushStatus, Result, SecretKey, VaultManager};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

pub type LimitAlertCallback = Arc<dyn Fn(&str, u64, &str) + Send + Sync>;

pub struct VaultMountBridge;

impl VaultMountBridge {
    #[cfg(target_os = "linux")]
    pub fn mount(drive_path: &Path, mvk: SecretKey, read_only: bool) -> Result<PathBuf> {
        crypton_fuse::VaultMountService::mount(drive_path, mvk, None, read_only)
    }

    #[cfg(target_os = "windows")]
    pub fn mount(drive_path: &Path, mvk: SecretKey, read_only: bool) -> Result<PathBuf> {
        let ico = include_bytes!("../../../crypton.ico");
        crypton_win::WindowsVaultMountService::mount(drive_path, mvk, None, read_only, ico)
    }

    #[cfg(all(not(target_os = "linux"), not(target_os = "windows")))]
    pub fn mount(drive_path: &Path, _mvk: SecretKey, _read_only: bool) -> Result<PathBuf> {
        Ok(drive_path.to_path_buf())
    }

    #[cfg(target_os = "linux")]
    pub fn unmount(mountpoint: &Path) -> bool {
        crypton_fuse::VaultMountService::unmount(mountpoint)
    }

    #[cfg(target_os = "windows")]
    pub fn unmount(mountpoint: &Path) -> bool {
        crypton_win::WindowsVaultMountService::unmount(&mountpoint.to_string_lossy())
    }

    #[cfg(all(not(target_os = "linux"), not(target_os = "windows")))]
    pub fn unmount(_mountpoint: &Path) -> bool {
        true
    }

    #[cfg(target_os = "linux")]
    pub fn default_mountpoint(drive_path: &Path) -> PathBuf {
        crypton_fuse::VaultMountService::default_mountpoint(drive_path)
    }

    #[cfg(target_os = "windows")]
    pub fn default_mountpoint(drive_path: &Path) -> PathBuf {
        crypton_win::WindowsVaultMountService::default_mountpoint(drive_path)
    }

    #[cfg(all(not(target_os = "linux"), not(target_os = "windows")))]
    pub fn default_mountpoint(drive_path: &Path) -> PathBuf {
        drive_path.join("Vault_Unlocked")
    }

    #[cfg(target_os = "linux")]
    pub fn get_flush_status() -> FlushStatus {
        crypton_fuse::VaultMountService::get_flush_status()
    }

    #[cfg(target_os = "windows")]
    pub fn get_flush_status() -> FlushStatus {
        crypton_win::WindowsVaultMountService::get_flush_status()
    }

    #[cfg(all(not(target_os = "linux"), not(target_os = "windows")))]
    pub fn get_flush_status() -> FlushStatus {
        FlushStatus {
            is_flushing: false,
            progress_pct: 100.0,
            pending_chunks: 0,
            active_files: 0,
        }
    }

    #[cfg(target_os = "linux")]
    pub fn update_ram_limit(limit_mb: u64) {
        crypton_fuse::VaultMountService::update_ram_limit(limit_mb);
    }

    #[cfg(target_os = "windows")]
    pub fn update_ram_limit(limit_mb: u64) {
        crypton_win::WindowsVaultMountService::update_ram_limit(limit_mb);
    }

    #[cfg(all(not(target_os = "linux"), not(target_os = "windows")))]
    pub fn update_ram_limit(_limit_mb: u64) {}

    #[cfg(target_os = "linux")]
    pub fn reload_manifest() {
        crypton_fuse::VaultMountService::reload_manifest();
    }

    #[cfg(target_os = "windows")]
    pub fn reload_manifest() {
        crypton_win::WindowsVaultMountService::reload_manifest();
    }

    #[cfg(all(not(target_os = "linux"), not(target_os = "windows")))]
    pub fn reload_manifest() {}

    #[cfg(target_os = "windows")]
    pub fn set_limit_callback(cb: Option<LimitAlertCallback>) {
        crypton_win::WindowsVaultMountService::set_limit_callback(cb);
    }

    #[cfg(not(target_os = "windows"))]
    pub fn set_limit_callback(_cb: Option<LimitAlertCallback>) {}

    #[cfg(target_os = "windows")]
    pub fn is_webdav_active() -> bool {
        crypton_win::WindowsVaultMountService::is_webdav_active()
    }

    #[cfg(not(target_os = "windows"))]
    pub fn is_webdav_active() -> bool {
        false
    }

    #[cfg(target_os = "windows")]
    pub fn webclient_limit_bytes() -> Option<u64> {
        if crypton_win::WindowsVaultMountService::is_webdav_active() {
            Some(crypton_win::get_webclient_size_limit_bytes())
        } else {
            None
        }
    }

    #[cfg(not(target_os = "windows"))]
    pub fn webclient_limit_bytes() -> Option<u64> {
        None
    }

    #[cfg(target_os = "windows")]
    pub fn get_change_token() -> Option<u64> {
        crypton_win::WindowsVaultMountService::get_change_token()
    }

    #[cfg(not(target_os = "windows"))]
    pub fn get_change_token() -> Option<u64> {
        None
    }

    pub fn load_snapshot(
        drive_path: &Path,
        mvk: &SecretKey,
    ) -> Option<(HashMap<String, FileRecord>, BTreeSet<String>)> {
        #[cfg(target_os = "windows")]
        if let Some(snap) = crypton_win::WindowsVaultMountService::get_manifest_snapshot() {
            return Some((snap.manifest, snap.dirs));
        }

        let manifest = VaultManager::load_manifest(drive_path, mvk).ok()?;
        let dirs = VaultManager::get_all_dirs(drive_path, mvk).unwrap_or_default();
        Some((manifest, dirs))
    }
}

pub fn attach_parent_console() {
    #[cfg(target_os = "windows")]
    crypton_win::attach_parent_console();
}

pub fn system_ram_telemetry() -> Option<(u64, u64, Option<u64>)> {
    #[cfg(target_os = "windows")]
    {
        return crypton_win::system_ram_telemetry().map(|(t, a)| (t, a, None));
    }

    #[cfg(not(target_os = "windows"))]
    {
        let content = std::fs::read_to_string("/proc/meminfo").ok()?;
        let mut total_kb = 0u64;
        let mut avail_kb = 0u64;
        let mut shmem_kb = 0u64;
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                total_kb = rest.split_whitespace().next()?.parse().unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                avail_kb = rest.split_whitespace().next()?.parse().unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("Shmem:") {
                shmem_kb = rest.split_whitespace().next()?.parse().unwrap_or(0);
            }
        }
        if total_kb > 0 {
            Some((total_kb / 1024, avail_kb / 1024, Some(shmem_kb / 1024)))
        } else {
            None
        }
    }
}

pub fn open_in_file_manager(path: &Path) {
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("explorer.exe").arg(path).spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("xdg-open").arg(path).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(path).spawn();
    }
}

pub fn open_file_with_os(path: &Path) {
    #[cfg(target_os = "windows")]
    {
        crypton_win::shell_open_file(path);
    }
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("xdg-open").arg(path).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(path).spawn();
    }
}

pub fn pick_directory(title: &str, initial: &Path) -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let _ = title;
        rfd::FileDialog::new().set_directory(initial).pick_folder()
    }
    #[cfg(target_os = "linux")]
    {
        let start = format!("{}/", initial.display());
        let out = Command::new("zenity")
            .args([
                "--file-selection",
                "--directory",
                &format!("--title={title}"),
                "--filename",
                &start,
            ])
            .output()
            .ok()?;
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return Some(PathBuf::from(s));
            }
        }
        None
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "linux")))]
    {
        let _ = (title, initial);
        None
    }
}

pub fn pick_files(title: &str, initial: &Path) -> Vec<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let _ = title;
        rfd::FileDialog::new()
            .set_directory(initial)
            .pick_files()
            .unwrap_or_default()
    }
    #[cfg(target_os = "linux")]
    {
        let start = format!("{}/", initial.display());
        let Ok(out) = Command::new("zenity")
            .args([
                "--file-selection",
                "--multiple",
                "--separator=\n",
                &format!("--title={title}"),
                "--filename",
                &start,
            ])
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect()
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "linux")))]
    {
        let _ = (title, initial);
        Vec::new()
    }
}

pub fn pick_json_file(initial: &Path) -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        rfd::FileDialog::new()
            .set_directory(initial)
            .add_filter("OAuth JSON", &["json"])
            .pick_file()
    }
    #[cfg(target_os = "linux")]
    {
        let start = format!("{}/", initial.display());
        let out = Command::new("zenity")
            .args([
                "--file-selection",
                "--title=Select Google Cloud OAuth client_secrets.json",
                "--filename",
                &start,
                "--file-filter=JSON files (*.json) | *.json",
            ])
            .output()
            .ok()?;
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return Some(PathBuf::from(s));
            }
        }
        None
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "linux")))]
    {
        let _ = initial;
        None
    }
}
