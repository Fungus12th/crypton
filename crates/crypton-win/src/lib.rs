pub mod dav_provider;
pub mod dav_server;
pub mod subst_fs;
pub mod win32;

pub use dav_provider::{CryptonDAVProvider, LimitCallback, VaultMountSnapshot};
pub use dav_server::CryptonDAVServer;
pub use subst_fs::WindowsSubstFS;
pub use win32::{
    attach_parent_console, get_available_drive_letter, get_webclient_size_limit_bytes,
    net_use_mount, net_use_unmount, normalize_drive_letter, remove_drive_label_and_icon,
    set_drive_label_and_icon, shell_open_file, system_ram_telemetry,
    DEFAULT_WEBCLIENT_LIMIT_BYTES,
};

use crypton_core::{FlushStatus, Result, SecretKey, VaultManager};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

enum ActiveWinMount {
    WebDav {
        drive_letter: String,
        server: CryptonDAVServer,
    },
    Subst {
        fs: WindowsSubstFS,
    },
}

static ACTIVE_WIN_MOUNT: LazyLock<Mutex<Option<ActiveWinMount>>> =
    LazyLock::new(|| Mutex::new(None));
static LIMIT_CALLBACK: LazyLock<Mutex<Option<LimitCallback>>> =
    LazyLock::new(|| Mutex::new(None));

pub struct WindowsVaultMountService;

impl WindowsVaultMountService {
    pub fn set_limit_callback(cb: Option<LimitCallback>) {
        *LIMIT_CALLBACK.lock().unwrap() = cb.clone();
        let guard = ACTIVE_WIN_MOUNT.lock().unwrap();
        if let Some(ActiveWinMount::WebDav { server, .. }) = guard.as_ref() {
            server.provider.set_limit_callback(cb);
        }
    }

    pub fn is_webdav_active() -> bool {
        matches!(
            ACTIVE_WIN_MOUNT.lock().unwrap().as_ref(),
            Some(ActiveWinMount::WebDav { .. })
        )
    }

    pub fn default_mountpoint(_drive_path: &Path) -> PathBuf {
        let letter = get_available_drive_letter();
        PathBuf::from(format!("{letter}\\"))
    }

    pub fn get_flush_status() -> FlushStatus {
        let guard = ACTIVE_WIN_MOUNT.lock().unwrap();
        match guard.as_ref() {
            Some(ActiveWinMount::WebDav { server, .. }) => server.provider.get_flush_status(),
            Some(ActiveWinMount::Subst { fs, .. }) => fs.get_flush_status(),
            None => FlushStatus {
                is_flushing: false,
                progress_pct: 100.0,
                pending_chunks: 0,
                active_files: 0,
            },
        }
    }

    pub fn update_ram_limit(limit_mb: u64) {
        let guard = ACTIVE_WIN_MOUNT.lock().unwrap();
        match guard.as_ref() {
            Some(ActiveWinMount::WebDav { server, .. }) => server.provider.update_ram_limit(limit_mb),
            Some(ActiveWinMount::Subst { fs, .. }) => fs.update_ram_limit(limit_mb),
            None => {}
        }
    }

    pub fn reload_manifest() {
        let guard = ACTIVE_WIN_MOUNT.lock().unwrap();
        match guard.as_ref() {
            Some(ActiveWinMount::WebDav { server, .. }) => server.provider.reload_manifest(),
            Some(ActiveWinMount::Subst { fs, .. }) => fs.reload_manifest(),
            None => {}
        }
    }

    pub fn get_change_token() -> Option<u64> {
        let guard = ACTIVE_WIN_MOUNT.lock().unwrap();
        match guard.as_ref() {
            Some(ActiveWinMount::WebDav { server, .. }) => Some(server.provider.get_change_token()),
            Some(ActiveWinMount::Subst { fs, .. }) => Some(fs.get_change_token()),
            None => None,
        }
    }

    pub fn get_manifest_snapshot() -> Option<VaultMountSnapshot> {
        let guard = ACTIVE_WIN_MOUNT.lock().unwrap();
        match guard.as_ref() {
            Some(ActiveWinMount::WebDav { server, .. }) => {
                Some(server.provider.get_manifest_snapshot())
            }
            Some(ActiveWinMount::Subst { fs, .. }) => {
                let (manifest, dirs) = fs.get_snapshot();
                Some(VaultMountSnapshot { manifest, dirs })
            }
            None => None,
        }
    }

    pub fn mount(
        drive_path: &Path,
        mvk: SecretKey,
        mountpoint: Option<&str>,
        read_only: bool,
        ico_bytes: &[u8],
    ) -> Result<PathBuf> {
        Self::unmount("");

        let letter_norm = mountpoint
            .map(normalize_drive_letter)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(get_available_drive_letter);

        let cb = LIMIT_CALLBACK.lock().unwrap().clone();
        if let Ok(prov) = CryptonDAVProvider::new(drive_path, mvk.clone(), read_only, None, cb) {
            let prov_arc = Arc::new(prov);
            if let Ok(mut srv) = CryptonDAVServer::start(prov_arc) {
                if net_use_mount(&letter_norm, srv.port).is_ok() {
                    let mp = PathBuf::from(format!("{letter_norm}\\"));
                    let label = if read_only {
                        "Crypton Vault (Read-Only)"
                    } else {
                        "Crypton Vault"
                    };
                    set_drive_label_and_icon(&letter_norm, label, ico_bytes);
                    *ACTIVE_WIN_MOUNT.lock().unwrap() = Some(ActiveWinMount::WebDav {
                        drive_letter: letter_norm,
                        server: srv,
                    });
                    return Ok(mp);
                }
                srv.stop();
            }
        }

        // Fallback to subst staging mode when WebClient service is unavailable
        let fs = WindowsSubstFS::start(drive_path, mvk, mountpoint, read_only, ico_bytes)?;
        let mp = fs.mountpoint.clone();
        *ACTIVE_WIN_MOUNT.lock().unwrap() = Some(ActiveWinMount::Subst { fs });
        Ok(mp)
    }

    pub fn unmount(mountpoint: &str) -> bool {
        let active = ACTIVE_WIN_MOUNT.lock().unwrap().take();
        if let Some(m) = active {
            match m {
                ActiveWinMount::WebDav {
                    drive_letter,
                    mut server,
                    ..
                } => {
                    server.stop();
                    net_use_unmount(&drive_letter);
                    remove_drive_label_and_icon(&drive_letter);
                }
                ActiveWinMount::Subst { mut fs, .. } => {
                    fs.stop();
                }
            }
        }
        let clean = normalize_drive_letter(mountpoint);
        if !clean.is_empty() {
            net_use_unmount(&clean);
            win32::subst_unmount(&clean);
            remove_drive_label_and_icon(&clean);
        }
        let _ = VaultManager::is_vault(Path::new("."));
        true
    }
}
