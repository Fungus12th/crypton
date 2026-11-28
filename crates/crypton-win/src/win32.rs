#[allow(unused_imports)]
use crypton_core::{Result, VaultError};
use std::path::{Path, PathBuf};

pub const DEFAULT_WEBCLIENT_LIMIT_BYTES: u64 = 50_000_000;

#[cfg(target_os = "windows")]
mod imp {
    use super::*;
    use std::ffi::c_void;
    use std::fs;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetLogicalDrives, SetFileAttributesW, FILE_ATTRIBUTE_TEMPORARY,
    };
    use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyW, RegDeleteKeyW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_SZ,
    };
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    use windows_sys::Win32::UI::Shell::{
        SHChangeNotify, ShellExecuteW, SHCNE_ASSOCCHANGED, SHCNE_DRIVEADD, SHCNE_DRIVEREMOVED,
        SHCNF_IDLIST, SHCNF_PATHW,
    };

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const DRIVE_RAMDISK: u32 = 6;

    fn to_wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    pub fn get_webclient_size_limit_bytes() -> u64 {
        unsafe {
            let subkey = to_wide(r"SYSTEM\CurrentControlSet\Services\WebClient\Parameters");
            let val_name = to_wide("FileSizeLimitInBytes");
            let mut hkey: HKEY = std::ptr::null_mut();
            if RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey)
                != ERROR_SUCCESS
            {
                return DEFAULT_WEBCLIENT_LIMIT_BYTES;
            }
            let mut val: u32 = 0;
            let mut val_type: u32 = 0;
            let mut val_len: u32 = std::mem::size_of::<u32>() as u32;
            let rc = RegQueryValueExW(
                hkey,
                val_name.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                &mut val as *mut u32 as *mut u8,
                &mut val_len,
            );
            RegCloseKey(hkey);
            if rc == ERROR_SUCCESS && val_type == REG_DWORD && val > 0 {
                val as u64
            } else {
                DEFAULT_WEBCLIENT_LIMIT_BYTES
            }
        }
    }

    pub fn get_available_drive_letter() -> String {
        let mask = unsafe { GetLogicalDrives() };
        for ch in ['Z', 'Y', 'X', 'W', 'V', 'U', 'T', 'S'] {
            let idx = (ch as u8 - b'A') as u32;
            if (mask & (1 << idx)) == 0 {
                return format!("{ch}:");
            }
        }
        "Z:".to_string()
    }

    pub fn find_fastest_staging_root() -> PathBuf {
        if let Ok(ramdisk) = std::env::var("RAMDISK") {
            let p = PathBuf::from(ramdisk);
            if p.is_dir() {
                return p;
            }
        }
        for i in (0..26).rev() {
            let ch = (b'A' + i as u8) as char;
            let root = format!("{ch}:\\");
            let w = to_wide(&root);
            if unsafe { GetDriveTypeW(w.as_ptr()) } == DRIVE_RAMDISK {
                return PathBuf::from(root);
            }
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            if !local.is_empty() {
                return PathBuf::from(local);
            }
        }
        std::env::temp_dir()
    }

    pub fn mark_file_temporary(path: &Path) {
        let w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        unsafe {
            SetFileAttributesW(w.as_ptr(), FILE_ATTRIBUTE_TEMPORARY);
        }
    }

    pub fn system_ram_telemetry() -> Option<(u64, u64)> {
        unsafe {
            let mut st: MEMORYSTATUSEX = std::mem::zeroed();
            st.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
            if GlobalMemoryStatusEx(&mut st) != 0 {
                Some((st.ullTotalPhys / (1024 * 1024), st.ullAvailPhys / (1024 * 1024)))
            } else {
                None
            }
        }
    }

    pub fn attach_parent_console() {
        unsafe {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }

    pub fn shell_open_file(path: &Path) {
        let verb = to_wide("open");
        let file = to_wide(&path.to_string_lossy());
        let rc = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1, // SW_SHOWNORMAL
            )
        };
        if (rc as isize) <= 32 {
            // Fallback without spawning a visible console window if ShellExecuteW reports an error.
            let _ = Command::new("cmd")
                .args(["/C", "start", "", &path.to_string_lossy()])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
        }
    }

    fn write_hkcu_sz(subkey: &str, value: &str) {
        unsafe {
            let sk = to_wide(subkey);
            let mut hkey: HKEY = std::ptr::null_mut();
            if RegCreateKeyW(HKEY_CURRENT_USER, sk.as_ptr(), &mut hkey) == ERROR_SUCCESS {
                let v = to_wide(value);
                let bytes_len = (v.len() * 2) as u32;
                let empty = [0u16];
                RegSetValueExW(
                    hkey,
                    empty.as_ptr(),
                    0,
                    REG_SZ,
                    v.as_ptr() as *const u8,
                    bytes_len,
                );
                RegCloseKey(hkey);
            }
        }
    }

    fn delete_hkcu_key(subkey: &str) {
        let sk = to_wide(subkey);
        unsafe {
            RegDeleteKeyW(HKEY_CURRENT_USER, sk.as_ptr());
        }
    }

    pub fn set_drive_label_and_icon(drive_letter: &str, label: &str, ico_bytes: &[u8]) {
        let letter = drive_letter
            .trim_matches(|c: char| c == ':' || c == '\\' || c == '/' || c.is_whitespace())
            .to_ascii_uppercase();
        if letter.len() != 1 {
            return;
        }
        let base = format!(
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\{letter}"
        );
        write_hkcu_sz(&format!(r"{base}\DefaultLabel"), label);

        if !ico_bytes.is_empty() {
            let icon_dir = std::env::var("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|_| std::env::temp_dir())
                .join("Crypton");
            if fs::create_dir_all(&icon_dir).is_ok() {
                let icon_path = icon_dir.join("crypton.ico");
                if fs::write(&icon_path, ico_bytes).is_ok() {
                    write_hkcu_sz(&format!(r"{base}\DefaultIcon"), &icon_path.to_string_lossy());
                }
            }
        }

        let root = to_wide(&format!("{letter}:\\"));
        unsafe {
            SHChangeNotify(
                SHCNE_DRIVEADD as i32,
                SHCNF_PATHW,
                root.as_ptr() as *const c_void,
                std::ptr::null(),
            );
            SHChangeNotify(
                SHCNE_ASSOCCHANGED as i32,
                SHCNF_IDLIST,
                std::ptr::null(),
                std::ptr::null(),
            );
        }
    }

    pub fn remove_drive_label_and_icon(drive_letter: &str) {
        let letter = drive_letter
            .trim_matches(|c: char| c == ':' || c == '\\' || c == '/' || c.is_whitespace())
            .to_ascii_uppercase();
        if letter.len() != 1 {
            return;
        }
        let base = format!(
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\{letter}"
        );
        delete_hkcu_key(&format!(r"{base}\DefaultLabel"));
        delete_hkcu_key(&format!(r"{base}\DefaultIcon"));
        delete_hkcu_key(&base);

        let root = to_wide(&format!("{letter}:\\"));
        unsafe {
            SHChangeNotify(
                SHCNE_DRIVEREMOVED as i32,
                SHCNF_PATHW,
                root.as_ptr() as *const c_void,
                std::ptr::null(),
            );
            SHChangeNotify(
                SHCNE_ASSOCCHANGED as i32,
                SHCNF_IDLIST,
                std::ptr::null(),
                std::ptr::null(),
            );
        }
    }

    pub fn net_use_mount(drive_letter: &str, port: u16) -> Result<()> {
        let _ = Command::new("net")
            .args(["use", drive_letter, "/delete", "/y"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let url = format!("http://127.0.0.1:{port}/");
        let out = Command::new("net")
            .args(["use", drive_letter, &url, "/persistent:no"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| VaultError::Other(format!("Failed to invoke net use: {e}")))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let msg = String::from_utf8_lossy(&out.stdout);
            return Err(VaultError::Other(format!(
                "'net use' failed ({}): {}{}",
                out.status, err, msg
            )));
        }
        Ok(())
    }

    pub fn net_use_unmount(drive_letter: &str) {
        let _ = Command::new("net")
            .args(["use", drive_letter, "/delete", "/y"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }

    pub fn subst_mount(drive_letter: &str, staging_dir: &Path) -> Result<()> {
        subst_unmount(drive_letter);
        let out = Command::new("subst")
            .arg(drive_letter)
            .arg(staging_dir)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| VaultError::Other(format!("Failed to run subst: {e}")))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(VaultError::Other(format!("subst failed: {err}")));
        }
        Ok(())
    }

    pub fn subst_unmount(drive_letter: &str) {
        let clean = normalize_drive_letter(drive_letter);
        if !clean.is_empty() {
            let _ = Command::new("subst")
                .args([&clean, "/D"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    use super::*;

    pub fn attach_parent_console() {}

    pub fn get_webclient_size_limit_bytes() -> u64 {
        DEFAULT_WEBCLIENT_LIMIT_BYTES
    }

    pub fn get_available_drive_letter() -> String {
        "Z:".to_string()
    }

    pub fn find_fastest_staging_root() -> PathBuf {
        std::env::temp_dir()
    }

    pub fn mark_file_temporary(_path: &Path) {}

    pub fn system_ram_telemetry() -> Option<(u64, u64)> {
        None
    }

    pub fn set_drive_label_and_icon(_drive_letter: &str, _label: &str, _ico_bytes: &[u8]) {}

    pub fn remove_drive_label_and_icon(_drive_letter: &str) {}

    pub fn net_use_mount(_drive_letter: &str, _port: u16) -> Result<()> {
        Ok(())
    }

    pub fn net_use_unmount(_drive_letter: &str) {}

    pub fn subst_mount(_drive_letter: &str, _staging_dir: &Path) -> Result<()> {
        Ok(())
    }

    pub fn subst_unmount(_drive_letter: &str) {}

    pub fn shell_open_file(_path: &Path) {}
}

pub fn normalize_drive_letter(target: &str) -> String {
    let trimmed = target.trim().trim_end_matches(['\\', '/', ' ']);
    if (trimmed.len() == 1 || (trimmed.len() == 2 && trimmed.ends_with(':')))
        && trimmed.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
    {
        format!("{}:", trimmed.chars().next().unwrap().to_ascii_uppercase())
    } else {
        String::new()
    }
}

pub use imp::{
    attach_parent_console, find_fastest_staging_root, get_available_drive_letter,
    get_webclient_size_limit_bytes, mark_file_temporary, net_use_mount, net_use_unmount,
    remove_drive_label_and_icon, set_drive_label_and_icon, shell_open_file, subst_mount,
    subst_unmount, system_ram_telemetry,
};
