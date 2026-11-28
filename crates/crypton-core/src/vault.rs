use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, LazyLock, Mutex,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

use crate::crypto::{
    decrypt_stream, derive_file_key, derive_kek, encrypt_stream, random_bytes, unwrap_key,
    wrap_key, SecretKey, VaultStreamReader, DEFAULT_MEMORY_COST_KB, DEFAULT_TIME_COST, NONCE_LEN,
    SALT_LEN,
};
use crate::error::{Result, VaultError};
use crate::header::VaultHeader;

pub const CRYPTON_DIR: &str = ".crypton";
pub const HEADER_NAME: &str = "vault.header";
pub const DATA_DIR: &str = "data";
pub const MANIFEST_NAME: &str = "manifest.enc";
pub const DIRS_NAME: &str = "dirs.enc";
pub const SETTINGS_NAME: &str = "settings.json";
pub const README_NAME: &str = "README_HOW_TO_UNLOCK.txt";

pub const README_TEXT: &str = "\
=============================================================
                  CRYPTON SECURE USB VAULT
=============================================================
This drive is protected with Crypton encryption.

To unlock your files:
- On Linux: Run './crypton-linux.exe' (or './crypton-linux.exe unlock .')
- On Windows: Double-click 'crypton-windows.exe' (or 'crypton-windows.exe unlock .')
- On CLI: Use 'crypton unlock <mount_path>'

Your files are encrypted using Argon2id and AES-256-GCM.
Never delete the '.crypton' directory or your data will be lost!
=============================================================
";

type HmacSha256 = Hmac<Sha256>;

static VAULT_LOCKS: LazyLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn get_vault_lock(drive_path: &Path) -> Arc<Mutex<()>> {
    let canonical = fs::canonicalize(drive_path).unwrap_or_else(|_| drive_path.to_path_buf());
    let mut map = VAULT_LOCKS.lock().unwrap();
    map.entry(canonical)
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

pub fn format_size(num_bytes: u64) -> String {
    if num_bytes < 1024 {
        return format!("{num_bytes} B");
    }
    let mut val = num_bytes as f64;
    for unit in ["KB", "MB", "GB", "TB"] {
        val /= 1024.0;
        if val < 1024.0 || unit == "TB" {
            if unit == "KB" {
                return format!("{} KB", (val.round() as u64).max(1));
            }
            return format!("{val:.1} {unit}");
        }
    }
    format!("{num_bytes} B")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileRecord {
    pub file_id: String,
    #[serde(default)]
    pub enc_rel_path: String,
    pub rel_path: String,
    pub size: u64,
    #[serde(default)]
    pub mtime: f64,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub encrypted_at: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSettings {
    #[serde(default = "default_ram_limit_mb")]
    pub ram_limit_mb: u64,
    #[serde(default = "default_mem_kb")]
    pub argon2_memory_kb: u32,
    #[serde(default = "default_time_cost")]
    pub argon2_time_cost: u32,
    #[serde(default)]
    pub auto_lock_minutes: u64,
}

fn default_ram_limit_mb() -> u64 {
    32
}
fn default_mem_kb() -> u32 {
    DEFAULT_MEMORY_COST_KB
}
fn default_time_cost() -> u32 {
    DEFAULT_TIME_COST
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self {
            ram_limit_mb: default_ram_limit_mb(),
            argon2_memory_kb: default_mem_kb(),
            argon2_time_cost: default_time_cost(),
            auto_lock_minutes: 0,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct RepairReport {
    pub cleaned_count: usize,
    pub cleaned_records: Vec<String>,
    pub remaining_files: usize,
    pub orphan_count: usize,
    pub orphan_bytes: u64,
    pub pruned_orphans_count: usize,
    pub reclaimed_bytes: u64,
}

fn now_epoch_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn system_time_to_f64(st: SystemTime) -> f64 {
    st.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn f64_to_system_time(ts: f64) -> Option<SystemTime> {
    if ts <= 0.0 || !ts.is_finite() {
        return None;
    }
    Some(UNIX_EPOCH + Duration::from_secs_f64(ts))
}

/// Normalize vault-relative path separators and strip leading/trailing slashes; reject '..'.
pub fn clean_rel_path(raw: &str) -> Result<String> {
    let normalized = raw.replace('\\', "/");
    let parts: Vec<&str> = normalized
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.contains(&"..") {
        return Err(VaultError::InvalidInput(format!(
            "Invalid path containing parent traversal: '{raw}'"
        )));
    }
    Ok(parts.join("/"))
}

struct HashingReader<'a, R: Read> {
    inner: R,
    hasher: Sha256,
    cancel: Option<&'a AtomicBool>,
}

impl<'a, R: Read> HashingReader<'a, R> {
    fn new(inner: R, cancel: Option<&'a AtomicBool>) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            cancel,
        }
    }

    fn finish_hex(self) -> String {
        hex::encode(self.hasher.finalize())
    }
}

impl<'a, R: Read> Read for HashingReader<'a, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(c) = self.cancel {
            if c.load(Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Operation cancelled by user.",
                ));
            }
        }
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

pub struct VaultManager;

impl VaultManager {
    pub fn get_crypton_dir(drive_path: &Path) -> PathBuf {
        drive_path.join(CRYPTON_DIR)
    }

    pub fn get_header_path(drive_path: &Path) -> PathBuf {
        Self::get_crypton_dir(drive_path).join(HEADER_NAME)
    }

    pub fn get_data_dir(drive_path: &Path) -> PathBuf {
        Self::get_crypton_dir(drive_path).join(DATA_DIR)
    }

    pub fn get_manifest_path(drive_path: &Path) -> PathBuf {
        Self::get_crypton_dir(drive_path).join(MANIFEST_NAME)
    }

    pub fn get_dirs_path(drive_path: &Path) -> PathBuf {
        Self::get_crypton_dir(drive_path).join(DIRS_NAME)
    }

    pub fn get_settings_path(drive_path: &Path) -> PathBuf {
        Self::get_crypton_dir(drive_path).join(SETTINGS_NAME)
    }

    pub fn is_vault(drive_path: &Path) -> bool {
        Self::get_header_path(drive_path).is_file()
    }

    pub fn atomic_write_bytes(target_path: &Path, data: &[u8]) -> Result<()> {
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let uid = Uuid::new_v4().simple();
        let file_name = target_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("tmp");
        let tmp_path = target_path.with_file_name(format!("{file_name}.{uid}.tmp"));
        let res = (|| -> Result<()> {
            let mut f = File::create(&tmp_path)?;
            f.write_all(data)?;
            f.sync_all().ok();
            drop(f);
            fs::rename(&tmp_path, target_path)?;
            Ok(())
        })();
        if res.is_err() && tmp_path.is_file() {
            let _ = fs::remove_file(&tmp_path);
        }
        res
    }

    pub fn manifest_key(mvk: &SecretKey) -> Result<SecretKey> {
        derive_file_key(mvk, "crypton_vault_manifest_v1")
    }

    pub fn hash_folder_name(mvk: &SecretKey, folder_name: &str) -> Result<String> {
        let mut mac = <HmacSha256 as hmac::Mac>::new_from_slice(mvk.as_bytes())
            .map_err(|e| VaultError::Crypto(e.to_string()))?;
        mac.update(folder_name.as_bytes());
        let hex_full = hex::encode(mac.finalize().into_bytes());
        Ok(hex_full[..16].to_string())
    }

    pub fn get_encrypted_rel_path(
        mvk: &SecretKey,
        vault_rel_path: &str,
        file_id: &str,
    ) -> Result<String> {
        let clean = clean_rel_path(vault_rel_path)?;
        let parts: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() > 1 {
            let mut hashed = Vec::with_capacity(parts.len());
            for dir_part in &parts[..parts.len() - 1] {
                hashed.push(Self::hash_folder_name(mvk, dir_part)?);
            }
            hashed.push(file_id.to_string());
            Ok(hashed.join("/"))
        } else {
            Ok(file_id.to_string())
        }
    }

    pub fn resolve_encrypted_path(
        drive_path: &Path,
        record: &FileRecord,
        rel_path: &str,
    ) -> Result<PathBuf> {
        let data_dir = Self::get_data_dir(drive_path);
        if !record.enc_rel_path.is_empty() {
            let mut candidate = data_dir.clone();
            for comp in record.enc_rel_path.replace('\\', "/").split('/').filter(|s| !s.is_empty()) {
                candidate.push(comp);
            }
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        let flat = data_dir.join(&record.file_id);
        if flat.is_file() {
            return Ok(flat);
        }
        Err(VaultError::Crypto(format!(
            "Corrupted vault: Encrypted data missing for '{rel_path}'"
        )))
    }

    pub fn get_settings(drive_path: &Path) -> VaultSettings {
        let path = Self::get_settings_path(drive_path);
        if !path.is_file() {
            return VaultSettings::default();
        }
        match fs::read_to_string(&path) {
            Ok(txt) => serde_json::from_str::<VaultSettings>(&txt).unwrap_or_default(),
            Err(_) => VaultSettings::default(),
        }
    }

    pub fn save_settings(drive_path: &Path, settings: &VaultSettings) -> Result<()> {
        let path = Self::get_settings_path(drive_path);
        let bytes = serde_json::to_vec_pretty(settings)?;
        Self::atomic_write_bytes(&path, &bytes)
    }

    pub fn read_header(drive_path: &Path) -> Result<VaultHeader> {
        let header_path = Self::get_header_path(drive_path);
        if !header_path.is_file() {
            return Err(VaultError::NotFound(format!(
                "No Crypton vault found at '{}'",
                drive_path.display()
            )));
        }
        let data = fs::read(header_path)?;
        VaultHeader::deserialize(&data)
    }

    pub fn init_vault(
        drive_path: &Path,
        password: &str,
        time_cost: u32,
        memory_cost_kb: u32,
        parallelism: u32,
    ) -> Result<VaultHeader> {
        let header_path = Self::get_header_path(drive_path);
        if header_path.exists() {
            return Err(VaultError::InvalidInput(
                "A Crypton vault already exists at this location.".into(),
            ));
        }
        fs::create_dir_all(Self::get_data_dir(drive_path))?;

        let mvk = SecretKey::generate()?;
        let salt = random_bytes::<SALT_LEN>()?;
        let kek = derive_kek(password, &salt, time_cost, memory_cost_kb, parallelism)?;
        let (mvk_nonce, wrapped_mvk) = wrap_key(&mvk, &kek)?;

        let header = VaultHeader {
            salt,
            time_cost,
            memory_cost: memory_cost_kb,
            parallelism,
            mvk_nonce,
            wrapped_mvk,
            created_at: now_epoch_f64(),
            wrapped_cloud_token: None,
        };
        Self::atomic_write_bytes(&header_path, &header.serialize())?;
        Self::save_manifest_locked(drive_path, &mvk, &HashMap::new())?;

        let readme_path = drive_path.join(README_NAME);
        if !readme_path.exists() {
            let _ = fs::write(readme_path, README_TEXT);
        }
        Ok(header)
    }

    pub fn unlock_vault(drive_path: &Path, password: &str) -> Result<SecretKey> {
        let header = Self::read_header(drive_path)?;
        let kek = derive_kek(
            password,
            &header.salt,
            header.time_cost,
            header.memory_cost,
            header.parallelism,
        )?;
        unwrap_key(&header.mvk_nonce, &header.wrapped_mvk, &kek)
    }

    pub fn change_password(
        drive_path: &Path,
        old_password: &str,
        new_password: &str,
    ) -> Result<()> {
        let mvk = Self::unlock_vault(drive_path, old_password)?;
        let old_header = Self::read_header(drive_path)?;
        let new_salt = random_bytes::<SALT_LEN>()?;
        let new_kek = derive_kek(
            new_password,
            &new_salt,
            old_header.time_cost,
            old_header.memory_cost,
            old_header.parallelism,
        )?;
        let (new_nonce, new_wrapped_mvk) = wrap_key(&mvk, &new_kek)?;
        let new_header = VaultHeader {
            salt: new_salt,
            time_cost: old_header.time_cost,
            memory_cost: old_header.memory_cost,
            parallelism: old_header.parallelism,
            mvk_nonce: new_nonce,
            wrapped_mvk: new_wrapped_mvk,
            created_at: old_header.created_at,
            wrapped_cloud_token: old_header.wrapped_cloud_token,
        };
        Self::atomic_write_bytes(&Self::get_header_path(drive_path), &new_header.serialize())
    }

    pub fn decrypt_manifest_bytes(mvk: &SecretKey, raw: &[u8]) -> Result<HashMap<String, FileRecord>> {
        if raw.len() < NONCE_LEN {
            return Ok(HashMap::new());
        }
        let key = Self::manifest_key(mvk)?;
        let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
            .map_err(|e| VaultError::Crypto(e.to_string()))?;
        let plain = cipher
            .decrypt(Nonce::from_slice(&raw[..NONCE_LEN]), &raw[NONCE_LEN..])
            .map_err(|_| VaultError::Crypto("Failed to decrypt vault manifest.".into()))?;
        let parsed: HashMap<String, FileRecord> = serde_json::from_slice(&plain)?;
        Ok(parsed)
    }

    pub fn load_manifest_locked(drive_path: &Path, mvk: &SecretKey) -> Result<HashMap<String, FileRecord>> {
        let path = Self::get_manifest_path(drive_path);
        if !path.is_file() {
            return Ok(HashMap::new());
        }
        let raw = fs::read(path)?;
        Self::decrypt_manifest_bytes(mvk, &raw)
    }

    pub fn save_manifest_locked(
        drive_path: &Path,
        mvk: &SecretKey,
        manifest: &HashMap<String, FileRecord>,
    ) -> Result<()> {
        let key = Self::manifest_key(mvk)?;
        let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
            .map_err(|e| VaultError::Crypto(e.to_string()))?;
        let nonce = random_bytes::<NONCE_LEN>()?;
        let plain = serde_json::to_vec_pretty(manifest)?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), plain.as_slice())
            .map_err(|e| VaultError::Crypto(e.to_string()))?;
        let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Self::atomic_write_bytes(&Self::get_manifest_path(drive_path), &out)
    }

    pub fn load_manifest(drive_path: &Path, mvk: &SecretKey) -> Result<HashMap<String, FileRecord>> {
        let lock = get_vault_lock(drive_path);
        let _guard = lock.lock().unwrap();
        Self::load_manifest_locked(drive_path, mvk)
    }

    pub fn load_dirs_locked(drive_path: &Path, mvk: &SecretKey) -> BTreeSet<String> {
        let path = Self::get_dirs_path(drive_path);
        if !path.is_file() {
            return BTreeSet::new();
        }
        let Ok(raw) = fs::read(path) else {
            return BTreeSet::new();
        };
        if raw.len() < NONCE_LEN {
            return BTreeSet::new();
        }
        let Ok(key) = Self::manifest_key(mvk) else {
            return BTreeSet::new();
        };
        let Ok(cipher) = Aes256Gcm::new_from_slice(key.as_bytes()) else {
            return BTreeSet::new();
        };
        let Ok(plain) = cipher.decrypt(Nonce::from_slice(&raw[..NONCE_LEN]), &raw[NONCE_LEN..]) else {
            return BTreeSet::new();
        };
        let Ok(vec) = serde_json::from_slice::<Vec<String>>(&plain) else {
            return BTreeSet::new();
        };
        vec.into_iter()
            .filter_map(|d| clean_rel_path(&d).ok().filter(|s| !s.is_empty()))
            .collect()
    }

    pub fn save_dirs_locked(drive_path: &Path, mvk: &SecretKey, dirs: &BTreeSet<String>) -> Result<()> {
        let sorted: Vec<String> = dirs
            .iter()
            .filter_map(|d| clean_rel_path(d).ok().filter(|s| !s.is_empty()))
            .collect();
        let key = Self::manifest_key(mvk)?;
        let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
            .map_err(|e| VaultError::Crypto(e.to_string()))?;
        let nonce = random_bytes::<NONCE_LEN>()?;
        let plain = serde_json::to_vec(&sorted)?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), plain.as_slice())
            .map_err(|e| VaultError::Crypto(e.to_string()))?;
        let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Self::atomic_write_bytes(&Self::get_dirs_path(drive_path), &out)
    }

    pub fn get_all_dirs_locked(
        drive_path: &Path,
        mvk: &SecretKey,
        manifest: &HashMap<String, FileRecord>,
    ) -> BTreeSet<String> {
        let mut dirs = Self::load_dirs_locked(drive_path, mvk);
        for rel in manifest.keys() {
            let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
            for i in 1..parts.len() {
                dirs.insert(parts[..i].join("/"));
            }
        }
        dirs
    }

    pub fn get_all_dirs(drive_path: &Path, mvk: &SecretKey) -> Result<BTreeSet<String>> {
        let lock = get_vault_lock(drive_path);
        let _guard = lock.lock().unwrap();
        let m = Self::load_manifest_locked(drive_path, mvk)?;
        Ok(Self::get_all_dirs_locked(drive_path, mvk, &m))
    }

    pub fn create_folder(drive_path: &Path, mvk: &SecretKey, rel_dir: &str) -> Result<String> {
        let clean = clean_rel_path(rel_dir)?;
        if clean.is_empty() {
            return Ok(String::new());
        }
        let lock = get_vault_lock(drive_path);
        let _guard = lock.lock().unwrap();
        let mut dirs = Self::load_dirs_locked(drive_path, mvk);
        let parts: Vec<&str> = clean.split('/').collect();
        for i in 1..=parts.len() {
            dirs.insert(parts[..i].join("/"));
        }
        Self::save_dirs_locked(drive_path, mvk, &dirs)?;
        Ok(clean)
    }

    pub fn remove_encrypted_block(data_dir: &Path, record: Option<&FileRecord>, exclude_path: Option<&Path>) {
        let Some(rec) = record else { return };
        let mut candidates = Vec::new();
        if !rec.enc_rel_path.is_empty() {
            let mut p = data_dir.to_path_buf();
            for c in rec.enc_rel_path.replace('\\', "/").split('/').filter(|s| !s.is_empty()) {
                p.push(c);
            }
            candidates.push(p);
        }
        if !rec.file_id.is_empty() {
            candidates.push(data_dir.join(&rec.file_id));
        }
        for path in candidates {
            if let Some(ex) = exclude_path {
                if path == ex {
                    continue;
                }
            }
            if path.is_file() {
                let _ = fs::remove_file(path);
            }
        }
    }

    pub fn list_files(drive_path: &Path, mvk: &SecretKey) -> Result<Vec<FileRecord>> {
        let manifest = Self::load_manifest(drive_path, mvk)?;
        let mut list: Vec<FileRecord> = manifest.into_values().collect();
        list.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        Ok(list)
    }

    pub fn add_file(
        drive_path: &Path,
        mvk: &SecretKey,
        src_file: &Path,
        vault_rel_path: Option<&str>,
        cancel: Option<&AtomicBool>,
    ) -> Result<FileRecord> {
        if !src_file.is_file() {
            return Err(VaultError::NotFound(format!(
                "Source file not found: {}",
                src_file.display()
            )));
        }
        let fallback_name = src_file
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| VaultError::InvalidInput("Invalid source filename".into()))?;
        let rel_clean = clean_rel_path(vault_rel_path.unwrap_or(fallback_name))?;
        if rel_clean.is_empty() {
            return Err(VaultError::InvalidInput("Target vault path cannot be empty".into()));
        }

        let meta = fs::metadata(src_file)?;
        let orig_size = meta.len();
        let orig_mtime = meta.modified().map(system_time_to_f64).unwrap_or_else(|_| now_epoch_f64());

        let file_id = Uuid::new_v4().simple().to_string();
        let enc_rel = Self::get_encrypted_rel_path(mvk, &rel_clean, &file_id)?;
        let data_dir = Self::get_data_dir(drive_path);
        let mut dst_enc = data_dir.clone();
        for c in enc_rel.split('/').filter(|s| !s.is_empty()) {
            dst_enc.push(c);
        }
        if let Some(p) = dst_enc.parent() {
            fs::create_dir_all(p)?;
        }
        let file_key = derive_file_key(mvk, &file_id)?;

        let sha_hex = (|| -> Result<String> {
            let f_in = BufReader::with_capacity(256 * 1024, File::open(src_file)?);
            let mut f_out = BufWriter::with_capacity(256 * 1024, File::create(&dst_enc)?);
            let mut h_reader = HashingReader::new(f_in, cancel);
            encrypt_stream::<_, _, fn(u32, usize) -> Result<()>>(
                &mut h_reader,
                &mut f_out,
                &file_key,
                None,
            )?;
            Ok(h_reader.finish_hex())
        })();

        let sha256 = match sha_hex {
            Ok(h) => h,
            Err(e) => {
                let _ = fs::remove_file(&dst_enc);
                return Err(e);
            }
        };

        let record = FileRecord {
            file_id,
            enc_rel_path: enc_rel,
            rel_path: rel_clean.clone(),
            size: orig_size,
            mtime: orig_mtime,
            sha256,
            encrypted_at: now_epoch_f64(),
        };

        let lock = get_vault_lock(drive_path);
        let _guard = lock.lock().unwrap();
        let mut manifest = Self::load_manifest_locked(drive_path, mvk)?;
        let old_rec = manifest.insert(rel_clean, record.clone());
        Self::save_manifest_locked(drive_path, mvk, &manifest)?;
        Self::remove_encrypted_block(&data_dir, old_rec.as_ref(), Some(&dst_enc));
        Ok(record)
    }

    pub fn add_folder(
        drive_path: &Path,
        mvk: &SecretKey,
        src_dir: &Path,
        vault_base_rel: Option<&str>,
        cancel: Option<&AtomicBool>,
    ) -> Result<Vec<FileRecord>> {
        if !src_dir.is_dir() {
            return Err(VaultError::InvalidInput(format!(
                "Source folder not found: {}",
                src_dir.display()
            )));
        }
        let abs_src = fs::canonicalize(src_dir).unwrap_or_else(|_| src_dir.to_path_buf());
        let folder_name = abs_src
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| VaultError::InvalidInput("Invalid folder name".into()))?;
        let base_rel = vault_base_rel
            .map(clean_rel_path)
            .transpose()?
            .unwrap_or_default();

        let mut files_to_import: Vec<(PathBuf, String)> = Vec::new();
        let mut discovered_dirs: BTreeSet<String> = BTreeSet::new();

        let root_vault_dir = if base_rel.is_empty() {
            folder_name.to_string()
        } else {
            format!("{base_rel}/{folder_name}")
        };
        discovered_dirs.insert(root_vault_dir.clone());

        let mut stack = vec![(abs_src.clone(), root_vault_dir)];
        while let Some((cur_fs, cur_vault)) = stack.pop() {
            for entry in fs::read_dir(&cur_fs)? {
                let entry = entry?;
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                let child_vault = format!("{cur_vault}/{name}");
                if path.is_dir() {
                    discovered_dirs.insert(child_vault.clone());
                    stack.push((path, child_vault));
                } else if path.is_file() {
                    files_to_import.push((path, child_vault));
                }
            }
        }
        files_to_import.sort_by(|a, b| a.1.cmp(&b.1));

        let data_dir = Self::get_data_dir(drive_path);
        let mut pending: Vec<(String, FileRecord, PathBuf)> = Vec::new();
        let mut all_records: Vec<FileRecord> = Vec::new();

        let flush_batch = |pending: &mut Vec<(String, FileRecord, PathBuf)>| -> Result<()> {
            if pending.is_empty() {
                return Ok(());
            }
            let lock = get_vault_lock(drive_path);
            let _guard = lock.lock().unwrap();
            let mut manifest = Self::load_manifest_locked(drive_path, mvk)?;
            for (rel_k, rec, dst_enc) in pending.drain(..) {
                let old_rec = manifest.insert(rel_k, rec);
                Self::remove_encrypted_block(&data_dir, old_rec.as_ref(), Some(&dst_enc));
            }
            Self::save_manifest_locked(drive_path, mvk, &manifest)
        };

        for (idx, (src_file, vault_rel)) in files_to_import.into_iter().enumerate() {
            if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
                break;
            }
            let meta = fs::metadata(&src_file)?;
            let orig_size = meta.len();
            let orig_mtime = meta.modified().map(system_time_to_f64).unwrap_or_else(|_| now_epoch_f64());

            let file_id = Uuid::new_v4().simple().to_string();
            let enc_rel = Self::get_encrypted_rel_path(mvk, &vault_rel, &file_id)?;
            let mut dst_enc = data_dir.clone();
            for c in enc_rel.split('/').filter(|s| !s.is_empty()) {
                dst_enc.push(c);
            }
            if let Some(p) = dst_enc.parent() {
                fs::create_dir_all(p)?;
            }
            let file_key = derive_file_key(mvk, &file_id)?;

            let sha_res = (|| -> Result<String> {
                let f_in = BufReader::with_capacity(256 * 1024, File::open(&src_file)?);
                let mut f_out = BufWriter::with_capacity(256 * 1024, File::create(&dst_enc)?);
                let mut h_reader = HashingReader::new(f_in, cancel);
                encrypt_stream::<_, _, fn(u32, usize) -> Result<()>>(
                    &mut h_reader,
                    &mut f_out,
                    &file_key,
                    None,
                )?;
                Ok(h_reader.finish_hex())
            })();

            let sha256 = match sha_res {
                Ok(h) => h,
                Err(e) => {
                    let _ = fs::remove_file(&dst_enc);
                    if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
                        break;
                    }
                    return Err(e);
                }
            };

            let rec = FileRecord {
                file_id,
                enc_rel_path: enc_rel,
                rel_path: vault_rel.clone(),
                size: orig_size,
                mtime: orig_mtime,
                sha256,
                encrypted_at: now_epoch_f64(),
            };
            all_records.push(rec.clone());
            pending.push((vault_rel, rec, dst_enc));

            if (idx + 1) % 10 == 0 {
                flush_batch(&mut pending)?;
            }
        }

        flush_batch(&mut pending)?;

        if !discovered_dirs.is_empty() && !cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
            let lock = get_vault_lock(drive_path);
            let _guard = lock.lock().unwrap();
            let mut dirs = Self::load_dirs_locked(drive_path, mvk);
            for d in discovered_dirs {
                let parts: Vec<&str> = d.split('/').collect();
                for i in 1..=parts.len() {
                    dirs.insert(parts[..i].join("/"));
                }
            }
            Self::save_dirs_locked(drive_path, mvk, &dirs)?;
        }

        Ok(all_records)
    }

    pub fn extract_file(
        drive_path: &Path,
        mvk: &SecretKey,
        vault_rel_path: &str,
        dest_path: &Path,
    ) -> Result<()> {
        let clean = clean_rel_path(vault_rel_path)?;
        let (enc_path, file_key, mtime) = {
            let lock = get_vault_lock(drive_path);
            let _guard = lock.lock().unwrap();
            let manifest = Self::load_manifest_locked(drive_path, mvk)?;
            let rec = manifest
                .get(&clean)
                .ok_or_else(|| VaultError::NotFound(format!("File '{clean}' not found in vault.")))?;
            let enc = Self::resolve_encrypted_path(drive_path, rec, &clean)?;
            let fkey = derive_file_key(mvk, &rec.file_id)?;
            (enc, fkey, rec.mtime)
        };

        if let Some(parent) = dest_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut f_in = BufReader::with_capacity(256 * 1024, File::open(enc_path)?);
        let mut f_out = BufWriter::with_capacity(256 * 1024, File::create(dest_path)?);
        decrypt_stream(&mut f_in, &mut f_out, &file_key)?;
        drop(f_out);

        if let Some(mt) = f64_to_system_time(mtime) {
            if let Ok(file) = OpenOptions::new().write(true).open(dest_path) {
                let _ = file.set_modified(mt);
            }
        }
        Ok(())
    }

    pub fn extract_path(
        drive_path: &Path,
        mvk: &SecretKey,
        vault_rel_path: &str,
        dest_dir: &Path,
        cancel: Option<&AtomicBool>,
    ) -> Result<(usize, Vec<String>)> {
        let clean = clean_rel_path(vault_rel_path)?;
        let (manifest, all_dirs) = {
            let lock = get_vault_lock(drive_path);
            let _guard = lock.lock().unwrap();
            let m = Self::load_manifest_locked(drive_path, mvk)?;
            let d = Self::get_all_dirs_locked(drive_path, mvk, &m);
            (m, d)
        };

        let mut target_files: Vec<(String, PathBuf)> = Vec::new();
        let mut target_dirs: Vec<PathBuf> = Vec::new();

        if manifest.contains_key(&clean) {
            let leaf = Path::new(&clean)
                .file_name()
                .map(|n| n.to_os_string())
                .unwrap_or_default();
            target_files.push((clean, dest_dir.join(leaf)));
        } else {
            let prefix = if clean.is_empty() {
                String::new()
            } else {
                format!("{clean}/")
            };
            let matching: Vec<String> = manifest
                .keys()
                .filter(|f| prefix.is_empty() || f.starts_with(&prefix))
                .cloned()
                .collect();
            let matching_dirs: Vec<String> = all_dirs
                .iter()
                .filter(|d| *d == &clean || d.starts_with(&prefix))
                .cloned()
                .collect();
            if matching.is_empty() && matching_dirs.is_empty() {
                return Err(VaultError::NotFound(format!(
                    "No file or folder matching '{clean}' found in vault."
                )));
            }
            let root_name = Path::new(&clean)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            for d in matching_dirs {
                if d == clean {
                    target_dirs.push(dest_dir.join(root_name));
                } else {
                    let sub = &d[prefix.len()..];
                    let mut p = dest_dir.join(root_name);
                    for comp in sub.split('/').filter(|s| !s.is_empty()) {
                        p.push(comp);
                    }
                    target_dirs.push(p);
                }
            }
            for rel in matching {
                let sub = &rel[prefix.len()..];
                let mut out_p = if root_name.is_empty() {
                    dest_dir.to_path_buf()
                } else {
                    dest_dir.join(root_name)
                };
                for comp in sub.split('/').filter(|s| !s.is_empty()) {
                    out_p.push(comp);
                }
                target_files.push((rel, out_p));
            }
        }

        for d in target_dirs {
            fs::create_dir_all(d)?;
        }

        let mut ok_count = 0usize;
        let mut missing = Vec::new();
        for (rel, out_p) in target_files {
            if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
                break;
            }
            match Self::extract_file(drive_path, mvk, &rel, &out_p) {
                Ok(()) => ok_count += 1,
                Err(_) => missing.push(rel),
            }
        }
        Ok((ok_count, missing))
    }

    pub fn read_file_bytes(
        drive_path: &Path,
        mvk: &SecretKey,
        vault_rel_path: &str,
        max_bytes: Option<u64>,
    ) -> Result<Vec<u8>> {
        let clean = clean_rel_path(vault_rel_path)?;
        let (enc_path, file_key, declared_size) = {
            let lock = get_vault_lock(drive_path);
            let _guard = lock.lock().unwrap();
            let manifest = Self::load_manifest_locked(drive_path, mvk)?;
            let rec = manifest
                .get(&clean)
                .ok_or_else(|| VaultError::NotFound(format!("File '{clean}' not found in vault.")))?;
            if let Some(cap) = max_bytes {
                if rec.size > cap {
                    return Err(VaultError::InvalidInput(format!(
                        "File exceeds {} MB in-RAM preview limit.",
                        cap / (1024 * 1024)
                    )));
                }
            }
            let enc = Self::resolve_encrypted_path(drive_path, rec, &clean)?;
            let fk = derive_file_key(mvk, &rec.file_id)?;
            (enc, fk, rec.size as usize)
        };

        let mut f_in = BufReader::with_capacity(256 * 1024, File::open(enc_path)?);
        let mut out = Vec::with_capacity(declared_size.min(32 * 1024 * 1024));
        decrypt_stream(&mut f_in, &mut out, &file_key)?;
        Ok(out)
    }

    pub fn delete_path(drive_path: &Path, mvk: &SecretKey, vault_rel_path: &str) -> Result<usize> {
        let clean = clean_rel_path(vault_rel_path)?;
        if clean.is_empty() {
            return Ok(0);
        }
        let lock = get_vault_lock(drive_path);
        let _guard = lock.lock().unwrap();
        let mut manifest = Self::load_manifest_locked(drive_path, mvk)?;

        let prefix = format!("{clean}/");
        let to_delete: Vec<String> = if manifest.contains_key(&clean) {
            vec![clean.clone()]
        } else {
            manifest
                .keys()
                .filter(|f| f.starts_with(&prefix))
                .cloned()
                .collect()
        };

        let dirs = Self::load_dirs_locked(drive_path, mvk);
        let updated_dirs: BTreeSet<String> = dirs
            .iter()
            .filter(|d| *d != &clean && !d.starts_with(&prefix))
            .cloned()
            .collect();
        let dirs_removed = dirs.len() - updated_dirs.len();

        if to_delete.is_empty() && dirs_removed == 0 {
            return Ok(0);
        }

        let data_dir = Self::get_data_dir(drive_path);
        let mut deleted_count = 0usize;
        for rel in to_delete {
            if let Some(rec) = manifest.remove(&rel) {
                Self::remove_encrypted_block(&data_dir, Some(&rec), None);
                deleted_count += 1;
            }
        }
        if deleted_count > 0 {
            Self::save_manifest_locked(drive_path, mvk, &manifest)?;
        }
        if dirs_removed > 0 {
            Self::save_dirs_locked(drive_path, mvk, &updated_dirs)?;
        }
        Self::clean_empty_dirs(&data_dir);
        Ok(if deleted_count > 0 {
            deleted_count
        } else {
            dirs_removed
        })
    }

    pub fn rename_path(
        drive_path: &Path,
        mvk: &SecretKey,
        old_rel: &str,
        new_rel: &str,
    ) -> Result<usize> {
        let old_clean = clean_rel_path(old_rel)?;
        let new_clean = clean_rel_path(new_rel)?;
        if old_clean.is_empty() || new_clean.is_empty() || old_clean == new_clean {
            return Ok(0);
        }
        if new_clean.starts_with(&format!("{old_clean}/")) {
            return Err(VaultError::InvalidInput(format!(
                "Cannot move or rename '{old_clean}' inside itself ('{new_clean}')."
            )));
        }

        let lock = get_vault_lock(drive_path);
        let _guard = lock.lock().unwrap();
        let mut manifest = Self::load_manifest_locked(drive_path, mvk)?;
        let dirs = Self::load_dirs_locked(drive_path, mvk);
        let all_dirs = Self::get_all_dirs_locked(drive_path, mvk, &manifest);
        let mut moved_count = 0usize;

        if let Some(mut rec) = manifest.get(&old_clean).cloned() {
            if manifest.contains_key(&new_clean) || all_dirs.contains(&new_clean) {
                return Err(VaultError::InvalidInput(format!(
                    "Destination '{new_clean}' already exists."
                )));
            }
            manifest.remove(&old_clean);
            rec.rel_path = new_clean.clone();
            manifest.insert(new_clean.clone(), rec);
            moved_count = 1;
        } else {
            let new_prefix_chk = format!("{new_clean}/");
            if manifest.contains_key(&new_clean)
                || all_dirs.contains(&new_clean)
                || manifest.keys().any(|k| k.starts_with(&new_prefix_chk))
            {
                return Err(VaultError::InvalidInput(format!(
                    "Destination '{new_clean}' already exists."
                )));
            }
            let prefix = format!("{old_clean}/");
            let matching: Vec<String> = manifest
                .keys()
                .filter(|k| k.starts_with(&prefix))
                .cloned()
                .collect();
            for k in &matching {
                let target_k = format!("{new_clean}/{}", &k[prefix.len()..]);
                if manifest.contains_key(&target_k) {
                    return Err(VaultError::InvalidInput(format!(
                        "Destination '{target_k}' already exists."
                    )));
                }
            }
            for k in matching {
                let target_k = format!("{new_clean}/{}", &k[prefix.len()..]);
                if let Some(mut rec) = manifest.remove(&k) {
                    rec.rel_path = target_k.clone();
                    manifest.insert(target_k, rec);
                    moved_count += 1;
                }
            }
        }

        let dir_prefix = format!("{old_clean}/");
        let mut new_dirs = BTreeSet::new();
        let mut dir_changed = false;
        for d in &dirs {
            if d == &old_clean {
                new_dirs.insert(new_clean.clone());
                dir_changed = true;
            } else if let Some(rest) = d.strip_prefix(&dir_prefix) {
                new_dirs.insert(format!("{new_clean}/{rest}"));
                dir_changed = true;
            } else {
                new_dirs.insert(d.clone());
            }
        }

        if moved_count == 0 && !dir_changed {
            return Ok(0);
        }
        if moved_count > 0 {
            Self::save_manifest_locked(drive_path, mvk, &manifest)?;
        }
        if dir_changed {
            Self::save_dirs_locked(drive_path, mvk, &new_dirs)?;
        }
        Ok(if moved_count > 0 { moved_count } else { 1 })
    }

    pub fn copy_path(
        drive_path: &Path,
        mvk: &SecretKey,
        src_rel: &str,
        dest_rel: &str,
    ) -> Result<usize> {
        let src_clean = clean_rel_path(src_rel)?;
        let dest_clean = clean_rel_path(dest_rel)?;
        if src_clean.is_empty() || dest_clean.is_empty() || src_clean == dest_clean {
            return Ok(0);
        }
        if dest_clean.starts_with(&format!("{src_clean}/")) {
            return Err(VaultError::InvalidInput(format!(
                "Cannot copy '{src_clean}' inside itself ('{dest_clean}')."
            )));
        }

        let lock = get_vault_lock(drive_path);
        let _guard = lock.lock().unwrap();
        let mut manifest = Self::load_manifest_locked(drive_path, mvk)?;
        let mut dirs = Self::load_dirs_locked(drive_path, mvk);
        let all_dirs = Self::get_all_dirs_locked(drive_path, mvk, &manifest);
        let data_dir = Self::get_data_dir(drive_path);

        let src_prefix = format!("{src_clean}/");
        let src_is_file = manifest.contains_key(&src_clean);
        let src_subfiles: Vec<String> = manifest
            .keys()
            .filter(|k| k.starts_with(&src_prefix))
            .cloned()
            .collect();
        let src_subdirs: Vec<String> = all_dirs
            .iter()
            .filter(|d| *d == &src_clean || d.starts_with(&src_prefix))
            .cloned()
            .collect();
        let src_is_dir = !src_is_file && (all_dirs.contains(&src_clean) || !src_subfiles.is_empty());

        if !src_is_file && !src_is_dir {
            return Err(VaultError::NotFound(format!(
                "No file or folder matching '{src_clean}' found in vault."
            )));
        }

        let mut copy_pairs: Vec<(String, FileRecord)> = Vec::new();
        let mut new_dir_entries: BTreeSet<String> = BTreeSet::new();

        if src_is_file {
            if manifest.contains_key(&dest_clean) || all_dirs.contains(&dest_clean) {
                return Err(VaultError::InvalidInput(format!(
                    "Destination '{dest_clean}' already exists."
                )));
            }
            copy_pairs.push((dest_clean.clone(), manifest[&src_clean].clone()));
        } else {
            let dest_prefix = format!("{dest_clean}/");
            if manifest.contains_key(&dest_clean)
                || all_dirs.contains(&dest_clean)
                || manifest.keys().any(|k| k.starts_with(&dest_prefix))
            {
                return Err(VaultError::InvalidInput(format!(
                    "Destination '{dest_clean}' already exists."
                )));
            }
            for k in &src_subfiles {
                let target_k = format!("{dest_clean}/{}", &k[src_prefix.len()..]);
                copy_pairs.push((target_k, manifest[k].clone()));
            }
            new_dir_entries.insert(dest_clean.clone());
            for d in &src_subdirs {
                if d != &src_clean {
                    new_dir_entries.insert(format!("{dest_clean}/{}", &d[src_prefix.len()..]));
                }
            }
        }

        let mut created_files: Vec<PathBuf> = Vec::new();
        let mut new_records: Vec<(String, FileRecord)> = Vec::new();
        let op_res: Result<()> = (|| {
            for (target_k, src_rec) in copy_pairs {
                let src_enc = Self::resolve_encrypted_path(drive_path, &src_rec, &src_rec.rel_path)?;
                let src_key = derive_file_key(mvk, &src_rec.file_id)?;

                let dst_file_id = Uuid::new_v4().simple().to_string();
                let dst_enc_rel = Self::get_encrypted_rel_path(mvk, &target_k, &dst_file_id)?;
                let mut dst_enc = data_dir.clone();
                for c in dst_enc_rel.split('/').filter(|s| !s.is_empty()) {
                    dst_enc.push(c);
                }
                if let Some(p) = dst_enc.parent() {
                    fs::create_dir_all(p)?;
                }
                let dst_key = derive_file_key(mvk, &dst_file_id)?;
                created_files.push(dst_enc.clone());

                let reader = VaultStreamReader::open(&src_enc, &src_key, src_rec.size)?;
                let mut h_reader = HashingReader::new(reader, None);
                let mut f_out = BufWriter::with_capacity(256 * 1024, File::create(&dst_enc)?);
                encrypt_stream::<_, _, fn(u32, usize) -> Result<()>>(
                    &mut h_reader,
                    &mut f_out,
                    &dst_key,
                    None,
                )?;
                let sha256 = h_reader.finish_hex();

                new_records.push((
                    target_k.clone(),
                    FileRecord {
                        file_id: dst_file_id,
                        enc_rel_path: dst_enc_rel,
                        rel_path: target_k,
                        size: src_rec.size,
                        mtime: src_rec.mtime,
                        sha256,
                        encrypted_at: now_epoch_f64(),
                    },
                ));
            }
            Ok(())
        })();

        if let Err(e) = op_res {
            for p in created_files {
                let _ = fs::remove_file(p);
            }
            return Err(e);
        }

        let written_files = new_records.len();
        for (k, rec) in new_records {
            manifest.insert(k, rec);
        }
        if written_files > 0 {
            Self::save_manifest_locked(drive_path, mvk, &manifest)?;
        }
        let dir_count = new_dir_entries.len();
        if dir_count > 0 {
            for d in new_dir_entries {
                let parts: Vec<&str> = d.split('/').collect();
                for i in 1..=parts.len() {
                    dirs.insert(parts[..i].join("/"));
                }
            }
            Self::save_dirs_locked(drive_path, mvk, &dirs)?;
        }
        Ok(if written_files > 0 {
            written_files
        } else {
            dir_count
        })
    }

    pub fn verify_and_repair_vault(
        drive_path: &Path,
        mvk: &SecretKey,
        prune_orphans: bool,
    ) -> Result<RepairReport> {
        let lock = get_vault_lock(drive_path);
        let _guard = lock.lock().unwrap();
        let mut manifest = Self::load_manifest_locked(drive_path, mvk)?;
        let data_dir = Self::get_data_dir(drive_path);

        let mut cleaned_records = Vec::new();
        let mut referenced_paths: HashSet<PathBuf> = HashSet::new();

        let keys: Vec<String> = manifest.keys().cloned().collect();
        for rel in keys {
            if let Some(rec) = manifest.get(&rel) {
                let mut enc_p = data_dir.clone();
                let mut has_enc = false;
                if !rec.enc_rel_path.is_empty() {
                    for c in rec.enc_rel_path.replace('\\', "/").split('/').filter(|s| !s.is_empty()) {
                        enc_p.push(c);
                    }
                    has_enc = true;
                }
                let flat_p = data_dir.join(&rec.file_id);
                if (!has_enc || !enc_p.is_file()) && !flat_p.is_file() {
                    cleaned_records.push(rel.clone());
                    manifest.remove(&rel);
                } else {
                    if has_enc {
                        referenced_paths.insert(fs::canonicalize(&enc_p).unwrap_or(enc_p));
                    }
                    if !rec.file_id.is_empty() {
                        referenced_paths.insert(fs::canonicalize(&flat_p).unwrap_or(flat_p));
                    }
                }
            }
        }

        if !cleaned_records.is_empty() {
            Self::save_manifest_locked(drive_path, mvk, &manifest)?;
        }

        let mut orphan_paths = Vec::new();
        let mut orphan_bytes = 0u64;
        if data_dir.is_dir() {
            let mut stack = vec![data_dir.clone()];
            while let Some(cur) = stack.pop() {
                if let Ok(rd) = fs::read_dir(&cur) {
                    for ent in rd.flatten() {
                        let p = ent.path();
                        if p.is_dir() {
                            stack.push(p);
                        } else if p.is_file() {
                            let norm = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                            if !referenced_paths.contains(&norm) {
                                orphan_bytes += ent.metadata().map(|m| m.len()).unwrap_or(0);
                                orphan_paths.push(p);
                            }
                        }
                    }
                }
            }
        }

        let mut pruned_orphans_count = 0usize;
        let mut reclaimed_bytes = 0u64;
        if prune_orphans {
            for p in &orphan_paths {
                let sz = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                if fs::remove_file(p).is_ok() {
                    pruned_orphans_count += 1;
                    reclaimed_bytes += sz;
                }
            }
        }

        Self::clean_empty_dirs(&data_dir);
        Ok(RepairReport {
            cleaned_count: cleaned_records.len(),
            cleaned_records,
            remaining_files: manifest.len(),
            orphan_count: if prune_orphans { 0 } else { orphan_paths.len() },
            orphan_bytes: if prune_orphans { 0 } else { orphan_bytes },
            pruned_orphans_count,
            reclaimed_bytes,
        })
    }

    pub fn clean_empty_dirs(dir: &Path) {
        if !dir.is_dir() {
            return;
        }
        if let Ok(rd) = fs::read_dir(dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    Self::clean_empty_dirs(&p);
                    if let Ok(mut inner) = fs::read_dir(&p) {
                        if inner.next().is_none() {
                            let _ = fs::remove_dir(&p);
                        }
                    }
                }
            }
        }
    }
}

/// Validates a single folder/file component for cross-platform safety (Windows + POSIX).
pub fn is_valid_entry_name(name: &str) -> bool {
    let clean = name.trim();
    if clean.is_empty() || clean == "." || clean == ".." {
        return false;
    }
    !clean
        .chars()
        .any(|c| matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || (c as u32) < 32)
}

pub fn sanitize_components(path: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for c in path.components() {
        match c {
            Component::Normal(os) => parts.push(os.to_string_lossy().into_owned()),
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => {
                return Err(VaultError::InvalidInput("Disallowed path component".into()))
            }
        }
    }
    Ok(parts.join("/"))
}
