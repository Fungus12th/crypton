use crate::win32::{
    find_fastest_staging_root, get_available_drive_letter, mark_file_temporary,
    normalize_drive_letter, remove_drive_label_and_icon, set_drive_label_and_icon, subst_mount,
    subst_unmount,
};
use crypton_core::crypto::{decrypt_stream, derive_file_key, encrypt_stream};
use crypton_core::{FileRecord, FlushStatus, Result, SecretKey, VaultManager};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub struct WindowsSubstFS {
    pub drive_path: PathBuf,
    pub mvk: SecretKey,
    pub read_only: bool,
    pub ram_limit: Arc<Mutex<u64>>,
    pub is_drive_letter: bool,
    pub drive_letter: Option<String>,
    pub staging_dir: PathBuf,
    pub mountpoint: PathBuf,
    ico_bytes: Vec<u8>,
    state: Arc<Mutex<SubstState>>,
    stop_flag: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

struct SubstState {
    manifest: HashMap<String, FileRecord>,
    file_state: HashMap<String, (u64, f64)>,
    change_seq: u64,
}

impl WindowsSubstFS {
    pub fn start(
        drive_path: &Path,
        mvk: SecretKey,
        mountpoint_opt: Option<&str>,
        read_only: bool,
        ico_bytes: &[u8],
    ) -> Result<Self> {
        let drive_abs = fs::canonicalize(drive_path).unwrap_or_else(|_| drive_path.to_path_buf());
        let settings = VaultManager::get_settings(&drive_abs);
        let ram_limit = settings.ram_limit_mb * 1024 * 1024;

        let target_raw = mountpoint_opt.unwrap_or("").trim();
        let norm_letter = normalize_drive_letter(target_raw);

        let (is_drive_letter, drive_letter, staging_dir, mountpoint) =
            if target_raw.is_empty() || !norm_letter.is_empty() {
                let letter = if norm_letter.is_empty() {
                    get_available_drive_letter()
                } else {
                    norm_letter
                };
                let hash = hex::encode(Sha256::digest(drive_abs.to_string_lossy().as_bytes()));
                let stg = find_fastest_staging_root()
                    .join("CryptonVault")
                    .join(format!("vault_{}_{}", &hash[..10], &Uuid::new_v4().simple().to_string()[..6]));
                let mp = PathBuf::from(format!("{letter}\\"));
                (true, Some(letter), stg, mp)
            } else {
                let stg = PathBuf::from(target_raw);
                (false, None, stg.clone(), stg)
            };

        fs::create_dir_all(&staging_dir)?;
        let manifest = VaultManager::load_manifest(&drive_abs, &mvk)?;
        let mut initial_state = HashMap::new();

        // Populate initial decrypted files in parallel
        let items: Vec<(String, FileRecord)> =
            manifest.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        let results: Vec<(String, u64, f64)> = items
            .into_par_iter()
            .filter_map(|(rel, rec)| {
                let mut target = staging_dir.clone();
                for c in rel.split('/').filter(|s| !s.is_empty()) {
                    target.push(c);
                }
                if let Some(p) = target.parent() {
                    let _ = fs::create_dir_all(p);
                }
                let enc_path = VaultManager::resolve_encrypted_path(&drive_abs, &rec, &rel).ok()?;
                let fkey = derive_file_key(&mvk, &rec.file_id).ok()?;
                let mut fi = File::open(enc_path).ok()?;
                let mut fo = File::create(&target).ok()?;
                decrypt_stream(&mut fi, &mut fo, &fkey).ok()?;
                drop(fo);
                if rec.size <= ram_limit {
                    mark_file_temporary(&target);
                }
                let mt = fs::metadata(&target)
                    .and_then(|m| m.modified())
                    .and_then(|t| t.duration_since(UNIX_EPOCH).map_err(std::io::Error::other))
                    .map(|d| d.as_secs_f64())
                    .unwrap_or(rec.mtime);
                Some((rel, rec.size, mt))
            })
            .collect();

        for (r, sz, mt) in results {
            initial_state.insert(r, (sz, mt));
        }

        if let Some(ref letter) = drive_letter {
            subst_mount(letter, &staging_dir)?;
            let label = if read_only {
                "Crypton Vault (Read-Only)"
            } else {
                "Crypton Vault"
            };
            set_drive_label_and_icon(letter, label, ico_bytes);
        }

        let state = Arc::new(Mutex::new(SubstState {
            manifest,
            file_state: initial_state,
            change_seq: 0,
        }));
        let ram_arc = Arc::new(Mutex::new(ram_limit));
        let stop_flag = Arc::new(AtomicBool::new(false));

        let worker = if !read_only {
            let d = drive_abs.clone();
            let k = mvk.clone();
            let s = staging_dir.clone();
            let st = state.clone();
            let rl = ram_arc.clone();
            let sf = stop_flag.clone();
            Some(thread::spawn(move || {
                while !sf.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_secs(2));
                    if sf.load(Ordering::Relaxed) {
                        break;
                    }
                    let _ = Self::sync_changes_inner(&d, &k, &s, &st, *rl.lock().unwrap(), false);
                }
            }))
        } else {
            None
        };

        Ok(Self {
            drive_path: drive_abs,
            mvk,
            read_only,
            ram_limit: ram_arc,
            is_drive_letter,
            drive_letter,
            staging_dir,
            mountpoint,
            ico_bytes: ico_bytes.to_vec(),
            state,
            stop_flag,
            worker,
        })
    }

    pub fn update_ram_limit(&self, limit_mb: u64) {
        *self.ram_limit.lock().unwrap() = limit_mb * 1024 * 1024;
    }

    pub fn get_flush_status(&self) -> FlushStatus {
        FlushStatus {
            is_flushing: false,
            progress_pct: 100.0,
            pending_chunks: 0,
            active_files: 0,
        }
    }

    pub fn get_change_token(&self) -> u64 {
        self.state.lock().unwrap().change_seq
    }

    pub fn get_snapshot(&self) -> (HashMap<String, FileRecord>, BTreeSet<String>) {
        let st = self.state.lock().unwrap();
        let dirs = VaultManager::get_all_dirs(&self.drive_path, &self.mvk).unwrap_or_default();
        (st.manifest.clone(), dirs)
    }

    pub fn reload_manifest(&self) {
        let _ = &self.ico_bytes;
        let vlock = crypton_core::vault::get_vault_lock(&self.drive_path);
        let _vg = vlock.lock().unwrap();
        let mut guard = self.state.lock().unwrap();
        let Ok(new_manifest) = VaultManager::load_manifest_locked(&self.drive_path, &self.mvk) else {
            return;
        };
        let old_keys: HashSet<String> = guard.manifest.keys().cloned().collect();
        let new_keys: HashSet<String> = new_manifest.keys().cloned().collect();
        for removed in old_keys.difference(&new_keys) {
            guard.file_state.remove(removed);
            let mut tgt = self.staging_dir.clone();
            for c in removed.split('/').filter(|s| !s.is_empty()) {
                tgt.push(c);
            }
            if tgt.is_file() {
                let _ = fs::remove_file(tgt);
            }
        }
        for (rel, rec) in &new_manifest {
            let changed = guard
                .manifest
                .get(rel)
                .map(|old| old.file_id != rec.file_id)
                .unwrap_or(true);
            if changed {
                let mut tgt = self.staging_dir.clone();
                for c in rel.split('/').filter(|s| !s.is_empty()) {
                    tgt.push(c);
                }
                if let Some(p) = tgt.parent() {
                    let _ = fs::create_dir_all(p);
                }
                if let Ok(enc_p) = VaultManager::resolve_encrypted_path(&self.drive_path, rec, rel) {
                    if let Ok(fk) = derive_file_key(&self.mvk, &rec.file_id) {
                        if let (Ok(mut fi), Ok(mut fo)) = (File::open(enc_p), File::create(&tgt)) {
                            if decrypt_stream(&mut fi, &mut fo, &fk).is_ok() {
                                let mt = fs::metadata(&tgt)
                                    .and_then(|m| m.modified())
                                    .and_then(|t| t.duration_since(UNIX_EPOCH).map_err(std::io::Error::other))
                                    .map(|d| d.as_secs_f64())
                                    .unwrap_or(rec.mtime);
                                guard.file_state.insert(rel.clone(), (rec.size, mt));
                            }
                        }
                    }
                }
            }
        }
        guard.manifest = new_manifest;
        guard.change_seq += 1;
    }

    fn sync_changes_inner(
        drive_path: &Path,
        mvk: &SecretKey,
        staging_dir: &Path,
        state: &Arc<Mutex<SubstState>>,
        ram_limit: u64,
        force: bool,
    ) -> Result<()> {
        if !staging_dir.is_dir() {
            return Ok(());
        }
        let vlock = crypton_core::vault::get_vault_lock(drive_path);
        let _vg = vlock.lock().unwrap();
        let mut guard = state.lock().unwrap();
        let mut disk_manifest = VaultManager::load_manifest_locked(drive_path, mvk)?;
        let mut dirty = false;
        let mut current_files = HashSet::new();
        let mut stack = vec![staging_dir.to_path_buf()];
        let mut to_encrypt = Vec::new();

        while let Some(dir) = stack.pop() {
            if let Ok(rd) = fs::read_dir(&dir) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p.is_file() {
                        let fname = p
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        if fname == "desktop.ini" || fname == "thumbs.db" {
                            continue;
                        }
                        if let Ok(rel_os) = p.strip_prefix(staging_dir) {
                            let rel = rel_os.to_string_lossy().replace('\\', "/");
                            current_files.insert(rel.clone());
                            if let Ok(md) = fs::metadata(&p) {
                                let sz = md.len();
                                let mt = md
                                    .modified()
                                    .and_then(|t| t.duration_since(UNIX_EPOCH).map_err(std::io::Error::other))
                                    .map(|d| d.as_secs_f64())
                                    .unwrap_or(0.0);
                                let needs = match guard.file_state.get(&rel) {
                                    Some(&(ksz, kmt)) => ksz != sz || (kmt - mt).abs() > 1.5,
                                    None => true,
                                };
                                if needs {
                                    if sz <= ram_limit {
                                        mark_file_temporary(&p);
                                    }
                                    to_encrypt.push((p, rel, sz, mt));
                                }
                            }
                        }
                    }
                }
            }
        }

        let data_dir = VaultManager::get_data_dir(drive_path);
        for (full_p, rel, sz, mt) in to_encrypt {
            let file_id = Uuid::new_v4().simple().to_string();
            let enc_rel = VaultManager::get_encrypted_rel_path(mvk, &rel, &file_id)?;
            let mut dst = data_dir.clone();
            for c in enc_rel.split('/').filter(|s| !s.is_empty()) {
                dst.push(c);
            }
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            let fkey = derive_file_key(mvk, &file_id)?;
            struct HashReader<R: Read> {
                r: R,
                h: Sha256,
            }
            impl<R: Read> Read for HashReader<R> {
                fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                    let n = self.r.read(buf)?;
                    if n > 0 {
                        self.h.update(&buf[..n]);
                    }
                    Ok(n)
                }
            }
            if let Ok(fi) = File::open(&full_p) {
                if let Ok(fo) = File::create(&dst) {
                    let mut hr = HashReader {
                        r: BufReader::with_capacity(256 * 1024, fi),
                        h: Sha256::new(),
                    };
                    let mut bw = BufWriter::with_capacity(256 * 1024, fo);
                    if encrypt_stream::<_, _, fn(u32, usize) -> Result<()>>(
                        &mut hr, &mut bw, &fkey, None,
                    )
                    .is_ok()
                    {
                        let old = disk_manifest.get(&rel).cloned();
                        VaultManager::remove_encrypted_block(&data_dir, old.as_ref(), Some(&dst));
                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs_f64())
                            .unwrap_or(0.0);
                        disk_manifest.insert(
                            rel.clone(),
                            FileRecord {
                                file_id,
                                enc_rel_path: enc_rel,
                                rel_path: rel.clone(),
                                size: sz,
                                mtime: mt,
                                sha256: hex::encode(hr.h.finalize()),
                                encrypted_at: now,
                            },
                        );
                        guard.file_state.insert(rel, (sz, mt));
                        dirty = true;
                    } else {
                        let _ = fs::remove_file(&dst);
                    }
                }
            }
        }

        let tracked: Vec<String> = guard.file_state.keys().cloned().collect();
        for rel in tracked {
            if !current_files.contains(&rel) {
                if let Some(old) = disk_manifest.remove(&rel) {
                    VaultManager::remove_encrypted_block(&data_dir, Some(&old), None);
                    dirty = true;
                }
                guard.file_state.remove(&rel);
            }
        }

        if dirty || force {
            VaultManager::save_manifest_locked(drive_path, mvk, &disk_manifest)?;
        }
        guard.manifest = disk_manifest;
        if dirty {
            guard.change_seq += 1;
        }
        Ok(())
    }

    pub fn stop(&mut self) {
        if self.stop_flag.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
        if !self.read_only && self.staging_dir.is_dir() {
            let rl = *self.ram_limit.lock().unwrap();
            let _ = Self::sync_changes_inner(
                &self.drive_path,
                &self.mvk,
                &self.staging_dir,
                &self.state,
                rl,
                true,
            );
        }
        if self.is_drive_letter {
            if let Some(ref letter) = self.drive_letter {
                subst_unmount(letter);
                remove_drive_label_and_icon(letter);
            }
        }
        if self.staging_dir.is_dir() {
            let _ = fs::remove_dir_all(&self.staging_dir);
        }
    }
}

impl Drop for WindowsSubstFS {
    fn drop(&mut self) {
        self.stop();
    }
}
