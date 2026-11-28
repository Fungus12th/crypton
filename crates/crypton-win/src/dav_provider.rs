use crate::win32::get_webclient_size_limit_bytes;
use crypton_core::crypto::{derive_file_key, encrypt_stream, CHUNK_SIZE};
use crypton_core::{
    clean_rel_path, FileRecord, FlushStatus, FlushTracker, Result, SecretKey, VaultError,
    VaultManager, VaultStreamReader,
};
use rayon::{ThreadPool, ThreadPoolBuilder};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub type LimitCallback = Arc<dyn Fn(&str, u64, &str) + Send + Sync>;

#[derive(Debug, Clone)]
pub struct VaultMountSnapshot {
    pub manifest: HashMap<String, FileRecord>,
    pub dirs: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct DavItemMeta {
    pub rel_path: String,
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub mtime: f64,
    pub etag: String,
    pub content_type: String,
}

pub enum DavContentSource {
    Memory(Vec<u8>, usize),
    File(File, u64),
    Encrypted(VaultStreamReader),
    Empty,
}

impl DavContentSource {
    pub fn seek_to(&mut self, pos: u64) -> io::Result<()> {
        match self {
            DavContentSource::Memory(buf, cursor) => {
                *cursor = (pos as usize).min(buf.len());
                Ok(())
            }
            DavContentSource::File(f, _) => {
                f.seek(SeekFrom::Start(pos))?;
                Ok(())
            }
            DavContentSource::Encrypted(r) => {
                r.seek(SeekFrom::Start(pos))?;
                Ok(())
            }
            DavContentSource::Empty => Ok(()),
        }
    }

    pub fn read_chunk(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        match self {
            DavContentSource::Memory(buf, cursor) => {
                if *cursor >= buf.len() {
                    return Ok(0);
                }
                let n = dst.len().min(buf.len() - *cursor);
                dst[..n].copy_from_slice(&buf[*cursor..*cursor + n]);
                *cursor += n;
                Ok(n)
            }
            DavContentSource::File(f, _) => f.read(dst),
            DavContentSource::Encrypted(r) => r.read(dst),
            DavContentSource::Empty => Ok(0),
        }
    }
}

pub struct SpoolWriter {
    ram_limit: u64,
    temp_dir: PathBuf,
    ram_buf: Option<Vec<u8>>,
    disk_path: Option<PathBuf>,
    disk_file: Option<BufWriter<File>>,
    size: u64,
}

impl SpoolWriter {
    pub fn new(ram_limit: u64, temp_dir: PathBuf) -> Self {
        Self {
            ram_limit,
            temp_dir,
            ram_buf: Some(Vec::new()),
            disk_path: None,
            disk_file: None,
            size: 0,
        }
    }

    pub fn write_bytes(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if let Some(ref mut ram) = self.ram_buf {
            if self.ram_limit == 0 || self.size + (data.len() as u64) > self.ram_limit {
                fs::create_dir_all(&self.temp_dir)?;
                let tmp_path = self
                    .temp_dir
                    .join(format!("crypton_dav_{}.tmp", Uuid::new_v4().simple()));
                let f = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&tmp_path)?;
                let mut bw = BufWriter::with_capacity(256 * 1024, f);
                if !ram.is_empty() {
                    bw.write_all(ram)?;
                }
                bw.write_all(data)?;
                self.ram_buf = None;
                self.disk_path = Some(tmp_path);
                self.disk_file = Some(bw);
            } else {
                ram.extend_from_slice(data);
            }
        } else if let Some(ref mut bw) = self.disk_file {
            bw.write_all(data)?;
        }
        self.size += data.len() as u64;
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<FinishedWrite> {
        if let Some(mut bw) = self.disk_file.take() {
            bw.flush()?;
            let path = self.disk_path.take().unwrap();
            return Ok(FinishedWrite::Spool {
                path,
                size: self.size,
            });
        }
        Ok(FinishedWrite::Ram(self.ram_buf.take().unwrap_or_default()))
    }

    pub fn abort(mut self) {
        self.disk_file = None;
        self.ram_buf = None;
        if let Some(p) = self.disk_path.take() {
            if p.is_file() {
                let _ = fs::remove_file(p);
            }
        }
    }
}

pub enum FinishedWrite {
    Ram(Vec<u8>),
    Spool { path: PathBuf, size: u64 },
}

pub(crate) struct DavState {
    pub(crate) drive_path: PathBuf,
    pub(crate) mvk: SecretKey,
    pub(crate) read_only: bool,
    pub(crate) ram_limit: u64,
    pub(crate) webclient_limit_bytes: u64,
    pub(crate) on_limit_exceeded: Option<LimitCallback>,
    pub(crate) limit_alert_times: HashMap<String, Instant>,
    pub(crate) manifest: HashMap<String, FileRecord>,
    pub(crate) staging_buffers: HashMap<String, Vec<u8>>,
    pub(crate) disk_spools: HashMap<String, (PathBuf, u64)>,
    pub(crate) staged_mtimes: HashMap<String, f64>,
    pub(crate) write_generations: HashMap<String, u64>,
    pub(crate) virtual_dirs: BTreeSet<String>,
    pub(crate) locks: HashMap<String, String>,
    pub(crate) change_seq: u64,
    pub(crate) tracker: FlushTracker,
}

impl DavState {
    pub(crate) fn refresh_virtual_dirs(&mut self) {
        self.virtual_dirs.clear();
        for rel in self.manifest.keys() {
            let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
            for i in 1..parts.len() {
                self.virtual_dirs.insert(parts[..i].join("/"));
            }
        }
        for d in VaultManager::load_dirs_locked(&self.drive_path, &self.mvk) {
            let parts: Vec<&str> = d.split('/').filter(|s| !s.is_empty()).collect();
            for i in 1..=parts.len() {
                self.virtual_dirs.insert(parts[..i].join("/"));
            }
        }
    }
}

pub struct CryptonDAVProvider {
    inner: Arc<Mutex<DavState>>,
    pool: ThreadPool,
    pending_count: Arc<(Mutex<usize>, Condvar)>,
}

impl CryptonDAVProvider {
    pub fn new(
        drive_path: &Path,
        mvk: SecretKey,
        read_only: bool,
        webclient_limit_override: Option<u64>,
        on_limit_exceeded: Option<LimitCallback>,
    ) -> Result<Self> {
        let drive_abs = fs::canonicalize(drive_path).unwrap_or_else(|_| drive_path.to_path_buf());
        let settings = VaultManager::get_settings(&drive_abs);
        let manifest = VaultManager::load_manifest(&drive_abs, &mvk)?;
        let limit = webclient_limit_override.unwrap_or_else(get_webclient_size_limit_bytes);

        let mut st = DavState {
            drive_path: drive_abs,
            mvk,
            read_only,
            ram_limit: settings.ram_limit_mb * 1024 * 1024,
            webclient_limit_bytes: limit,
            on_limit_exceeded,
            limit_alert_times: HashMap::new(),
            manifest,
            staging_buffers: HashMap::new(),
            disk_spools: HashMap::new(),
            staged_mtimes: HashMap::new(),
            write_generations: HashMap::new(),
            virtual_dirs: BTreeSet::new(),
            locks: HashMap::new(),
            change_seq: 0,
            tracker: FlushTracker::new(),
        };
        st.refresh_virtual_dirs();

        let pool = ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .map_err(|e| VaultError::Other(e.to_string()))?;

        Ok(Self {
            inner: Arc::new(Mutex::new(st)),
            pool,
            pending_count: Arc::new((Mutex::new(0), Condvar::new())),
        })
    }

    pub fn temp_dir(&self) -> PathBuf {
        VaultManager::get_crypton_dir(&self.inner.lock().unwrap().drive_path).join("tmp")
    }

    pub fn ram_limit(&self) -> u64 {
        self.inner.lock().unwrap().ram_limit
    }

    pub fn is_read_only(&self) -> bool {
        self.inner.lock().unwrap().read_only
    }

    pub fn set_limit_callback(&self, cb: Option<LimitCallback>) {
        self.inner.lock().unwrap().on_limit_exceeded = cb;
    }

    pub fn update_ram_limit(&self, limit_mb: u64) {
        self.inner.lock().unwrap().ram_limit = limit_mb * 1024 * 1024;
    }

    pub fn get_flush_status(&self) -> FlushStatus {
        self.inner.lock().unwrap().tracker.status()
    }

    pub fn get_change_token(&self) -> u64 {
        self.inner.lock().unwrap().change_seq
    }

    pub fn reload_manifest(&self) {
        let drive = self.inner.lock().unwrap().drive_path.clone();
        let vlock = crypton_core::vault::get_vault_lock(&drive);
        let _vg = vlock.lock().unwrap();
        let mut st = self.inner.lock().unwrap();
        if let Ok(m) = VaultManager::load_manifest_locked(&st.drive_path, &st.mvk) {
            st.manifest = m;
            st.refresh_virtual_dirs();
            st.change_seq += 1;
        }
    }

    pub fn get_manifest_snapshot(&self) -> VaultMountSnapshot {
        let drive = self.inner.lock().unwrap().drive_path.clone();
        let vlock = crypton_core::vault::get_vault_lock(&drive);
        let _vg = vlock.lock().unwrap();
        let st = self.inner.lock().unwrap();
        let mut snap = st.manifest.clone();
        let mut dirs: BTreeSet<String> = st.virtual_dirs.iter().cloned().collect();
        let now = now_f64();

        for (rel, buf) in &st.staging_buffers {
            snap.insert(
                rel.clone(),
                FileRecord {
                    file_id: String::new(),
                    enc_rel_path: String::new(),
                    rel_path: rel.clone(),
                    size: buf.len() as u64,
                    mtime: st.staged_mtimes.get(rel).copied().unwrap_or(now),
                    sha256: String::new(),
                    encrypted_at: 0.0,
                },
            );
            add_parent_dirs(rel, &mut dirs);
        }
        for (rel, (_, sz)) in &st.disk_spools {
            snap.insert(
                rel.clone(),
                FileRecord {
                    file_id: String::new(),
                    enc_rel_path: String::new(),
                    rel_path: rel.clone(),
                    size: *sz,
                    mtime: st.staged_mtimes.get(rel).copied().unwrap_or(now),
                    sha256: String::new(),
                    encrypted_at: 0.0,
                },
            );
            add_parent_dirs(rel, &mut dirs);
        }
        VaultMountSnapshot {
            manifest: snap,
            dirs,
        }
    }

    pub fn normalize_dav_path(raw: &str) -> Result<String> {
        let decoded = percent_decode(raw);
        let trimmed = decoded.trim().replace('\\', "/");
        let mut cleaned = trimmed.trim_matches('/');
        if cleaned.eq_ignore_ascii_case("DavWWWRoot") {
            return Ok(String::new());
        }
        if let Some(rest) = cleaned.strip_prefix("DavWWWRoot/") {
            cleaned = rest.trim_matches('/');
        }
        if cleaned.is_empty() {
            return Ok(String::new());
        }
        clean_rel_path(cleaned)
    }

    pub fn stat_item(&self, rel: &str) -> Option<DavItemMeta> {
        let st = self.inner.lock().unwrap();
        if rel.is_empty() {
            return Some(DavItemMeta {
                rel_path: String::new(),
                name: String::new(),
                is_dir: true,
                size: 0,
                mtime: now_f64(),
                etag: format!("dir-root-{}", st.change_seq),
                content_type: String::new(),
            });
        }
        if let Some(buf) = st.staging_buffers.get(rel) {
            let sz = buf.len() as u64;
            let mt = st.staged_mtimes.get(rel).copied().unwrap_or_else(now_f64);
            return Some(build_file_meta(rel, sz, mt));
        }
        if let Some((_, sz)) = st.disk_spools.get(rel) {
            let mt = st.staged_mtimes.get(rel).copied().unwrap_or_else(now_f64);
            return Some(build_file_meta(rel, *sz, mt));
        }
        if let Some(rec) = st.manifest.get(rel) {
            return Some(build_file_meta(rel, rec.size, rec.mtime));
        }
        let prefix = format!("{rel}/");
        let is_dir = st.virtual_dirs.contains(rel)
            || st.manifest.keys().any(|k| k.starts_with(&prefix))
            || st.staging_buffers.keys().any(|k| k.starts_with(&prefix))
            || st.disk_spools.keys().any(|k| k.starts_with(&prefix));
        if is_dir {
            let name = rel.rsplit('/').next().unwrap_or(rel).to_string();
            return Some(DavItemMeta {
                rel_path: rel.to_string(),
                name,
                is_dir: true,
                size: 0,
                mtime: now_f64(),
                etag: format!("dir-{rel}-{}", st.change_seq),
                content_type: String::new(),
            });
        }
        None
    }

    pub fn list_children(&self, rel_dir: &str) -> Vec<DavItemMeta> {
        let st = self.inner.lock().unwrap();
        let prefix = if rel_dir.is_empty() {
            String::new()
        } else {
            format!("{rel_dir}/")
        };
        let mut names = BTreeSet::new();
        for k in st
            .manifest
            .keys()
            .chain(st.staging_buffers.keys())
            .chain(st.disk_spools.keys())
            .chain(st.virtual_dirs.iter())
        {
            if let Some(rest) = k.strip_prefix(&prefix) {
                if let Some(first) = rest.split('/').find(|s| !s.is_empty()) {
                    names.insert(first.to_string());
                }
            }
        }
        drop(st);
        names
            .into_iter()
            .filter_map(|name| {
                let child = if rel_dir.is_empty() {
                    name
                } else {
                    format!("{rel_dir}/{name}")
                };
                self.stat_item(&child)
            })
            .collect()
    }

    pub fn open_reader(
        &self,
        rel: &str,
        trigger_limit_alert: bool,
    ) -> Result<Option<(DavItemMeta, DavContentSource)>> {
        let mut notify: Option<(LimitCallback, String, u64)> = None;
        let out = {
            let mut st = self.inner.lock().unwrap();
            let (meta, src, sz) = if let Some(buf) = st.staging_buffers.get(rel).cloned() {
                let sz = buf.len() as u64;
                let mt = st.staged_mtimes.get(rel).copied().unwrap_or_else(now_f64);
                (build_file_meta(rel, sz, mt), DavContentSource::Memory(buf, 0), sz)
            } else if let Some((sp_path, sz)) = st.disk_spools.get(rel).cloned() {
                let mt = st.staged_mtimes.get(rel).copied().unwrap_or_else(now_f64);
                let src = if sp_path.is_file() {
                    DavContentSource::File(File::open(&sp_path)?, sz)
                } else {
                    DavContentSource::Empty
                };
                (build_file_meta(rel, sz, mt), src, sz)
            } else if let Some(rec) = st.manifest.get(rel).cloned() {
                let meta = build_file_meta(rel, rec.size, rec.mtime);
                let src = if let Ok(enc_p) =
                    VaultManager::resolve_encrypted_path(&st.drive_path, &rec, rel)
                {
                    let fkey = derive_file_key(&st.mvk, &rec.file_id)?;
                    DavContentSource::Encrypted(VaultStreamReader::open(&enc_p, &fkey, rec.size)?)
                } else {
                    DavContentSource::Empty
                };
                (meta, src, rec.size)
            } else {
                return Ok(None);
            };

            if trigger_limit_alert && st.webclient_limit_bytes > 0 && sz > st.webclient_limit_bytes {
                if let Some(cb) = st.on_limit_exceeded.clone() {
                    let key = format!("read:{rel}");
                    let should_fire = st
                        .limit_alert_times
                        .get(&key)
                        .map(|t| t.elapsed() >= Duration::from_secs(3))
                        .unwrap_or(true);
                    if should_fire {
                        st.limit_alert_times.insert(key, Instant::now());
                        notify = Some((cb, rel.to_string(), sz));
                    }
                }
            }
            (meta, src)
        };

        if let Some((cb, r, sz)) = notify {
            cb(&r, sz, "read");
        }
        Ok(Some(out))
    }

    pub fn commit_write(&self, rel: &str, data: FinishedWrite) -> Result<()> {
        let mut st = self.inner.lock().unwrap();
        if st.read_only {
            if let FinishedWrite::Spool { path, .. } = data {
                let _ = fs::remove_file(path);
            }
            return Err(VaultError::Other("Vault is mounted in Read-Only Paranoia Mode".into()));
        }
        let now = now_f64();
        let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
        for i in 1..parts.len() {
            st.virtual_dirs.insert(parts[..i].join("/"));
        }

        let (payload_opt, spool_opt, sz) = match data {
            FinishedWrite::Ram(bytes) => {
                let sz = bytes.len() as u64;
                if let Some((old_sp, _)) = st.disk_spools.remove(rel) {
                    let _ = fs::remove_file(old_sp);
                }
                st.staging_buffers.insert(rel.to_string(), bytes.clone());
                st.staged_mtimes.insert(rel.to_string(), now);
                (Some(bytes), None, sz)
            }
            FinishedWrite::Spool { path, size } => {
                st.staging_buffers.remove(rel);
                if let Some((old_sp, _)) = st.disk_spools.insert(rel.to_string(), (path.clone(), size)) {
                    if old_sp != path {
                        let _ = fs::remove_file(old_sp);
                    }
                }
                st.staged_mtimes.insert(rel.to_string(), now);
                (None, Some(path), size)
            }
        };

        let chunks = (sz as usize).div_ceil(CHUNK_SIZE).max(1);
        st.tracker.add_work(chunks);
        let gen = st.write_generations.get(rel).copied().unwrap_or(0) + 1;
        st.write_generations.insert(rel.to_string(), gen);
        st.change_seq += 1;

        let inner_arc = self.inner.clone();
        let pending = self.pending_count.clone();
        {
            let mut cnt = pending.0.lock().unwrap();
            *cnt += 1;
        }
        let rel_owned = rel.to_string();
        self.pool.spawn(move || {
            Self::run_async_encrypt(&inner_arc, &rel_owned, payload_opt, spool_opt, sz, gen);
            let (lk, cv) = &*pending;
            let mut cnt = lk.lock().unwrap();
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                cv.notify_all();
            }
        });
        Ok(())
    }

    fn run_async_encrypt(
        inner: &Arc<Mutex<DavState>>,
        rel: &str,
        data: Option<Vec<u8>>,
        spool_path: Option<PathBuf>,
        size_bytes: u64,
        gen: u64,
    ) {
        let (drive_path, mvk, tracker) = {
            let st = inner.lock().unwrap();
            (st.drive_path.clone(), st.mvk.clone(), st.tracker.clone())
        };

        let file_id = Uuid::new_v4().simple().to_string();
        let Ok(enc_rel) = VaultManager::get_encrypted_rel_path(&mvk, rel, &file_id) else {
            tracker.file_done();
            return;
        };
        let data_dir = VaultManager::get_data_dir(&drive_path);
        let mut dst_enc = data_dir.clone();
        for c in enc_rel.split('/').filter(|s| !s.is_empty()) {
            dst_enc.push(c);
        }
        if let Some(parent) = dst_enc.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let Ok(file_key) = derive_file_key(&mvk, &file_id) else {
            tracker.file_done();
            return;
        };

        struct PassHash<R: Read> {
            inner: R,
            h: Sha256,
        }
        impl<R: Read> Read for PassHash<R> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = self.inner.read(buf)?;
                if n > 0 {
                    self.h.update(&buf[..n]);
                }
                Ok(n)
            }
        }

        let enc_res = (|| -> Result<String> {
            let mut f_out = BufWriter::with_capacity(256 * 1024, File::create(&dst_enc)?);
            let tracker_cb = tracker.clone();
            if let Some(bytes) = data {
                let mut hr = PassHash {
                    inner: io::Cursor::new(bytes),
                    h: Sha256::new(),
                };
                encrypt_stream(
                    &mut hr,
                    &mut f_out,
                    &file_key,
                    Some(move |_, _| {
                        tracker_cb.chunk_done();
                        Ok(())
                    }),
                )?;
                Ok(hex::encode(hr.h.finalize()))
            } else if let Some(ref sp) = spool_path {
                let mut hr = PassHash {
                    inner: BufReader::with_capacity(256 * 1024, File::open(sp)?),
                    h: Sha256::new(),
                };
                encrypt_stream(
                    &mut hr,
                    &mut f_out,
                    &file_key,
                    Some(move |_, _| {
                        tracker_cb.chunk_done();
                        Ok(())
                    }),
                )?;
                Ok(hex::encode(hr.h.finalize()))
            } else {
                Err(VaultError::Other("Missing write payload".into()))
            }
        })();

        match enc_res {
            Ok(sha_hex) => {
                let vlock = crypton_core::vault::get_vault_lock(&drive_path);
                let _vg = vlock.lock().unwrap();
                let mut st = inner.lock().unwrap();
                if st.write_generations.get(rel).copied().unwrap_or(0) != gen {
                    let _ = fs::remove_file(&dst_enc);
                } else if let Ok(mut disk_manifest) =
                    VaultManager::load_manifest_locked(&drive_path, &mvk)
                {
                    let old_rec = disk_manifest.get(rel).cloned();
                    VaultManager::remove_encrypted_block(
                        &data_dir,
                        old_rec.as_ref(),
                        Some(&dst_enc),
                    );
                    let now = now_f64();
                    disk_manifest.insert(
                        rel.to_string(),
                        FileRecord {
                            file_id,
                            enc_rel_path: enc_rel,
                            rel_path: rel.to_string(),
                            size: size_bytes,
                            mtime: now,
                            sha256: sha_hex,
                            encrypted_at: now,
                        },
                    );
                    if VaultManager::save_manifest_locked(&drive_path, &mvk, &disk_manifest).is_ok()
                    {
                        st.manifest = disk_manifest;
                        st.refresh_virtual_dirs();
                        st.staging_buffers.remove(rel);
                        if let Some(ref sp) = spool_path {
                            if st
                                .disk_spools
                                .get(rel)
                                .map(|(p, _)| p == sp)
                                .unwrap_or(false)
                            {
                                st.disk_spools.remove(rel);
                            }
                        }
                        st.staged_mtimes.remove(rel);
                        st.change_seq += 1;
                    }
                }
            }
            Err(_) => {
                let _ = fs::remove_file(&dst_enc);
            }
        }

        if let Some(ref sp) = spool_path {
            if sp.is_file() {
                let still_ref = {
                    let st = inner.lock().unwrap();
                    st.disk_spools
                        .get(rel)
                        .map(|(p, _)| p == sp)
                        .unwrap_or(false)
                };
                if !still_ref {
                    let _ = fs::remove_file(sp);
                }
            }
        }
        tracker.file_done();
    }

    pub fn create_dir(&self, rel: &str) -> Result<()> {
        let st = self.inner.lock().unwrap();
        if st.read_only {
            return Err(VaultError::Other("Read-Only".into()));
        }
        let drive = st.drive_path.clone();
        let mvk = st.mvk.clone();
        drop(st);
        if !rel.is_empty() {
            VaultManager::create_folder(&drive, &mvk, rel)?;
            let mut st = self.inner.lock().unwrap();
            add_parent_dirs(rel, &mut st.virtual_dirs);
            st.virtual_dirs.insert(rel.to_string());
            st.change_seq += 1;
        }
        Ok(())
    }

    pub fn wait_pending_writes(&self) {
        let (lk, cv) = &*self.pending_count;
        let mut cnt = lk.lock().unwrap();
        while *cnt > 0 {
            let (next, res) = cv.wait_timeout(cnt, Duration::from_secs(60)).unwrap();
            cnt = next;
            if res.timed_out() {
                break;
            }
        }
    }

    pub fn delete_path(&self, rel: &str) -> Result<bool> {
        self.wait_pending_writes();
        let mut st = self.inner.lock().unwrap();
        if st.read_only {
            return Err(VaultError::Other("Read-Only".into()));
        }
        let prefix = format!("{rel}/");
        let keys_buf: Vec<String> = st
            .staging_buffers
            .keys()
            .filter(|k| *k == rel || k.starts_with(&prefix))
            .cloned()
            .collect();
        let keys_sp: Vec<String> = st
            .disk_spools
            .keys()
            .filter(|k| *k == rel || k.starts_with(&prefix))
            .cloned()
            .collect();
        let had_staged = !keys_buf.is_empty() || !keys_sp.is_empty();
        for k in keys_buf {
            let g = st.write_generations.get(&k).copied().unwrap_or(0) + 1;
            st.write_generations.insert(k.clone(), g);
            st.staging_buffers.remove(&k);
            st.staged_mtimes.remove(&k);
        }
        for k in keys_sp {
            let g = st.write_generations.get(&k).copied().unwrap_or(0) + 1;
            st.write_generations.insert(k.clone(), g);
            if let Some((sp, _)) = st.disk_spools.remove(&k) {
                let _ = fs::remove_file(sp);
            }
            st.staged_mtimes.remove(&k);
        }
        let drive = st.drive_path.clone();
        let mvk = st.mvk.clone();
        drop(st);

        let removed = VaultManager::delete_path(&drive, &mvk, rel)?;
        let mut st = self.inner.lock().unwrap();
        if let Ok(m) = VaultManager::load_manifest(&drive, &mvk) {
            st.manifest = m;
        }
        st.refresh_virtual_dirs();
        st.change_seq += 1;
        Ok(removed > 0 || had_staged)
    }

    pub fn move_path(&self, src: &str, dest: &str) -> Result<()> {
        if src == dest || src.is_empty() || dest.is_empty() {
            return Ok(());
        }
        self.wait_pending_writes();
        let st = self.inner.lock().unwrap();
        if st.read_only {
            return Err(VaultError::Other("Read-Only".into()));
        }
        let drive = st.drive_path.clone();
        let mvk = st.mvk.clone();
        let was_vdir = st.virtual_dirs.contains(src);
        drop(st);

        let moved = VaultManager::rename_path(&drive, &mvk, src, dest)?;
        if moved == 0 && was_vdir {
            let _ = VaultManager::create_folder(&drive, &mvk, dest);
        }

        let mut st = self.inner.lock().unwrap();
        if let Ok(m) = VaultManager::load_manifest(&drive, &mvk) {
            st.manifest = m;
        }
        st.refresh_virtual_dirs();
        st.change_seq += 1;
        Ok(())
    }

    pub fn copy_path(&self, src: &str, dest: &str) -> Result<()> {
        if src == dest || src.is_empty() || dest.is_empty() {
            return Ok(());
        }
        self.wait_pending_writes();
        let st = self.inner.lock().unwrap();
        if st.read_only {
            return Err(VaultError::Other("Read-Only".into()));
        }
        let drive = st.drive_path.clone();
        let mvk = st.mvk.clone();
        drop(st);

        VaultManager::copy_path(&drive, &mvk, src, dest)?;
        let mut st = self.inner.lock().unwrap();
        if let Ok(m) = VaultManager::load_manifest(&drive, &mvk) {
            st.manifest = m;
        }
        st.refresh_virtual_dirs();
        st.change_seq += 1;
        Ok(())
    }

    pub fn acquire_lock(&self, rel: &str) -> String {
        let token = format!("opaquelocktoken:{}", Uuid::new_v4());
        self.inner
            .lock()
            .unwrap()
            .locks
            .insert(token.clone(), rel.to_string());
        token
    }

    pub fn release_lock(&self, token: &str) {
        self.inner.lock().unwrap().locks.remove(token);
    }

    pub fn shutdown(&self) {
        self.wait_pending_writes();
        let mut st = self.inner.lock().unwrap();
        for (_, (sp, _)) in st.disk_spools.drain() {
            if sp.is_file() {
                let _ = fs::remove_file(sp);
            }
        }
        if !st.read_only {
            let vlock = crypton_core::vault::get_vault_lock(&st.drive_path);
            let _vg = vlock.lock().unwrap();
            let mp = VaultManager::get_manifest_path(&st.drive_path);
            if !mp.is_file() {
                let _ = VaultManager::save_manifest_locked(&st.drive_path, &st.mvk, &st.manifest);
            }
        }
    }
}

fn add_parent_dirs(rel: &str, dirs: &mut BTreeSet<String>) {
    let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    for i in 1..parts.len() {
        dirs.insert(parts[..i].join("/"));
    }
}

fn now_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn build_file_meta(rel: &str, size: u64, mtime: f64) -> DavItemMeta {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_string();
    let etag = format!("\"{}-{}-{}\"", name.len(), size, mtime as u64);
    let content_type = guess_mime(&name).to_string();
    DavItemMeta {
        rel_path: rel.to_string(),
        name,
        is_dir: false,
        size,
        mtime,
        etag,
        content_type,
    }
}

pub fn guess_mime(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".txt") || lower.ends_with(".md") || lower.ends_with(".log") {
        "text/plain; charset=utf-8"
    } else if lower.ends_with(".json") {
        "application/json"
    } else if lower.ends_with(".pdf") {
        "application/pdf"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".gif") {
        "image/gif"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".mp4") {
        "video/mp4"
    } else if lower.ends_with(".mp3") {
        "audio/mpeg"
    } else if lower.ends_with(".zip") {
        "application/zip"
    } else {
        "application/octet-stream"
    }
}

pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
