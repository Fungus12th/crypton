#![cfg(target_os = "linux")]

use crypton_core::crypto::{
    decrypt_stream, derive_file_key, encrypt_stream, VaultStreamReader, CHUNK_SIZE,
};
use crypton_core::{
    clean_rel_path, FileRecord, FlushStatus, FlushTracker, SecretKey, VaultError, VaultManager,
};
use fuser::{
    BackgroundSession, FileAttr, FileType, Filesystem, MountOption, ReplyAttr, ReplyCreate,
    ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite,
    Request, TimeOrNow, FUSE_ROOT_ID,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const TTL: Duration = Duration::from_secs(1);

fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn cleanup_empty_staging_parents(roots: &[PathBuf], file_path: &Path) {
    let mut cur = file_path.parent();
    while let Some(dir) = cur {
        if roots.iter().any(|r| r == dir) {
            break;
        }
        let is_empty = fs::read_dir(dir)
            .map(|mut rd| rd.next().is_none())
            .unwrap_or(false);
        if is_empty {
            let _ = fs::remove_dir(dir);
            cur = dir.parent();
        } else {
            break;
        }
    }
}

fn f64_to_systime(ts: f64) -> SystemTime {
    if ts > 0.0 && ts.is_finite() {
        UNIX_EPOCH + Duration::from_secs_f64(ts)
    } else {
        UNIX_EPOCH
    }
}

fn ensure_private_dir(path: &Path) {
    let mut b = DirBuilder::new();
    b.recursive(true).mode(0o700);
    let _ = b.create(path);
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

fn ensure_private_file(path: &Path) {
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

enum HandleBacking {
    Stream(VaultStreamReader),
    Staging {
        file: File,
        staging_path: PathBuf,
        writing: bool,
    },
}

struct OpenHandle {
    rel_path: String,
    backing: HandleBacking,
}

struct FsInner {
    drive_path: PathBuf,
    mvk: SecretKey,
    read_only: bool,
    ram_limit: u64,
    ram_staging_dir: PathBuf,
    disk_staging_dir: PathBuf,
    manifest: HashMap<String, FileRecord>,
    virtual_dirs: BTreeSet<String>,
    path_to_ino: HashMap<String, u64>,
    ino_to_path: HashMap<u64, String>,
    next_ino: u64,
    fh_counter: u64,
    open_handles: HashMap<u64, Arc<Mutex<OpenHandle>>>,
    open_handle_rels: HashMap<u64, String>,
    write_generations: HashMap<String, u64>,
    dirty_staging: HashSet<String>,
    change_seq: u64,
    dir_mtime: SystemTime,
    tracker: FlushTracker,
}

impl FsInner {
    fn bump_change(&mut self) {
        self.change_seq += 1;
        self.dir_mtime = SystemTime::now();
    }

    fn alloc_fh(&mut self, rel: String, backing: HandleBacking) -> u64 {
        let fh = self.fh_counter;
        self.fh_counter += 1;
        self.open_handle_rels.insert(fh, rel.clone());
        self.open_handles.insert(
            fh,
            Arc::new(Mutex::new(OpenHandle {
                rel_path: rel,
                backing,
            })),
        );
        fh
    }

    fn queue_encrypt_for_staging(
        &mut self,
        rel: &str,
        stg: &Path,
    ) -> Option<(String, PathBuf, f64, u64)> {
        let md = fs::metadata(stg).ok()?;
        let f_size = md.len();
        let f_mtime = md
            .modified()
            .ok()
            .and_then(|st| st.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        let chunks = (f_size as usize).div_ceil(CHUNK_SIZE).max(1);
        self.tracker.add_work(chunks);
        let g = self.write_generations.get(rel).copied().unwrap_or(0) + 1;
        self.write_generations.insert(rel.to_string(), g);
        self.dirty_staging.insert(rel.to_string());
        self.bump_change();
        Some((rel.to_string(), stg.to_path_buf(), f_mtime, g))
    }

    fn alloc_inode(&mut self, rel: &str) -> u64 {
        if let Some(&ino) = self.path_to_ino.get(rel) {
            return ino;
        }
        let ino = self.next_ino;
        self.next_ino += 1;
        self.path_to_ino.insert(rel.to_string(), ino);
        self.ino_to_path.insert(ino, rel.to_string());
        ino
    }

    fn staging_roots(&self) -> Vec<&Path> {
        if self.disk_staging_dir != self.ram_staging_dir {
            vec![self.ram_staging_dir.as_path(), self.disk_staging_dir.as_path()]
        } else {
            vec![self.ram_staging_dir.as_path()]
        }
    }

    fn staging_path(&self, rel: &str, create_parent: bool, on_disk: bool) -> PathBuf {
        let base = if on_disk && self.disk_staging_dir != self.ram_staging_dir {
            &self.disk_staging_dir
        } else {
            &self.ram_staging_dir
        };
        let mut p = base.clone();
        for c in rel.split('/').filter(|s| !s.is_empty()) {
            p.push(c);
        }
        if create_parent {
            if let Some(parent) = p.parent() {
                ensure_private_dir(parent);
            }
        }
        p
    }

    fn find_staging_file(&self, rel: &str) -> Option<PathBuf> {
        if rel.is_empty() {
            return None;
        }
        for root in self.staging_roots() {
            let mut p = root.to_path_buf();
            for c in rel.split('/').filter(|s| !s.is_empty()) {
                p.push(c);
            }
            if p.is_file() {
                return Some(p);
            }
        }
        None
    }

    fn find_staging_dir(&self, rel: &str) -> Option<PathBuf> {
        for root in self.staging_roots() {
            let mut p = root.to_path_buf();
            for c in rel.split('/').filter(|s| !s.is_empty()) {
                p.push(c);
            }
            if p.is_dir() {
                return Some(p);
            }
        }
        None
    }

    fn all_active_files(&self) -> BTreeSet<String> {
        let mut active: BTreeSet<String> = self.manifest.keys().cloned().collect();
        for root in self.staging_roots() {
            if root.is_dir() {
                let mut stack = vec![root.to_path_buf()];
                while let Some(dir) = stack.pop() {
                    if let Ok(rd) = fs::read_dir(&dir) {
                        for ent in rd.flatten() {
                            let p = ent.path();
                            if p.is_dir() {
                                stack.push(p);
                            } else if p.is_file() {
                                if let Ok(rel) = p.strip_prefix(root) {
                                    active.insert(rel.to_string_lossy().replace('\\', "/"));
                                }
                            }
                        }
                    }
                }
            }
        }
        active
    }

    fn init_virtual_dirs(&mut self) {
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

    fn getattr_for_rel(&mut self, rel: &str) -> Option<FileAttr> {
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        if rel.is_empty() {
            let now = self.dir_mtime;
            return Some(FileAttr {
                ino: FUSE_ROOT_ID,
                size: 4096,
                blocks: 8,
                atime: now,
                mtime: now,
                ctime: now,
                crtime: now,
                kind: FileType::Directory,
                perm: if self.read_only { 0o555 } else { 0o755 },
                nlink: 2,
                uid,
                gid,
                rdev: 0,
                flags: 0,
                blksize: 4096,
            });
        }

        if let Some(stg) = self.find_staging_file(rel) {
            if let Ok(md) = fs::metadata(stg) {
                let ino = self.alloc_inode(rel);
                let mt = md.modified().unwrap_or(UNIX_EPOCH);
                let sz = md.len();
                return Some(FileAttr {
                    ino,
                    size: sz,
                    blocks: sz.div_ceil(512),
                    atime: md.accessed().unwrap_or(mt),
                    mtime: mt,
                    ctime: mt,
                    crtime: mt,
                    kind: FileType::RegularFile,
                    perm: if self.read_only { 0o444 } else { 0o644 },
                    nlink: 1,
                    uid,
                    gid,
                    rdev: 0,
                    flags: 0,
                    blksize: 4096,
                });
            }
        }

        if let Some(rec) = self.manifest.get(rel).cloned() {
            let ino = self.alloc_inode(rel);
            let mt = f64_to_systime(rec.mtime);
            let sz = rec.size;
            return Some(FileAttr {
                ino,
                size: sz,
                blocks: sz.div_ceil(512),
                atime: mt,
                mtime: mt,
                ctime: mt,
                crtime: mt,
                kind: FileType::RegularFile,
                perm: if self.read_only { 0o444 } else { 0o644 },
                nlink: 1,
                uid,
                gid,
                rdev: 0,
                flags: 0,
                blksize: 4096,
            });
        }

        let prefix = format!("{rel}/");
        let is_dir = self.virtual_dirs.contains(rel)
            || self.find_staging_dir(rel).is_some()
            || self.all_active_files().iter().any(|k| k.starts_with(&prefix));

        if is_dir {
            let ino = self.alloc_inode(rel);
            let now = self.dir_mtime;
            return Some(FileAttr {
                ino,
                size: 4096,
                blocks: 8,
                atime: now,
                mtime: now,
                ctime: now,
                crtime: now,
                kind: FileType::Directory,
                perm: if self.read_only { 0o555 } else { 0o755 },
                nlink: 2,
                uid,
                gid,
                rdev: 0,
                flags: 0,
                blksize: 4096,
            });
        }
        None
    }

    fn maybe_spill_to_disk(&mut self, fh: u64, target_end: u64) {
        if self.ram_limit == 0 || target_end <= self.ram_limit || self.disk_staging_dir == self.ram_staging_dir {
            return;
        }
        let Some(handle_arc) = self.open_handles.get(&fh).cloned() else {
            return;
        };
        let mut h = lock_unpoisoned(&handle_arc);
        let rel = h.rel_path.clone();
        let cur_stg = match &h.backing {
            HandleBacking::Staging { staging_path, .. }
                if staging_path.starts_with(&self.ram_staging_dir) =>
            {
                staging_path.clone()
            }
            _ => return,
        };
        let ref_count = self.open_handle_rels.values().filter(|r| *r == &rel).count();
        if ref_count != 1 {
            return;
        }
        let disk_stg = self.staging_path(&rel, true, true);
        if fs::copy(&cur_stg, &disk_stg).is_ok() {
            ensure_private_file(&disk_stg);
            if let Ok(new_file) = OpenOptions::new().read(true).write(true).open(&disk_stg) {
                if let HandleBacking::Staging {
                    ref mut file,
                    ref mut staging_path,
                    ..
                } = h.backing
                {
                    *file = new_file;
                    *staging_path = disk_stg;
                    let _ = fs::remove_file(&cur_stg);
                }
            }
        }
    }

    fn child_rel(&self, parent: u64, name: &OsStr) -> Option<String> {
        let p_rel = self.ino_to_path.get(&parent)?;
        let n_str = name.to_str()?;
        if n_str.contains('/') {
            return None;
        }
        if p_rel.is_empty() {
            Some(n_str.to_string())
        } else {
            Some(format!("{p_rel}/{n_str}"))
        }
    }
}

pub struct CryptonFS {
    inner: Arc<Mutex<FsInner>>,
    tracker: FlushTracker,
    staging_decrypt_lock: Arc<Mutex<()>>,
    pool: rayon::ThreadPool,
}

impl CryptonFS {
    pub fn new(
        drive_path: &Path,
        mvk: SecretKey,
        ram_limit_mb: Option<u64>,
        read_only: bool,
    ) -> crypton_core::Result<Self> {
        let tmp_dir = VaultManager::get_crypton_dir(drive_path).join("tmp");
        ensure_private_dir(&tmp_dir);

        let limit_mb = ram_limit_mb.unwrap_or_else(|| VaultManager::get_settings(drive_path).ram_limit_mb);
        let ram_limit = limit_mb * 1024 * 1024;

        let hash_hex = hex::encode(Sha256::digest(drive_path.to_string_lossy().as_bytes()));
        let drive_hash = &hash_hex[..10];
        let disk_staging_dir = tmp_dir.join(format!("stg_{drive_hash}"));
        ensure_private_dir(&disk_staging_dir);

        let ram_staging_dir = if Path::new("/dev/shm").is_dir() {
            PathBuf::from(format!("/dev/shm/crypton_{drive_hash}"))
        } else {
            disk_staging_dir.clone()
        };
        ensure_private_dir(&ram_staging_dir);

        let manifest = VaultManager::load_manifest(drive_path, &mvk)?;
        let mut path_to_ino = HashMap::new();
        let mut ino_to_path = HashMap::new();
        path_to_ino.insert(String::new(), FUSE_ROOT_ID);
        ino_to_path.insert(FUSE_ROOT_ID, String::new());
        let tracker = FlushTracker::new();

        let mut inner = FsInner {
            drive_path: drive_path.to_path_buf(),
            mvk,
            read_only,
            ram_limit,
            ram_staging_dir,
            disk_staging_dir,
            manifest,
            virtual_dirs: BTreeSet::new(),
            path_to_ino,
            ino_to_path,
            next_ino: FUSE_ROOT_ID + 1,
            fh_counter: 1,
            open_handles: HashMap::new(),
            open_handle_rels: HashMap::new(),
            write_generations: HashMap::new(),
            dirty_staging: HashSet::new(),
            change_seq: 0,
            dir_mtime: SystemTime::now(),
            tracker: tracker.clone(),
        };
        inner.init_virtual_dirs();

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .map_err(|e| VaultError::Other(e.to_string()))?;

        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
            tracker,
            staging_decrypt_lock: Arc::new(Mutex::new(())),
            pool,
        })
    }

    pub(crate) fn clone_shared(&self) -> (Arc<Mutex<FsInner>>, FlushTracker) {
        (self.inner.clone(), self.tracker.clone())
    }

    pub(crate) fn update_ram_limit(inner: &Arc<Mutex<FsInner>>, limit_mb: u64) {
        let mut guard = lock_unpoisoned(inner);
        guard.ram_limit = limit_mb * 1024 * 1024;
    }

    pub(crate) fn cleanup_inner(inner: &Arc<Mutex<FsInner>>, tracker: &FlushTracker) {
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        while tracker.status().is_flushing && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
        }
        let roots: Vec<PathBuf> = {
            let mut guard = lock_unpoisoned(inner);
            guard.open_handles.clear();
            guard.open_handle_rels.clear();
            guard.staging_roots().into_iter().map(Path::to_path_buf).collect()
        };
        for r in roots {
            if r.is_dir() {
                let _ = fs::remove_dir_all(r);
            }
        }
    }

    pub fn ram_staging_dir(&self) -> PathBuf {
        lock_unpoisoned(&self.inner).ram_staging_dir.clone()
    }

    pub fn disk_staging_dir(&self) -> PathBuf {
        lock_unpoisoned(&self.inner).disk_staging_dir.clone()
    }

    fn materialize_to_staging(
        &self,
        drive_path: &Path,
        mvk: &SecretKey,
        rec: &FileRecord,
        rel: &str,
        target: &Path,
    ) -> std::result::Result<PathBuf, i32> {
        let _dguard = lock_unpoisoned(&self.staging_decrypt_lock);
        {
            let guard = lock_unpoisoned(&self.inner);
            if let Some(existing) = guard.find_staging_file(rel) {
                return Ok(existing);
            }
        }
        if let Some(parent) = target.parent() {
            ensure_private_dir(parent);
        }
        let enc_p = VaultManager::resolve_encrypted_path(drive_path, rec, rel).map_err(|_| libc::EIO)?;
        let fk = derive_file_key(mvk, &rec.file_id).map_err(|_| libc::EIO)?;
        let part_path = target.with_file_name(format!(".crypton_part_{}", Uuid::new_v4().simple()));
        let decrypt_res = (|| -> crypton_core::Result<()> {
            let mut fi = BufReader::with_capacity(256 * 1024, File::open(&enc_p)?);
            let mut fo = BufWriter::with_capacity(256 * 1024, File::create(&part_path)?);
            decrypt_stream(&mut fi, &mut fo, &fk)?;
            fo.flush()?;
            Ok(())
        })();
        if decrypt_res.is_err() {
            let _ = fs::remove_file(&part_path);
            return Err(libc::EIO);
        }
        ensure_private_file(&part_path);
        if fs::rename(&part_path, target).is_err() {
            let _ = fs::remove_file(&part_path);
            return Err(libc::EIO);
        }
        ensure_private_file(target);
        Ok(target.to_path_buf())
    }

    fn schedule_async_encrypt(&self, rel: String, staging_path: PathBuf, f_mtime: f64, gen: u64) {
        let inner_arc = self.inner.clone();
        self.pool.spawn(move || {
            Self::run_async_encrypt(&inner_arc, &rel, &staging_path, f_mtime, gen);
        });
    }

    fn run_async_encrypt(
        inner_arc: &Arc<Mutex<FsInner>>,
        rel: &str,
        staging_path: &Path,
        f_mtime: f64,
        gen: u64,
    ) {
        let (drive_path, mvk, tracker) = {
            let guard = inner_arc.lock().unwrap();
            (guard.drive_path.clone(), guard.mvk.clone(), guard.tracker.clone())
        };
        if !staging_path.is_file() {
            tracker.file_done();
            return;
        }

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
        if let Some(p) = dst_enc.parent() {
            let _ = fs::create_dir_all(p);
        }
        let Ok(file_key) = crypton_core::crypto::derive_file_key(&mvk, &file_id) else {
            tracker.file_done();
            return;
        };

        struct PassHash<R: Read> {
            inner: R,
            hasher: Sha256,
        }
        impl<R: Read> Read for PassHash<R> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.inner.read(buf)?;
                if n > 0 {
                    self.hasher.update(&buf[..n]);
                }
                Ok(n)
            }
        }

        let res = (|| -> crypton_core::Result<(u64, String)> {
            let f_in = BufReader::with_capacity(256 * 1024, File::open(staging_path)?);
            let mut f_out = BufWriter::with_capacity(256 * 1024, File::create(&dst_enc)?);
            let mut hr = PassHash {
                inner: f_in,
                hasher: Sha256::new(),
            };
            let tracker_cb = tracker.clone();
            let actual_sz = encrypt_stream(
                &mut hr,
                &mut f_out,
                &file_key,
                Some(move |_idx, _len| {
                    tracker_cb.chunk_done();
                    Ok(())
                }),
            )?;
            Ok((actual_sz, hex::encode(hr.hasher.finalize())))
        })();

        match res {
            Ok((actual_sz, sha_hex)) => {
                let vlock = crypton_core::vault::get_vault_lock(&drive_path);
                let _vguard = lock_unpoisoned(&vlock);
                let mut guard = lock_unpoisoned(inner_arc);
                if guard.write_generations.get(rel).copied().unwrap_or(0) != gen {
                    let _ = fs::remove_file(&dst_enc);
                    drop(guard);
                    tracker.file_done();
                    return;
                }
                if let Ok(mut disk_manifest) = VaultManager::load_manifest_locked(&drive_path, &mvk) {
                    let old_rec = disk_manifest.get(rel).cloned();
                    VaultManager::remove_encrypted_block(&data_dir, old_rec.as_ref(), Some(&dst_enc));
                    let now = std::time::SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs_f64())
                        .unwrap_or(0.0);
                    disk_manifest.insert(
                        rel.to_string(),
                        FileRecord {
                            file_id,
                            enc_rel_path: enc_rel,
                            rel_path: rel.to_string(),
                            size: actual_sz,
                            mtime: f_mtime,
                            sha256: sha_hex,
                            encrypted_at: now,
                        },
                    );
                    if VaultManager::save_manifest_locked(&drive_path, &mvk, &disk_manifest).is_ok() {
                        guard.manifest = disk_manifest;
                        guard.dirty_staging.remove(rel);
                        let still_open = guard.open_handle_rels.values().any(|r| r == rel);
                        if !still_open && staging_path.is_file() {
                            let roots: Vec<PathBuf> = guard
                                .staging_roots()
                                .into_iter()
                                .map(Path::to_path_buf)
                                .collect();
                            let _ = fs::remove_file(staging_path);
                            cleanup_empty_staging_parents(&roots, staging_path);
                        }
                        guard.init_virtual_dirs();
                        guard.bump_change();
                    }
                }
            }
            Err(_) => {
                let _ = fs::remove_file(&dst_enc);
                let mut guard = lock_unpoisoned(inner_arc);
                if guard.write_generations.get(rel).copied().unwrap_or(0) == gen
                    && !guard.open_handle_rels.values().any(|r| r == rel)
                {
                    guard.dirty_staging.remove(rel);
                }
            }
        }
        tracker.file_done();
    }
}

impl Filesystem for CryptonFS {
    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let mut guard = lock_unpoisoned(&self.inner);
        let Some(rel) = guard.child_rel(parent, name) else {
            reply.error(libc::ENOENT);
            return;
        };
        match guard.getattr_for_rel(&rel) {
            Some(attr) => reply.entry(&TTL, &attr, 0),
            None => reply.error(libc::ENOENT),
        }
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, reply: ReplyAttr) {
        let mut guard = lock_unpoisoned(&self.inner);
        let Some(rel) = guard.ino_to_path.get(&ino).cloned() else {
            reply.error(libc::ENOENT);
            return;
        };
        match guard.getattr_for_rel(&rel) {
            Some(attr) => reply.attr(&TTL, &attr),
            None => reply.error(libc::ENOENT),
        }
    }

    fn setattr(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _mode: Option<u32>,
        _uid: Option<u32>,
        _gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<TimeOrNow>,
        _mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        fh: Option<u64>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        let mut prep_materialize: Option<(PathBuf, SecretKey, FileRecord, String, PathBuf, u64)> = None;
        let rel = {
            let mut guard = lock_unpoisoned(&self.inner);
            if guard.read_only && size.is_some() {
                reply.error(libc::EROFS);
                return;
            }
            let Some(rel) = guard.ino_to_path.get(&ino).cloned() else {
                reply.error(libc::ENOENT);
                return;
            };

            if let Some(new_len) = size {
                if let Some(fh_id) = fh {
                    if guard.open_handles.contains_key(&fh_id) {
                        guard.maybe_spill_to_disk(fh_id, new_len);
                        if let Some(handle_arc) = guard.open_handles.get(&fh_id).cloned() {
                            let mut h = lock_unpoisoned(&handle_arc);
                            match h.backing {
                                HandleBacking::Staging {
                                    ref mut file,
                                    ref mut writing,
                                    ..
                                } => {
                                    *writing = true;
                                    if file.set_len(new_len).is_err() {
                                        reply.error(libc::EIO);
                                        return;
                                    }
                                }
                                HandleBacking::Stream(_) => {
                                    reply.error(libc::EBADF);
                                    return;
                                }
                            }
                        }
                        let attr_opt = guard.getattr_for_rel(&rel);
                        match attr_opt {
                            Some(attr) => reply.attr(&TTL, &attr),
                            None => reply.error(libc::ENOENT),
                        }
                        return;
                    }
                }

                if guard.find_staging_file(&rel).is_none() {
                    let Some(rec) = guard.manifest.get(&rel).cloned() else {
                        reply.error(libc::ENOENT);
                        return;
                    };
                    let use_disk = guard.ram_limit > 0 && new_len.max(rec.size) > guard.ram_limit;
                    let target = guard.staging_path(&rel, true, use_disk);
                    if new_len > 0 {
                        prep_materialize = Some((
                            guard.drive_path.clone(),
                            guard.mvk.clone(),
                            rec,
                            rel.clone(),
                            target,
                            new_len,
                        ));
                    } else {
                        let _ = File::create(&target);
                        ensure_private_file(&target);
                    }
                }
            }
            rel
        };

        if let Some((drive_path, mvk, rec, rel_m, target, _)) = prep_materialize {
            if let Err(err) = self.materialize_to_staging(&drive_path, &mvk, &rec, &rel_m, &target) {
                reply.error(err);
                return;
            }
        }

        let mut pending_work = None;
        let attr_opt = {
            let mut guard = lock_unpoisoned(&self.inner);
            if let Some(new_len) = size {
                if let Some(stg) = guard.find_staging_file(&rel) {
                    if let Ok(f) = OpenOptions::new().write(true).open(&stg) {
                        if f.set_len(new_len).is_err() {
                            reply.error(libc::EIO);
                            return;
                        }
                    }
                    pending_work = guard.queue_encrypt_for_staging(&rel, &stg);
                }
            }
            guard.getattr_for_rel(&rel)
        };

        if let Some((r, sp, mt, gen)) = pending_work {
            self.schedule_async_encrypt(r, sp, mt, gen);
        }
        match attr_opt {
            Some(attr) => reply.attr(&TTL, &attr),
            None => reply.error(libc::ENOENT),
        }
    }

    fn readdir(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        if offset < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        let mut guard = lock_unpoisoned(&self.inner);
        let Some(rel) = guard.ino_to_path.get(&ino).cloned() else {
            reply.error(libc::ENOENT);
            return;
        };
        let prefix = if rel.is_empty() {
            String::new()
        } else {
            format!("{rel}/")
        };

        let mut entries: Vec<(u64, FileType, String)> = vec![
            (ino, FileType::Directory, ".".into()),
            (FUSE_ROOT_ID, FileType::Directory, "..".into()),
        ];

        let mut seen = BTreeSet::new();
        for f_rel in guard.all_active_files() {
            if prefix.is_empty() || f_rel.starts_with(&prefix) {
                let rem = &f_rel[prefix.len()..];
                let mut split = rem.splitn(2, '/');
                let child = split.next().unwrap_or("");
                if !child.is_empty() && seen.insert(child.to_string()) {
                    let full_child = format!("{prefix}{child}");
                    let kind = if rem.contains('/') {
                        FileType::Directory
                    } else {
                        FileType::RegularFile
                    };
                    let c_ino = guard.alloc_inode(&full_child);
                    entries.push((c_ino, kind, child.to_string()));
                }
            }
        }
        for vdir in guard.virtual_dirs.clone() {
            if prefix.is_empty() || vdir.starts_with(&prefix) {
                let rem = &vdir[prefix.len()..];
                let child = rem.split('/').next().unwrap_or("");
                if !child.is_empty() && seen.insert(child.to_string()) {
                    let full_child = format!("{prefix}{child}");
                    let c_ino = guard.alloc_inode(&full_child);
                    entries.push((c_ino, FileType::Directory, child.to_string()));
                }
            }
        }

        for (i, (e_ino, kind, name)) in entries.into_iter().enumerate().skip(offset as usize) {
            if reply.add(e_ino, (i + 1) as i64, kind, name) {
                break;
            }
        }
        reply.ok();
    }

    fn mkdir(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        reply: ReplyEntry,
    ) {
        let mut guard = self.inner.lock().unwrap();
        if guard.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let Some(rel) = guard.child_rel(parent, name) else {
            reply.error(libc::EINVAL);
            return;
        };
        let clean = clean_rel_path(&rel).unwrap_or_default();
        if clean.is_empty() {
            reply.error(libc::EINVAL);
            return;
        }
        let parts: Vec<&str> = clean.split('/').collect();
        for i in 1..=parts.len() {
            guard.virtual_dirs.insert(parts[..i].join("/"));
        }
        let stg = guard.staging_path(&clean, true, false);
        ensure_private_dir(&stg);
        let drive = guard.drive_path.clone();
        let mvk = guard.mvk.clone();
        let _ = VaultManager::create_folder(&drive, &mvk, &clean);
        guard.bump_change();
        match guard.getattr_for_rel(&clean) {
            Some(attr) => reply.entry(&TTL, &attr, 0),
            None => reply.error(libc::EIO),
        }
    }

    fn rmdir(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let mut guard = lock_unpoisoned(&self.inner);
        if guard.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let Some(rel) = guard.child_rel(parent, name) else {
            reply.error(libc::ENOENT);
            return;
        };
        let prefix = format!("{rel}/");
        let exists = guard.virtual_dirs.contains(&rel)
            || guard.find_staging_dir(&rel).is_some()
            || guard.all_active_files().iter().any(|k| k.starts_with(&prefix));
        if !exists {
            reply.error(libc::ENOENT);
            return;
        }
        let has_children = guard.all_active_files().iter().any(|k| k.starts_with(&prefix))
            || guard.virtual_dirs.iter().any(|d| d.starts_with(&prefix));
        if has_children {
            reply.error(libc::ENOTEMPTY);
            return;
        }
        guard.virtual_dirs.remove(&rel);
        if let Some(ino) = guard.path_to_ino.remove(&rel) {
            guard.ino_to_path.remove(&ino);
        }
        for root in guard.staging_roots().into_iter().map(Path::to_path_buf).collect::<Vec<_>>() {
            let mut sd = root;
            for c in rel.split('/').filter(|s| !s.is_empty()) {
                sd.push(c);
            }
            if sd.is_dir() {
                let _ = fs::remove_dir_all(sd);
            }
        }
        let drive = guard.drive_path.clone();
        let mvk = guard.mvk.clone();
        let _ = VaultManager::delete_path(&drive, &mvk, &rel);
        if let Ok(m) = VaultManager::load_manifest(&drive, &mvk) {
            guard.manifest = m;
        }
        guard.init_virtual_dirs();
        guard.bump_change();
        reply.ok();
    }

    fn unlink(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let mut guard = lock_unpoisoned(&self.inner);
        if guard.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let Some(rel) = guard.child_rel(parent, name) else {
            reply.error(libc::ENOENT);
            return;
        };
        if !guard.manifest.contains_key(&rel) && guard.find_staging_file(&rel).is_none() {
            reply.error(libc::ENOENT);
            return;
        }
        let g = guard.write_generations.get(&rel).copied().unwrap_or(0) + 1;
        guard.write_generations.insert(rel.clone(), g);
        guard.dirty_staging.remove(&rel);
        if let Some(ino) = guard.path_to_ino.remove(&rel) {
            guard.ino_to_path.remove(&ino);
        }
        for root in guard.staging_roots().into_iter().map(Path::to_path_buf).collect::<Vec<_>>() {
            let mut sp = root;
            for c in rel.split('/').filter(|s| !s.is_empty()) {
                sp.push(c);
            }
            if sp.is_file() {
                let _ = fs::remove_file(sp);
            }
        }
        let drive = guard.drive_path.clone();
        let mvk = guard.mvk.clone();
        let _ = VaultManager::delete_path(&drive, &mvk, &rel);
        if let Ok(m) = VaultManager::load_manifest(&drive, &mvk) {
            guard.manifest = m;
        }
        guard.init_virtual_dirs();
        guard.bump_change();
        reply.ok();
    }

    fn rename(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        _flags: u32,
        reply: ReplyEmpty,
    ) {
        let mut guard = lock_unpoisoned(&self.inner);
        if guard.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let (Some(old_rel), Some(new_rel)) = (guard.child_rel(parent, name), guard.child_rel(newparent, newname)) else {
            reply.error(libc::EINVAL);
            return;
        };
        if old_rel == new_rel {
            reply.ok();
            return;
        }
        if new_rel.starts_with(&format!("{old_rel}/")) {
            reply.error(libc::EINVAL);
            return;
        }

        let active = guard.all_active_files();
        let old_prefix = format!("{old_rel}/");
        let is_dir = guard.virtual_dirs.contains(&old_rel)
            || guard.find_staging_dir(&old_rel).is_some()
            || active.iter().any(|k| k.starts_with(&old_prefix));
        let is_file = !is_dir && (guard.manifest.contains_key(&old_rel) || guard.find_staging_file(&old_rel).is_some());
        if !is_dir && !is_file {
            reply.error(libc::ENOENT);
            return;
        }

        let drive = guard.drive_path.clone();
        let mvk = guard.mvk.clone();

        let mut pending_reschedules = Vec::new();
        if is_file {
            if guard.virtual_dirs.contains(&new_rel) || active.iter().any(|k| k.starts_with(&format!("{new_rel}/"))) {
                reply.error(libc::EISDIR);
                return;
            }
            if guard.manifest.contains_key(&new_rel) || guard.find_staging_file(&new_rel).is_some() {
                let g = guard.write_generations.get(&new_rel).copied().unwrap_or(0) + 1;
                guard.write_generations.insert(new_rel.clone(), g);
                guard.dirty_staging.remove(&new_rel);
                let _ = VaultManager::delete_path(&drive, &mvk, &new_rel);
                for root in guard.staging_roots().into_iter().map(Path::to_path_buf).collect::<Vec<_>>() {
                    let mut cand = root;
                    for c in new_rel.split('/').filter(|s| !s.is_empty()) {
                        cand.push(c);
                    }
                    if cand.is_file() {
                        let _ = fs::remove_file(cand);
                    }
                }
            }
            let mut moved_stg = None;
            for root in guard.staging_roots().into_iter().map(Path::to_path_buf).collect::<Vec<_>>() {
                let mut old_c = root.clone();
                let mut new_c = root;
                for c in old_rel.split('/').filter(|s| !s.is_empty()) {
                    old_c.push(c);
                }
                for c in new_rel.split('/').filter(|s| !s.is_empty()) {
                    new_c.push(c);
                }
                if old_c.is_file() {
                    if let Some(p) = new_c.parent() {
                        ensure_private_dir(p);
                    }
                    let _ = fs::rename(&old_c, &new_c);
                    moved_stg = Some(new_c);
                }
            }
            let mut has_writer = false;
            let handle_arcs: Vec<(u64, Arc<Mutex<OpenHandle>>)> = guard
                .open_handles
                .iter()
                .map(|(&fh, h)| (fh, h.clone()))
                .collect();
            for (fh, h_arc) in handle_arcs {
                let mut h = lock_unpoisoned(&h_arc);
                if h.rel_path == old_rel {
                    h.rel_path = new_rel.clone();
                    guard.open_handle_rels.insert(fh, new_rel.clone());
                    if let HandleBacking::Staging {
                        ref mut staging_path,
                        writing,
                        ..
                    } = h.backing
                    {
                        if let Some(ref ms) = moved_stg {
                            *staging_path = ms.clone();
                        }
                        if writing {
                            has_writer = true;
                        }
                    }
                } else if h.rel_path == new_rel {
                    if let HandleBacking::Staging { writing: true, .. } = h.backing {
                        has_writer = true;
                    }
                }
            }
            let og = guard.write_generations.get(&old_rel).copied().unwrap_or(0) + 1;
            let ng = guard.write_generations.get(&new_rel).copied().unwrap_or(0) + 1;
            guard.write_generations.insert(old_rel.clone(), og);
            guard.write_generations.insert(new_rel.clone(), ng);
            let was_dirty = guard.dirty_staging.remove(&old_rel)
                || (moved_stg.is_some() && !guard.manifest.contains_key(&old_rel));
            let _ = VaultManager::rename_path(&drive, &mvk, &old_rel, &new_rel);
            if was_dirty {
                if !has_writer {
                    if let Some(ref stg) = moved_stg {
                        if let Some(work) = guard.queue_encrypt_for_staging(&new_rel, stg) {
                            pending_reschedules.push(work);
                        }
                    }
                } else {
                    guard.dirty_staging.insert(new_rel.clone());
                }
            }
        } else {
            if guard.manifest.contains_key(&new_rel) || guard.find_staging_file(&new_rel).is_some() {
                reply.error(libc::ENOTDIR);
                return;
            }
            let new_prefix = format!("{new_rel}/");
            if active.iter().any(|k| k.starts_with(&new_prefix))
                || guard.virtual_dirs.iter().any(|d| d.starts_with(&new_prefix))
            {
                reply.error(libc::ENOTEMPTY);
                return;
            }
            for root in guard.staging_roots().into_iter().map(Path::to_path_buf).collect::<Vec<_>>() {
                let mut old_d = root.clone();
                let mut new_d = root;
                for c in old_rel.split('/').filter(|s| !s.is_empty()) {
                    old_d.push(c);
                }
                for c in new_rel.split('/').filter(|s| !s.is_empty()) {
                    new_d.push(c);
                }
                if old_d.is_dir() {
                    if new_d.is_dir() {
                        let _ = fs::remove_dir(&new_d);
                    }
                    if let Some(p) = new_d.parent() {
                        ensure_private_dir(p);
                    }
                    let _ = fs::rename(&old_d, &new_d);
                }
            }
            if guard.virtual_dirs.contains(&new_rel) {
                let _ = VaultManager::delete_path(&drive, &mvk, &new_rel);
            }
            let moved = VaultManager::rename_path(&drive, &mvk, &old_rel, &new_rel).unwrap_or(0);
            if moved == 0 {
                let _ = VaultManager::create_folder(&drive, &mvk, &new_rel);
            }
            let remapped_inodes: Vec<(String, u64)> = guard
                .path_to_ino
                .iter()
                .filter(|(k, _)| k.starts_with(&old_prefix))
                .map(|(k, &ino)| {
                    let tail = &k[old_prefix.len()..];
                    (format!("{new_prefix}{tail}"), ino)
                })
                .collect();
            let old_keys: Vec<String> = guard
                .path_to_ino
                .keys()
                .filter(|k| k.starts_with(&old_prefix))
                .cloned()
                .collect();
            for k in old_keys {
                guard.path_to_ino.remove(&k);
            }
            for (nk, ino) in remapped_inodes {
                guard.path_to_ino.insert(nk.clone(), ino);
                guard.ino_to_path.insert(ino, nk);
            }
            let mut writer_children: HashSet<String> = HashSet::new();
            let handle_arcs: Vec<(u64, Arc<Mutex<OpenHandle>>)> = guard
                .open_handles
                .iter()
                .map(|(&fh, h)| (fh, h.clone()))
                .collect();
            for (fh, h_arc) in handle_arcs {
                let mut h = lock_unpoisoned(&h_arc);
                if let Some(tail) = h.rel_path.strip_prefix(&old_prefix) {
                    let mapped_rel = format!("{new_prefix}{tail}");
                    h.rel_path = mapped_rel.clone();
                    guard.open_handle_rels.insert(fh, mapped_rel.clone());
                    if let HandleBacking::Staging { writing: true, .. } = h.backing {
                        writer_children.insert(mapped_rel);
                    }
                } else if h.rel_path.starts_with(&new_prefix) {
                    if let HandleBacking::Staging { writing: true, .. } = h.backing {
                        writer_children.insert(h.rel_path.clone());
                    }
                }
            }
            let dirty_children: Vec<String> = guard
                .dirty_staging
                .iter()
                .filter(|k| k.starts_with(&old_prefix))
                .cloned()
                .collect();
            for old_child in dirty_children {
                guard.dirty_staging.remove(&old_child);
                let og = guard.write_generations.get(&old_child).copied().unwrap_or(0) + 1;
                guard.write_generations.insert(old_child.clone(), og);
                let tail = &old_child[old_prefix.len()..];
                let new_child = format!("{new_prefix}{tail}");
                if writer_children.contains(&new_child) {
                    guard.dirty_staging.insert(new_child);
                } else if let Some(stg) = guard.find_staging_file(&new_child) {
                    if let Some(work) = guard.queue_encrypt_for_staging(&new_child, &stg) {
                        pending_reschedules.push(work);
                    }
                }
            }
        }

        if let Some(ino) = guard.path_to_ino.remove(&old_rel) {
            guard.path_to_ino.insert(new_rel.clone(), ino);
            guard.ino_to_path.insert(ino, new_rel.clone());
        }
        if let Ok(m) = VaultManager::load_manifest(&drive, &mvk) {
            guard.manifest = m;
        }
        guard.init_virtual_dirs();
        guard.bump_change();
        drop(guard);
        for (r, sp, mt, gen) in pending_reschedules {
            self.schedule_async_encrypt(r, sp, mt, gen);
        }
        reply.ok();
    }

    fn open(&mut self, _req: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        let acc = flags & libc::O_ACCMODE;
        let wants_write = acc != libc::O_RDONLY || (flags & (libc::O_CREAT | libc::O_TRUNC | libc::O_APPEND)) != 0;
        let trunc = (flags & libc::O_TRUNC) != 0;

        enum OpenPlan {
            Staged(PathBuf),
            Stream {
                rel: String,
                drive_path: PathBuf,
                mvk: SecretKey,
                rec: FileRecord,
            },
            Materialize {
                rel: String,
                drive_path: PathBuf,
                mvk: SecretKey,
                rec: FileRecord,
                target: PathBuf,
            },
        }

        let (rel, plan) = {
            let guard = lock_unpoisoned(&self.inner);
            if guard.read_only && wants_write {
                reply.error(libc::EROFS);
                return;
            }
            let Some(rel) = guard.ino_to_path.get(&ino).cloned() else {
                reply.error(libc::ENOENT);
                return;
            };
            if let Some(p) = guard.find_staging_file(&rel) {
                if wants_write && trunc {
                    let _ = File::create(&p);
                    ensure_private_file(&p);
                }
                (rel, OpenPlan::Staged(p))
            } else if let Some(rec) = guard.manifest.get(&rel).cloned() {
                if !wants_write {
                    (
                        rel.clone(),
                        OpenPlan::Stream {
                            rel,
                            drive_path: guard.drive_path.clone(),
                            mvk: guard.mvk.clone(),
                            rec,
                        },
                    )
                } else if trunc {
                    let p = guard.staging_path(&rel, true, false);
                    if File::create(&p).is_err() {
                        reply.error(libc::EIO);
                        return;
                    }
                    ensure_private_file(&p);
                    (rel, OpenPlan::Staged(p))
                } else {
                    let use_disk = guard.ram_limit > 0 && rec.size > guard.ram_limit;
                    let target = guard.staging_path(&rel, true, use_disk);
                    (
                        rel.clone(),
                        OpenPlan::Materialize {
                            rel,
                            drive_path: guard.drive_path.clone(),
                            mvk: guard.mvk.clone(),
                            rec,
                            target,
                        },
                    )
                }
            } else {
                reply.error(libc::ENOENT);
                return;
            }
        };

        match plan {
            OpenPlan::Stream {
                rel,
                drive_path,
                mvk,
                rec,
            } => {
                let Ok(enc_p) = VaultManager::resolve_encrypted_path(&drive_path, &rec, &rel) else {
                    reply.error(libc::EIO);
                    return;
                };
                let Ok(fk) = derive_file_key(&mvk, &rec.file_id) else {
                    reply.error(libc::EIO);
                    return;
                };
                let Ok(reader) = VaultStreamReader::open(&enc_p, &fk, rec.size) else {
                    reply.error(libc::EIO);
                    return;
                };
                let mut guard = lock_unpoisoned(&self.inner);
                let fh = guard.alloc_fh(rel, HandleBacking::Stream(reader));
                reply.opened(fh, 0);
            }
            OpenPlan::Staged(staging_path) => {
                let Ok(file) = OpenOptions::new()
                    .read(true)
                    .write(wants_write)
                    .mode(0o600)
                    .open(&staging_path)
                else {
                    reply.error(libc::EIO);
                    return;
                };
                let mut guard = lock_unpoisoned(&self.inner);
                let fh = guard.alloc_fh(
                    rel,
                    HandleBacking::Staging {
                        file,
                        staging_path,
                        writing: wants_write,
                    },
                );
                reply.opened(fh, 0);
            }
            OpenPlan::Materialize {
                rel,
                drive_path,
                mvk,
                rec,
                target,
            } => {
                let staging_path = match self.materialize_to_staging(&drive_path, &mvk, &rec, &rel, &target) {
                    Ok(p) => p,
                    Err(err) => {
                        reply.error(err);
                        return;
                    }
                };
                let Ok(file) = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .mode(0o600)
                    .open(&staging_path)
                else {
                    reply.error(libc::EIO);
                    return;
                };
                let mut guard = lock_unpoisoned(&self.inner);
                let fh = guard.alloc_fh(
                    rel,
                    HandleBacking::Staging {
                        file,
                        staging_path,
                        writing: true,
                    },
                );
                reply.opened(fh, 0);
            }
        }
    }

    fn create(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        _flags: i32,
        reply: ReplyCreate,
    ) {
        let mut guard = lock_unpoisoned(&self.inner);
        if guard.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let Some(rel) = guard.child_rel(parent, name) else {
            reply.error(libc::EINVAL);
            return;
        };
        let staging_path = guard.staging_path(&rel, true, false);
        let file = match OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&staging_path)
        {
            Ok(f) => f,
            Err(_) => {
                reply.error(libc::EIO);
                return;
            }
        };
        ensure_private_file(&staging_path);
        let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
        for i in 1..parts.len() {
            guard.virtual_dirs.insert(parts[..i].join("/"));
        }
        let fh = guard.alloc_fh(
            rel.clone(),
            HandleBacking::Staging {
                file,
                staging_path,
                writing: true,
            },
        );
        guard.bump_change();
        match guard.getattr_for_rel(&rel) {
            Some(attr) => reply.created(&TTL, &attr, 0, fh, 0),
            None => reply.error(libc::EIO),
        }
    }

    fn read(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        if offset < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        let handle_arc = {
            let guard = lock_unpoisoned(&self.inner);
            guard.open_handles.get(&fh).cloned()
        };
        let Some(handle_arc) = handle_arc else {
            reply.error(libc::EBADF);
            return;
        };
        let read_sz = (size as usize).min(16 * 1024 * 1024);
        let mut h = lock_unpoisoned(&handle_arc);
        match h.backing {
            HandleBacking::Stream(ref mut reader) => match reader.read_at(offset as u64, read_sz) {
                Ok(data) => reply.data(&data),
                Err(_) => reply.error(libc::EIO),
            },
            HandleBacking::Staging { ref mut file, .. } => {
                if file.seek(SeekFrom::Start(offset as u64)).is_err() {
                    reply.error(libc::EIO);
                    return;
                }
                let mut buf = vec![0u8; read_sz];
                match file.read(&mut buf) {
                    Ok(n) => reply.data(&buf[..n]),
                    Err(_) => reply.error(libc::EIO),
                }
            }
        }
    }

    fn write(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        if offset < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        let handle_arc = {
            let mut guard = lock_unpoisoned(&self.inner);
            if guard.read_only {
                reply.error(libc::EROFS);
                return;
            }
            if !guard.open_handles.contains_key(&fh) {
                reply.error(libc::EBADF);
                return;
            }
            let end_pos = (offset as u64).saturating_add(data.len() as u64);
            guard.maybe_spill_to_disk(fh, end_pos);
            guard.open_handles.get(&fh).cloned()
        };
        let Some(handle_arc) = handle_arc else {
            reply.error(libc::EBADF);
            return;
        };
        let mut h = lock_unpoisoned(&handle_arc);
        match h.backing {
            HandleBacking::Staging {
                ref mut file,
                ref mut writing,
                ..
            } => {
                *writing = true;
                if file.seek(SeekFrom::Start(offset as u64)).is_err() {
                    reply.error(libc::EIO);
                    return;
                }
                match file.write(data) {
                    Ok(n) => reply.written(n as u32),
                    Err(_) => reply.error(libc::EIO),
                }
            }
            HandleBacking::Stream(_) => reply.error(libc::EBADF),
        }
    }

    fn release(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        _flags: i32,
        _lock_owner: Option<u64>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        let work = {
            let mut guard = lock_unpoisoned(&self.inner);
            guard.open_handle_rels.remove(&fh);
            let Some(handle_arc) = guard.open_handles.remove(&fh) else {
                reply.ok();
                return;
            };
            let mut h = lock_unpoisoned(&handle_arc);
            let rel_path = h.rel_path.clone();
            match h.backing {
                HandleBacking::Staging {
                    ref mut file,
                    ref staging_path,
                    writing,
                } => {
                    let _ = file.flush();
                    let stg_clone = staging_path.clone();
                    drop(h);
                    drop(handle_arc);
                    if writing && stg_clone.is_file() && !guard.read_only {
                        guard.queue_encrypt_for_staging(&rel_path, &stg_clone)
                    } else {
                        let still_open = guard.open_handle_rels.values().any(|r| r == &rel_path);
                        if !still_open
                            && !guard.dirty_staging.contains(&rel_path)
                            && guard.manifest.contains_key(&rel_path)
                            && stg_clone.is_file()
                        {
                            let roots: Vec<PathBuf> = guard
                                .staging_roots()
                                .into_iter()
                                .map(Path::to_path_buf)
                                .collect();
                            let _ = fs::remove_file(&stg_clone);
                            cleanup_empty_staging_parents(&roots, &stg_clone);
                        }
                        None
                    }
                }
                HandleBacking::Stream(_) => {
                    drop(h);
                    drop(handle_arc);
                    None
                }
            }
        };

        if let Some((rel, stg_path, mtime, gen)) = work {
            self.schedule_async_encrypt(rel, stg_path, mtime, gen);
        }
        reply.ok();
    }

    fn statfs(&mut self, _req: &Request<'_>, _ino: u64, reply: ReplyStatfs) {
        let drive_str = {
            let guard = lock_unpoisoned(&self.inner);
            guard.drive_path.to_string_lossy().into_owned()
        };
        let Ok(cstr) = std::ffi::CString::new(drive_str) else {
            reply.error(libc::EIO);
            return;
        };
        let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(cstr.as_ptr(), &mut vfs) } == 0 {
            reply.statfs(
                vfs.f_blocks,
                vfs.f_bfree,
                vfs.f_bavail,
                vfs.f_files,
                vfs.f_ffree,
                vfs.f_bsize as u32,
                vfs.f_namemax as u32,
                vfs.f_frsize as u32,
            );
        } else {
            reply.error(libc::EIO);
        }
    }
}

struct ActiveMount {
    mountpoint: PathBuf,
    inner: Arc<Mutex<FsInner>>,
    tracker: FlushTracker,
    session: Option<BackgroundSession>,
}

static ACTIVE_MOUNT: LazyLock<Mutex<Option<ActiveMount>>> = LazyLock::new(|| Mutex::new(None));

pub struct VaultMountService;

impl VaultMountService {
    pub fn default_mountpoint(drive_path: &Path) -> PathBuf {
        drive_path.join("Vault_Unlocked")
    }

    pub fn get_flush_status() -> FlushStatus {
        let tracker = {
            let guard = lock_unpoisoned(&ACTIVE_MOUNT);
            guard.as_ref().map(|m| m.tracker.clone())
        };
        if let Some(t) = tracker {
            return t.status();
        }
        FlushStatus {
            is_flushing: false,
            progress_pct: 100.0,
            pending_chunks: 0,
            active_files: 0,
        }
    }

    pub fn update_ram_limit(limit_mb: u64) {
        let guard = lock_unpoisoned(&ACTIVE_MOUNT);
        if let Some(m) = guard.as_ref() {
            CryptonFS::update_ram_limit(&m.inner, limit_mb);
        }
    }

    pub fn reload_manifest() {
        let guard = lock_unpoisoned(&ACTIVE_MOUNT);
        if let Some(m) = guard.as_ref() {
            let mut inner = lock_unpoisoned(&m.inner);
            if let Ok(manifest) = VaultManager::load_manifest(&inner.drive_path, &inner.mvk) {
                inner.manifest = manifest;
                inner.init_virtual_dirs();

                let roots: Vec<PathBuf> = inner
                    .staging_roots()
                    .into_iter()
                    .map(Path::to_path_buf)
                    .collect();
                let mut stale_files = Vec::new();
                for root in &roots {
                    if root.is_dir() {
                        let mut stack = vec![root.clone()];
                        while let Some(dir) = stack.pop() {
                            if let Ok(rd) = fs::read_dir(&dir) {
                                for ent in rd.flatten() {
                                    let p = ent.path();
                                    if p.is_dir() {
                                        stack.push(p);
                                    } else if p.is_file() {
                                        if let Ok(rel_p) = p.strip_prefix(root) {
                                            let rel = rel_p.to_string_lossy().replace('\\', "/");
                                            let in_use = inner.open_handle_rels.values().any(|r| r == &rel);
                                            if !in_use
                                                && !inner.dirty_staging.contains(&rel)
                                                && !inner.manifest.contains_key(&rel)
                                            {
                                                stale_files.push(p);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                for p in stale_files {
                    let _ = fs::remove_file(&p);
                    cleanup_empty_staging_parents(&roots, &p);
                }

                let active = inner.all_active_files();
                let dead_inos: Vec<(String, u64)> = inner
                    .path_to_ino
                    .iter()
                    .filter(|(rel, &ino)| {
                        ino != FUSE_ROOT_ID
                            && !rel.is_empty()
                            && !active.contains(*rel)
                            && !inner.virtual_dirs.contains(*rel)
                    })
                    .map(|(rel, &ino)| (rel.clone(), ino))
                    .collect();
                for (rel, ino) in dead_inos {
                    inner.path_to_ino.remove(&rel);
                    inner.ino_to_path.remove(&ino);
                }

                inner.bump_change();
            }
        }
    }

    pub fn recover_stale_mount(mountpoint: &Path, drive_path: &Path) {
        for cmd_args in [
            vec!["fusermount3", "-u"],
            vec!["fusermount3", "-u", "-z"],
            vec!["fusermount", "-u"],
            vec!["fusermount", "-u", "-z"],
        ] {
            let _ = Command::new(cmd_args[0])
                .args(&cmd_args[1..])
                .arg(mountpoint)
                .output();
        }
        let hash_hex = hex::encode(Sha256::digest(drive_path.to_string_lossy().as_bytes()));
        let drive_hash = &hash_hex[..10];
        let shm = PathBuf::from(format!("/dev/shm/crypton_{drive_hash}"));
        if shm.is_dir() {
            let _ = fs::remove_dir_all(shm);
        }
        let tmp_root = VaultManager::get_crypton_dir(drive_path).join("tmp");
        if tmp_root.is_dir() {
            if let Ok(rd) = fs::read_dir(&tmp_root) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_dir() {
                        let name = ent.file_name().to_string_lossy().into_owned();
                        if name.starts_with("stg_") {
                            let _ = fs::remove_dir_all(p);
                        }
                    }
                }
            }
        }
    }

    pub fn mount(
        drive_path: &Path,
        mvk: SecretKey,
        mountpoint: Option<&Path>,
        read_only: bool,
    ) -> crypton_core::Result<PathBuf> {
        let mp = mountpoint
            .map(Path::to_path_buf)
            .unwrap_or_else(|| Self::default_mountpoint(drive_path));

        Self::unmount(&mp);
        Self::recover_stale_mount(&mp, drive_path);
        fs::create_dir_all(&mp)?;

        let fs = CryptonFS::new(drive_path, mvk, None, read_only)?;
        let (shared, tracker) = fs.clone_shared();
        let mut opts = vec![MountOption::FSName("crypton".to_string())];
        if read_only {
            opts.push(MountOption::RO);
        }

        let session = fuser::spawn_mount2(fs, &mp, &opts)
            .map_err(|e| VaultError::Other(format!("Failed to mount FUSE at {}: {e}", mp.display())))?;

        let mut guard = lock_unpoisoned(&ACTIVE_MOUNT);
        *guard = Some(ActiveMount {
            mountpoint: mp.clone(),
            inner: shared,
            tracker,
            session: Some(session),
        });
        Ok(mp)
    }

    pub fn unmount(mountpoint: &Path) -> bool {
        let active = {
            let mut guard = lock_unpoisoned(&ACTIVE_MOUNT);
            guard.take()
        };
        if let Some(mut m) = active {
            drop(m.session.take());
            CryptonFS::cleanup_inner(&m.inner, &m.tracker);
            let _ = fs::remove_dir(&m.mountpoint);
        }
        for cmd_args in [
            vec!["fusermount3", "-u"],
            vec!["fusermount3", "-u", "-z"],
            vec!["fusermount", "-u"],
        ] {
            if let Ok(out) = Command::new(cmd_args[0])
                .args(&cmd_args[1..])
                .arg(mountpoint)
                .output()
            {
                if out.status.success() {
                    break;
                }
            }
        }
        if mountpoint.is_dir() {
            let _ = fs::remove_dir(mountpoint);
        }
        true
    }
}
