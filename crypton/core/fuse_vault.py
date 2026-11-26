import os
import sys
import errno
import time
import uuid
import stat
import shutil
import hashlib
import threading
import subprocess
import concurrent.futures
from typing import Dict, Any, Optional

try:
    from fuse import FUSE, FuseOSError, Operations
except ImportError:
    FUSE = None
    FuseOSError = Exception
    Operations = object

from crypton.core.vault import VaultManager, VaultError
from crypton.core.crypto import derive_file_key, encrypt_file, decrypt_file, FlushTracker, CHUNK_SIZE


DEFAULT_RAM_LIMIT_MB = 32


class CryptonFS(Operations):
    """High-speed transparent on-the-fly FUSE filesystem for Crypton Vault."""

    def __init__(self, drive_path: str, mvk: bytes, ram_limit_mb: Optional[int] = None, read_only: bool = False):
        self.drive_path = drive_path
        self.mvk = mvk
        self.read_only = bool(read_only)
        self.tracker = FlushTracker()
        self.tmp_dir = os.path.join(drive_path, ".crypton", "tmp")
        os.makedirs(self.tmp_dir, exist_ok=True)

        if ram_limit_mb is None:
            settings = VaultManager.get_settings(drive_path)
            ram_limit_mb = settings.get("ram_limit_mb", DEFAULT_RAM_LIMIT_MB)
        self.ram_limit = int(ram_limit_mb) * 1024 * 1024

        drive_hash = hashlib.sha256(drive_path.encode()).hexdigest()[:10]
        # High-speed RAM staging cache (/dev/shm) to eliminate USB flash bottlenecks
        if os.path.isdir("/dev/shm"):
            self.staging_dir = f"/dev/shm/crypton_{drive_hash}"
        else:
            self.staging_dir = os.path.join(self.tmp_dir, f"stg_{drive_hash}")
        os.makedirs(self.staging_dir, exist_ok=True)

        self.manifest = VaultManager._load_manifest(drive_path, mvk)
        self.virtual_dirs = set()
        self._init_virtual_dirs()

        self._fh_counter = 1
        self._open_handles = {}  # fh -> dict(fd=..., path=..., mode=..., staging_path=...)
        self._lock = threading.RLock()
        self._change_seq = 0
        self._write_generations: Dict[str, int] = {}

        # Multi-threaded background encryption pool to write to USB without stalling user I/O
        self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=4)
        self._pending_tasks = set()

        # Debounced manifest writes
        self._manifest_dirty = False
        self._last_manifest_save = time.time()
        self._manifest_write_count = 0

    def update_ram_limit(self, limit_mb: int):
        """Update RAM staging threshold dynamically."""
        self.ram_limit = int(limit_mb) * 1024 * 1024

    def _clean_path(self, path: str) -> str:
        return path.replace("\\", "/").strip("/")

    def _staging_path(self, rel: str, create_parent: bool = False) -> str:
        clean = self._clean_path(rel)
        target = os.path.join(self.staging_dir, *clean.split("/")) if clean else self.staging_dir
        if create_parent and clean:
            os.makedirs(os.path.dirname(target), exist_ok=True)
        return target

    def _get_file_staging_path(self, rel: str) -> str:
        return self._staging_path(rel, create_parent=True)

    def _wait_pending_tasks(self) -> None:
        with self._lock:
            pending = list(self._pending_tasks)
        if pending:
            concurrent.futures.wait(pending)

    def _get_all_active_files(self) -> set:
        active = set(self.manifest.keys())
        if os.path.isdir(self.staging_dir):
            for root, _, files in os.walk(self.staging_dir):
                for f in files:
                    full = os.path.join(root, f)
                    rel = os.path.relpath(full, self.staging_dir).replace("\\", "/")
                    active.add(rel)
        return active

    def flush_manifest(self, force: bool = False):
        """Debounced flush of manifest to flash storage."""
        with VaultManager._get_vault_lock(self.drive_path), self._lock:
            if not self._manifest_dirty:
                return
            now = time.time()
            if force or self._manifest_write_count >= 15 or (now - self._last_manifest_save > 1.5):
                VaultManager._save_manifest(self.drive_path, self.mvk, self.manifest)
                self._manifest_dirty = False
                self._last_manifest_save = now
                self._manifest_write_count = 0

    def cleanup(self):
        """Wait for pending background encryptions, flush manifest, and clean staging cache."""
        # Wait for all background encryption tasks to complete
        self._executor.shutdown(wait=True)
        self.flush_manifest(force=True)
        if self.staging_dir and os.path.isdir(self.staging_dir):
            try:
                shutil.rmtree(self.staging_dir, ignore_errors=True)
            except OSError:
                pass

    def _init_virtual_dirs(self):
        """Pre-populate virtual directories from manifest file paths and dirs.enc."""
        self.virtual_dirs = set()
        for rel in self.manifest.keys():
            parts = rel.strip("/").split("/")
            for i in range(1, len(parts)):
                self.virtual_dirs.add("/" + "/".join(parts[:i]))
        for d in VaultManager._load_dirs(self.drive_path, self.mvk):
            clean = d.strip("/")
            if clean:
                parts = clean.split("/")
                for i in range(1, len(parts) + 1):
                    self.virtual_dirs.add("/" + "/".join(parts[:i]))

    def reload_manifest(self):
        """Synchronize in-memory FUSE manifest, dirs, and staging cache after GUI operations."""
        with VaultManager._get_vault_lock(self.drive_path), self._lock:
            old_manifest = self.manifest
            new_manifest = VaultManager._load_manifest(self.drive_path, self.mvk)
            open_writing = {
                h["path"] for h in self._open_handles.values() if h.get("writing")
            }
            changed_or_removed = (
                set(old_manifest.keys()) - set(new_manifest.keys())
            ) | {
                k for k, rec in new_manifest.items()
                if k in old_manifest and old_manifest[k].get("file_id") != rec.get("file_id")
            }
            for rel_p in changed_or_removed:
                if rel_p in open_writing:
                    continue
                self._write_generations[rel_p] = self._write_generations.get(rel_p, 0) + 1
                stg = self._staging_path(rel_p, create_parent=False)
                if os.path.isfile(stg):
                    try:
                        os.remove(stg)
                    except OSError:
                        pass

            self.manifest = new_manifest
            self._init_virtual_dirs()
            if os.path.isdir(self.staging_dir):
                for root, dirs, _ in os.walk(self.staging_dir, topdown=False):
                    for d in dirs:
                        full_d = os.path.join(root, d)
                        rel_d = os.path.relpath(full_d, self.staging_dir).replace("\\", "/")
                        if ("/" + rel_d) not in self.virtual_dirs:
                            try:
                                if not os.listdir(full_d):
                                    os.rmdir(full_d)
                            except OSError:
                                pass
            self._manifest_dirty = False
            self._change_seq += 1

    # ================= FILESYSTEM METADATA =================
    def statfs(self, path: str):
        st = os.statvfs(self.drive_path)
        return {
            key: getattr(st, key)
            for key in (
                "f_bavail",
                "f_bfree",
                "f_blocks",
                "f_bsize",
                "f_favail",
                "f_ffree",
                "f_files",
                "f_flag",
                "f_frsize",
                "f_namemax",
            )
        }

    def getattr(self, path: str, fh=None):
        rel = self._clean_path(path)
        norm_path = "/" if not rel else "/" + rel

        with self._lock:
            stg = self._staging_path(rel, create_parent=False)
            if rel and os.path.isfile(stg):
                try:
                    st = os.stat(stg)
                    return {
                        "st_mode": stat.S_IFREG | 0o644,
                        "st_nlink": 1,
                        "st_size": st.st_size,
                        "st_ctime": st.st_ctime,
                        "st_mtime": st.st_mtime,
                        "st_atime": st.st_atime,
                    }
                except OSError:
                    pass

            if rel and rel in self.manifest:
                rec = self.manifest[rel]
                mtime = rec.get("mtime", time.time())
                size = rec.get("size", 0)
                return {
                    "st_mode": stat.S_IFREG | 0o644,
                    "st_nlink": 1,
                    "st_size": size,
                    "st_ctime": mtime,
                    "st_mtime": mtime,
                    "st_atime": mtime,
                }

            prefix = rel + "/" if rel else ""
            if (
                norm_path == "/"
                or norm_path in self.virtual_dirs
                or (rel and os.path.isdir(stg))
                or any(k.startswith(prefix) for k in self._get_all_active_files())
            ):
                now = time.time()
                return {
                    "st_mode": stat.S_IFDIR | 0o755,
                    "st_nlink": 2,
                    "st_size": 4096,
                    "st_ctime": now,
                    "st_mtime": now,
                    "st_atime": now,
                }

        raise FuseOSError(errno.ENOENT)

    def readdir(self, path: str, fh):
        dirents = [".", ".."]
        clean = self._clean_path(path)
        prefix = clean + "/" if clean else ""

        with self._lock:
            seen_children = set()
            for rel in self._get_all_active_files():
                if not prefix or rel.startswith(prefix):
                    remainder = rel[len(prefix):]
                    parts = remainder.split("/")
                    first_part = parts[0]
                    if first_part and first_part not in seen_children:
                        seen_children.add(first_part)
                        dirents.append(first_part)

            for vdir in self.virtual_dirs:
                vclean = self._clean_path(vdir)
                if not prefix or vclean.startswith(prefix):
                    remainder = vclean[len(prefix):]
                    parts = remainder.split("/")
                    first_part = parts[0]
                    if first_part and first_part not in seen_children:
                        seen_children.add(first_part)
                        dirents.append(first_part)

        return dirents

    def mkdir(self, path: str, mode):
        if self.read_only:
            raise FuseOSError(errno.EROFS)
        clean = self._clean_path(path)
        if not clean:
            return 0
        with VaultManager._get_vault_lock(self.drive_path), self._lock:
            parts = clean.split("/")
            for i in range(1, len(parts) + 1):
                self.virtual_dirs.add("/" + "/".join(parts[:i]))
            stg = self._staging_path(clean, create_parent=True)
            os.makedirs(stg, exist_ok=True)
            VaultManager.create_folder(self.drive_path, self.mvk, clean)
            self._change_seq += 1
        return 0

    def rmdir(self, path: str):
        if self.read_only:
            raise FuseOSError(errno.EROFS)
        rel = self._clean_path(path)
        if not rel:
            raise FuseOSError(errno.EACCES)
        norm_path = "/" + rel
        prefix = rel + "/"
        dir_prefix = norm_path + "/"
        with VaultManager._get_vault_lock(self.drive_path), self._lock:
            stg_dir = self._staging_path(rel, create_parent=False)
            exists = norm_path in self.virtual_dirs or os.path.isdir(stg_dir) or any(
                k.startswith(prefix) for k in self._get_all_active_files()
            )
            if not exists:
                raise FuseOSError(errno.ENOENT)
            has_children = any(k.startswith(prefix) for k in self._get_all_active_files()) or any(
                d.startswith(dir_prefix) for d in self.virtual_dirs
            )
            if has_children:
                raise FuseOSError(errno.ENOTEMPTY)
            self.virtual_dirs.discard(norm_path)
            if os.path.isdir(stg_dir):
                try:
                    os.rmdir(stg_dir)
                except OSError:
                    shutil.rmtree(stg_dir, ignore_errors=True)
            VaultManager.delete_path(self.drive_path, self.mvk, rel)
            self.manifest = VaultManager._load_manifest(self.drive_path, self.mvk)
            self._init_virtual_dirs()
            self._manifest_dirty = False
            self._change_seq += 1
        return 0

    def unlink(self, path: str):
        if self.read_only:
            raise FuseOSError(errno.EROFS)
        rel = self._clean_path(path)
        with VaultManager._get_vault_lock(self.drive_path), self._lock:
            stg = self._staging_path(rel, create_parent=False)
            if rel not in self.manifest and not os.path.isfile(stg):
                raise FuseOSError(errno.ENOENT)
            self._write_generations[rel] = self._write_generations.get(rel, 0) + 1
            if os.path.isfile(stg):
                try:
                    os.remove(stg)
                except OSError:
                    pass
            VaultManager.delete_path(self.drive_path, self.mvk, rel)
            self.manifest = VaultManager._load_manifest(self.drive_path, self.mvk)
            self._init_virtual_dirs()
            self._manifest_dirty = False
            self._change_seq += 1
        return 0

    def rename(self, old: str, new: str):
        if self.read_only:
            raise FuseOSError(errno.EROFS)
        old_rel = self._clean_path(old)
        new_rel = self._clean_path(new)
        if not old_rel or not new_rel:
            raise FuseOSError(errno.EINVAL)
        if old_rel == new_rel:
            return 0
        if new_rel.startswith(old_rel + "/"):
            raise FuseOSError(errno.EINVAL)

        self._wait_pending_tasks()
        with VaultManager._get_vault_lock(self.drive_path), self._lock:
            old_stg = self._staging_path(old_rel, create_parent=False)
            new_stg = self._staging_path(new_rel, create_parent=False)
            old_norm = "/" + old_rel
            active = self._get_all_active_files()
            old_prefix = old_rel + "/"

            is_dir = (
                old_norm in self.virtual_dirs
                or os.path.isdir(old_stg)
                or any(k.startswith(old_prefix) for k in active)
            )
            is_file = not is_dir and (old_rel in self.manifest or os.path.isfile(old_stg))
            if not is_dir and not is_file:
                raise FuseOSError(errno.ENOENT)

            if is_file:
                if ("/" + new_rel) in self.virtual_dirs or any(k.startswith(new_rel + "/") for k in active):
                    raise FuseOSError(errno.EISDIR)
                # POSIX rename atomically replaces an existing destination file
                if new_rel in self.manifest or os.path.isfile(new_stg):
                    self._write_generations[new_rel] = self._write_generations.get(new_rel, 0) + 1
                    VaultManager.delete_path(self.drive_path, self.mvk, new_rel)
                    if os.path.isfile(new_stg):
                        try:
                            os.remove(new_stg)
                        except OSError:
                            pass
                if os.path.isfile(old_stg):
                    os.makedirs(os.path.dirname(new_stg), exist_ok=True)
                    os.replace(old_stg, new_stg)
                for h in self._open_handles.values():
                    if h.get("path") == old_rel:
                        h["path"] = new_rel
                        h["staging_path"] = new_stg
                self._write_generations[old_rel] = self._write_generations.get(old_rel, 0) + 1
                self._write_generations[new_rel] = self._write_generations.get(new_rel, 0) + 1
                VaultManager.rename_path(self.drive_path, self.mvk, old_rel, new_rel)
            else:
                if new_rel in self.manifest or os.path.isfile(new_stg):
                    raise FuseOSError(errno.ENOTDIR)
                new_prefix = new_rel + "/"
                new_dir_prefix = "/" + new_rel + "/"
                if any(k.startswith(new_prefix) for k in active) or any(
                    d.startswith(new_dir_prefix) for d in self.virtual_dirs
                ):
                    raise FuseOSError(errno.ENOTEMPTY)
                # Moving/renaming directory tree
                if os.path.isdir(old_stg):
                    if os.path.isdir(new_stg) and not os.listdir(new_stg):
                        os.rmdir(new_stg)
                    os.makedirs(os.path.dirname(new_stg), exist_ok=True)
                    os.replace(old_stg, new_stg)
                for h in self._open_handles.values():
                    hp = h.get("path", "")
                    if hp.startswith(old_prefix):
                        mapped = f"{new_rel}/{hp[len(old_prefix):]}"
                        h["path"] = mapped
                        h["staging_path"] = self._staging_path(mapped, create_parent=False)
                for k in list(active):
                    if k.startswith(old_prefix):
                        self._write_generations[k] = self._write_generations.get(k, 0) + 1
                if ("/" + new_rel) in self.virtual_dirs:
                    VaultManager.delete_path(self.drive_path, self.mvk, new_rel)
                moved = VaultManager.rename_path(self.drive_path, self.mvk, old_rel, new_rel)
                if moved == 0:
                    VaultManager.create_folder(self.drive_path, self.mvk, new_rel)

            self.manifest = VaultManager._load_manifest(self.drive_path, self.mvk)
            self._init_virtual_dirs()
            self._manifest_dirty = False
            self._change_seq += 1
        return 0

    # ================= FILE READ / WRITE OPERATIONS =================
    def open(self, path: str, flags):
        acc_mode = flags & os.O_ACCMODE
        wants_write = acc_mode != os.O_RDONLY or bool(flags & (os.O_CREAT | os.O_TRUNC | os.O_APPEND))
        if self.read_only and wants_write:
            raise FuseOSError(errno.EROFS)
        rel = self._clean_path(path)
        staging_path = self._staging_path(rel, create_parent=False)

        with self._lock:
            exists_staged = os.path.isfile(staging_path)
            exists_manifest = rel in self.manifest
            if not exists_staged and not exists_manifest:
                if not (flags & os.O_CREAT):
                    raise FuseOSError(errno.ENOENT)
                staging_path = self._staging_path(rel, create_parent=True)
                open(staging_path, "wb").close()
            elif not exists_staged and exists_manifest:
                staging_path = self._staging_path(rel, create_parent=True)
                if flags & os.O_TRUNC:
                    open(staging_path, "wb").close()
                else:
                    rec = self.manifest[rel]
                    file_id = rec["file_id"]
                    enc_rel = rec.get("enc_rel_path", file_id)
                    enc_path = os.path.join(VaultManager.get_data_dir(self.drive_path), enc_rel)

                    if not os.path.isfile(enc_path):
                        flat_path = os.path.join(VaultManager.get_data_dir(self.drive_path), file_id)
                        if os.path.isfile(flat_path):
                            enc_path = flat_path

                    if os.path.isfile(enc_path):
                        file_key = derive_file_key(self.mvk, file_id)
                        decrypt_file(enc_path, staging_path, file_key)
                        mtime = rec.get("mtime", time.time())
                        try:
                            os.utime(staging_path, (mtime, mtime))
                        except OSError:
                            pass
                    else:
                        open(staging_path, "wb").close()

            fd = os.open(staging_path, flags, 0o644)
            fh = self._fh_counter
            self._fh_counter += 1
            self._open_handles[fh] = {
                "fd": fd,
                "path": rel,
                "staging_path": staging_path,
                "writing": wants_write,
            }
        return fh

    def create(self, path: str, mode, fi=None):
        if self.read_only:
            raise FuseOSError(errno.EROFS)
        rel = self._clean_path(path)
        staging_path = self._staging_path(rel, create_parent=True)

        with self._lock:
            fd = os.open(staging_path, os.O_RDWR | os.O_CREAT | os.O_TRUNC, mode)
            fh = self._fh_counter
            self._fh_counter += 1
            self._open_handles[fh] = {
                "fd": fd,
                "path": rel,
                "staging_path": staging_path,
                "writing": True,
            }
            parts = rel.split("/")
            for i in range(1, len(parts)):
                self.virtual_dirs.add("/" + "/".join(parts[:i]))
            self._change_seq += 1
        return fh

    def read(self, path: str, size: int, offset: int, fh: int):
        with self._lock:
            h_info = self._open_handles.get(fh)
        if not h_info:
            raise FuseOSError(errno.EBADF)
        os.lseek(h_info["fd"], offset, os.SEEK_SET)
        return os.read(h_info["fd"], size)

    def write(self, path: str, data: bytes, offset: int, fh: int):
        if self.read_only:
            raise FuseOSError(errno.EROFS)
        with self._lock:
            h_info = self._open_handles.get(fh)
            if not h_info:
                raise FuseOSError(errno.EBADF)
            h_info["writing"] = True
            fd = h_info["fd"]
        os.lseek(fd, offset, os.SEEK_SET)
        return os.write(fd, data)

    def truncate(self, path: str, length: int, fh=None):
        if self.read_only:
            raise FuseOSError(errno.EROFS)
        with self._lock:
            if fh is not None and fh in self._open_handles:
                h = self._open_handles[fh]
                h["writing"] = True
                os.ftruncate(h["fd"], length)
            else:
                rel = self._clean_path(path)
                stg = self._staging_path(rel, create_parent=False)
                if not os.path.isfile(stg):
                    if rel not in self.manifest:
                        raise FuseOSError(errno.ENOENT)
                    stg = self._staging_path(rel, create_parent=True)
                    rec = self.manifest[rel]
                    file_id = rec["file_id"]
                    enc_path = os.path.join(VaultManager.get_data_dir(self.drive_path), rec.get("enc_rel_path", file_id))
                    if not os.path.isfile(enc_path):
                        enc_path = os.path.join(VaultManager.get_data_dir(self.drive_path), file_id)
                    if length > 0 and os.path.isfile(enc_path):
                        decrypt_file(enc_path, stg, derive_file_key(self.mvk, file_id))
                    else:
                        open(stg, "wb").close()
                with open(stg, "r+b") as f:
                    f.truncate(length)
        return 0

    def chmod(self, path: str, mode: int):
        if self.read_only:
            raise FuseOSError(errno.EROFS)
        return 0

    def chown(self, path: str, uid: int, gid: int):
        if self.read_only:
            raise FuseOSError(errno.EROFS)
        return 0

    def release(self, path: str, fh: int):
        with self._lock:
            h_info = self._open_handles.pop(fh, None)
        if not h_info:
            return 0

        os.close(h_info["fd"])
        rel = h_info["path"]
        staging_path = h_info["staging_path"]

        if h_info["writing"] and os.path.isfile(staging_path) and not self.read_only:
            try:
                f_size = os.path.getsize(staging_path)
                f_mtime = os.path.getmtime(staging_path)
            except OSError:
                f_size = 0
                f_mtime = time.time()

            # Asynchronous background encryption to USB: caller returns immediately at RAM speed
            num_chunks = max(1, (f_size + CHUNK_SIZE - 1) // CHUNK_SIZE)
            self.tracker.add_work(num_chunks)
            with self._lock:
                gen = self._write_generations.get(rel, 0) + 1
                self._write_generations[rel] = gen
                self._change_seq += 1
                try:
                    task = self._executor.submit(
                        self._async_encrypt_to_usb, rel, staging_path, f_size, f_mtime, gen
                    )
                    self._pending_tasks.add(task)
                    task.add_done_callback(lambda t: self._pending_tasks.discard(t))
                except RuntimeError:
                    # Executor shutting down during unmount; flush synchronously below
                    task = None
            if task is None:
                self._async_encrypt_to_usb(rel, staging_path, f_size, f_mtime, gen)

        return 0

    def _async_encrypt_to_usb(self, rel: str, staging_path: str, f_size: int, f_mtime: float, gen: int):
        if not os.path.isfile(staging_path):
            self.tracker.file_done()
            return

        dst_enc = ""
        try:
            sha256 = hashlib.sha256()
            with open(staging_path, "rb") as f:
                while chunk := f.read(65536):
                    sha256.update(chunk)
            sha_hex = sha256.hexdigest()

            file_id = uuid.uuid4().hex
            enc_rel = VaultManager._get_encrypted_rel_path(self.mvk, rel, file_id)
            dst_enc = os.path.join(VaultManager.get_data_dir(self.drive_path), enc_rel)
            os.makedirs(os.path.dirname(dst_enc), exist_ok=True)
            file_key = derive_file_key(self.mvk, file_id)

            encrypt_file(
                staging_path,
                dst_enc,
                file_key,
                chunk_callback=lambda idx, sz: self.tracker.chunk_done(),
            )

            with VaultManager._get_vault_lock(self.drive_path), self._lock:
                if self._write_generations.get(rel) != gen:
                    if os.path.isfile(dst_enc):
                        try:
                            os.remove(dst_enc)
                        except OSError:
                            pass
                    return

                disk_manifest = VaultManager._load_manifest(self.drive_path, self.mvk)
                old_rec = disk_manifest.get(rel)
                VaultManager._remove_encrypted_block(
                    VaultManager.get_data_dir(self.drive_path),
                    old_rec,
                    exclude_path=dst_enc,
                )

                disk_manifest[rel] = {
                    "file_id": file_id,
                    "enc_rel_path": enc_rel,
                    "rel_path": rel,
                    "size": f_size,
                    "mtime": f_mtime,
                    "sha256": sha_hex,
                    "encrypted_at": time.time(),
                }
                VaultManager._save_manifest(self.drive_path, self.mvk, disk_manifest)
                self.manifest = disk_manifest
                self._init_virtual_dirs()
                self._manifest_dirty = False
                self._change_seq += 1
        except Exception as e:
            if dst_enc and os.path.isfile(dst_enc):
                try:
                    os.remove(dst_enc)
                except OSError:
                    pass
            print(f"[Crypton FUSE Async Encrypt Error] {rel}: {e}", file=sys.stderr)
        finally:
            self.tracker.file_done()

    def get_flush_status(self) -> dict:
        return self.tracker.get_flush_status()


class VaultMountService:
    """Manages background FUSE mount lifecycle."""

    _active_fs: Optional[CryptonFS] = None

    @classmethod
    def update_ram_limit(cls, limit_mb: int):
        """Update active filesystem RAM threshold if mounted."""
        if cls._active_fs:
            cls._active_fs.update_ram_limit(limit_mb)

    @classmethod
    def get_flush_status(cls) -> dict:
        if cls._active_fs:
            return cls._active_fs.get_flush_status()
        return {"is_flushing": False, "progress_pct": 100.0, "pending_chunks": 0, "active_files": 0}

    @classmethod
    def reload_manifest(cls):
        """Refresh active FUSE manifest from disk after GUI mutations."""
        if cls._active_fs:
            cls._active_fs.reload_manifest()

    @classmethod
    def get_change_token(cls):
        """Return monotonic change token for active FUSE mount, if any."""
        if cls._active_fs:
            return (id(cls._active_fs), cls._active_fs._change_seq)
        return None

    @classmethod
    def get_manifest_snapshot(cls) -> Optional[tuple]:
        """Return (manifest_dict, dirs_set) from active FUSE filesystem if mounted."""
        if cls._active_fs:
            fs = cls._active_fs
            with VaultManager._get_vault_lock(fs.drive_path), fs._lock:
                snap_manifest = dict(fs.manifest)
                dirs = {fs._clean_path(d) for d in fs.virtual_dirs if fs._clean_path(d)}
                if os.path.isdir(fs.staging_dir):
                    for root, dirnames, files in os.walk(fs.staging_dir):
                        for dname in dirnames:
                            rel_d = os.path.relpath(os.path.join(root, dname), fs.staging_dir).replace("\\", "/").strip("/")
                            if rel_d:
                                dirs.add(rel_d)
                        for fname in files:
                            full = os.path.join(root, fname)
                            rel = os.path.relpath(full, fs.staging_dir).replace("\\", "/").strip("/")
                            if not rel:
                                continue
                            try:
                                st = os.stat(full)
                                existing = snap_manifest.get(rel)
                                if existing is None or st.st_size != existing.get("size") or st.st_mtime > existing.get("mtime", 0) + 0.01:
                                    snap_manifest[rel] = {"rel_path": rel, "size": st.st_size, "mtime": st.st_mtime}
                                parts = rel.split("/")
                                for i in range(1, len(parts)):
                                    dirs.add("/".join(parts[:i]))
                            except OSError:
                                pass
                return snap_manifest, dirs
        return None

    @staticmethod
    def get_default_mountpoint(drive_path: str) -> str:
        mount_dir = os.path.join(drive_path, "Vault_Unlocked")
        return mount_dir

    @classmethod
    def mount(
        cls,
        drive_path: str,
        mvk: bytes,
        mountpoint: Optional[str] = None,
        read_only: bool = False,
    ) -> tuple[str, threading.Thread]:
        if FUSE is None:
            raise RuntimeError("FUSE is not installed on this system.")

        if not mountpoint:
            mountpoint = cls.get_default_mountpoint(drive_path)

        os.makedirs(mountpoint, exist_ok=True)

        fs = CryptonFS(drive_path, mvk, read_only=read_only)
        cls._active_fs = fs
        mount_error: list[BaseException] = []

        def runner():
            try:
                FUSE(fs, mountpoint, foreground=True, nothreads=True, ro=read_only)
            except BaseException as e:
                mount_error.append(e)
                print(f"[Crypton FUSE Error] {e}", file=sys.stderr)

        t = threading.Thread(target=runner, daemon=True)
        t.start()

        # Wait up to 3 seconds for mount to appear or fail fast on error
        for _ in range(30):
            time.sleep(0.1)
            if os.path.ismount(mountpoint):
                break
            if mount_error or not t.is_alive():
                break

        if not os.path.ismount(mountpoint) and (mount_error or not t.is_alive()):
            cls.unmount(mountpoint)
            err = mount_error[0] if mount_error else RuntimeError("FUSE thread exited without mounting.")
            raise RuntimeError(f"Failed to mount FUSE filesystem at '{mountpoint}': {err}")

        return mountpoint, t

    @classmethod
    def unmount(cls, mountpoint: str) -> bool:
        if cls._active_fs:
            try:
                cls._active_fs.cleanup()
            except Exception as e:
                print(f"[Crypton FUSE Cleanup Error] {e}", file=sys.stderr)
            cls._active_fs = None

        if not mountpoint or not os.path.exists(mountpoint):
            return True

        # Unmount commands: standard unmount followed by lazy unmount (-z) if busy
        cmds = [
            ["fusermount3", "-u", mountpoint],
            ["fusermount3", "-u", "-z", mountpoint],
            ["fusermount", "-u", mountpoint],
            ["fusermount", "-u", "-z", mountpoint],
            ["umount", mountpoint],
            ["umount", "-l", mountpoint],
        ]
        for cmd in cmds:
            try:
                res = subprocess.run(cmd, capture_output=True, timeout=5)
                if res.returncode == 0:
                    break
            except (subprocess.SubprocessError, FileNotFoundError):
                continue

        # Wait up to 3 seconds for OS kernel to release the mount point
        for _ in range(30):
            if not os.path.ismount(mountpoint):
                break
            time.sleep(0.1)

        # Clean empty mountpoint folder with retry delay for kernel release
        for _ in range(15):
            try:
                if os.path.isdir(mountpoint) and not os.listdir(mountpoint):
                    os.rmdir(mountpoint)
                    break
            except OSError:
                pass
            time.sleep(0.1)

        return not os.path.ismount(mountpoint)
