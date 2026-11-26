import os
import sys
import time
import uuid
import shutil
import hashlib
import threading
import subprocess
import concurrent.futures
import io
import mimetypes
import socket
import urllib.error
import urllib.request
from typing import Dict, Any, Optional, Tuple, List, Callable

from wsgidav.dav_provider import DAVProvider, DAVCollection, DAVNonCollection
from wsgidav.dav_error import DAVError, HTTP_FORBIDDEN, HTTP_NOT_FOUND, HTTP_PRECONDITION_FAILED
from wsgidav.wsgidav_app import WsgiDAVApp
from cheroot import wsgi

from crypton.core.vault import VaultManager, VaultError
from crypton.core.crypto import (
    derive_file_key,
    encrypt_file,
    decrypt_file,
    encrypt_stream,
    VaultStreamReader,
    FlushTracker,
    CHUNK_SIZE,
)


DEFAULT_WEBCLIENT_LIMIT_BYTES = 50_000_000


def get_webclient_size_limit_bytes() -> Optional[int]:
    """Query Windows WebClient FileSizeLimitInBytes from HKLM (no admin needed)."""
    if sys.platform != "win32":
        return None
    try:
        import winreg
        key_path = r"SYSTEM\CurrentControlSet\Services\WebClient\Parameters"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
            val, _ = winreg.QueryValueEx(key, "FileSizeLimitInBytes")
            return int(val)
    except Exception:
        return DEFAULT_WEBCLIENT_LIMIT_BYTES


def get_available_drive_letter() -> str:
    """Find the highest available unused drive letter on Windows (prefer Z:, Y:, X:, etc.)."""
    if sys.platform != "win32":
        return "Z:"

    import ctypes
    bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    existing = set()
    for i in range(26):
        if bitmask & (1 << i):
            existing.add(f"{chr(65 + i)}:")

    for letter in ["Z:", "Y:", "X:", "W:", "V:", "U:", "T:", "S:"]:
        if letter not in existing:
            return letter
    return "Z:"


def _get_icon_path() -> Optional[str]:
    """Find absolute path to crypton.ico for Windows Explorer drive icon."""
    candidates = []
    if getattr(sys, "frozen", False):
        base = getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
        candidates.extend([
            os.path.join(base, "crypton.ico"),
            os.path.join(base, "crypton", "assets", "crypton.ico"),
            os.path.join(os.path.dirname(sys.executable), "crypton.ico"),
        ])
    module_dir = os.path.dirname(os.path.abspath(__file__))
    candidates.extend([
        os.path.join(module_dir, "..", "assets", "crypton.ico"),
        os.path.join(module_dir, "..", "..", "crypton.ico"),
        os.path.join(os.getcwd(), "crypton.ico"),
    ])
    for p in candidates:
        abs_p = os.path.abspath(p)
        if os.path.isfile(abs_p):
            return abs_p
    return None


def _find_fastest_staging_root() -> str:
    """Find fastest staging root: checks for RAM disk first (DRIVE_RAMDISK=6 or %RAMDISK%), else %LOCALAPPDATA% / %TEMP%."""
    if sys.platform == "win32":
        try:
            import ctypes
            env_ramdisk = os.environ.get("RAMDISK")
            if env_ramdisk and os.path.isdir(env_ramdisk):
                return env_ramdisk

            for i in range(25, -1, -1):
                letter = f"{chr(65 + i)}:\\"
                if ctypes.windll.kernel32.GetDriveTypeW(letter) == 6:
                    return letter
        except Exception:
            pass

    return os.environ.get("LOCALAPPDATA") or os.environ.get("TEMP") or "C:\\Temp"


class WindowsVaultFS:
    """Zero-privilege transparent virtual drive filesystem for Windows using subst + real-time sync."""

    def __init__(self, drive_path: str, mvk: bytes, ram_limit_mb: Optional[int] = None, target_mountpoint: Optional[str] = None, read_only: bool = False):
        self.drive_path = os.path.abspath(drive_path)
        self.mvk = mvk
        self.read_only = bool(read_only)

        if ram_limit_mb is None:
            settings = VaultManager.get_settings(drive_path)
            ram_limit_mb = settings.get("ram_limit_mb", 32)
        self.ram_limit = int(ram_limit_mb) * 1024 * 1024

        clean_target = (target_mountpoint or "").rstrip("\\/ ")
        # If target is empty or a single drive letter (e.g. "Z:" or "Z")
        if not clean_target or (len(clean_target) in (1, 2) and (clean_target.endswith(":") or len(clean_target) == 1)):
            self.is_drive_letter = True
            letter = clean_target[0].upper() if clean_target else get_available_drive_letter()[0].upper()
            self.drive_letter = f"{letter}:"
            drive_hash = hashlib.sha256(self.drive_path.encode()).hexdigest()[:10]
            staging_base = _find_fastest_staging_root()
            self.staging_dir = os.path.join(
                staging_base,
                "CryptonVault",
                f"vault_{drive_hash}_{uuid.uuid4().hex[:6]}",
            )
        else:
            self.is_drive_letter = False
            self.drive_letter = None
            self.staging_dir = os.path.abspath(target_mountpoint)

        os.makedirs(self.staging_dir, exist_ok=True)

        self.manifest = VaultManager._load_manifest(self.drive_path, self.mvk)
        self._file_state: Dict[str, Tuple[int, float, str]] = {}  # rel_path -> (size, mtime, sha256)
        self._lock = threading.Lock()
        self._change_seq = 0
        self._stop_event = threading.Event()
        self._sync_thread: Optional[threading.Thread] = None
        self.mountpoint: Optional[str] = None

    def update_ram_limit(self, limit_mb: int):
        self.ram_limit = int(limit_mb) * 1024 * 1024

    def populate_initial_state(self):
        """Decrypt existing files from vault into staging directory in parallel for maximum speed."""
        items = list(self.manifest.items())
        if not items:
            return

        def _decrypt_worker(item):
            rel_path, rec = item
            target_file = os.path.join(self.staging_dir, *rel_path.split("/"))
            os.makedirs(os.path.dirname(target_file), exist_ok=True)

            file_id = rec["file_id"]
            enc_rel = rec.get("enc_rel_path", file_id)
            enc_path = os.path.join(VaultManager.get_data_dir(self.drive_path), enc_rel)

            if not os.path.isfile(enc_path):
                flat_path = os.path.join(VaultManager.get_data_dir(self.drive_path), file_id)
                if os.path.isfile(flat_path):
                    enc_path = flat_path

            if os.path.isfile(enc_path):
                file_key = derive_file_key(self.mvk, file_id)
                try:
                    decrypt_file(enc_path, target_file, file_key)
                    mtime = rec.get("mtime", time.time())
                    try:
                        os.utime(target_file, (mtime, mtime))
                    except OSError:
                        pass

                    sz = rec.get("size", os.path.getsize(target_file))
                    # Windows RAM optimization: Pin files <= ram_limit directly in system RAM cache
                    if sys.platform == "win32" and sz <= self.ram_limit:
                        try:
                            import ctypes
                            ctypes.windll.kernel32.SetFileAttributesW(target_file, 0x0100)  # FILE_ATTRIBUTE_TEMPORARY
                        except Exception:
                            pass

                    return (
                        rel_path,
                        sz,
                        os.path.getmtime(target_file),
                    )
                except Exception as e:
                    print(f"[Crypton Warning] Failed to decrypt {rel_path}: {e}", file=sys.stderr)
            return None

        # Use up to 8 parallel workers for concurrent AES-GCM decryption
        max_workers = min(8, max(2, (os.cpu_count() or 4)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            for result in executor.map(_decrypt_worker, items):
                if result:
                    rel_p, sz, mt = result
                    self._file_state[rel_p] = (sz, mt, "")

    @staticmethod
    def _compute_hash(path: str) -> str:
        sha256 = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(65536):
                sha256.update(chunk)
        return sha256.hexdigest()

    @staticmethod
    def _set_drive_label_and_icon(drive_letter: str, label: str = "Crypton Vault"):
        if sys.platform != "win32":
            return
        letter = drive_letter.strip(":\\/ ").upper()
        if not letter or len(letter) != 1:
            return
        try:
            import winreg
            import ctypes
            key_base = rf"Software\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\{letter}"

            # 1. Custom drive label (replaces 'ACER (Z:)' with 'Crypton Vault (Z:)')
            key_label = rf"{key_base}\DefaultLabel"
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_label) as k:
                winreg.SetValueEx(k, "", 0, winreg.REG_SZ, label)

            # 2. Custom copper bank vault icon
            ico = _get_icon_path()
            if ico:
                key_icon = rf"{key_base}\DefaultIcon"
                with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_icon) as k:
                    winreg.SetValueEx(k, "", 0, winreg.REG_SZ, ico)

            # 3. Notify Windows Explorer of the new drive name and icon
            ctypes.windll.shell32.SHChangeNotify(0x00040000, 0x0005, f"{letter}:\\", None)
            ctypes.windll.shell32.SHChangeNotify(0x08000000, 0, None, None)
        except Exception:
            pass

    @staticmethod
    def _remove_drive_label_and_icon(drive_letter: str):
        if sys.platform != "win32":
            return
        letter = drive_letter.strip(":\\/ ").upper()
        if not letter or len(letter) != 1:
            return
        try:
            import winreg
            import ctypes
            key_base = rf"Software\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\{letter}"
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, rf"{key_base}\DefaultLabel")
            except OSError:
                pass
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, rf"{key_base}\DefaultIcon")
            except OSError:
                pass
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key_base)
            except OSError:
                pass
            ctypes.windll.shell32.SHChangeNotify(0x00080000, 0x0005, f"{letter}:\\", None)
            ctypes.windll.shell32.SHChangeNotify(0x08000000, 0, None, None)
        except Exception:
            pass

    def start(self, mountpoint: str):
        """Mount the vault (drive letter via subst or directory) and launch background sync."""
        if self.is_drive_letter:
            self.mountpoint = f"{self.drive_letter}\\"
            letter = self.drive_letter

            self.populate_initial_state()
            self._unsubst(letter)

            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            subprocess.run(["subst", letter, self.staging_dir], check=True, creationflags=flags)
            label = "Crypton Vault (Read-Only)" if self.read_only else "Crypton Vault"
            self._set_drive_label_and_icon(letter, label)
        else:
            self.mountpoint = self.staging_dir
            self.populate_initial_state()

        if not self.read_only:
            self._stop_event.clear()
            self._sync_thread = threading.Thread(target=self._sync_worker, daemon=True)
            self._sync_thread.start()

    def get_flush_status(self) -> dict:
        return {"is_flushing": False, "progress_pct": 100.0, "pending_chunks": 0, "active_files": 0}

    def reload_manifest(self):
        """Sync subst staging manifest after an external Crypton GUI write/delete/rename."""
        with VaultManager._get_vault_lock(self.drive_path), self._lock:
            new_manifest = VaultManager._load_manifest(self.drive_path, self.mvk)
            removed = set(self.manifest.keys()) - set(new_manifest.keys())
            added_or_updated = [
                k for k, rec in new_manifest.items()
                if k not in self.manifest or self.manifest[k].get("file_id") != rec.get("file_id")
            ]
            self.manifest = new_manifest
            for rel_p in removed:
                self._file_state.pop(rel_p, None)
                tgt = os.path.join(self.staging_dir, *rel_p.split("/"))
                if os.path.isfile(tgt):
                    try:
                        os.remove(tgt)
                    except OSError:
                        pass
            for rel_p in added_or_updated:
                rec = new_manifest[rel_p]
                tgt = os.path.join(self.staging_dir, *rel_p.split("/"))
                os.makedirs(os.path.dirname(tgt), exist_ok=True)
                file_id = rec["file_id"]
                enc_rel = rec.get("enc_rel_path", file_id)
                enc_path = os.path.join(VaultManager.get_data_dir(self.drive_path), enc_rel)
                if not os.path.isfile(enc_path):
                    enc_path = os.path.join(VaultManager.get_data_dir(self.drive_path), file_id)
                if os.path.isfile(enc_path):
                    try:
                        decrypt_file(enc_path, tgt, derive_file_key(self.mvk, file_id))
                        self._file_state[rel_p] = (rec.get("size", os.path.getsize(tgt)), os.path.getmtime(tgt), "")
                    except Exception:
                        pass
            self._change_seq += 1

    def _sync_worker(self):
        """Kernel-assisted event-driven background thread monitoring staging folder with zero idle CPU/disk overhead."""
        change_handle = None
        if sys.platform == "win32" and os.path.isdir(self.staging_dir):
            try:
                import ctypes
                flags = 0x1 | 0x2 | 0x8 | 0x10  # FILE_NAME | DIR_NAME | SIZE | LAST_WRITE
                change_handle = ctypes.windll.kernel32.FindFirstChangeNotificationW(self.staging_dir, True, flags)
            except Exception:
                change_handle = None

        try:
            while not self._stop_event.is_set():
                if change_handle and change_handle != -1:
                    import ctypes
                    # Wait up to 2 seconds in kernel sleep; wake up immediately when files change
                    res = ctypes.windll.kernel32.WaitForSingleObject(change_handle, 2000)
                    if self._stop_event.is_set():
                        break
                    if res == 0:  # WAIT_OBJECT_0: Actual file modification detected
                        time.sleep(0.4)  # Debounce to let disk writes complete
                        try:
                            self.sync_changes()
                        except Exception as e:
                            print(f"[Crypton Sync Error] {e}", file=sys.stderr)
                        ctypes.windll.kernel32.FindNextChangeNotification(change_handle)
                    elif res == 258:  # WAIT_TIMEOUT: Idle period (zero disk access)
                        pass
                else:
                    self._stop_event.wait(timeout=2.0)
                    if not self._stop_event.is_set():
                        try:
                            self.sync_changes()
                        except Exception as e:
                            print(f"[Crypton Sync Error] {e}", file=sys.stderr)
        finally:
            if change_handle and change_handle != -1:
                try:
                    import ctypes
                    ctypes.windll.kernel32.FindCloseChangeNotification(change_handle)
                except Exception:
                    pass

    def sync_changes(self, force: bool = False):
        """Detect modified, new, or deleted files in staging and flush encrypted blocks to USB."""
        if not os.path.isdir(self.staging_dir) or self.read_only:
            return

        with VaultManager._get_vault_lock(self.drive_path), self._lock:
            disk_manifest = VaultManager._load_manifest(self.drive_path, self.mvk)
            self.manifest = disk_manifest
            manifest_dirty = False
            current_files = set()
            files_to_encrypt = []

            # 1. Scan staging folder
            for root, dirs, files in os.walk(self.staging_dir):
                for f in files:
                    if f.lower() in ("desktop.ini", "thumbs.db"):
                        continue

                    full_path = os.path.join(root, f)
                    rel_path = os.path.relpath(full_path, self.staging_dir).replace("\\", "/")
                    current_files.add(rel_path)

                    try:
                        stat_info = os.stat(full_path)
                    except OSError:
                        continue

                    known = self._file_state.get(rel_path)
                    size = stat_info.st_size
                    mtime = stat_info.st_mtime

                    needs_sync = False
                    if known is None:
                        needs_sync = True
                    elif known[0] != size or abs(known[1] - mtime) > 1.5:
                        needs_sync = True

                    if needs_sync:
                        try:
                            # Test handle release
                            with open(full_path, "rb") as test_f:
                                test_f.read(1024)
                            if sys.platform == "win32" and size <= self.ram_limit:
                                try:
                                    import ctypes
                                    ctypes.windll.kernel32.SetFileAttributesW(full_path, 0x0100)
                                except Exception:
                                    pass
                            files_to_encrypt.append((full_path, rel_path, size, mtime))
                        except (PermissionError, OSError):
                            continue

            # Encrypt modified / new files in parallel
            if files_to_encrypt:
                def _encrypt_worker(item):
                    full_p, rel_p, sz, mt = item
                    file_id = uuid.uuid4().hex
                    enc_rel = VaultManager._get_encrypted_rel_path(self.mvk, rel_p, file_id)
                    dst_enc = os.path.join(VaultManager.get_data_dir(self.drive_path), enc_rel)
                    os.makedirs(os.path.dirname(dst_enc), exist_ok=True)
                    file_key = derive_file_key(self.mvk, file_id)

                    try:
                        encrypt_file(full_p, dst_enc, file_key)
                    except Exception as e:
                        if os.path.isfile(dst_enc):
                            try:
                                os.remove(dst_enc)
                            except OSError:
                                pass
                        print(f"[Crypton Encrypt Error] {rel_p}: {e}", file=sys.stderr)
                        return None

                    return rel_p, dst_enc, {
                        "file_id": file_id,
                        "enc_rel_path": enc_rel,
                        "rel_path": rel_p,
                        "size": sz,
                        "mtime": mt,
                        "sha256": "",
                        "encrypted_at": time.time(),
                    }, (sz, mt, "")

                data_dir = VaultManager.get_data_dir(self.drive_path)
                max_enc_workers = min(4, max(1, (os.cpu_count() or 2)))
                with concurrent.futures.ThreadPoolExecutor(max_workers=max_enc_workers) as executor:
                    for res in executor.map(_encrypt_worker, files_to_encrypt):
                        if res:
                            rel_p, dst_enc, manifest_rec, state_rec = res
                            old_rec = self.manifest.get(rel_p)
                            VaultManager._remove_encrypted_block(data_dir, old_rec, exclude_path=dst_enc)
                            self.manifest[rel_p] = manifest_rec
                            self._file_state[rel_p] = state_rec
                            manifest_dirty = True

            # 2. Check for deleted files
            deleted_files = set(self._file_state.keys()) - current_files
            for rel_path in deleted_files:
                if rel_path in self.manifest:
                    rec = self.manifest.pop(rel_path)
                    old_enc = os.path.join(
                        VaultManager.get_data_dir(self.drive_path),
                        rec.get("enc_rel_path", rec.get("file_id", "")),
                    )
                    if os.path.isfile(old_enc):
                        try:
                            os.remove(old_enc)
                        except OSError:
                            pass
                    manifest_dirty = True
                self._file_state.pop(rel_path, None)

            # 3. Save manifest if changed or forced
            if manifest_dirty or force:
                VaultManager._save_manifest(self.drive_path, self.mvk, self.manifest)
            if manifest_dirty:
                self._change_seq += 1

    @classmethod
    def _unsubst(cls, drive_letter: str):
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        clean = drive_letter.rstrip("\\")
        if not clean.endswith(":"):
            clean = f"{clean}:"
        try:
            subprocess.run(["subst", clean, "/D"], capture_output=True, creationflags=flags)
        except Exception:
            pass
        cls._remove_drive_label_and_icon(clean)

    def stop(self):
        """Stop worker, flush all data, unmount drive letter, and securely wipe staging folder."""
        self._stop_event.set()
        if self._sync_thread and self._sync_thread.is_alive():
            self._sync_thread.join(timeout=3.0)

        # Final synchronous sync
        self.sync_changes(force=True)

        # Unsubst if virtual drive letter
        if self.is_drive_letter and self.drive_letter:
            self._unsubst(self.drive_letter)
            self.mountpoint = None

        # Clean staging directory in background thread for instant UI response
        staging_dir = self.staging_dir
        if os.path.isdir(staging_dir):
            def _clean():
                try:
                    shutil.rmtree(staging_dir, ignore_errors=True)
                except OSError:
                    pass
            threading.Thread(target=_clean, daemon=True).start()


class CryptonDAVCollection(DAVCollection):
    """Virtual directory resource backed by in-memory manifest."""

    def __init__(self, path: str, environ: dict, rel_path: str = ""):
        super().__init__(path, environ)
        self.rel_path = rel_path.strip("/")

    def get_member_names(self) -> List[str]:
        prefix = (self.rel_path + "/") if self.rel_path else ""
        children = set()
        with self.provider._lock:
            for k in self.provider.manifest.keys():
                if not prefix or k.startswith(prefix):
                    rem = k[len(prefix):]
                    name = rem.split("/")[0]
                    if name:
                        children.add(name)
            for k in self.provider._staging_buffers.keys():
                if not prefix or k.startswith(prefix):
                    rem = k[len(prefix):]
                    name = rem.split("/")[0]
                    if name:
                        children.add(name)
            for vdir in self.provider.virtual_dirs:
                vclean = vdir.strip("/")
                if not prefix or vclean.startswith(prefix):
                    rem = vclean[len(prefix):]
                    name = rem.split("/")[0]
                    if name:
                        children.add(name)
        return sorted(list(children))

    def get_member(self, name: str):
        child_path = f"{self.path.rstrip('/')}/{name}"
        return self.provider.get_resource_inst(child_path, self.environ)

    def create_empty_resource(self, name: str):
        if self.provider.read_only:
            raise DAVError(HTTP_FORBIDDEN, "Vault is mounted in Read-Only Paranoia Mode")
        child_rel = f"{self.rel_path}/{name}".strip("/") if self.rel_path else name
        child_path = f"{self.path.rstrip('/')}/{name}"
        self.provider.create_empty_file(child_rel)
        return self.provider.get_resource_inst(child_path, self.environ)

    def create_collection(self, name: str):
        if self.provider.read_only:
            raise DAVError(HTTP_FORBIDDEN, "Vault is mounted in Read-Only Paranoia Mode")
        child_rel = f"{self.rel_path}/{name}".strip("/") if self.rel_path else name
        self.provider.create_dir(child_rel)
        child_path = f"{self.path.rstrip('/')}/{name}"
        return self.provider.get_resource_inst(child_path, self.environ)

    def delete(self):
        if self.provider.read_only or not self.rel_path:
            raise DAVError(HTTP_FORBIDDEN, "Vault is mounted in Read-Only Paranoia Mode")
        self.provider.delete_dir(self.rel_path)

    def support_recursive_delete(self) -> bool:
        return True

    def support_recursive_move(self, dest_path: str) -> bool:
        return not self.provider.read_only

    def move_recursive(self, dest_path: str):
        if self.provider.read_only:
            raise DAVError(HTTP_FORBIDDEN, "Vault is mounted in Read-Only Paranoia Mode")
        dest_rel = dest_path.strip("/").replace("\\", "/")
        self.provider.move_path(self.rel_path, dest_rel, is_collection=True)
        return []

    def copy_move_single(self, dest_path: str, *, is_move: bool):
        if self.provider.read_only:
            raise DAVError(HTTP_FORBIDDEN, "Vault is mounted in Read-Only Paranoia Mode")
        dest_rel = dest_path.strip("/").replace("\\", "/")
        self.provider.create_dir(dest_rel)


class _CaptureBytesIO(io.BytesIO):
    """Memory buffer that preserves payload even after WsgiDAV calls close()."""

    def __init__(self):
        super().__init__()
        self.captured_bytes = b""

    def close(self):
        if not self.closed:
            self.captured_bytes = self.getvalue()
        super().close()


class CryptonDAVFile(DAVNonCollection):
    """Virtual file resource streaming 64 KB AES-GCM chunks on-demand via HTTP Range."""

    def __init__(self, path: str, environ: dict, rel_path: str):
        super().__init__(path, environ)
        self.rel_path = rel_path
        self._write_buf: Optional[_CaptureBytesIO] = None

    def get_content_length(self) -> int:
        with self.provider._lock:
            if self.rel_path in self.provider._staging_buffers:
                return len(self.provider._staging_buffers[self.rel_path])
            if self.rel_path in self.provider.manifest:
                return self.provider.manifest[self.rel_path].get("size", 0)
        return 0

    def get_content_type(self) -> str:
        mime, _ = mimetypes.guess_type(self.name)
        return mime or "application/octet-stream"

    def get_last_modified(self) -> float:
        with self.provider._lock:
            if self.rel_path in self.provider._staged_mtimes:
                return self.provider._staged_mtimes[self.rel_path]
            if self.rel_path in self.provider.manifest:
                return self.provider.manifest[self.rel_path].get("mtime", time.time())
        return time.time()

    def support_ranges(self) -> bool:
        return True

    def support_content_length(self) -> bool:
        return True

    def support_modified(self) -> bool:
        return True

    def support_etag(self) -> bool:
        return True

    def get_etag(self) -> str:
        sz = self.get_content_length()
        mt = self.get_last_modified()
        return hashlib.md5(f"{self.rel_path}-{sz}-{mt}".encode()).hexdigest()

    def get_content(self):
        notify_args = None
        reader = None
        with self.provider._lock:
            if self.rel_path in self.provider._staging_buffers:
                payload = self.provider._staging_buffers[self.rel_path]
                notify_args = (self.rel_path, len(payload), "read", self.environ)
                reader = io.BytesIO(payload)
            elif self.rel_path not in self.provider.manifest:
                reader = io.BytesIO(b"")
            else:
                rec = self.provider.manifest[self.rel_path]
                file_id = rec["file_id"]
                enc_rel = rec.get("enc_rel_path", file_id)
                enc_path = os.path.join(VaultManager.get_data_dir(self.provider.drive_path), enc_rel)

                if not os.path.isfile(enc_path):
                    flat = os.path.join(VaultManager.get_data_dir(self.provider.drive_path), file_id)
                    if os.path.isfile(flat):
                        enc_path = flat

                if not os.path.isfile(enc_path):
                    reader = io.BytesIO(b"")
                else:
                    file_key = derive_file_key(self.provider.mvk, file_id)
                    f_size = rec.get("size", 0)
                    notify_args = (self.rel_path, f_size, "read", self.environ)
                    reader = VaultStreamReader(enc_path, file_key, f_size)
        if notify_args is not None:
            self.provider._maybe_notify_limit(*notify_args)
        return reader

    def begin_write(self, *, content_type=None):
        if self.provider.read_only:
            raise DAVError(HTTP_FORBIDDEN, "Vault is mounted in Read-Only Paranoia Mode")
        self._write_buf = _CaptureBytesIO()
        return self._write_buf

    def end_write(self, *, with_errors=False):
        if self.provider.read_only:
            return
        if with_errors or self._write_buf is None:
            self._write_buf = None
            return

        payload = self._write_buf.captured_bytes
        self._write_buf = None
        with self.provider._lock:
            self.provider._staging_buffers[self.rel_path] = payload
            self.provider._staged_mtimes[self.rel_path] = time.time()
        self.provider.queue_async_encrypt(self.rel_path, payload)

    def delete(self):
        if self.provider.read_only:
            raise DAVError(HTTP_FORBIDDEN, "Vault is mounted in Read-Only Paranoia Mode")
        self.provider.delete_file(self.rel_path)

    def support_recursive_move(self, dest_path: str) -> bool:
        return not self.provider.read_only

    def move_recursive(self, dest_path: str):
        if self.provider.read_only:
            raise DAVError(HTTP_FORBIDDEN, "Vault is mounted in Read-Only Paranoia Mode")
        dest_rel = dest_path.strip("/").replace("\\", "/")
        self.provider.move_path(self.rel_path, dest_rel, is_collection=False)
        return []

    def copy_move_single(self, dest_path: str, *, is_move: bool):
        if self.provider.read_only:
            raise DAVError(HTTP_FORBIDDEN, "Vault is mounted in Read-Only Paranoia Mode")
        dest_rel = dest_path.strip("/").replace("\\", "/")
        self.provider.copy_file(self.rel_path, dest_rel)


class CryptonDAVProvider(DAVProvider):
    """In-memory zero-unpacking WebDAV provider backed directly by encrypted vault data."""

    def __init__(
        self,
        drive_path: str,
        mvk: bytes,
        read_only: bool = False,
        tracker: Optional[FlushTracker] = None,
        webclient_limit_bytes: Optional[int] = None,
        on_limit_exceeded: Optional[Callable[[str, int, str], None]] = None,
    ):
        super().__init__()
        self.drive_path = os.path.abspath(drive_path)
        self.mvk = mvk
        self.read_only = bool(read_only)
        self.tracker = tracker or FlushTracker()
        self.webclient_limit_bytes = (
            webclient_limit_bytes
            if webclient_limit_bytes is not None
            else get_webclient_size_limit_bytes()
        )
        self.on_limit_exceeded = on_limit_exceeded
        self._limit_alert_times: Dict[str, float] = {}
        self.manifest = VaultManager._load_manifest(self.drive_path, self.mvk)
        self._staging_buffers: Dict[str, bytes] = {}
        self._staged_mtimes: Dict[str, float] = {}
        self._write_generations: Dict[str, int] = {}
        self.virtual_dirs: set = set()
        self._lock = threading.RLock()
        self._change_seq = 0
        self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=4)
        self._pending_futures = set()

        self._refresh_virtual_dirs()

    def _refresh_virtual_dirs(self) -> None:
        self.virtual_dirs = set()
        for rel in self.manifest.keys():
            parts = rel.strip("/").split("/")
            for i in range(1, len(parts)):
                self.virtual_dirs.add("/".join(parts[:i]))
        for d in VaultManager._load_dirs(self.drive_path, self.mvk):
            clean = d.strip("/")
            if clean:
                self.virtual_dirs.add(clean)

    def _wait_pending_writes(self) -> None:
        with self._lock:
            pending = list(self._pending_futures)
        if pending:
            concurrent.futures.wait(pending)

    def reload_manifest(self) -> None:
        """Synchronize in-memory WebDAV manifest and folders after GUI modifications."""
        with VaultManager._get_vault_lock(self.drive_path), self._lock:
            self.manifest = VaultManager._load_manifest(self.drive_path, self.mvk)
            self._refresh_virtual_dirs()
            self._change_seq += 1

    def _maybe_notify_limit(self, rel_path: str, size_bytes: int, action: str, environ: dict) -> None:
        if action != "read" or not self.webclient_limit_bytes or not self.on_limit_exceeded:
            return
        if size_bytes <= self.webclient_limit_bytes:
            return
        method = (environ or {}).get("REQUEST_METHOD", "GET").upper()
        if method not in ("GET", ""):
            return
        now = time.time()
        alert_key = f"{action}:{rel_path}"
        last = self._limit_alert_times.get(alert_key, 0.0)
        if now - last < 3.0:
            return
        self._limit_alert_times[alert_key] = now
        try:
            self.on_limit_exceeded(rel_path, size_bytes, action)
        except Exception:
            pass

    def is_readonly(self) -> bool:
        return self.read_only

    def get_resource_inst(self, path: str, environ: dict) -> Optional[Any]:
        if "wsgidav.provider" not in environ:
            environ["wsgidav.provider"] = self
        clean = path.strip("/").replace("\\", "/")
        with self._lock:
            if clean == "":
                return CryptonDAVCollection("/", environ, rel_path="")
            if clean in self._staging_buffers or clean in self.manifest:
                return CryptonDAVFile(path, environ, rel_path=clean)
            if clean in self.virtual_dirs:
                return CryptonDAVCollection(path, environ, rel_path=clean)
            prefix = clean + "/"
            if any(k.startswith(prefix) for k in self.manifest.keys()) or any(k.startswith(prefix) for k in self._staging_buffers.keys()):
                return CryptonDAVCollection(path, environ, rel_path=clean)
        return None

    def create_empty_file(self, rel_path: str) -> None:
        if self.read_only:
            return
        clean = rel_path.strip("/").replace("\\", "/")
        with self._lock:
            self._staging_buffers[clean] = b""
            self._staged_mtimes[clean] = time.time()
            self._change_seq += 1
        self.queue_async_encrypt(clean, b"")

    def create_dir(self, rel_dir: str) -> None:
        if self.read_only:
            return
        clean = rel_dir.strip("/").replace("\\", "/")
        if not clean:
            return
        VaultManager.create_folder(self.drive_path, self.mvk, clean)
        with self._lock:
            parts = clean.split("/")
            for i in range(1, len(parts) + 1):
                self.virtual_dirs.add("/".join(parts[:i]))
            self._change_seq += 1

    def queue_async_encrypt(self, rel_path: str, data: bytes):
        if self.read_only:
            return
        num_chunks = max(1, (len(data) + CHUNK_SIZE - 1) // CHUNK_SIZE)
        self.tracker.add_work(num_chunks)
        with self._lock:
            gen = self._write_generations.get(rel_path, 0) + 1
            self._write_generations[rel_path] = gen
            self._change_seq += 1
            fut = self._executor.submit(self._async_encrypt_task, rel_path, data, gen)
            self._pending_futures.add(fut)
            fut.add_done_callback(lambda f: self._pending_futures.discard(f))

    def _async_encrypt_task(self, rel_path: str, data: bytes, gen: int):
        dst_enc = ""
        try:
            file_id = uuid.uuid4().hex
            enc_rel = VaultManager._get_encrypted_rel_path(self.mvk, rel_path, file_id)
            dst_enc = os.path.join(VaultManager.get_data_dir(self.drive_path), enc_rel)
            os.makedirs(os.path.dirname(dst_enc), exist_ok=True)
            file_key = derive_file_key(self.mvk, file_id)

            sha256 = hashlib.sha256(data).hexdigest()
            with open(dst_enc, "wb") as f_out:
                encrypt_stream(
                    io.BytesIO(data),
                    f_out,
                    file_key,
                    chunk_callback=lambda idx, sz: self.tracker.chunk_done(),
                )

            with VaultManager._get_vault_lock(self.drive_path), self._lock:
                if self._write_generations.get(rel_path) != gen:
                    if os.path.isfile(dst_enc):
                        try:
                            os.remove(dst_enc)
                        except OSError:
                            pass
                    return

                disk_manifest = VaultManager._load_manifest(self.drive_path, self.mvk)
                old_rec = disk_manifest.get(rel_path)
                VaultManager._remove_encrypted_block(
                    VaultManager.get_data_dir(self.drive_path),
                    old_rec,
                    exclude_path=dst_enc,
                )

                now_ts = time.time()
                disk_manifest[rel_path] = {
                    "file_id": file_id,
                    "enc_rel_path": enc_rel,
                    "rel_path": rel_path,
                    "size": len(data),
                    "mtime": now_ts,
                    "sha256": sha256,
                    "encrypted_at": now_ts,
                }
                VaultManager._save_manifest(self.drive_path, self.mvk, disk_manifest)
                self.manifest = disk_manifest
                self._refresh_virtual_dirs()
                self._staging_buffers.pop(rel_path, None)
                self._staged_mtimes.pop(rel_path, None)
                self._change_seq += 1
        except Exception as e:
            if dst_enc and os.path.isfile(dst_enc):
                try:
                    os.remove(dst_enc)
                except OSError:
                    pass
            print(f"[Crypton WebDAV Encrypt Error] {rel_path}: {e}", file=sys.stderr)
        finally:
            self.tracker.file_done()

    def move_path(self, src_rel: str, dest_rel: str, is_collection: bool = False) -> None:
        if self.read_only:
            raise DAVError(HTTP_FORBIDDEN, "Vault is mounted in Read-Only Paranoia Mode")
        src_clean = src_rel.strip("/").replace("\\", "/")
        dest_clean = dest_rel.strip("/").replace("\\", "/")
        if not src_clean or not dest_clean or src_clean == dest_clean:
            return
        self._wait_pending_writes()
        with VaultManager._get_vault_lock(self.drive_path), self._lock:
            try:
                moved = VaultManager.rename_path(self.drive_path, self.mvk, src_clean, dest_clean)
            except VaultError as e:
                raise DAVError(HTTP_PRECONDITION_FAILED, str(e))
            if is_collection and moved == 0 and src_clean in self.virtual_dirs:
                VaultManager.create_folder(self.drive_path, self.mvk, dest_clean)
            src_prefix = src_clean + "/"
            for d_map in (self._staging_buffers, self._staged_mtimes):
                for k in list(d_map.keys()):
                    if k == src_clean:
                        d_map[dest_clean] = d_map.pop(k)
                    elif k.startswith(src_prefix):
                        d_map[f"{dest_clean}/{k[len(src_prefix):]}"] = d_map.pop(k)
            self.manifest = VaultManager._load_manifest(self.drive_path, self.mvk)
            self._refresh_virtual_dirs()
            self._change_seq += 1

    def copy_file(self, src_rel: str, dest_rel: str) -> None:
        if self.read_only:
            raise DAVError(HTTP_FORBIDDEN, "Vault is mounted in Read-Only Paranoia Mode")
        src_clean = src_rel.strip("/").replace("\\", "/")
        dest_clean = dest_rel.strip("/").replace("\\", "/")
        if not src_clean or not dest_clean or src_clean == dest_clean:
            return

        with self._lock:
            staged_data = self._staging_buffers.get(src_clean)
            src_rec = dict(self.manifest[src_clean]) if src_clean in self.manifest else None

        if staged_data is not None:
            with self._lock:
                self._staging_buffers[dest_clean] = staged_data
                self._staged_mtimes[dest_clean] = time.time()
            self.queue_async_encrypt(dest_clean, staged_data)
            return

        if not src_rec:
            raise DAVError(HTTP_NOT_FOUND, src_clean)

        data_dir = VaultManager.get_data_dir(self.drive_path)
        src_file_id = src_rec["file_id"]
        src_enc = os.path.join(data_dir, src_rec.get("enc_rel_path", src_file_id))
        if not os.path.isfile(src_enc):
            src_enc = os.path.join(data_dir, src_file_id)
        if not os.path.isfile(src_enc):
            raise DAVError(HTTP_NOT_FOUND, src_clean)

        src_key = derive_file_key(self.mvk, src_file_id)
        f_size = int(src_rec.get("size", 0))
        dst_file_id = uuid.uuid4().hex
        dst_enc_rel = VaultManager._get_encrypted_rel_path(self.mvk, dest_clean, dst_file_id)
        dst_enc = os.path.join(data_dir, dst_enc_rel)
        os.makedirs(os.path.dirname(dst_enc), exist_ok=True)
        dst_key = derive_file_key(self.mvk, dst_file_id)

        sha256 = hashlib.sha256()

        class _HashingReader(io.RawIOBase):
            def __init__(self, inner):
                self._inner = inner

            def read(self, n=-1):
                chunk = self._inner.read(n)
                if chunk:
                    sha256.update(chunk)
                return chunk

            def close(self):
                self._inner.close()

        reader = _HashingReader(VaultStreamReader(src_enc, src_key, f_size))
        try:
            with open(dst_enc, "wb") as f_out:
                encrypt_stream(reader, f_out, dst_key)
        except Exception:
            if os.path.isfile(dst_enc):
                try:
                    os.remove(dst_enc)
                except OSError:
                    pass
            raise
        finally:
            reader.close()

        with VaultManager._get_vault_lock(self.drive_path), self._lock:
            self._write_generations[dest_clean] = self._write_generations.get(dest_clean, 0) + 1
            self._staging_buffers.pop(dest_clean, None)
            disk_manifest = VaultManager._load_manifest(self.drive_path, self.mvk)
            old_rec = disk_manifest.get(dest_clean)
            VaultManager._remove_encrypted_block(data_dir, old_rec, exclude_path=dst_enc)
            now_ts = time.time()
            disk_manifest[dest_clean] = {
                "file_id": dst_file_id,
                "enc_rel_path": dst_enc_rel,
                "rel_path": dest_clean,
                "size": f_size,
                "mtime": now_ts,
                "sha256": sha256.hexdigest(),
                "encrypted_at": now_ts,
            }
            VaultManager._save_manifest(self.drive_path, self.mvk, disk_manifest)
            self.manifest = disk_manifest
            self._refresh_virtual_dirs()
            self._change_seq += 1

    def delete_file(self, rel_path: str):
        clean = rel_path.strip("/").replace("\\", "/")
        with VaultManager._get_vault_lock(self.drive_path), self._lock:
            self._write_generations[clean] = self._write_generations.get(clean, 0) + 1
            self._staging_buffers.pop(clean, None)
            self._staged_mtimes.pop(clean, None)
            VaultManager.delete_path(self.drive_path, self.mvk, clean)
            self.manifest = VaultManager._load_manifest(self.drive_path, self.mvk)
            self._refresh_virtual_dirs()
            self._change_seq += 1

    def delete_dir(self, rel_dir: str):
        clean = rel_dir.strip("/").replace("\\", "/")
        if not clean:
            return
        self._wait_pending_writes()
        prefix = clean + "/"
        with VaultManager._get_vault_lock(self.drive_path), self._lock:
            for k in list(self._staging_buffers.keys()):
                if k == clean or k.startswith(prefix):
                    self._write_generations[k] = self._write_generations.get(k, 0) + 1
                    self._staging_buffers.pop(k, None)
                    self._staged_mtimes.pop(k, None)
            for k in list(self._staged_mtimes.keys()):
                if k == clean or k.startswith(prefix):
                    self._staged_mtimes.pop(k, None)
            VaultManager.delete_path(self.drive_path, self.mvk, clean)
            self.manifest = VaultManager._load_manifest(self.drive_path, self.mvk)
            self._refresh_virtual_dirs()
            self._change_seq += 1

    def get_flush_status(self) -> dict:
        return self.tracker.get_flush_status()

    def shutdown(self):
        self._executor.shutdown(wait=True)
        if not self.read_only:
            with VaultManager._get_vault_lock(self.drive_path), self._lock:
                manifest_path = VaultManager.get_manifest_path(self.drive_path)
                if not os.path.isfile(manifest_path):
                    VaultManager._save_manifest(self.drive_path, self.mvk, self.manifest)


class WindowsWebDAVServer:
    """Ephemeral localhost WebDAV server providing transparent on-demand virtual drive mounting."""

    def __init__(
        self,
        drive_path: str,
        mvk: bytes,
        read_only: bool = False,
        target_mountpoint: Optional[str] = None,
        on_limit_exceeded: Optional[Callable[[str, int, str], None]] = None,
    ):
        self.drive_path = os.path.abspath(drive_path)
        self.mvk = mvk
        self.read_only = bool(read_only)
        self.on_limit_exceeded = on_limit_exceeded
        clean_target = (target_mountpoint or "").rstrip("\\/ ")
        if clean_target and len(clean_target) in (1, 2) and (clean_target.endswith(":") or len(clean_target) == 1):
            letter = clean_target[0].upper()
            self.drive_letter = f"{letter}:"
        else:
            self.drive_letter = get_available_drive_letter()

        self.mountpoint = f"{self.drive_letter}\\"
        self.port: Optional[int] = None
        self.server: Optional[wsgi.Server] = None
        self.provider: Optional[CryptonDAVProvider] = None
        self._server_thread: Optional[threading.Thread] = None

    def start(self):
        # 1. Ephemeral port allocation (zero collisions)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        self.port = sock.getsockname()[1]
        sock.close()

        # 2. Launch WsgiDAVApp on Cheroot server
        self.provider = CryptonDAVProvider(
            self.drive_path,
            self.mvk,
            read_only=self.read_only,
            on_limit_exceeded=self.on_limit_exceeded,
        )
        config = {
            "host": "127.0.0.1",
            "port": self.port,
            "provider_mapping": {"/": self.provider},
            "simple_dc": {"user_mapping": {"*": True}},
            "verbose": 0,
            "logging": {"enable": False},
        }
        app = WsgiDAVApp(config)
        self.server = wsgi.Server(bind_addr=("127.0.0.1", self.port), wsgi_app=app)
        self._server_thread = threading.Thread(target=self.server.start, daemon=True)
        self._server_thread.start()

        # Wait up to 2 seconds for server to be responsive
        ready = False
        for _ in range(20):
            time.sleep(0.1)
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/", timeout=0.5):
                    ready = True
                    break
            except urllib.error.HTTPError:
                ready = True
                break
            except Exception:
                pass

        if not ready:
            self.stop()
            raise RuntimeError(f"Localhost WebDAV server failed to bind on 127.0.0.1:{self.port}")

        # 3. Mount on Windows Explorer via net use if on Windows
        if sys.platform == "win32":
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            subprocess.run(["net", "use", self.drive_letter, "/delete", "/y"], capture_output=True, creationflags=flags)
            cmd = ["net", "use", self.drive_letter, f"http://127.0.0.1:{self.port}/", "/persistent:no"]
            res = subprocess.run(cmd, capture_output=True, text=True, creationflags=flags)
            if res.returncode != 0:
                self.stop()
                raise RuntimeError(f"'net use' failed with error: {res.stderr or res.stdout}")
            label = "Crypton Vault (Read-Only)" if self.read_only else "Crypton Vault"
            WindowsVaultFS._set_drive_label_and_icon(self.drive_letter, label)

    def get_flush_status(self) -> dict:
        if self.provider:
            return self.provider.get_flush_status()
        return {"is_flushing": False, "progress_pct": 100.0, "pending_chunks": 0}

    def stop(self):
        if self.provider:
            self.provider.shutdown()

        if sys.platform == "win32" and self.drive_letter:
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            subprocess.run(["net", "use", self.drive_letter, "/delete", "/y"], capture_output=True, creationflags=flags)
            WindowsVaultFS._remove_drive_label_and_icon(self.drive_letter)

        if self.server:
            try:
                self.server.stop()
            except Exception:
                pass
            self.server = None


class WindowsVaultMountService:
    """Windows mount service providing transparent high-speed virtual drive mounting or folder mounting."""

    _active_service: Optional[Any] = None
    _limit_callback: Optional[Callable[[str, int, str], None]] = None

    @classmethod
    def set_limit_callback(cls, callback: Optional[Callable[[str, int, str], None]]):
        """Register callback invoked when a WebDAV transfer exceeds Windows WebClient size limit."""
        cls._limit_callback = callback
        if isinstance(cls._active_service, WindowsWebDAVServer) and cls._active_service.provider:
            cls._active_service.provider.on_limit_exceeded = callback

    @classmethod
    def is_webdav_active(cls) -> bool:
        return isinstance(cls._active_service, WindowsWebDAVServer)

    @classmethod
    def reload_manifest(cls):
        """Sync active mount provider manifest after external GUI operations."""
        srv = cls._active_service
        if isinstance(srv, WindowsWebDAVServer) and srv.provider:
            srv.provider.reload_manifest()
        elif srv and hasattr(srv, "reload_manifest"):
            srv.reload_manifest()

    @classmethod
    def get_change_token(cls):
        """Return a lightweight in-memory change token for active Windows mounts."""
        srv = cls._active_service
        if isinstance(srv, WindowsWebDAVServer) and srv.provider:
            return (id(srv.provider), srv.provider._change_seq)
        if isinstance(srv, WindowsVaultFS):
            return (id(srv), srv._change_seq)
        return None

    @classmethod
    def get_manifest_snapshot(cls) -> Optional[tuple]:
        """Return (manifest_dict, dirs_set) from active provider if mounted."""
        srv = cls._active_service
        if isinstance(srv, WindowsWebDAVServer) and srv.provider:
            with VaultManager._get_vault_lock(srv.provider.drive_path), srv.provider._lock:
                snap_manifest = dict(srv.provider.manifest)
                dirs = {d.strip("/") for d in srv.provider.virtual_dirs if d.strip("/")}
                for rel_p, buf in srv.provider._staging_buffers.items():
                    clean = rel_p.strip("/").replace("\\", "/")
                    snap_manifest[clean] = {
                        "rel_path": clean,
                        "size": len(buf),
                        "mtime": srv.provider._staged_mtimes.get(clean, time.time()),
                    }
                    parts = clean.split("/")
                    for i in range(1, len(parts)):
                        dirs.add("/".join(parts[:i]))
                return snap_manifest, dirs
        elif isinstance(srv, WindowsVaultFS):
            with VaultManager._get_vault_lock(srv.drive_path), srv._lock:
                dirs = VaultManager.get_all_dirs(srv.drive_path, srv.mvk, manifest=srv.manifest)
                return dict(srv.manifest), dirs
        return None

    @classmethod
    def update_ram_limit(cls, limit_mb: int):
        if cls._active_service and hasattr(cls._active_service, "update_ram_limit"):
            cls._active_service.update_ram_limit(limit_mb)

    @classmethod
    def get_flush_status(cls) -> dict:
        if cls._active_service and hasattr(cls._active_service, "get_flush_status"):
            return cls._active_service.get_flush_status()
        return {"is_flushing": False, "progress_pct": 100.0, "pending_chunks": 0}

    @staticmethod
    def get_default_mountpoint(drive_path: str) -> str:
        letter = get_available_drive_letter()
        return f"{letter}\\"

    @classmethod
    def mount(
        cls,
        drive_path: str,
        mvk: bytes,
        mountpoint: Optional[str] = None,
        read_only: bool = False,
    ) -> Tuple[str, threading.Thread]:
        # Try WebDAV on-demand engine first (Phase 1)
        dav_srv = None
        try:
            dav_srv = WindowsWebDAVServer(
                drive_path,
                mvk,
                read_only=read_only,
                target_mountpoint=mountpoint,
                on_limit_exceeded=cls._limit_callback,
            )
            dav_srv.start()
            cls._active_service = dav_srv
            t = threading.Thread(target=lambda: None, daemon=True)
            t.start()
            return dav_srv.mountpoint, t
        except Exception as e:
            if dav_srv is not None:
                try:
                    dav_srv.stop()
                except Exception:
                    pass
            print(f"[Crypton Warning] WebDAV mount failed ({e}). Falling back to subst engine...", file=sys.stderr)

        # Fallback to legacy subst engine if WebDAV/WebClient service is unavailable
        if not mountpoint:
            mountpoint = cls.get_default_mountpoint(drive_path)

        fs = WindowsVaultFS(drive_path, mvk, target_mountpoint=mountpoint, read_only=read_only)
        cls._active_service = fs
        fs.start(mountpoint)

        t = threading.Thread(target=lambda: None, daemon=True)
        t.start()

        display_mount = fs.mountpoint or mountpoint
        return display_mount, t

    @classmethod
    def unmount(cls, mountpoint: str) -> bool:
        if cls._active_service:
            try:
                cls._active_service.stop()
            except Exception as e:
                print(f"[Crypton Unmount Error] {e}", file=sys.stderr)
            cls._active_service = None

        clean = mountpoint.rstrip("\\/ ")
        if clean and len(clean) in (1, 2) and (clean.endswith(":") or len(clean) == 1):
            letter = f"{clean[0].upper()}:"
            WindowsVaultFS._unsubst(letter)
        elif os.path.isdir(mountpoint):
            try:
                shutil.rmtree(mountpoint, ignore_errors=True)
            except OSError:
                pass
        return True
