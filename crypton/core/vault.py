import io
import json
import os
import sys
import time
import uuid
import hashlib
import hmac
import threading
from typing import Dict, Any, List, Optional, Callable
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from crypton.core.crypto import (
    derive_kek,
    wrap_key,
    unwrap_key,
    derive_file_key,
    encrypt_file,
    encrypt_stream,
    decrypt_file,
    decrypt_stream,
    VaultStreamReader,
    SALT_LEN,
    KEY_LEN,
    CHUNK_SIZE,
    DEFAULT_TIME_COST,
    DEFAULT_MEMORY_COST,
    DEFAULT_PARALLELISM,
)
from crypton.core.header import VaultHeader

CRYPTON_DIR = ".crypton"
HEADER_NAME = "vault.header"
DATA_DIR = "data"
MANIFEST_NAME = "manifest.enc"
DIRS_NAME = "dirs.enc"
README_NAME = "README_HOW_TO_UNLOCK.txt"


def format_size(num_bytes: int) -> str:
    """Format byte count in human-readable Explorer units."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    for unit in ("KB", "MB", "GB", "TB"):
        num_bytes_f = num_bytes / 1024.0
        if num_bytes_f < 1024.0 or unit == "TB":
            if unit == "KB":
                return f"{max(1, round(num_bytes_f)):,} KB"
            return f"{num_bytes_f:,.1f} {unit}"
        num_bytes = int(num_bytes_f)
    return f"{num_bytes} B"

README_TEXT = """=============================================================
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
"""


class VaultError(Exception):
    """Base exception for Crypton vault operations."""
    pass


class InvalidPasswordError(VaultError):
    """Raised when password verification fails."""
    pass


class VaultManager:
    _vault_locks_guard = threading.Lock()
    _vault_locks: Dict[str, threading.RLock] = {}

    @classmethod
    def _get_vault_lock(cls, drive_path: str) -> threading.RLock:
        key = os.path.normcase(os.path.abspath(drive_path))
        with cls._vault_locks_guard:
            lock = cls._vault_locks.get(key)
            if lock is None:
                lock = threading.RLock()
                cls._vault_locks[key] = lock
            return lock
    @staticmethod
    def get_crypton_dir(drive_path: str) -> str:
        return os.path.join(drive_path, CRYPTON_DIR)

    @staticmethod
    def get_header_path(drive_path: str) -> str:
        return os.path.join(drive_path, CRYPTON_DIR, HEADER_NAME)

    @staticmethod
    def get_data_dir(drive_path: str) -> str:
        return os.path.join(drive_path, CRYPTON_DIR, DATA_DIR)

    @staticmethod
    def get_manifest_path(drive_path: str) -> str:
        return os.path.join(drive_path, CRYPTON_DIR, MANIFEST_NAME)

    @staticmethod
    def get_dirs_path(drive_path: str) -> str:
        return os.path.join(drive_path, CRYPTON_DIR, DIRS_NAME)

    @classmethod
    def is_vault(cls, drive_path: str) -> bool:
        """Check if the given directory contains a Crypton vault."""
        header_path = cls.get_header_path(drive_path)
        return os.path.isfile(header_path)

    @staticmethod
    def _atomic_write_bytes(target_path: str, data: bytes) -> None:
        """Write bytes atomically via a PID+thread unique temp file and os.replace."""
        os.makedirs(os.path.dirname(os.path.abspath(target_path)), exist_ok=True)
        tmp_path = f"{target_path}.{os.getpid()}.{threading.get_ident()}.tmp"
        try:
            with open(tmp_path, "wb") as f:
                f.write(data)
            os.replace(tmp_path, target_path)
        except Exception:
            if os.path.isfile(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            raise

    @classmethod
    def _resolve_encrypted_path(cls, drive_path: str, record: Dict[str, Any], rel_path: str) -> str:
        """Resolve ciphertext path supporting sharded and legacy flat block layouts."""
        data_dir = cls.get_data_dir(drive_path)
        file_id = record["file_id"]
        enc_rel = record.get("enc_rel_path", file_id)
        encrypted_path = os.path.join(data_dir, enc_rel)
        if os.path.isfile(encrypted_path):
            return encrypted_path
        flat_path = os.path.join(data_dir, file_id)
        if os.path.isfile(flat_path):
            return flat_path
        raise VaultError(f"Corrupted vault: Encrypted data missing for '{rel_path}'")

    @staticmethod
    def _make_hashing_reader(inner, sha256_hasher, cancel_event: Optional[threading.Event] = None):
        """Wrap binary stream to hash plaintext in one pass with optional cancellation."""
        class _HashingStream:
            def read(self, n=-1):
                if cancel_event and cancel_event.is_set():
                    raise VaultError("Operation cancelled by user.")
                data = inner.read(n)
                if data:
                    sha256_hasher.update(data)
                return data
        return _HashingStream()

    @classmethod
    def get_settings(cls, drive_path: str) -> Dict[str, Any]:
        """Load user developer/performance settings from vault."""
        settings_path = os.path.join(cls.get_crypton_dir(drive_path), "settings.json")
        default_settings = {
            "ram_limit_mb": 32,
            "argon2_memory_kb": DEFAULT_MEMORY_COST,
            "argon2_time_cost": DEFAULT_TIME_COST,
            "auto_lock_minutes": 0,
        }
        if os.path.isfile(settings_path):
            try:
                with open(settings_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, dict):
                        default_settings.update(data)
            except Exception as e:
                print(f"[Crypton Settings Warning] Failed to read {settings_path}: {e}", file=sys.stderr)
        return default_settings

    @classmethod
    def save_settings(cls, drive_path: str, settings: Dict[str, Any]) -> None:
        """Persist user developer/performance settings atomically to vault."""
        os.makedirs(cls.get_crypton_dir(drive_path), exist_ok=True)
        settings_path = os.path.join(cls.get_crypton_dir(drive_path), "settings.json")
        try:
            cls._atomic_write_bytes(settings_path, json.dumps(settings, indent=2).encode("utf-8"))
        except Exception as e:
            print(f"[Crypton Settings Error] Failed to save {settings_path}: {e}", file=sys.stderr)
            raise VaultError(f"Failed to save vault settings: {e}")

    @classmethod
    def init_vault(
        cls,
        drive_path: str,
        password: str,
        time_cost: int = DEFAULT_TIME_COST,
        memory_cost: int = DEFAULT_MEMORY_COST,
        parallelism: int = DEFAULT_PARALLELISM,
    ) -> VaultHeader:
        """Initialize a new Crypton vault on the target drive."""
        header_path = cls.get_header_path(drive_path)
        if os.path.exists(header_path):
            raise VaultError("A Crypton vault already exists at this location.")

        data_dir = cls.get_data_dir(drive_path)
        os.makedirs(data_dir, exist_ok=True)

        # 1. Generate 256-bit Master Vault Key (MVK)
        mvk = os.urandom(KEY_LEN)

        # 2. Derive KEK via Argon2id
        salt = os.urandom(SALT_LEN)
        kek = derive_kek(password, salt, time_cost, memory_cost, parallelism)

        # 3. Wrap MVK with KEK
        mvk_nonce, wrapped_mvk = wrap_key(mvk, kek)

        header = VaultHeader(
            salt=salt,
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            mvk_nonce=mvk_nonce,
            wrapped_mvk=wrapped_mvk,
            created_at=time.time(),
        )

        # Save header atomically
        cls._atomic_write_bytes(header_path, header.serialize())

        # Write initial empty manifest
        cls._save_manifest(drive_path, mvk, {})

        # Write unlock instructions
        readme_path = os.path.join(drive_path, README_NAME)
        if not os.path.exists(readme_path):
            with open(readme_path, "w", encoding="utf-8") as f:
                f.write(README_TEXT)

        return header

    @classmethod
    def unlock_vault(cls, drive_path: str, password: str) -> bytes:
        """Verify password and return decrypted Master Vault Key (MVK) in RAM."""
        header_path = cls.get_header_path(drive_path)
        if not os.path.isfile(header_path):
            raise VaultError(f"No Crypton vault found at '{drive_path}'.")

        with open(header_path, "rb") as f:
            data = f.read()

        header = VaultHeader.deserialize(data)
        kek = derive_kek(
            password=password,
            salt=header.salt,
            time_cost=header.time_cost,
            memory_cost=header.memory_cost,
            parallelism=header.parallelism,
        )

        try:
            mvk = unwrap_key(header.mvk_nonce, header.wrapped_mvk, kek)
        except InvalidTag:
            raise InvalidPasswordError("Incorrect password or corrupted vault header.")

        return mvk

    @classmethod
    def change_password(cls, drive_path: str, old_password: str, new_password: str) -> None:
        """Instantly change password by re-wrapping the MVK (<100ms)."""
        mvk = cls.unlock_vault(drive_path, old_password)
        header_path = cls.get_header_path(drive_path)
        
        with open(header_path, "rb") as f:
            old_header = VaultHeader.deserialize(f.read())

        # Derive new KEK with fresh salt
        new_salt = os.urandom(SALT_LEN)
        new_kek = derive_kek(
            password=new_password,
            salt=new_salt,
            time_cost=old_header.time_cost,
            memory_cost=old_header.memory_cost,
            parallelism=old_header.parallelism,
        )

        new_nonce, new_wrapped_mvk = wrap_key(mvk, new_kek)
        new_header = VaultHeader(
            salt=new_salt,
            time_cost=old_header.time_cost,
            memory_cost=old_header.memory_cost,
            parallelism=old_header.parallelism,
            mvk_nonce=new_nonce,
            wrapped_mvk=new_wrapped_mvk,
            created_at=old_header.created_at,
            wrapped_cloud_token=old_header.wrapped_cloud_token,
        )

        # Atomic write for header
        cls._atomic_write_bytes(header_path, new_header.serialize())

    @classmethod
    def _manifest_key(cls, mvk: bytes) -> bytes:
        return derive_file_key(mvk, "crypton_vault_manifest_v1")

    @classmethod
    def _load_manifest(cls, drive_path: str, mvk: bytes) -> Dict[str, Any]:
        with cls._get_vault_lock(drive_path):
            manifest_path = cls.get_manifest_path(drive_path)
            if not os.path.isfile(manifest_path):
                return {}

            with open(manifest_path, "rb") as f:
                data = f.read()

            if len(data) < 12:
                return {}

            nonce = data[:12]
            ciphertext = data[12:]
            aesgcm = AESGCM(cls._manifest_key(mvk))
            try:
                plaintext = aesgcm.decrypt(nonce, ciphertext, None)
                return json.loads(plaintext.decode("utf-8"))
            except (InvalidTag, json.JSONDecodeError):
                raise VaultError("Failed to decrypt or parse vault manifest.")

    @classmethod
    def _save_manifest(cls, drive_path: str, mvk: bytes, manifest: Dict[str, Any]) -> None:
        with cls._get_vault_lock(drive_path):
            manifest_path = cls.get_manifest_path(drive_path)
            nonce = os.urandom(12)
            aesgcm = AESGCM(cls._manifest_key(mvk))
            plaintext = json.dumps(manifest, indent=2).encode("utf-8")
            ciphertext = aesgcm.encrypt(nonce, plaintext, None)

            cls._atomic_write_bytes(manifest_path, nonce + ciphertext)

    @classmethod
    def _remove_encrypted_block(cls, data_dir: str, record: Optional[Dict[str, Any]], exclude_path: str = "") -> None:
        """Delete encrypted chunk files associated with a manifest record if present."""
        if not record:
            return
        file_id = record.get("file_id", "")
        candidates = []
        if record.get("enc_rel_path"):
            candidates.append(os.path.join(data_dir, record["enc_rel_path"]))
        if file_id:
            candidates.append(os.path.join(data_dir, file_id))
        for path in candidates:
            if path and path != exclude_path and os.path.isfile(path):
                try:
                    os.remove(path)
                except OSError:
                    pass

    @classmethod
    def list_files(cls, drive_path: str, mvk: bytes) -> List[Dict[str, Any]]:
        """List all files recorded in the encrypted vault manifest."""
        manifest = cls._load_manifest(drive_path, mvk)
        return list(manifest.values())

    @classmethod
    def _hash_folder_name(cls, mvk: bytes, folder_name: str) -> str:
        """Derive an obfuscated directory name for disk storage."""
        h = hmac.new(mvk, folder_name.encode("utf-8"), hashlib.sha256)
        return h.hexdigest()[:16]

    @classmethod
    def _get_encrypted_rel_path(cls, mvk: bytes, vault_rel_path: str, file_id: str) -> str:
        """Generate an obfuscated disk path preserving folder hierarchy."""
        parts = vault_rel_path.strip("/").split("/")
        if len(parts) > 1:
            hashed_dirs = [cls._hash_folder_name(mvk, p) for p in parts[:-1]]
            return os.path.join(*hashed_dirs, file_id)
        return file_id

    @classmethod
    def add_file(
        cls,
        drive_path: str,
        mvk: bytes,
        src_file_path: str,
        vault_rel_path: Optional[str] = None,
        progress_callback: Optional[Callable[[int, int], None]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> Dict[str, Any]:
        """Encrypt and import an external file into the vault (single-pass hash + encrypt)."""
        if not os.path.isfile(src_file_path):
            raise FileNotFoundError(f"Source file not found: {src_file_path}")

        if not vault_rel_path:
            vault_rel_path = os.path.basename(src_file_path)

        # Standardize path separators
        vault_rel_path = vault_rel_path.replace("\\", "/").strip("/")

        file_id = uuid.uuid4().hex
        enc_rel = cls._get_encrypted_rel_path(mvk, vault_rel_path, file_id)
        dst_encrypted_path = os.path.join(cls.get_data_dir(drive_path), enc_rel)
        os.makedirs(os.path.dirname(dst_encrypted_path), exist_ok=True)

        # Derive unique file key
        file_key = derive_file_key(mvk, file_id)

        orig_size = os.path.getsize(src_file_path)
        orig_mtime = os.path.getmtime(src_file_path)
        sha256 = hashlib.sha256()

        def _on_chunk(chunk_idx: int, _enc_len: int):
            if progress_callback:
                done = min(orig_size, (chunk_idx + 1) * CHUNK_SIZE) if orig_size > 0 else 0
                progress_callback(done, orig_size)

        try:
            with open(src_file_path, "rb", buffering=256 * 1024) as f_in, open(dst_encrypted_path, "wb", buffering=256 * 1024) as f_out:
                h_stream = cls._make_hashing_reader(f_in, sha256, cancel_event=cancel_event)
                encrypt_stream(h_stream, f_out, file_key, chunk_callback=_on_chunk)
        except Exception:
            if os.path.isfile(dst_encrypted_path):
                try:
                    os.remove(dst_encrypted_path)
                except OSError:
                    pass
            raise

        record = {
            "file_id": file_id,
            "enc_rel_path": enc_rel,
            "rel_path": vault_rel_path,
            "size": orig_size,
            "mtime": orig_mtime,
            "sha256": sha256.hexdigest(),
            "encrypted_at": time.time(),
        }

        # Update manifest atomically and clean up any overwritten encrypted block
        data_dir = cls.get_data_dir(drive_path)
        with cls._get_vault_lock(drive_path):
            manifest = cls._load_manifest(drive_path, mvk)
            old_rec = manifest.get(vault_rel_path)
            manifest[vault_rel_path] = record
            cls._save_manifest(drive_path, mvk, manifest)
            cls._remove_encrypted_block(data_dir, old_rec, exclude_path=dst_encrypted_path)

        return record

    @classmethod
    def extract_file(
        cls,
        drive_path: str,
        mvk: bytes,
        vault_rel_path: str,
        dest_path: str,
    ) -> None:
        """Decrypt a file from the vault to the destination path."""
        vault_rel_path = vault_rel_path.replace("\\", "/").lstrip("/")
        manifest = cls._load_manifest(drive_path, mvk)

        if vault_rel_path not in manifest:
            raise FileNotFoundError(f"File '{vault_rel_path}' not found in vault.")

        record = manifest[vault_rel_path]
        file_id = record["file_id"]
        encrypted_path = cls._resolve_encrypted_path(drive_path, record, vault_rel_path)

        file_key = derive_file_key(mvk, file_id)
        decrypt_file(encrypted_path, dest_path, file_key)

        # Restore original mtime if available
        if "mtime" in record:
            os.utime(dest_path, (record["mtime"], record["mtime"]))

    @classmethod
    def add_folder(
        cls,
        drive_path: str,
        mvk: bytes,
        src_dir_path: str,
        vault_base_rel: Optional[str] = None,
        progress_callback: Optional[Callable[[int, int, str, int, int], None]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> List[Dict[str, Any]]:
        """Recursively encrypt and import an entire folder tree into the vault with live progress & cancellation."""
        if not os.path.isdir(src_dir_path):
            raise NotADirectoryError(f"Source folder not found: {src_dir_path}")

        src_dir_path = os.path.abspath(src_dir_path)
        base_parent = os.path.dirname(src_dir_path)

        # 1. Pre-scan total files, directories (including empty ones), and total bytes
        all_files = []
        discovered_dirs = set()
        total_bytes = 0
        root_dir_rel = os.path.basename(src_dir_path)
        base_rel_clean = (vault_base_rel or "").replace("\\", "/").strip("/")
        top_vault_dir = f"{base_rel_clean}/{root_dir_rel}".strip("/") if base_rel_clean else root_dir_rel
        if top_vault_dir:
            discovered_dirs.add(top_vault_dir)

        for root, dirs, files in os.walk(src_dir_path):
            for d in dirs:
                full_d = os.path.join(root, d)
                rel_d = os.path.relpath(full_d, base_parent).replace("\\", "/").strip("/")
                full_rel_d = f"{base_rel_clean}/{rel_d}".strip("/") if base_rel_clean else rel_d
                if full_rel_d:
                    discovered_dirs.add(full_rel_d)
            for file in files:
                full_src = os.path.join(root, file)
                try:
                    f_size = os.path.getsize(full_src)
                    all_files.append((full_src, f_size))
                    total_bytes += f_size
                except OSError:
                    continue

        total_files = len(all_files)
        records = []
        pending_records: Dict[str, Dict[str, Any]] = {}
        bytes_processed = 0
        data_dir = cls.get_data_dir(drive_path)

        def _flush_batch():
            if not pending_records:
                return
            with cls._get_vault_lock(drive_path):
                manifest = cls._load_manifest(drive_path, mvk)
                for rel_k, rec in pending_records.items():
                    old_rec = manifest.get(rel_k)
                    manifest[rel_k] = rec
                    if old_rec:
                        new_enc = os.path.join(data_dir, rec.get("enc_rel_path", rec["file_id"]))
                        cls._remove_encrypted_block(data_dir, old_rec, exclude_path=new_enc)
                cls._save_manifest(drive_path, mvk, manifest)
            pending_records.clear()

        for idx, (full_src, f_size) in enumerate(all_files, start=1):
            if cancel_event and cancel_event.is_set():
                break

            rel_to_parent = os.path.relpath(full_src, base_parent).replace("\\", "/").strip("/")
            vault_rel = f"{base_rel_clean}/{rel_to_parent}".strip("/") if base_rel_clean else rel_to_parent

            if progress_callback:
                progress_callback(idx, total_files, vault_rel, bytes_processed, total_bytes)

            file_id = uuid.uuid4().hex
            enc_rel = cls._get_encrypted_rel_path(mvk, vault_rel, file_id)
            dst_encrypted_path = os.path.join(data_dir, enc_rel)
            os.makedirs(os.path.dirname(dst_encrypted_path), exist_ok=True)
            file_key = derive_file_key(mvk, file_id)

            sha256 = hashlib.sha256()
            try:
                orig_mtime = os.path.getmtime(full_src)
                with open(full_src, "rb", buffering=256 * 1024) as f_in, open(dst_encrypted_path, "wb", buffering=256 * 1024) as f_out:
                    h_stream = cls._make_hashing_reader(f_in, sha256, cancel_event=cancel_event)
                    encrypt_stream(h_stream, f_out, file_key)
            except Exception:
                if os.path.isfile(dst_encrypted_path):
                    try:
                        os.remove(dst_encrypted_path)
                    except OSError:
                        pass
                if cancel_event and cancel_event.is_set():
                    break
                raise

            record = {
                "file_id": file_id,
                "enc_rel_path": enc_rel,
                "rel_path": vault_rel,
                "size": f_size,
                "mtime": orig_mtime,
                "sha256": sha256.hexdigest(),
                "encrypted_at": time.time(),
            }
            pending_records[vault_rel] = record
            records.append(record)
            bytes_processed += f_size

            # Incremental checkpoint: save manifest every 10 files (or final) so interruptions don't lose work
            if idx % 10 == 0:
                _flush_batch()

        _flush_batch()
        if discovered_dirs and not (cancel_event and cancel_event.is_set()):
            with cls._get_vault_lock(drive_path):
                dirs_set = cls._load_dirs(drive_path, mvk)
                for d in discovered_dirs:
                    parts = d.split("/")
                    for i in range(1, len(parts) + 1):
                        dirs_set.add("/".join(parts[:i]))
                cls._save_dirs(drive_path, mvk, dirs_set)
        return records

    @classmethod
    def extract_path(
        cls,
        drive_path: str,
        mvk: bytes,
        vault_rel_path: str,
        dest_dir: str,
        progress_callback: Optional[Callable[[int, int, str], None]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> tuple[int, List[str]]:
        """Extract a single file OR an entire folder hierarchy. Returns (extracted_count, missing_files)."""
        vault_rel_path = vault_rel_path.replace("\\", "/").strip("/")
        with cls._get_vault_lock(drive_path):
            manifest = cls._load_manifest(drive_path, mvk)
            all_dirs = cls.get_all_dirs(drive_path, mvk, manifest=manifest)

        target_files = []
        target_dirs = []
        if vault_rel_path in manifest:
            target_files = [(vault_rel_path, os.path.join(dest_dir, os.path.basename(vault_rel_path)))]
        else:
            prefix = vault_rel_path + "/" if vault_rel_path else ""
            matching = [f for f in manifest.keys() if f.startswith(prefix)]
            matching_dirs = [d for d in sorted(all_dirs) if d == vault_rel_path or d.startswith(prefix)]
            if not matching and not matching_dirs:
                raise FileNotFoundError(f"No file or folder matching '{vault_rel_path}' found in vault.")
            root_folder_name = os.path.basename(vault_rel_path) if vault_rel_path else ""
            for d in matching_dirs:
                if d == vault_rel_path:
                    target_dirs.append(os.path.join(dest_dir, root_folder_name))
                else:
                    sub_d = d[len(prefix):]
                    target_dirs.append(os.path.join(dest_dir, root_folder_name, *sub_d.split("/")))
            for rel in matching:
                sub_rel = rel[len(prefix):]
                target_out = (
                    os.path.join(dest_dir, root_folder_name, *sub_rel.split("/"))
                    if root_folder_name
                    else os.path.join(dest_dir, *sub_rel.split("/"))
                )
                target_files.append((rel, target_out))

        for d_out in target_dirs:
            os.makedirs(d_out, exist_ok=True)

        total = len(target_files)
        count = 0
        missing = []

        for idx, (rel, out_path) in enumerate(target_files, start=1):
            if cancel_event and cancel_event.is_set():
                break

            if progress_callback:
                progress_callback(idx, total, rel)

            try:
                os.makedirs(os.path.dirname(out_path), exist_ok=True)
                cls.extract_file(drive_path, mvk, rel, out_path)
                count += 1
            except (VaultError, InvalidTag, ValueError, FileNotFoundError, OSError):
                missing.append(rel)

        return count, missing

    @classmethod
    def delete_path(cls, drive_path: str, mvk: bytes, vault_rel_path: str) -> int:
        """Delete a file or entire folder from the vault and disk cleanly."""
        vault_rel_path = vault_rel_path.replace("\\", "/").strip("/")
        if not vault_rel_path:
            return 0
        with cls._get_vault_lock(drive_path):
            manifest = cls._load_manifest(drive_path, mvk)

            to_delete = []
            if vault_rel_path in manifest:
                to_delete = [vault_rel_path]
            else:
                prefix = vault_rel_path.rstrip("/") + "/"
                to_delete = [f for f in manifest.keys() if f.startswith(prefix)]

            dirs = cls._load_dirs(drive_path, mvk)
            dirs_prefix = vault_rel_path.rstrip("/") + "/"
            updated_dirs = {d for d in dirs if d != vault_rel_path.rstrip("/") and not d.startswith(dirs_prefix)}
            dirs_removed = len(dirs) - len(updated_dirs)

            if not to_delete and dirs_removed == 0:
                return 0

            data_dir = cls.get_data_dir(drive_path)
            deleted_count = 0

            for rel in to_delete:
                record = manifest.pop(rel, None)
                if record:
                    cls._remove_encrypted_block(data_dir, record)
                    deleted_count += 1

            if deleted_count > 0:
                cls._save_manifest(drive_path, mvk, manifest)
            if dirs_removed > 0:
                cls._save_dirs(drive_path, mvk, updated_dirs)
            cls._clean_empty_dirs(data_dir)
            return deleted_count + (dirs_removed if deleted_count == 0 else 0)

    @classmethod
    def _load_dirs(cls, drive_path: str, mvk: bytes) -> set:
        """Load encrypted list of explicit/empty virtual directories."""
        with cls._get_vault_lock(drive_path):
            dirs_path = cls.get_dirs_path(drive_path)
            if not os.path.isfile(dirs_path):
                return set()
            try:
                with open(dirs_path, "rb") as f:
                    data = f.read()
                if len(data) < 12:
                    return set()
                aesgcm = AESGCM(cls._manifest_key(mvk))
                raw = aesgcm.decrypt(data[:12], data[12:], None)
                parsed = json.loads(raw.decode("utf-8"))
                return {str(d).replace("\\", "/").strip("/") for d in parsed if str(d).strip("/")}
            except Exception:
                return set()

    @classmethod
    def _save_dirs(cls, drive_path: str, mvk: bytes, dirs: set) -> None:
        """Persist explicit virtual directories encrypted alongside manifest.enc."""
        with cls._get_vault_lock(drive_path):
            dirs_path = cls.get_dirs_path(drive_path)
            os.makedirs(os.path.dirname(dirs_path), exist_ok=True)
            nonce = os.urandom(12)
            aesgcm = AESGCM(cls._manifest_key(mvk))
            payload = json.dumps(sorted(d.strip("/") for d in dirs if d.strip("/"))).encode("utf-8")
            ciphertext = aesgcm.encrypt(nonce, payload, None)
            cls._atomic_write_bytes(dirs_path, nonce + ciphertext)

    @classmethod
    def get_all_dirs(cls, drive_path: str, mvk: bytes, manifest: Optional[Dict[str, Any]] = None) -> set:
        """Return all directory paths derived from manifest files plus explicit dirs."""
        with cls._get_vault_lock(drive_path):
            m = manifest if manifest is not None else cls._load_manifest(drive_path, mvk)
            dirs = cls._load_dirs(drive_path, mvk)
        for rel in m.keys():
            parts = rel.strip("/").split("/")
            for i in range(1, len(parts)):
                dirs.add("/".join(parts[:i]))
        return dirs

    @classmethod
    def create_folder(cls, drive_path: str, mvk: bytes, rel_dir: str) -> str:
        """Create and persist a virtual directory (and its parents) in dirs.enc."""
        clean = rel_dir.replace("\\", "/").strip("/")
        if not clean:
            return ""
        with cls._get_vault_lock(drive_path):
            dirs = cls._load_dirs(drive_path, mvk)
            parts = clean.split("/")
            for i in range(1, len(parts) + 1):
                dirs.add("/".join(parts[:i]))
            cls._save_dirs(drive_path, mvk, dirs)
        return clean

    @classmethod
    def rename_path(cls, drive_path: str, mvk: bytes, old_rel: str, new_rel: str) -> int:
        """Rename a file or entire folder tree inside the encrypted vault manifest and dirs."""
        old_clean = old_rel.replace("\\", "/").strip("/")
        new_clean = new_rel.replace("\\", "/").strip("/")
        if not old_clean or not new_clean or old_clean == new_clean:
            return 0
        if new_clean.startswith(old_clean + "/"):
            raise VaultError(f"Cannot move or rename '{old_clean}' inside itself ('{new_clean}').")

        with cls._get_vault_lock(drive_path):
            manifest = cls._load_manifest(drive_path, mvk)
            dirs = cls._load_dirs(drive_path, mvk)
            all_dirs = cls.get_all_dirs(drive_path, mvk, manifest=manifest)
            moved_count = 0

            if old_clean in manifest:
                if new_clean in manifest or new_clean in all_dirs:
                    raise VaultError(f"Destination '{new_clean}' already exists.")
                rec = manifest.pop(old_clean)
                rec["rel_path"] = new_clean
                manifest[new_clean] = rec
                moved_count = 1
            else:
                if new_clean in manifest or new_clean in all_dirs or any(k.startswith(new_clean + "/") for k in manifest):
                    raise VaultError(f"Destination '{new_clean}' already exists.")
                prefix = old_clean + "/"
                new_prefix = new_clean + "/"
                matching = [k for k in list(manifest.keys()) if k.startswith(prefix)]
                for k in matching:
                    target_k = new_prefix + k[len(prefix):]
                    if target_k in manifest:
                        raise VaultError(f"Destination '{target_k}' already exists.")
                for k in matching:
                    target_k = new_prefix + k[len(prefix):]
                    rec = manifest.pop(k)
                    rec["rel_path"] = target_k
                    manifest[target_k] = rec
                    moved_count += 1

            # Update tracked directories too
            new_dirs = set()
            dir_prefix = old_clean + "/"
            dir_changed = False
            for d in dirs:
                if d == old_clean:
                    new_dirs.add(new_clean)
                    dir_changed = True
                elif d.startswith(dir_prefix):
                    new_dirs.add(new_clean + "/" + d[len(dir_prefix):])
                    dir_changed = True
                else:
                    new_dirs.add(d)

            if old_clean not in manifest and moved_count == 0 and not dir_changed:
                return 0

            if moved_count > 0:
                cls._save_manifest(drive_path, mvk, manifest)
            if dir_changed:
                cls._save_dirs(drive_path, mvk, new_dirs)

            return moved_count + (1 if dir_changed and moved_count == 0 else 0)

    @classmethod
    def copy_path(cls, drive_path: str, mvk: bytes, src_rel: str, dest_rel: str) -> int:
        """Duplicate a file or entire folder tree inside the vault with fresh per-file keys."""
        src_clean = src_rel.replace("\\", "/").strip("/")
        dest_clean = dest_rel.replace("\\", "/").strip("/")
        if not src_clean or not dest_clean or src_clean == dest_clean:
            return 0
        if dest_clean.startswith(src_clean + "/"):
            raise VaultError(f"Cannot copy '{src_clean}' inside itself ('{dest_clean}').")

        with cls._get_vault_lock(drive_path):
            manifest = cls._load_manifest(drive_path, mvk)
            dirs = cls._load_dirs(drive_path, mvk)
            all_dirs = cls.get_all_dirs(drive_path, mvk, manifest=manifest)
            data_dir = cls.get_data_dir(drive_path)

            src_is_file = src_clean in manifest
            src_prefix = src_clean + "/"
            src_subfiles = [k for k in manifest.keys() if k.startswith(src_prefix)]
            src_subdirs = [d for d in sorted(all_dirs) if d == src_clean or d.startswith(src_prefix)]
            src_is_dir = (not src_is_file) and (src_clean in all_dirs or bool(src_subfiles))

            if not src_is_file and not src_is_dir:
                raise FileNotFoundError(f"No file or folder matching '{src_clean}' found in vault.")

            if src_is_file:
                if dest_clean in manifest or dest_clean in all_dirs:
                    raise VaultError(f"Destination '{dest_clean}' already exists.")
                copy_pairs = [(src_clean, dest_clean, manifest[src_clean])]
                new_dir_entries = set()
            else:
                if dest_clean in manifest or dest_clean in all_dirs or any(k.startswith(dest_clean + "/") for k in manifest):
                    raise VaultError(f"Destination '{dest_clean}' already exists.")
                copy_pairs = []
                for k in src_subfiles:
                    target_k = f"{dest_clean}/{k[len(src_prefix):]}"
                    copy_pairs.append((k, target_k, manifest[k]))
                new_dir_entries = {dest_clean}
                for d in src_subdirs:
                    if d != src_clean:
                        new_dir_entries.add(f"{dest_clean}/{d[len(src_prefix):]}")

            created_files: List[str] = []
            new_records: Dict[str, Dict[str, Any]] = {}
            try:
                for orig_k, target_k, src_rec in copy_pairs:
                    src_enc = cls._resolve_encrypted_path(drive_path, src_rec, orig_k)
                    src_key = derive_file_key(mvk, src_rec["file_id"])
                    f_size = int(src_rec.get("size", 0))

                    dst_file_id = uuid.uuid4().hex
                    dst_enc_rel = cls._get_encrypted_rel_path(mvk, target_k, dst_file_id)
                    dst_enc = os.path.join(data_dir, dst_enc_rel)
                    os.makedirs(os.path.dirname(dst_enc), exist_ok=True)
                    dst_key = derive_file_key(mvk, dst_file_id)

                    sha256 = hashlib.sha256()
                    created_files.append(dst_enc)
                    stream_reader = VaultStreamReader(src_enc, src_key, f_size)
                    reader = cls._make_hashing_reader(stream_reader, sha256)
                    try:
                        with open(dst_enc, "wb", buffering=256 * 1024) as f_out:
                            encrypt_stream(reader, f_out, dst_key)
                    finally:
                        stream_reader.close()

                    now_ts = time.time()
                    new_records[target_k] = {
                        "file_id": dst_file_id,
                        "enc_rel_path": dst_enc_rel,
                        "rel_path": target_k,
                        "size": f_size,
                        "mtime": src_rec.get("mtime", now_ts),
                        "sha256": sha256.hexdigest(),
                        "encrypted_at": now_ts,
                    }
            except Exception:
                for p in created_files:
                    if os.path.isfile(p):
                        try:
                            os.remove(p)
                        except OSError:
                            pass
                raise

            manifest.update(new_records)
            if new_records:
                cls._save_manifest(drive_path, mvk, manifest)
            if new_dir_entries:
                for d in new_dir_entries:
                    parts = d.split("/")
                    for i in range(1, len(parts) + 1):
                        dirs.add("/".join(parts[:i]))
                cls._save_dirs(drive_path, mvk, dirs)
            return len(new_records) if new_records else len(new_dir_entries)

    @classmethod
    def read_file_bytes(
        cls,
        drive_path: str,
        mvk: bytes,
        vault_rel_path: str,
        max_bytes: int = 32 * 1024 * 1024,
    ) -> bytes:
        """Decrypt a vault file strictly in volatile RAM with zero disk footprint."""
        clean_rel = vault_rel_path.replace("\\", "/").strip("/")
        with cls._get_vault_lock(drive_path):
            manifest = cls._load_manifest(drive_path, mvk)
            if clean_rel not in manifest:
                raise FileNotFoundError(f"File '{clean_rel}' not found in vault.")
            rec = manifest[clean_rel]
            declared_size = int(rec.get("size", 0))
            if max_bytes and declared_size > max_bytes:
                raise VaultError(f"File exceeds {max_bytes // (1024 * 1024)} MB in-RAM preview limit.")
            file_id = rec["file_id"]
            encrypted_path = cls._resolve_encrypted_path(drive_path, rec, clean_rel)
            file_key = derive_file_key(mvk, file_id)

        out_buf = io.BytesIO()
        with open(encrypted_path, "rb", buffering=256 * 1024) as f_in:
            decrypt_stream(f_in, out_buf, file_key)
        return out_buf.getvalue()

    @classmethod
    def verify_and_repair_vault(cls, drive_path: str, mvk: bytes, prune_orphans: bool = False) -> Dict[str, Any]:
        """Self-heal missing manifest blocks and optionally prune unreferenced ciphertext blocks."""
        with cls._get_vault_lock(drive_path):
            manifest = cls._load_manifest(drive_path, mvk)
            data_dir = cls.get_data_dir(drive_path)

            cleaned_records = []
            referenced_paths = set()
            for rel_path, record in list(manifest.items()):
                file_id = record.get("file_id", "")
                enc_rel = record.get("enc_rel_path", file_id)
                enc_path = os.path.join(data_dir, enc_rel)
                flat_path = os.path.join(data_dir, file_id)

                if not os.path.isfile(enc_path) and not os.path.isfile(flat_path):
                    cleaned_records.append(rel_path)
                    del manifest[rel_path]
                else:
                    if enc_rel:
                        referenced_paths.add(os.path.normcase(os.path.abspath(enc_path)))
                    if file_id:
                        referenced_paths.add(os.path.normcase(os.path.abspath(flat_path)))

            if cleaned_records:
                cls._save_manifest(drive_path, mvk, manifest)

            orphan_paths = []
            orphan_bytes = 0
            if os.path.isdir(data_dir):
                for root, _, files in os.walk(data_dir):
                    for fname in files:
                        full_p = os.path.join(root, fname)
                        norm_p = os.path.normcase(os.path.abspath(full_p))
                        if norm_p not in referenced_paths:
                            orphan_paths.append(full_p)
                            try:
                                orphan_bytes += os.path.getsize(full_p)
                            except OSError:
                                pass

            pruned_orphans_count = 0
            reclaimed_bytes = 0
            if prune_orphans and orphan_paths:
                for p in orphan_paths:
                    try:
                        sz = os.path.getsize(p)
                        os.remove(p)
                        pruned_orphans_count += 1
                        reclaimed_bytes += sz
                    except OSError:
                        pass

            cls._clean_empty_dirs(data_dir)
            return {
                "cleaned_count": len(cleaned_records),
                "cleaned_records": cleaned_records,
                "remaining_files": len(manifest),
                "orphan_count": len(orphan_paths),
                "orphan_bytes": orphan_bytes,
                "pruned_orphans_count": pruned_orphans_count,
                "reclaimed_bytes": reclaimed_bytes,
            }

    @classmethod
    def _clean_empty_dirs(cls, directory: str) -> None:
        """Recursively remove empty subdirectories."""
        for root, dirs, _ in os.walk(directory, topdown=False):
            for d in dirs:
                full_d = os.path.join(root, d)
                try:
                    if not os.listdir(full_d):
                        os.rmdir(full_d)
                except OSError:
                    pass


