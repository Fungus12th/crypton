import io
import os
import sys
import stat
import errno
import tempfile
import time
import socket
import threading
import urllib.request
from unittest.mock import MagicMock
import pytest
from cryptography.exceptions import InvalidTag
from wsgidav.dav_error import DAVError, HTTP_FORBIDDEN
from wsgidav.wsgidav_app import WsgiDAVApp
from cheroot import wsgi

from crypton.core.vault import VaultManager, VaultError
from crypton.core.crypto import (
    VaultStreamReader,
    FlushTracker,
    CHUNK_SIZE,
    derive_file_key,
    encrypt_file,
)
from crypton.core.fuse_vault import CryptonFS, FUSE, FuseOSError
from crypton.core.windows_mount import (
    CryptonDAVProvider,
    CryptonDAVCollection,
    CryptonDAVFile,
    WindowsVaultMountService,
    WindowsWebDAVServer,
)
from crypton.ui.explorer import (
    ExplorerIconFactory,
    WindowsExplorerFrame,
    VaultEntry,
    is_valid_entry_name,
)


@pytest.fixture
def temp_vault():
    """Create a temporary initialized Crypton vault with sample files."""
    tmp_dir = tempfile.mkdtemp()
    password = "ParanoiaPassword123!"
    VaultManager.init_vault(tmp_dir, password)
    mvk = VaultManager.unlock_vault(tmp_dir, password)

    # Create a 200 KB multi-chunk file (4 chunks)
    data_200k = os.urandom(200 * 1024)
    local_src = os.path.join(tmp_dir, "large_test.bin")
    with open(local_src, "wb") as f:
        f.write(data_200k)

    VaultManager.add_file(tmp_dir, mvk, local_src, "docs/large_test.bin")
    os.remove(local_src)

    yield tmp_dir, mvk, password, data_200k

    import shutil
    shutil.rmtree(tmp_dir, ignore_errors=True)


def test_vault_stream_reader_range_seeking(temp_vault):
    """Verify VaultStreamReader on-demand O(1) seek and chunk streaming."""
    tmp_dir, mvk, password, original_data = temp_vault
    manifest = VaultManager._load_manifest(tmp_dir, mvk)
    rec = manifest["docs/large_test.bin"]
    file_id = rec["file_id"]
    enc_path = os.path.join(VaultManager.get_data_dir(tmp_dir), rec.get("enc_rel_path", file_id))
    file_key = derive_file_key(mvk, file_id)

    reader = VaultStreamReader(enc_path, file_key, rec["size"])

    # Seek directly to chunk 2 (128 KB offset) and read 32 KB
    reader.seek(128 * 1024)
    slice_data = reader.read(32 * 1024)
    expected_slice = original_data[128 * 1024 : 128 * 1024 + 32 * 1024]
    assert slice_data == expected_slice
    assert len(slice_data) == 32 * 1024

    # Full read matches exactly
    reader.seek(0)
    full_data = reader.read()
    assert full_data == original_data
    reader.close()


def test_webdav_provider_read_and_ranges(temp_vault):
    """Test custom CryptonDAVProvider over HTTP with Range requests."""
    tmp_dir, mvk, password, original_data = temp_vault

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    provider = CryptonDAVProvider(tmp_dir, mvk, read_only=False)
    config = {
        "host": "127.0.0.1",
        "port": port,
        "provider_mapping": {"/": provider},
        "simple_dc": {"user_mapping": {"*": True}},
        "verbose": 0,
        "logging": {"enable": False},
    }
    app = WsgiDAVApp(config)
    server = wsgi.Server(bind_addr=("127.0.0.1", port), wsgi_app=app)
    t = threading.Thread(target=server.start, daemon=True)
    t.start()

    time.sleep(0.3)

    try:
        # 1. Full GET
        req_full = urllib.request.Request(f"http://127.0.0.1:{port}/docs/large_test.bin")
        with urllib.request.urlopen(req_full, timeout=3.0) as resp:
            content = resp.read()
            assert resp.status == 200
            assert len(content) == len(original_data)
            assert content == original_data

        # 2. HTTP Range request (bytes 65536 to 131071 -> chunk 1)
        req_range = urllib.request.Request(
            f"http://127.0.0.1:{port}/docs/large_test.bin",
            headers={"Range": "bytes=65536-131071"},
        )
        with urllib.request.urlopen(req_range, timeout=3.0) as resp:
            range_bytes = resp.read()
            assert resp.status == 206  # 206 Partial Content
            expected_range = original_data[65536:131072]
            assert range_bytes == expected_range
            assert len(range_bytes) == 65536

    finally:
        server.stop()
        provider.shutdown()


def test_webdav_read_only_paranoia_mode(temp_vault):
    """Verify that WebDAV in Read-Only Mode rejects all mutations with 403 Forbidden."""
    tmp_dir, mvk, password, _ = temp_vault
    provider = CryptonDAVProvider(tmp_dir, mvk, read_only=True)
    assert provider.is_readonly() is True

    # Root collection
    root = provider.get_resource_inst("/", {})
    assert root is not None

    # Mutation 1: create empty file -> must raise DAVError(HTTP_FORBIDDEN)
    with pytest.raises(DAVError) as exc_info:
        root.create_empty_resource("malware.exe")
    assert exc_info.value.value == HTTP_FORBIDDEN

    # Mutation 2: create folder -> must raise DAVError(HTTP_FORBIDDEN)
    with pytest.raises(DAVError) as exc_info:
        root.create_collection("hacked_folder")
    assert exc_info.value.value == HTTP_FORBIDDEN

    # Mutation 3: delete collection -> must raise DAVError(HTTP_FORBIDDEN)
    with pytest.raises(DAVError) as exc_info:
        root.delete()
    assert exc_info.value.value == HTTP_FORBIDDEN

    # Mutation 4: write to file -> must raise DAVError(HTTP_FORBIDDEN)
    file_res = provider.get_resource_inst("/docs/large_test.bin", {})
    assert file_res is not None
    with pytest.raises(DAVError) as exc_info:
        file_res.begin_write()
    assert exc_info.value.value == HTTP_FORBIDDEN

    # Mutation 5: delete file -> must raise DAVError(HTTP_FORBIDDEN)
    with pytest.raises(DAVError) as exc_info:
        file_res.delete()
    assert exc_info.value.value == HTTP_FORBIDDEN

    provider.shutdown()


@pytest.mark.skipif(FUSE is None, reason="FUSE library unavailable on this platform")
def test_fuse_read_only_paranoia_mode(temp_vault):
    """Verify that Linux FUSE in Read-Only Mode rejects mutating callbacks with EROFS."""
    tmp_dir, mvk, password, _ = temp_vault
    fs = CryptonFS(tmp_dir, mvk, read_only=True)
    assert fs.read_only is True

    # Write
    with pytest.raises(FuseOSError) as exc:
        fs.write("/test.txt", b"danger", 0, 1)
    assert exc.value.args[0] == errno.EROFS

    # Create
    with pytest.raises(FuseOSError) as exc:
        fs.create("/new.txt", 0o644)
    assert exc.value.args[0] == errno.EROFS

    # Mkdir
    with pytest.raises(FuseOSError) as exc:
        fs.mkdir("/sub", 0o755)
    assert exc.value.args[0] == errno.EROFS

    # Unlink
    with pytest.raises(FuseOSError) as exc:
        fs.unlink("/docs/large_test.bin")
    assert exc.value.args[0] == errno.EROFS

    # Rmdir
    with pytest.raises(FuseOSError) as exc:
        fs.rmdir("/docs")
    assert exc.value.args[0] == errno.EROFS

    # Rename
    with pytest.raises(FuseOSError) as exc:
        fs.rename("/docs/large_test.bin", "/docs/renamed.bin")
    assert exc.value.args[0] == errno.EROFS

    # Truncate
    with pytest.raises(FuseOSError) as exc:
        fs.truncate("/docs/large_test.bin", 0)
    assert exc.value.args[0] == errno.EROFS

    # Open with write flags
    with pytest.raises(FuseOSError) as exc:
        fs.open("/docs/large_test.bin", os.O_WRONLY)
    assert exc.value.args[0] == errno.EROFS

    fs.cleanup()


def test_webdav_write_file_async_encryption(temp_vault):
    """Test writing a new file via WebDAV and verifying chunk encryption on disk."""
    tmp_dir, mvk, password, _ = temp_vault

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    provider = CryptonDAVProvider(tmp_dir, mvk, read_only=False)
    config = {
        "host": "127.0.0.1",
        "port": port,
        "provider_mapping": {"/": provider},
        "simple_dc": {"user_mapping": {"*": True}},
        "verbose": 0,
        "logging": {"enable": False},
    }
    app = WsgiDAVApp(config)
    server = wsgi.Server(bind_addr=("127.0.0.1", port), wsgi_app=app)
    t = threading.Thread(target=server.start, daemon=True)
    t.start()

    time.sleep(0.3)

    try:
        new_payload = b"Hello Crypton WebDAV Write-Back Test!" * 1000
        req_put = urllib.request.Request(
            f"http://127.0.0.1:{port}/test_write.txt",
            data=new_payload,
            method="PUT",
        )
        with urllib.request.urlopen(req_put, timeout=3.0) as resp:
            assert resp.status in (200, 201, 204)

        # Wait for async encryption to finish
        for _ in range(30):
            st = provider.get_flush_status()
            if not st["is_flushing"]:
                break
            time.sleep(0.05)

        # Verify reading the written file back via WebDAV
        req_get = urllib.request.Request(f"http://127.0.0.1:{port}/test_write.txt")
        with urllib.request.urlopen(req_get, timeout=3.0) as resp:
            downloaded = resp.read()
            assert downloaded == new_payload

        # Verify it exists in manifest
        manifest = VaultManager._load_manifest(tmp_dir, mvk)
        assert "test_write.txt" in manifest
        assert manifest["test_write.txt"]["size"] == len(new_payload)

    finally:
        server.stop()
        provider.shutdown()


def test_flush_tracker_telemetry():
    """Verify thread-safe flush progress telemetry."""
    tracker = FlushTracker()
    assert tracker.get_flush_status()["is_flushing"] is False
    assert tracker.get_flush_status()["progress_pct"] == 100.0

    # Queue 2 files with 5 chunks each
    tracker.add_work(5)
    tracker.add_work(5)

    status = tracker.get_flush_status()
    assert status["is_flushing"] is True
    assert status["pending_chunks"] == 10
    assert status["progress_pct"] == 0.0

    # Process 4 chunks
    for _ in range(4):
        tracker.chunk_done()

    status = tracker.get_flush_status()
    assert status["is_flushing"] is True
    assert status["pending_chunks"] == 6
    assert status["progress_pct"] == 40.0

    # Finish file 1
    tracker.chunk_done()
    tracker.file_done()

    status = tracker.get_flush_status()
    assert status["is_flushing"] is True
    assert status["pending_chunks"] == 5
    assert status["progress_pct"] == 50.0

    # Finish remaining 5 chunks and file 2
    for _ in range(5):
        tracker.chunk_done()
    tracker.file_done()

    # Once all chunks and files are done, auto-resets cleanly
    final_status = tracker.get_flush_status()
    assert final_status["is_flushing"] is False
    assert final_status["pending_chunks"] == 0
    assert final_status["progress_pct"] == 100.0


def test_vault_mount_service_unmount_nonexistent():
    from crypton.core.fuse_vault import VaultMountService
    # Unmounting a nonexistent path should cleanly return True without errors
    res = VaultMountService.unmount("/tmp/nonexistent_path_xyz_123")
    assert res is True


def test_vault_folder_persistence_and_rename(temp_vault):
    """Verify persistent folder creation in dirs.enc, rename_path, and delete_path on empty folders."""
    tmp_dir, mvk, password, _ = temp_vault

    # Create persistent empty folder and verify survival
    VaultManager.create_folder(tmp_dir, mvk, "Projects/SubA")
    dirs = VaultManager.get_all_dirs(tmp_dir, mvk)
    assert "Projects" in dirs
    assert "Projects/SubA" in dirs

    # Rename file and folder cleanly
    moved = VaultManager.rename_path(tmp_dir, mvk, "docs/large_test.bin", "docs/renamed_large.bin")
    assert moved == 1
    manifest = VaultManager._load_manifest(tmp_dir, mvk)
    assert "docs/renamed_large.bin" in manifest
    assert "docs/large_test.bin" not in manifest

    folder_moved = VaultManager.rename_path(tmp_dir, mvk, "Projects", "ArchivedProjects")
    assert folder_moved >= 1
    dirs_after = VaultManager.get_all_dirs(tmp_dir, mvk)
    assert "ArchivedProjects/SubA" in dirs_after
    assert "Projects/SubA" not in dirs_after

    # Deleting an empty tracked folder succeeds cleanly
    deleted = VaultManager.delete_path(tmp_dir, mvk, "ArchivedProjects")
    assert deleted >= 1
    assert "ArchivedProjects" not in VaultManager.get_all_dirs(tmp_dir, mvk)


def test_webdav_50mb_limit_detection_and_reload(temp_vault):
    """Verify WebDAV notifies GUI callback when HTTP GET exceeds limit and reload_manifest stays in sync."""
    tmp_dir, mvk, password, original_data = temp_vault
    alerts = []

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    # Set a low test limit (100 KB) so our 200 KB file triggers limit detection cleanly
    provider = CryptonDAVProvider(
        tmp_dir,
        mvk,
        read_only=False,
        webclient_limit_bytes=100 * 1024,
        on_limit_exceeded=lambda rel, sz, act: alerts.append((rel, sz, act)),
    )
    config = {
        "host": "127.0.0.1",
        "port": port,
        "provider_mapping": {"/": provider},
        "simple_dc": {"user_mapping": {"*": True}},
        "verbose": 0,
        "logging": {"enable": False},
    }
    app = WsgiDAVApp(config)
    server = wsgi.Server(bind_addr=("127.0.0.1", port), wsgi_app=app)
    t = threading.Thread(target=server.start, daemon=True)
    t.start()
    time.sleep(0.3)

    try:
        # Simulate external GUI adding a file + reload_manifest()
        extra_src = os.path.join(tmp_dir, "extra.txt")
        with open(extra_src, "wb") as f:
            f.write(b"Added via Explorer GUI")
        VaultManager.add_file(tmp_dir, mvk, extra_src, "gui_added.txt")
        os.remove(extra_src)
        provider.reload_manifest()
        assert "gui_added.txt" in provider.manifest

        # Reading small file (< 100 KB) does NOT fire limit alert
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/gui_added.txt", timeout=3.0) as resp:
            assert resp.read() == b"Added via Explorer GUI"
        assert len(alerts) == 0

        # Uploading > threshold via PUT must NOT falsely trigger read-limit alert
        big_upload = b"U" * (150 * 1024)
        req_put = urllib.request.Request(
            f"http://127.0.0.1:{port}/uploaded_big.bin",
            data=big_upload,
            method="PUT",
        )
        with urllib.request.urlopen(req_put, timeout=3.0) as resp:
            assert resp.status in (200, 201, 204)
        assert len(alerts) == 0

        # Reading 200 KB file (> 100 KB threshold) triggers read-limit callback
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/docs/large_test.bin", timeout=3.0) as resp:
            assert resp.read() == original_data
        assert len(alerts) == 1
        assert alerts[0][0] == "docs/large_test.bin"
        assert alerts[0][2] == "read"
    finally:
        server.stop()
        provider.shutdown()


def test_webdav_mkcol_move_copy_and_delete(temp_vault):
    """Verify WebDAV MKCOL persists dirs.enc, MOVE/COPY work cleanly, and DELETE removes folder trees."""
    tmp_dir, mvk, _password, _ = temp_vault

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    provider = CryptonDAVProvider(tmp_dir, mvk, read_only=False)
    config = {
        "host": "127.0.0.1",
        "port": port,
        "provider_mapping": {"/": provider},
        "simple_dc": {"user_mapping": {"*": True}},
        "verbose": 0,
        "logging": {"enable": False},
    }
    app = WsgiDAVApp(config)
    server = wsgi.Server(bind_addr=("127.0.0.1", port), wsgi_app=app)
    t = threading.Thread(target=server.start, daemon=True)
    t.start()
    time.sleep(0.3)

    try:
        base_url = f"http://127.0.0.1:{port}"

        # 1. MKCOL persists to dirs.enc and survives reload_manifest()
        req_mk = urllib.request.Request(f"{base_url}/WebDir", method="MKCOL")
        with urllib.request.urlopen(req_mk, timeout=3.0) as resp:
            assert resp.status == 201
        assert "WebDir" in VaultManager.get_all_dirs(tmp_dir, mvk)
        provider.reload_manifest()
        assert "WebDir" in provider.virtual_dirs

        # 2. Rapid overwrites via PUT settle on the latest payload
        for payload in (b"first version", b"second version final payload"):
            req_put = urllib.request.Request(f"{base_url}/WebDir/alpha.txt", data=payload, method="PUT")
            with urllib.request.urlopen(req_put, timeout=3.0) as resp:
                assert resp.status in (200, 201, 204)
        for _ in range(40):
            if not provider.get_flush_status()["is_flushing"]:
                break
            time.sleep(0.05)

        with urllib.request.urlopen(f"{base_url}/WebDir/alpha.txt", timeout=3.0) as resp:
            assert resp.read() == b"second version final payload"

        # 3. MOVE file rename
        req_mv_file = urllib.request.Request(
            f"{base_url}/WebDir/alpha.txt",
            method="MOVE",
            headers={"Destination": f"{base_url}/WebDir/beta.txt", "Overwrite": "T"},
        )
        with urllib.request.urlopen(req_mv_file, timeout=3.0) as resp:
            assert resp.status in (201, 204)
        with urllib.request.urlopen(f"{base_url}/WebDir/beta.txt", timeout=3.0) as resp:
            assert resp.read() == b"second version final payload"

        # 4. COPY file
        req_cp = urllib.request.Request(
            f"{base_url}/WebDir/beta.txt",
            method="COPY",
            headers={"Destination": f"{base_url}/WebDir/beta_copy.txt", "Overwrite": "T"},
        )
        with urllib.request.urlopen(req_cp, timeout=3.0) as resp:
            assert resp.status in (201, 204)
        with urllib.request.urlopen(f"{base_url}/WebDir/beta_copy.txt", timeout=3.0) as resp:
            assert resp.read() == b"second version final payload"

        # 5. MOVE folder tree
        req_mv_dir = urllib.request.Request(
            f"{base_url}/WebDir",
            method="MOVE",
            headers={"Destination": f"{base_url}/MovedWebDir", "Overwrite": "T"},
        )
        with urllib.request.urlopen(req_mv_dir, timeout=3.0) as resp:
            assert resp.status in (201, 204)
        assert "MovedWebDir" in VaultManager.get_all_dirs(tmp_dir, mvk)
        assert "WebDir" not in VaultManager.get_all_dirs(tmp_dir, mvk)
        with urllib.request.urlopen(f"{base_url}/MovedWebDir/beta.txt", timeout=3.0) as resp:
            assert resp.read() == b"second version final payload"

        # 6. DELETE folder tree cleans both manifest and dirs.enc
        req_del = urllib.request.Request(f"{base_url}/MovedWebDir", method="DELETE")
        with urllib.request.urlopen(req_del, timeout=3.0) as resp:
            assert resp.status in (200, 204)
        assert "MovedWebDir" not in VaultManager.get_all_dirs(tmp_dir, mvk)
        assert "MovedWebDir/beta.txt" not in VaultManager._load_manifest(tmp_dir, mvk)
    finally:
        server.stop()
        provider.shutdown()


def test_webdav_read_only_blocks_move_and_copy(temp_vault):
    """Verify Read-Only Paranoia Mode blocks MOVE/COPY on WebDAV resources."""
    tmp_dir, mvk, _password, _ = temp_vault
    provider = CryptonDAVProvider(tmp_dir, mvk, read_only=True)
    try:
        file_res = provider.get_resource_inst("/docs/large_test.bin", {})
        dir_res = provider.get_resource_inst("/docs", {})
        assert file_res is not None and dir_res is not None
        assert file_res.support_recursive_move("/docs/other.bin") is False
        assert dir_res.support_recursive_move("/other_docs") is False

        with pytest.raises(DAVError) as exc1:
            file_res.copy_move_single("/docs/other.bin", is_move=False)
        assert exc1.value.value == HTTP_FORBIDDEN

        with pytest.raises(DAVError) as exc2:
            dir_res.move_recursive("/other_docs")
        assert exc2.value.value == HTTP_FORBIDDEN
    finally:
        provider.shutdown()


def test_vault_overwrite_cleanup_and_rename_conflicts(temp_vault):
    """Verify overwriting a file removes stale ciphertext blocks and rename_path rejects collisions."""
    tmp_dir, mvk, _password, _ = temp_vault
    manifest_before = VaultManager._load_manifest(tmp_dir, mvk)
    old_rec = manifest_before["docs/large_test.bin"]
    old_enc = os.path.join(VaultManager.get_data_dir(tmp_dir), old_rec["enc_rel_path"])
    assert os.path.isfile(old_enc)

    # Overwrite docs/large_test.bin and confirm old encrypted block is deleted
    new_src = os.path.join(tmp_dir, "replacement.bin")
    with open(new_src, "wb") as f:
        f.write(b"new small payload")
    VaultManager.add_file(tmp_dir, mvk, new_src, "docs/large_test.bin")
    os.remove(new_src)
    assert not os.path.isfile(old_enc)

    # Empty folder creation via add_folder + rename collision detection
    src_tree = os.path.join(tmp_dir, "src_tree")
    os.makedirs(os.path.join(src_tree, "EmptySub"), exist_ok=True)
    VaultManager.add_folder(tmp_dir, mvk, src_tree)
    assert "src_tree/EmptySub" in VaultManager.get_all_dirs(tmp_dir, mvk)

    with pytest.raises(VaultError):
        VaultManager.rename_path(tmp_dir, mvk, "docs/large_test.bin", "src_tree")
    with pytest.raises(VaultError):
        VaultManager.rename_path(tmp_dir, mvk, "src_tree", "docs")


def test_explorer_icons_and_name_validation():
    """Verify PIL badge icon rendering and cross-platform filename validation."""
    assert is_valid_entry_name("Report 2026.pdf") is True
    assert is_valid_entry_name("bad:name.txt") is False
    assert is_valid_entry_name("a/b") is False
    assert is_valid_entry_name("..") is False
    assert is_valid_entry_name("   ") is False

    factory = ExplorerIconFactory()
    for kind in ("folder", "pdf", "doc", "image", "video", "archive", "code", "vault_drive"):
        img = factory._render(kind, 40)
        assert img.size == (40, 40)


def test_vault_add_file_single_pass_progress_and_sha256(temp_vault):
    """Verify VaultManager.add_file reports byte progress and computes exact SHA-256 in a single pass."""
    import hashlib
    tmp_dir, mvk, _password, _ = temp_vault
    payload = os.urandom(150 * 1024)
    expected_sha = hashlib.sha256(payload).hexdigest()
    src = os.path.join(tmp_dir, "video_clip.mp4")
    with open(src, "wb") as f:
        f.write(payload)

    progress_events = []
    rec = VaultManager.add_file(
        tmp_dir,
        mvk,
        src,
        "Media/video_clip.mp4",
        progress_callback=lambda done, total: progress_events.append((done, total)),
    )
    os.remove(src)

    assert rec["sha256"] == expected_sha
    assert rec["size"] == len(payload)
    assert len(progress_events) >= 3
    assert progress_events[-1] == (len(payload), len(payload))


def test_webdav_change_token_and_explorer_auto_refresh(temp_vault):
    """Verify WebDAV writes bump change token immediately and WindowsExplorerFrame auto-refreshes."""
    import customtkinter as ctk

    tmp_dir, mvk, _password, _ = temp_vault
    provider = CryptonDAVProvider(tmp_dir, mvk, read_only=False)
    fake_srv = WindowsWebDAVServer.__new__(WindowsWebDAVServer)
    fake_srv.provider = provider
    prev_active = WindowsVaultMountService._active_service
    WindowsVaultMountService._active_service = fake_srv

    root = ctk.CTk()
    root.withdraw()
    try:
        tok0 = WindowsVaultMountService.get_change_token()

        def _list_entries(rel_dir):
            snap, dirs = WindowsVaultMountService.get_manifest_snapshot()
            prefix = (rel_dir.strip("/") + "/") if rel_dir.strip("/") else ""
            out = []
            for fp, rec in snap.items():
                if fp.startswith(prefix) and "/" not in fp[len(prefix):]:
                    out.append(VaultEntry(name=fp[len(prefix):], rel_path=fp, is_dir=False, size=rec.get("size", 0)))
            return out

        explorer = WindowsExplorerFrame(
            root,
            list_entries_cb=_list_entries,
            list_folders_tree_cb=lambda: sorted(WindowsVaultMountService.get_manifest_snapshot()[1]),
            get_flush_status_cb=WindowsVaultMountService.get_flush_status,
            get_change_token_cb=WindowsVaultMountService.get_change_token,
        )
        root.update()
        assert [e.name for e in explorer._filtered_entries] == []

        # Simulate external Z:\ WebDAV upload into root
        file_res = provider.get_resource_inst("/", {}).create_empty_resource("uploaded_video.mp4")
        buf = file_res.begin_write()
        buf.write(b"MP4VIDEO" * 100)
        buf.close()
        file_res.end_write(with_errors=False)

        tok1 = WindowsVaultMountService.get_change_token()
        assert tok1 != tok0

        # Snapshot immediately exposes staged file even before flush finishes
        snap, _ = WindowsVaultMountService.get_manifest_snapshot()
        assert "uploaded_video.mp4" in snap

        # Polling triggers automatic UI refresh without manual refresh click
        explorer._poll_flush_status()
        root.update()
        assert any(e.name == "uploaded_video.mp4" for e in explorer._filtered_entries)

        explorer.destroy()
    finally:
        WindowsVaultMountService._active_service = prev_active
        provider.shutdown()
        root.destroy()


@pytest.mark.skipif(FUSE is None, reason="FUSE library unavailable on this platform")
def test_fuse_operations_mkdir_rename_unlink_rmdir_statfs_and_reload(temp_vault):
    """Verify Linux FUSE mkdir/dirs.enc, rename (file+folder+overwrite), rmdir ENOTEMPTY, statfs, and cache invalidation."""
    tmp_dir, mvk, _password, original_data = temp_vault
    fs = CryptonFS(tmp_dir, mvk, read_only=False)
    try:
        # 1. Nonexistent getattr must raise ENOENT and NOT pollute staging_dir with empty dirs
        with pytest.raises(FuseOSError) as exc:
            fs.getattr("/nonexistent_probe/nested/file.txt")
        assert exc.value.args[0] == errno.ENOENT
        assert not os.path.exists(os.path.join(fs.staging_dir, "nonexistent_probe"))

        # 2. Nonexistent open without O_CREAT must raise ENOENT
        with pytest.raises(FuseOSError) as exc2:
            fs.open("/nonexistent_probe/missing.txt", os.O_RDONLY)
        assert exc2.value.args[0] == errno.ENOENT

        # 3. statfs reports real disk capacity (non-zero blocks)
        st = fs.statfs("/")
        assert st["f_bsize"] > 0 and st["f_blocks"] > 0

        # 4. mkdir persists to dirs.enc across reload_manifest
        fs.mkdir("/FuseDir/EmptySub", 0o755)
        assert "FuseDir/EmptySub" in VaultManager.get_all_dirs(tmp_dir, mvk)

        # 5. Create + write + release persists asynchronously to manifest
        fh = fs.create("/FuseDir/note.txt", 0o644)
        fs.write("/FuseDir/note.txt", b"fuse_payload_v1", 0, fh)
        fs.release("/FuseDir/note.txt", fh)
        fs._wait_pending_tasks()
        assert VaultManager._load_manifest(tmp_dir, mvk)["FuseDir/note.txt"]["size"] == len(b"fuse_payload_v1")

        # 6. Folder rename updates manifest, dirs.enc, and staging_dir
        fs.rename("/FuseDir", "/RenamedFuseDir")
        assert "RenamedFuseDir/EmptySub" in VaultManager.get_all_dirs(tmp_dir, mvk)
        assert "RenamedFuseDir/note.txt" in VaultManager._load_manifest(tmp_dir, mvk)
        assert "FuseDir/note.txt" not in VaultManager._load_manifest(tmp_dir, mvk)

        # 7. rmdir rejects non-empty dir with ENOTEMPTY, succeeds on empty dir
        with pytest.raises(FuseOSError) as exc_ne:
            fs.rmdir("/RenamedFuseDir")
        assert exc_ne.value.args[0] == errno.ENOTEMPTY
        fs.rmdir("/RenamedFuseDir/EmptySub")
        assert "RenamedFuseDir/EmptySub" not in VaultManager.get_all_dirs(tmp_dir, mvk)

        # 8. Overwriting cached file externally invalidates staging_dir cache on reload_manifest
        rh = fs.open("/docs/large_test.bin", os.O_RDONLY)
        buf = fs.read("/docs/large_test.bin", 64, 0, rh)
        fs.release("/docs/large_test.bin", rh)
        assert buf == original_data[:64]
        staged_doc = os.path.join(fs.staging_dir, "docs", "large_test.bin")
        assert os.path.isfile(staged_doc)

        repl = os.path.join(tmp_dir, "ext_repl.bin")
        with open(repl, "wb") as f:
            f.write(b"EXTERNAL_GUI_UPDATE")
        VaultManager.add_file(tmp_dir, mvk, repl, "docs/large_test.bin")
        os.remove(repl)
        fs.reload_manifest()
        assert not os.path.isfile(staged_doc)
        rh2 = fs.open("/docs/large_test.bin", os.O_RDONLY)
        assert fs.read("/docs/large_test.bin", 64, 0, rh2) == b"EXTERNAL_GUI_UPDATE"
        fs.release("/docs/large_test.bin", rh2)

        # 9. unlink removes file and rejects nonexistent path
        fs.unlink("/RenamedFuseDir/note.txt")
        assert "RenamedFuseDir/note.txt" not in VaultManager._load_manifest(tmp_dir, mvk)
        with pytest.raises(FuseOSError) as exc_u:
            fs.unlink("/RenamedFuseDir/note.txt")
        assert exc_u.value.args[0] == errno.ENOENT
    finally:
        fs.cleanup()


def test_vault_extract_empty_folder_and_self_rename_guard(temp_vault):
    """Verify extract_path recreates empty folders and rename_path rejects moving a folder inside itself."""
    tmp_dir, mvk, _password, _ = temp_vault
    VaultManager.create_folder(tmp_dir, mvk, "EmptyExport/NestedEmpty")

    export_dest = os.path.join(tmp_dir, "exported_out")
    cnt, missing = VaultManager.extract_path(tmp_dir, mvk, "EmptyExport", export_dest)
    assert cnt == 0
    assert missing == []
    assert os.path.isdir(os.path.join(export_dest, "EmptyExport", "NestedEmpty"))

    with pytest.raises(VaultError):
        VaultManager.rename_path(tmp_dir, mvk, "docs", "docs/nested_self")


def test_flush_tracker_resets_after_aborted_file():
    """Verify FlushTracker never gets stuck in is_flushing=True if a file aborts early."""
    tracker = FlushTracker()
    tracker.add_work(10)
    tracker.chunk_done()
    assert tracker.get_flush_status()["is_flushing"] is True
    tracker.file_done()
    st = tracker.get_flush_status()
    assert st["is_flushing"] is False
    assert st["pending_chunks"] == 0
    assert st["progress_pct"] == 100.0


def test_webdav_staged_copy_does_not_leak_buffer(temp_vault):
    """Verify copying a still-staged WebDAV file completes encryption and cleans both buffers."""
    tmp_dir, mvk, _password, _ = temp_vault
    provider = CryptonDAVProvider(tmp_dir, mvk, read_only=False)
    try:
        src_res = provider.get_resource_inst("/", {}).create_empty_resource("src_staged.txt")
        buf = src_res.begin_write()
        buf.write(b"staged-copy-payload-1234")
        buf.close()
        src_res.end_write(with_errors=False)

        provider.copy_file("src_staged.txt", "dst_staged.txt")
        provider._wait_pending_writes()

        assert "src_staged.txt" not in provider._staging_buffers
        assert "dst_staged.txt" not in provider._staging_buffers
        assert "dst_staged.txt" not in provider._staged_mtimes
        manifest = VaultManager._load_manifest(tmp_dir, mvk)
        assert manifest["dst_staged.txt"]["size"] == len(b"staged-copy-payload-1234")
    finally:
        provider.shutdown()


def _focus_canvas_for_test(root, explorer):
    """Ensure mapped focus reaches tiles canvas cleanly even on bare X11/Xvfb without a WM."""
    root.update()
    try:
        root.deiconify()
        root.focus_force()
        explorer.tiles_scroll._parent_canvas.focus_force()
    except Exception:
        explorer.tiles_scroll._parent_canvas.focus_set()
    root.update()


def test_explorer_keyboard_shortcuts_from_tile_focus(temp_vault):
    """Verify Ctrl+A works in Tiles view without manually focusing the root Explorer frame."""
    import customtkinter as ctk

    tmp_dir, mvk, _password, _ = temp_vault
    root = ctk.CTk()
    root.geometry("700x450+80+80")
    try:
        entries = [
            VaultEntry(name="alpha.txt", rel_path="alpha.txt", is_dir=False, size=100),
            VaultEntry(name="beta.txt", rel_path="beta.txt", is_dir=False, size=200),
        ]
        explorer = WindowsExplorerFrame(
            root,
            list_entries_cb=lambda _rel: list(entries),
            list_folders_tree_cb=lambda: [],
        )
        explorer.pack(fill="both", expand=True)
        _focus_canvas_for_test(root, explorer)
        target = root.focus_get()
        assert target is not None
        assert explorer._selected_paths == set()
        target.event_generate("<Control-a>")
        root.update()
        assert explorer._selected_paths == {"alpha.txt", "beta.txt"}
        explorer.destroy()
    finally:
        root.destroy()


def test_vault_read_file_bytes_in_ram_and_cancel_add(temp_vault):
    """Verify read_file_bytes decrypts purely in RAM and add_file respects cancel_event."""
    tmp_dir, mvk, _password, original_data = temp_vault
    raw = VaultManager.read_file_bytes(tmp_dir, mvk, "docs/large_test.bin")
    assert raw == original_data

    with pytest.raises(VaultError):
        VaultManager.read_file_bytes(tmp_dir, mvk, "docs/large_test.bin", max_bytes=1024)

    big_src = os.path.join(tmp_dir, "cancel_me.bin")
    with open(big_src, "wb") as f:
        f.write(b"Z" * (256 * 1024))
    ev = threading.Event()
    ev.set()
    with pytest.raises(VaultError):
        VaultManager.add_file(tmp_dir, mvk, big_src, "docs/cancelled.bin", cancel_event=ev)
    os.remove(big_src)
    assert "docs/cancelled.bin" not in VaultManager._load_manifest(tmp_dir, mvk)


def test_vault_orphan_gc_and_settings(temp_vault):
    """Verify verify_and_repair_vault detects and prunes unreferenced ciphertext blobs."""
    tmp_dir, mvk, _password, _ = temp_vault
    assert VaultManager.get_settings(tmp_dir)["auto_lock_minutes"] == 0

    orphan_file = os.path.join(VaultManager.get_data_dir(tmp_dir), "stale_sub", "deadbeef1234")
    os.makedirs(os.path.dirname(orphan_file), exist_ok=True)
    with open(orphan_file, "wb") as f:
        f.write(b"orphan-garbage-payload")

    scan = VaultManager.verify_and_repair_vault(tmp_dir, mvk, prune_orphans=False)
    assert scan["orphan_count"] == 1
    assert scan["orphan_bytes"] == len(b"orphan-garbage-payload")
    assert os.path.isfile(orphan_file)

    pruned = VaultManager.verify_and_repair_vault(tmp_dir, mvk, prune_orphans=True)
    assert pruned["pruned_orphans_count"] == 1
    assert pruned["reclaimed_bytes"] == len(b"orphan-garbage-payload")
    assert not os.path.isfile(orphan_file)


@pytest.mark.skipif(FUSE is None, reason="FUSE library unavailable on this platform")
def test_fuse_stale_staging_recovery(temp_vault):
    """Verify VaultMountService._recover_stale_mount clears stale /dev/shm cache before mount."""
    import hashlib
    from crypton.core.fuse_vault import VaultMountService

    tmp_dir, mvk, _password, _ = temp_vault
    drive_hash = hashlib.sha256(tmp_dir.encode()).hexdigest()[:10]
    stale_dir = f"/dev/shm/crypton_{drive_hash}"
    os.makedirs(stale_dir, exist_ok=True)
    stale_file = os.path.join(stale_dir, "leaked_old.txt")
    with open(stale_file, "wb") as f:
        f.write(b"stale cache")

    mp = VaultMountService.get_default_mountpoint(tmp_dir)
    VaultMountService._recover_stale_mount(mp, tmp_dir)
    assert not os.path.exists(stale_file)


def test_explorer_cut_paste_and_cancel_button(temp_vault):
    """Verify Ctrl+X / Ctrl+V Cut & Paste invokes on_move_entries and transfer Cancel CTA toggles cleanly."""
    import customtkinter as ctk

    root = ctk.CTk()
    root.geometry("820x520+80+80")
    moved_calls = []
    cancelled = []
    try:
        entries_map = {
            "": [
                VaultEntry(name="TargetDir", rel_path="TargetDir", is_dir=True, item_count=0),
                VaultEntry(name="move_me.txt", rel_path="move_me.txt", is_dir=False, size=128),
            ],
            "TargetDir": [],
        }
        explorer = WindowsExplorerFrame(
            root,
            list_entries_cb=lambda rel: list(entries_map.get(rel.strip("/"), [])),
            list_folders_tree_cb=lambda: ["TargetDir"],
            on_move_entries=lambda items, dest: moved_calls.append(([e.rel_path for e in items], dest)),
            on_preview_file=lambda _e: None,
        )
        explorer.pack(fill="both", expand=True)
        root.update()

        explorer._selected_paths = {"move_me.txt"}
        _focus_canvas_for_test(root, explorer)
        target = root.focus_get()
        assert target is not None

        target.event_generate("<Control-x>")
        root.update()
        assert len(explorer._cut_entries) == 1

        explorer.navigate_to("TargetDir")
        _focus_canvas_for_test(root, explorer)
        root.focus_get().event_generate("<Control-v>")
        root.update()
        assert moved_calls == [(["move_me.txt"], "TargetDir")]
        assert explorer._cut_entries == []

        explorer.set_transfer_status("Uploading...", cancel_cb=lambda: cancelled.append(True))
        root.update()
        assert bool(explorer.btn_cancel_transfer.winfo_manager())
        explorer.btn_cancel_transfer.invoke()
        assert cancelled == [True]
        explorer.set_transfer_status(None)
        root.update()
        assert not bool(explorer.btn_cancel_transfer.winfo_manager())
        explorer.destroy()
    finally:
        root.destroy()


def test_ico_multiresolution_and_version():
    """Verify regenerated ICO icons embed all standard Windows Explorer dimensions and version matches 1.1.1."""
    from PIL import Image
    import crypton

    assert crypton.__version__ == "1.1.1"
    expected_sizes = {(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)}
    for icon_path in ("crypton.ico", os.path.join("crypton", "assets", "crypton.ico")):
        with Image.open(icon_path) as im:
            assert im.info.get("sizes") == expected_sizes
    assert os.path.isfile("version_info.txt")


def test_gui_init_kdf_preview_and_idle_autolock(temp_vault):
    """Verify Linux dashboard GUI stays native, while Windows Explorer mode + InRamPreviewDialog + auto-lock work."""
    from PIL import Image
    from crypton.core.vault import VaultManager, VaultError, InvalidPasswordError
    from crypton.ui.gui import CryptonApp, InRamPreviewDialog, DeveloperSettingsDialog

    tmp_dir, mvk, _password, _ = temp_vault
    img_src = os.path.join(tmp_dir, "badge.png")
    Image.new("RGB", (32, 32), (0, 120, 215)).save(img_src)
    VaultManager.add_file(tmp_dir, mvk, img_src, "badge.png")
    os.remove(img_src)

    app = CryptonApp(initial_dir=tmp_dir)
    app.geometry("980x620+20000+20000")
    try:
        # 1. Platform default: Windows renders Explorer UI, Linux renders lightweight Dashboard
        assert app._use_explorer_ui is (sys.platform == "win32")

        app._use_explorer_ui = False
        app.mvk = mvk
        app.mountpoint = os.path.join(tmp_dir, "Vault_Unlocked")
        app.refresh_state()
        app.update()
        assert app.explorer is None
        assert hasattr(app, "btn_lock") and app.btn_lock.winfo_exists()
        assert hasattr(app, "lbl_flush_status") and app.lbl_flush_status.winfo_exists()

        # 2. Windows Explorer mode renders WindowsExplorerFrame + InRamPreviewDialog + DeveloperSettingsDialog
        app._use_explorer_ui = True
        app.refresh_state()
        app.update()
        assert app.explorer is not None

        badge_ent = [e for e in app.explorer._entries if e.name == "badge.png"][0]
        dlg_prev = InRamPreviewDialog(
            app,
            badge_ent,
            VaultManager.read_file_bytes(tmp_dir, mvk, "badge.png"),
            is_image=True,
        )
        app.update()
        assert dlg_prev.winfo_exists()
        app._close_child_dialogs()
        app.update()
        assert not dlg_prev.winfo_exists()

        dev_dlg = DeveloperSettingsDialog(app, tmp_dir)
        dev_dlg.combo_autolock.set("5 minutes")
        dev_dlg.save_settings()
        app.update()
        dev_dlg.destroy()
        assert VaultManager.get_settings(tmp_dir)["auto_lock_minutes"] == 5
        assert app._auto_lock_minutes == 5
    finally:
        app.on_window_close()


def test_vault_copy_path_password_rotation_and_tamper_resilience(temp_vault):
    """Verify copy_path, change_password, wrong password rejection, and tampered chunk handling."""
    from crypton.core.vault import InvalidPasswordError

    tmp_dir, mvk, password, original_data = temp_vault
    VaultManager.create_folder(tmp_dir, mvk, "CopySrc/EmptyNested")
    src = os.path.join(tmp_dir, "note.txt")
    with open(src, "wb") as f:
        f.write(b"hello-copy-world")
    VaultManager.add_file(tmp_dir, mvk, src, "CopySrc/note.txt")
    os.remove(src)

    assert VaultManager.copy_path(tmp_dir, mvk, "CopySrc", "CopyDst") >= 1
    out_copy = os.path.join(tmp_dir, "copy_check.txt")
    VaultManager.extract_file(tmp_dir, mvk, "CopyDst/note.txt", out_copy)
    with open(out_copy, "rb") as f:
        assert f.read() == b"hello-copy-world"
    os.remove(out_copy)
    assert "CopyDst/EmptyNested" in VaultManager.get_all_dirs(tmp_dir, mvk)

    m = VaultManager._load_manifest(tmp_dir, mvk)
    assert m["CopySrc/note.txt"]["file_id"] != m["CopyDst/note.txt"]["file_id"]

    with pytest.raises(VaultError):
        VaultManager.copy_path(tmp_dir, mvk, "CopySrc", "CopySrc/InsideSelf")

    # Instant password rotation
    new_pwd = "RotatedStrongPwd99!"
    VaultManager.change_password(tmp_dir, password, new_pwd)
    with pytest.raises(InvalidPasswordError):
        VaultManager.unlock_vault(tmp_dir, password)
    rotated_mvk = VaultManager.unlock_vault(tmp_dir, new_pwd)
    assert VaultManager.read_file_bytes(tmp_dir, rotated_mvk, "docs/large_test.bin") == original_data

    # Tampered chunk detection cleanly reported in extract_path without crashing folder export
    tampered_path = os.path.join(VaultManager.get_data_dir(tmp_dir), m["CopyDst/note.txt"]["enc_rel_path"])
    with open(tampered_path, "r+b") as f:
        f.seek(20)
        b0 = f.read(1)
        f.seek(20)
        f.write(bytes([b0[0] ^ 0xFF]))
    with pytest.raises(InvalidTag):
        VaultManager.read_file_bytes(tmp_dir, rotated_mvk, "CopyDst/note.txt")

    export_dir = os.path.join(tmp_dir, "export_tamper")
    ok_cnt, missing = VaultManager.extract_path(tmp_dir, rotated_mvk, "CopyDst", export_dir)
    assert ok_cnt == 0
    assert missing == ["CopyDst/note.txt"]


def test_vault_add_folder_intra_file_cancel(temp_vault):
    """Verify add_folder stops cleanly on mid-file cancel without polluting manifest."""
    tmp_dir, mvk, _password, _ = temp_vault
    folder = os.path.join(tmp_dir, "CancelTree")
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, "a.bin"), "wb") as f:
        f.write(os.urandom(128 * 1024))
    ev = threading.Event()
    ev.set()
    recs = VaultManager.add_folder(tmp_dir, mvk, folder, cancel_event=ev)
    assert recs == []
    assert "CancelTree/a.bin" not in VaultManager._load_manifest(tmp_dir, mvk)


@pytest.mark.skipif(FUSE is None, reason="FUSE library unavailable on this platform")
def test_fuse_staging_permissions_and_ram_limit_disk_spill(temp_vault):
    """Verify /dev/shm staging uses mode 0o700 and writes exceeding ram_limit spill to disk staging."""
    tmp_dir, mvk, _password, _ = temp_vault
    fs = CryptonFS(tmp_dir, mvk, ram_limit_mb=1, read_only=False)
    fs.ram_limit = 16 * 1024  # 16 KB threshold for deterministic test
    try:
        if fs.staging_dir.startswith("/dev/shm"):
            mode = stat.S_IMODE(os.stat(fs.staging_dir).st_mode)
            assert mode == 0o700

        fh = fs.create("/big_spill.bin", 0o644)
        payload = b"X" * (40 * 1024)
        fs.write("/big_spill.bin", payload, 0, fh)
        if fs.disk_staging_dir != fs.staging_dir:
            assert not os.path.exists(os.path.join(fs.staging_dir, "big_spill.bin"))
            assert os.path.isfile(os.path.join(fs.disk_staging_dir, "big_spill.bin"))
        fs.release("/big_spill.bin", fh)
        fs._wait_pending_tasks()

        assert VaultManager.read_file_bytes(tmp_dir, mvk, "big_spill.bin") == payload
    finally:
        fs.cleanup()
        assert not os.path.exists(fs.staging_dir)
        assert not os.path.exists(fs.disk_staging_dir)


def test_webdav_security_middleware_and_disk_spool(temp_vault):
    """Verify _LocalSecurityMiddleware blocks CSRF/DNS-rebinding and WebDAV spills payloads > ram_limit."""
    from crypton.core.windows_mount import _LocalSecurityMiddleware

    called = []

    def _dummy_app(_env, start_response):
        called.append(True)
        start_response("200 OK", [("Content-Length", "2")])
        return [b"OK"]

    mw = _LocalSecurityMiddleware(_dummy_app, lambda: 8899)
    statuses = []
    mw({"HTTP_ORIGIN": "https://evil.example", "HTTP_HOST": "127.0.0.1:8899"}, lambda s, _h: statuses.append(s))
    mw({"HTTP_HOST": "evil.attacker:8899"}, lambda s, _h: statuses.append(s))
    mw({"HTTP_SEC_FETCH_SITE": "cross-site", "HTTP_HOST": "127.0.0.1:8899"}, lambda s, _h: statuses.append(s))
    assert statuses == ["403 Forbidden", "403 Forbidden", "403 Forbidden"]
    assert called == []

    mw({"HTTP_HOST": "127.0.0.1:8899"}, lambda s, _h: statuses.append(s))
    assert statuses[-1] == "200 OK"
    assert called == [True]

    # Spool oversized upload to disk cleanly without filling _staging_buffers
    tmp_dir, mvk, _password, _ = temp_vault
    provider = CryptonDAVProvider(tmp_dir, mvk, read_only=False)
    provider.update_ram_limit(0)
    provider.ram_limit = 1024  # 1 KB cap
    try:
        big_data = b"SPOOL" * 1024  # 5 KB > 1 KB cap
        res = provider.get_resource_inst("/", {}).create_empty_resource("spooled_large.bin")
        buf = res.begin_write()
        buf.write(big_data)
        buf.close()
        res.end_write(with_errors=False)
        assert "spooled_large.bin" not in provider._staging_buffers
        assert "spooled_large.bin" in provider._disk_spools
        provider._wait_pending_writes()
        assert "spooled_large.bin" not in provider._disk_spools
        assert VaultManager.read_file_bytes(tmp_dir, mvk, "spooled_large.bin") == big_data
    finally:
        provider.shutdown()


def test_gdrive_chunk_before_manifest_and_epoch_wipe(temp_vault):
    """Verify failed chunk upload aborts BEFORE updating remote manifest.enc, and wipe rebuilds service."""
    from crypton.sync.gdrive import GDriveAuth, GDriveSync, GDriveSyncError

    tmp_dir, mvk, _password, _ = temp_vault
    auth = GDriveAuth(client_config={"installed": {"client_id": "test-cid.apps.googleusercontent.com", "client_secret": "sec"}})
    auth._creds = MagicMock(valid=True, expired=False)
    sync = GDriveSync(auth=auth)

    uploaded_meta = []
    mock_service = MagicMock()
    mock_service.files.return_value.list.return_value.execute.return_value = {"files": [{"id": "dir1", "name": "x"}]}

    def _create(**kwargs):
        uploaded_meta.append(kwargs.get("body", {}).get("name"))
        raise RuntimeError("network drop")

    mock_service.files.return_value.create.side_effect = _create
    sync.get_service = lambda: mock_service
    sync.get_or_create_remote_folders = lambda: ("root_id", "data_id")
    sync.clean_erroneous_flat_chunks = lambda _d: 0
    sync.list_remote_chunks = lambda _d: {}
    sync.get_or_create_remote_path = lambda _d, _p: "sub_id"

    called_manifest_upload = []
    sync.upload_or_update_file = lambda *a, **kw: called_manifest_upload.append(a[1])

    with pytest.raises(GDriveSyncError):
        sync.sync_with_local(tmp_dir)
    assert called_manifest_upload == []

    # Credential epoch invalidation
    epoch0 = auth._auth_epoch
    auth.wipe_credentials()
    assert auth._auth_epoch == epoch0 + 1
    assert auth.is_authenticated() is False


def test_explorer_copy_paste_and_unique_names():
    """Verify Ctrl+C / Ctrl+V Copy & Paste invokes on_copy_entries and unique copy names work."""
    import customtkinter as ctk
    from crypton.ui.gui import CryptonApp

    assert CryptonApp._unique_copy_rel_path("", "report.pdf", {"report.pdf"}, False) == "report - Copy.pdf"
    assert CryptonApp._unique_copy_rel_path("Sub", "report.pdf", {"report.pdf", "report - Copy.pdf"}, False) == "Sub/report - Copy (2).pdf"

    root = ctk.CTk()
    root.geometry("820x520+80+80")
    copied_calls = []
    try:
        entries_map = {
            "": [
                VaultEntry(name="TargetDir", rel_path="TargetDir", is_dir=True, item_count=0),
                VaultEntry(name="doc.txt", rel_path="doc.txt", is_dir=False, size=64),
            ],
            "TargetDir": [],
        }
        explorer = WindowsExplorerFrame(
            root,
            list_entries_cb=lambda rel: list(entries_map.get(rel.strip("/"), [])),
            list_folders_tree_cb=lambda: ["TargetDir"],
            on_copy_entries=lambda items, dest: copied_calls.append(([e.rel_path for e in items], dest)),
            on_move_entries=lambda _items, _dest: None,
        )
        explorer.pack(fill="both", expand=True)
        root.update()

        explorer._selected_paths = {"doc.txt"}
        _focus_canvas_for_test(root, explorer)
        root.focus_get().event_generate("<Control-c>")
        root.update()
        assert len(explorer._copy_entries) == 1
        assert explorer._cut_entries == []

        explorer.navigate_to("TargetDir")
        _focus_canvas_for_test(root, explorer)
        root.focus_get().event_generate("<Control-v>")
        root.update()
        assert copied_calls == [(["doc.txt"], "TargetDir")]
        assert len(explorer._copy_entries) == 1
        explorer.destroy()
    finally:
        root.destroy()


def test_cli_commands_end_to_end(tmp_path):
    """Verify Typer CLI init, info, unlock, add, list, extract, change-password, and config commands."""
    from typer.testing import CliRunner
    from crypton.ui.cli import app as cli_app

    runner = CliRunner()
    vault_dir = tmp_path / "cli_vault"
    vault_dir.mkdir()
    src_file = tmp_path / "hello.txt"
    src_file.write_bytes(b"cli-secret-payload")
    out_file = tmp_path / "restored.txt"

    res_init = runner.invoke(cli_app, ["init", str(vault_dir)], input="CliPass123\nCliPass123\n")
    assert res_init.exit_code == 0

    res_info = runner.invoke(cli_app, ["info", str(vault_dir)])
    assert res_info.exit_code == 0 and "Argon2id" in res_info.output

    res_unlock = runner.invoke(cli_app, ["unlock", str(vault_dir)], input="CliPass123\n")
    assert res_unlock.exit_code == 0

    res_add = runner.invoke(cli_app, ["add", str(src_file), "--drive", str(vault_dir), "--as", "Docs/hello.txt"], input="CliPass123\n")
    assert res_add.exit_code == 0

    res_list = runner.invoke(cli_app, ["list", str(vault_dir)], input="CliPass123\n")
    assert res_list.exit_code == 0 and "Docs/hello.txt" in res_list.output

    res_ext = runner.invoke(cli_app, ["extract", "Docs/hello.txt", str(out_file), "--drive", str(vault_dir)], input="CliPass123\n")
    assert res_ext.exit_code == 0
    assert out_file.read_bytes() == b"cli-secret-payload"

    res_cp = runner.invoke(cli_app, ["change-password", str(vault_dir)], input="CliPass123\nNewCliPass123\nNewCliPass123\n")
    assert res_cp.exit_code == 0

    res_bad = runner.invoke(cli_app, ["unlock", str(vault_dir)], input="CliPass123\n")
    assert res_bad.exit_code == 1

    res_cfg = runner.invoke(cli_app, ["config", str(vault_dir), "--ram-limit", "64"])
    assert res_cfg.exit_code == 0 and VaultManager.get_settings(str(vault_dir))["ram_limit_mb"] == 64






