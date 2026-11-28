#![cfg(target_os = "linux")]

use crypton_core::{VaultManager, CHUNK_SIZE};
use crypton_fuse::VaultMountService;
use std::fs;
use std::io::ErrorKind;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn wait_for_flush_idle() {
    let deadline = Instant::now() + Duration::from_secs(10);
    while VaultMountService::get_flush_status().is_flushing && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn fuse_mount_write_read_rename_delete_and_readonly() {
    let tmp = TempDir::new().unwrap();
    let drive = tmp.path().join("usb_drive");
    fs::create_dir_all(&drive).unwrap();

    VaultManager::init_vault(&drive, "FuseTestPass!", 1, 8192, 1).unwrap();
    let mvk = VaultManager::unlock_vault(&drive, "FuseTestPass!").unwrap();

    let mp = match VaultMountService::mount(&drive, mvk.clone(), None, false) {
        Ok(m) => m,
        Err(e) => {
            panic!("FUSE mount failed (check /dev/fuse permissions): {e}");
        }
    };

    // Write multi-chunk file + nested dir + read back + rename + delete
    let nested_dir = mp.join("work/nested");
    fs::create_dir_all(&nested_dir).unwrap();
    let target = nested_dir.join("payload.bin");
    let data: Vec<u8> = (0..(CHUNK_SIZE * 2 + 123)).map(|i| (i % 239) as u8).collect();
    fs::write(&target, &data).unwrap();

    assert_eq!(fs::read(&target).unwrap(), data);

    let renamed = nested_dir.join("renamed.bin");
    fs::rename(&target, &renamed).unwrap();
    assert!(!target.exists());
    assert_eq!(fs::read(&renamed).unwrap(), data);

    // Wait for async rayon flush and verify persisted directly in vault backend
    wait_for_flush_idle();
    VaultMountService::unmount(&mp);

    let manifest = VaultManager::load_manifest(&drive, &mvk).unwrap();
    assert!(manifest.contains_key("work/nested/renamed.bin"));
    assert_eq!(
        VaultManager::read_file_bytes(&drive, &mvk, "work/nested/renamed.bin", None).unwrap(),
        data
    );

    // Re-mount in Paranoia Read-Only mode and assert writes return EROFS / PermissionDenied
    let mp_ro = VaultMountService::mount(&drive, mvk.clone(), None, true).unwrap();
    assert_eq!(fs::read(mp_ro.join("work/nested/renamed.bin")).unwrap(), data);
    let ro_err = fs::write(mp_ro.join("blocked.txt"), b"should fail").unwrap_err();
    assert!(
        matches!(
            ro_err.kind(),
            ErrorKind::ReadOnlyFilesystem | ErrorKind::PermissionDenied | ErrorKind::Other
        ),
        "Unexpected error on read-only FUSE write: {ro_err:?}"
    );
    VaultMountService::unmount(&mp_ro);
}

#[test]
fn fuse_streams_large_reads_without_staging_and_reloads_on_repair() {
    use std::io::{Read, Seek, SeekFrom};

    let tmp = TempDir::new().unwrap();
    let drive = tmp.path().join("usb_stream");
    fs::create_dir_all(&drive).unwrap();

    VaultManager::init_vault(&drive, "StreamPass!", 1, 8192, 1).unwrap();
    let mut settings = VaultManager::get_settings(&drive);
    settings.ram_limit_mb = 1;
    VaultManager::save_settings(&drive, &settings).unwrap();
    let mvk = VaultManager::unlock_vault(&drive, "StreamPass!").unwrap();

    // Add a >4 MB file directly (simulating a multi-chunk video above ram_limit_mb)
    let total_len = 4 * 1024 * 1024 + 54321;
    let payload: Vec<u8> = (0..total_len).map(|i| ((i * 31) % 251) as u8).collect();
    let src = tmp.path().join("big_video.mp4");
    fs::write(&src, &payload).unwrap();
    VaultManager::add_file(&drive, &mvk, &src, Some("videos/clip.mp4"), None).unwrap();

    // Add a second file whose encrypted blob will go missing, plus an orphan blob
    let stale_src = tmp.path().join("stale.bin");
    fs::write(&stale_src, b"stale_payload").unwrap();
    let stale_rec = VaultManager::add_file(&drive, &mvk, &stale_src, Some("stale.bin"), None).unwrap();

    let mp = VaultMountService::mount(&drive, mvk.clone(), None, false).unwrap();
    let fuse_video = mp.join("videos/clip.mp4");

    // Simulate MP4 player random seeks (tail moov probe + middle + start) while mounted
    let mut f = fs::File::open(&fuse_video).unwrap();
    let mut tail_buf = vec![0u8; 8192];
    f.seek(SeekFrom::End(-8192)).unwrap();
    f.read_exact(&mut tail_buf).unwrap();
    assert_eq!(&tail_buf[..], &payload[total_len - 8192..]);

    let mut mid_buf = vec![0u8; 16384];
    let mid_off = 2 * 1024 * 1024 + 123;
    f.seek(SeekFrom::Start(mid_off as u64)).unwrap();
    f.read_exact(&mut mid_buf).unwrap();
    assert_eq!(&mid_buf[..], &payload[mid_off..mid_off + 16384]);

    let mut head_buf = vec![0u8; 4096];
    f.seek(SeekFrom::Start(0)).unwrap();
    f.read_exact(&mut head_buf).unwrap();
    assert_eq!(&head_buf[..], &payload[..4096]);
    drop(f);

    // Must not spill plaintext into .crypton/tmp during read-only playback
    let tmp_dir = VaultManager::get_crypton_dir(&drive).join("tmp");
    let any_staged_files = walk_has_files(&tmp_dir);
    assert!(
        !any_staged_files,
        "Read-only FUSE stream should not write plaintext staging files to .crypton/tmp"
    );

    // Delete encrypted blob of stale.bin and plant an orphan blob while mounted
    let stale_enc = VaultManager::resolve_encrypted_path(&drive, &stale_rec, "stale.bin").unwrap();
    fs::remove_file(stale_enc).unwrap();
    let orphan = VaultManager::get_data_dir(&drive).join("orphan_blob_leftover");
    fs::write(&orphan, b"dead_bytes").unwrap();

    // Repair + reload_manifest while still mounted should remove stale.bin from FUSE & prune orphan
    assert!(mp.join("stale.bin").exists());
    let rep = VaultManager::verify_and_repair_vault(&drive, &mvk, true).unwrap();
    assert_eq!(rep.cleaned_count, 1);
    assert_eq!(rep.pruned_orphans_count, 1);
    assert!(!orphan.exists());

    VaultMountService::reload_manifest();
    std::thread::sleep(Duration::from_millis(1100));
    assert!(
        !mp.join("stale.bin").exists(),
        "stale.bin should disappear from live FUSE mount immediately after verify + reload_manifest"
    );

    // Large write (>1 MB ram_limit) triggers disk spill then cleans staging file after flush
    let big_write_len = 2 * 1024 * 1024 + 999;
    let write_data: Vec<u8> = (0..big_write_len).map(|i| ((i * 7) % 241) as u8).collect();
    let write_path = mp.join("uploaded.bin");
    fs::write(&write_path, &write_data).unwrap();
    // FUSE RELEASE is dispatched asynchronously by Linux VFS after close(), then rayon encrypts
    let clean_deadline = Instant::now() + Duration::from_secs(10);
    while (VaultMountService::get_flush_status().is_flushing || walk_has_files(&tmp_dir))
        && Instant::now() < clean_deadline
    {
        std::thread::sleep(Duration::from_millis(25));
    }
    wait_for_flush_idle();
    assert!(
        !walk_has_files(&tmp_dir),
        "Staging file should be cleaned automatically once async encryption finishes"
    );
    assert_eq!(fs::read(&write_path).unwrap(), write_data);

    VaultMountService::unmount(&mp);
}

fn walk_has_files(dir: &std::path::Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_file() {
            return true;
        }
        if p.is_dir() && walk_has_files(&p) {
            return true;
        }
    }
    false
}
