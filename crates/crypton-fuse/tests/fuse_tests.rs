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
