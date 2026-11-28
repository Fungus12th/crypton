use crypton_core::{
    FlushTracker, Result, VaultError, VaultManager, VaultStreamReader, CHUNK_SIZE,
};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::AtomicBool;
use tempfile::TempDir;

#[test]
fn vault_init_add_stream_copy_rename_delete_rotate() -> Result<()> {
    let tmp = TempDir::new().unwrap();
    let drive = tmp.path();

    // Use light test Argon2 params so suite runs fast
    VaultManager::init_vault(drive, "SuperSecretPass!", 1, 8192, 1)?;
    assert!(VaultManager::is_vault(drive));
    assert!(matches!(
        VaultManager::unlock_vault(drive, "WrongPassword"),
        Err(VaultError::InvalidPassword)
    ));

    let mvk = VaultManager::unlock_vault(drive, "SuperSecretPass!")?;
    let payload: Vec<u8> = (0..(CHUNK_SIZE * 3 + 777)).map(|i| (i % 251) as u8).collect();
    let src_file = drive.join("src_payload.bin");
    fs::write(&src_file, &payload)?;

    let rec = VaultManager::add_file(drive, &mvk, &src_file, Some("docs/sample.bin"), None)?;
    fs::remove_file(&src_file)?;
    assert_eq!(rec.size, payload.len() as u64);

    // Random-access seek read across chunk boundary via VaultStreamReader
    let enc_path = VaultManager::resolve_encrypted_path(drive, &rec, "docs/sample.bin")?;
    let fkey = crypton_core::crypto::derive_file_key(&mvk, &rec.file_id)?;
    let mut reader = VaultStreamReader::open(&enc_path, &fkey, rec.size)?;
    reader.seek(SeekFrom::Start((CHUNK_SIZE * 2 - 100) as u64))?;
    let mut slice = vec![0u8; 512];
    reader.read_exact(&mut slice)?;
    assert_eq!(
        &slice[..],
        &payload[(CHUNK_SIZE * 2 - 100)..(CHUNK_SIZE * 2 + 412)]
    );

    // Interleaved backward/forward seeks (MP4 audio/video demux pattern) hit LRU cache cleanly
    assert_eq!(reader.read_at(100, 256)?, payload[100..356]);
    assert_eq!(
        reader.read_at((CHUNK_SIZE * 3) as u64, 777)?,
        payload[CHUNK_SIZE * 3..CHUNK_SIZE * 3 + 777]
    );
    assert_eq!(reader.read_at(100, 256)?, payload[100..356]);
    assert_eq!(reader.read_at(rec.size + 10, 64)?, Vec::<u8>::new());

    // Copy + Empty folder + Rename + Orphan GC
    VaultManager::create_folder(drive, &mvk, "docs/EmptySub")?;
    assert_eq!(VaultManager::copy_path(drive, &mvk, "docs", "docs_copy")?, 1);
    assert!(VaultManager::get_all_dirs(drive, &mvk)?.contains("docs_copy/EmptySub"));

    let out_bytes = VaultManager::read_file_bytes(drive, &mvk, "docs_copy/sample.bin", None)?;
    assert_eq!(out_bytes, payload);

    VaultManager::rename_path(drive, &mvk, "docs_copy/sample.bin", "docs_copy/renamed.bin")?;
    assert!(VaultManager::read_file_bytes(drive, &mvk, "docs_copy/renamed.bin", None)? == payload);

    // Change password and verify old password fails while files remain readable
    VaultManager::change_password(drive, "SuperSecretPass!", "BrandNewPass99!")?;
    assert!(matches!(
        VaultManager::unlock_vault(drive, "SuperSecretPass!"),
        Err(VaultError::InvalidPassword)
    ));
    let mvk2 = VaultManager::unlock_vault(drive, "BrandNewPass99!")?;
    assert_eq!(
        VaultManager::read_file_bytes(drive, &mvk2, "docs_copy/renamed.bin", None)?,
        payload
    );

    // Orphan detection & prune
    let orphan = VaultManager::get_data_dir(drive).join("dead_orphan_blob");
    fs::write(&orphan, b"orphan")?;
    let rep1 = VaultManager::verify_and_repair_vault(drive, &mvk2, false)?;
    assert_eq!(rep1.orphan_count, 1);
    let rep2 = VaultManager::verify_and_repair_vault(drive, &mvk2, true)?;
    assert_eq!(rep2.pruned_orphans_count, 1);
    assert!(!orphan.exists());

    // Delete works cleanly
    VaultManager::delete_path(drive, &mvk2, "docs_copy")?;
    assert_eq!(VaultManager::list_files(drive, &mvk2)?.len(), 1);
    Ok(())
}

#[test]
fn flush_tracker_and_cancel_work() {
    let tracker = FlushTracker::new();
    tracker.add_work(4);
    assert!(tracker.status().is_flushing);
    tracker.chunk_done();
    assert_eq!(tracker.status().pending_chunks, 3);
    tracker.file_done();
    assert!(!tracker.status().is_flushing);

    let cancel = AtomicBool::new(true);
    let tmp = TempDir::new().unwrap();
    VaultManager::init_vault(tmp.path(), "Password123", 1, 8192, 1).unwrap();
    let mvk = VaultManager::unlock_vault(tmp.path(), "Password123").unwrap();
    let src = tmp.path().join("f.bin");
    fs::write(&src, vec![9u8; 1024]).unwrap();
    assert!(VaultManager::add_file(tmp.path(), &mvk, &src, None, Some(&cancel)).is_err());
    assert!(VaultManager::list_files(tmp.path(), &mvk).unwrap().is_empty());
}
