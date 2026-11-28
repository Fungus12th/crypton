use crypton_core::VaultManager;
use crypton_sync::{DriveApiBackend, DriveFileItem, DriveListResp, GDriveEngine, SyncError};
use std::collections::HashMap;
use std::path::Path;
use tempfile::TempDir;

struct MockDriveBackend {
    fail_on_chunk_create: bool,
    uploaded_names: Vec<String>,
    files: HashMap<String, Vec<u8>>,
    next_id: usize,
}

impl MockDriveBackend {
    fn new(fail_on_chunk_create: bool) -> Self {
        Self {
            fail_on_chunk_create,
            uploaded_names: Vec::new(),
            files: HashMap::new(),
            next_id: 1,
        }
    }
}

impl DriveApiBackend for MockDriveBackend {
    fn list_files(
        &mut self,
        q: &str,
        _fields: &str,
        _page_size: u32,
        _page_token: Option<&str>,
    ) -> crypton_sync::Result<DriveListResp> {
        if q.contains("Crypton_Vault_Backups") {
            return Ok(DriveListResp {
                next_page_token: None,
                files: vec![DriveFileItem {
                    id: "root_id".into(),
                    name: "Crypton_Vault_Backups".into(),
                    mime_type: "application/vnd.google-apps.folder".into(),
                }],
            });
        }
        if q.contains("'root_id' in parents") && q.contains("name = 'data'") {
            return Ok(DriveListResp {
                next_page_token: None,
                files: vec![DriveFileItem {
                    id: "data_id".into(),
                    name: "data".into(),
                    mime_type: "application/vnd.google-apps.folder".into(),
                }],
            });
        }
        if q.contains("'data_id' in parents") {
            return Ok(DriveListResp {
                next_page_token: None,
                files: vec![],
            });
        }
        Ok(DriveListResp {
            next_page_token: None,
            files: vec![],
        })
    }

    fn create_folder(&mut self, name: &str, _parent_id: Option<&str>) -> crypton_sync::Result<String> {
        self.next_id += 1;
        Ok(format!("folder_{name}_{}", self.next_id))
    }

    fn upload_file(
        &mut self,
        name: &str,
        _parent_id: &str,
        _existing_id: Option<&str>,
        local_path: &Path,
    ) -> crypton_sync::Result<String> {
        if self.fail_on_chunk_create && name != "vault.header" && name != "manifest.enc" && name != "dirs.enc" {
            return Err(SyncError::Sync("simulated chunk network failure".into()));
        }
        self.uploaded_names.push(name.to_string());
        let id = format!("fid_{name}_{}", self.next_id);
        self.next_id += 1;
        self.files.insert(id.clone(), std::fs::read(local_path)?);
        Ok(id)
    }

    fn download_file(&mut self, file_id: &str) -> crypton_sync::Result<Vec<u8>> {
        self.files
            .get(file_id)
            .cloned()
            .ok_or_else(|| SyncError::Sync("not found".into()))
    }

    fn delete_file(&mut self, _file_id: &str) -> crypton_sync::Result<()> {
        Ok(())
    }
}

#[test]
fn sync_uploads_chunks_before_manifest_and_aborts_cleanly_on_chunk_failure() {
    let tmp = TempDir::new().unwrap();
    let drive = tmp.path();
    VaultManager::init_vault(drive, "Pass123!", 1, 8192, 1).unwrap();
    let mvk = VaultManager::unlock_vault(drive, "Pass123!").unwrap();
    let src = drive.join("payload.bin");
    std::fs::write(&src, b"chunked payload").unwrap();
    VaultManager::add_file(drive, &mvk, &src, Some("docs/payload.bin"), None).unwrap();
    std::fs::remove_file(&src).unwrap();

    // Fail during chunk upload -> manifest.enc & vault.header must NOT be uploaded
    let backend_fail = MockDriveBackend::new(true);
    let mut engine_fail = GDriveEngine::new(backend_fail);
    let res = engine_fail.sync_with_local(drive, |_m, _c, _t| {});
    assert!(res.is_err());
    assert!(!engine_fail.backend.uploaded_names.contains(&"manifest.enc".to_string()));
    assert!(!engine_fail.backend.uploaded_names.contains(&"vault.header".to_string()));

    // Succeed -> chunk uploaded BEFORE header/manifest
    let backend_ok = MockDriveBackend::new(false);
    let mut engine_ok = GDriveEngine::new(backend_ok);
    let stats = engine_ok.sync_with_local(drive, |_m, _c, _t| {}).unwrap();
    assert_eq!(stats.uploaded_chunks, 1);
    let len = engine_ok.backend.uploaded_names.len();
    assert_eq!(engine_ok.backend.uploaded_names[len - 2], "vault.header");
    assert_eq!(engine_ok.backend.uploaded_names[len - 1], "manifest.enc");
}
