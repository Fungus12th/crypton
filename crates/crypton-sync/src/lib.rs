use crypton_core::{clean_rel_path, SecretKey, VaultError, VaultManager};
use rand::Rng;
use reqwest::blocking::{multipart, Client};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use thiserror::Error;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const DRIVE_SCOPE: &str = "https://www.googleapis.com/auth/drive.file";
pub const REMOTE_ROOT_FOLDER_NAME: &str = "Crypton_Vault_Backups";
pub const REMOTE_DATA_FOLDER_NAME: &str = "data";

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("Google OAuth credentials not configured: {0}")]
    Auth(String),

    #[error("Google Drive sync error: {0}")]
    Sync(String),

    #[error("HTTP/Network error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("{0}")]
    Vault(#[from] VaultError),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, SyncError>;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OAuthClientInner {
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default = "default_auth_uri")]
    pub auth_uri: String,
    #[serde(default = "default_token_uri")]
    pub token_uri: String,
}

fn default_auth_uri() -> String {
    "https://accounts.google.com/o/oauth2/auth".into()
}
fn default_token_uri() -> String {
    "https://oauth2.googleapis.com/token".into()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OAuthClientFile {
    pub installed: Option<OAuthClientInner>,
    pub web: Option<OAuthClientInner>,
}

impl OAuthClientFile {
    pub fn inner(&self) -> Option<&OAuthClientInner> {
        self.installed.as_ref().or(self.web.as_ref())
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EphemeralTokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
    #[zeroize(skip)]
    pub expires_at: Option<Instant>,
}

impl EphemeralTokens {
    pub fn is_valid(&self) -> bool {
        if self.access_token.is_empty() {
            return false;
        }
        match self.expires_at {
            Some(exp) => Instant::now() + Duration::from_secs(30) < exp,
            None => true,
        }
    }
}

pub struct GDriveAuth {
    pub drive_path: Option<PathBuf>,
    client_config: OAuthClientFile,
    tokens: Option<EphemeralTokens>,
    pub auth_epoch: u64,
    http: Client,
}

impl Drop for GDriveAuth {
    fn drop(&mut self) {
        self.wipe_credentials();
    }
}

impl GDriveAuth {
    pub fn new(drive_path: Option<&Path>) -> Self {
        let cfg = Self::load_client_config(drive_path);
        let http = Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            drive_path: drive_path.map(Path::to_path_buf),
            client_config: cfg,
            tokens: None,
            auth_epoch: 0,
            http,
        }
    }

    pub fn from_config(cfg: OAuthClientFile, drive_path: Option<&Path>) -> Self {
        let http = Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            drive_path: drive_path.map(Path::to_path_buf),
            client_config: cfg,
            tokens: None,
            auth_epoch: 0,
            http,
        }
    }

    pub fn set_test_token(&mut self, access_token: String) {
        self.tokens = Some(EphemeralTokens {
            access_token,
            refresh_token: None,
            expires_at: None,
        });
    }

    pub fn find_client_config_file(drive_path: Option<&Path>) -> Option<PathBuf> {
        let mut dirs: Vec<PathBuf> = Vec::new();
        if let Some(d) = drive_path {
            if d.is_dir() {
                dirs.push(d.to_path_buf());
                dirs.push(d.join(".crypton"));
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            dirs.push(cwd);
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                dirs.push(parent.to_path_buf());
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let hp = PathBuf::from(home);
            dirs.push(hp.join("Downloads"));
            dirs.push(hp);
        }

        for dir in dirs {
            if !dir.is_dir() {
                continue;
            }
            let mut candidates = vec!["client_secrets.json".to_string(), "credentials.json".to_string()];
            if let Ok(rd) = fs::read_dir(&dir) {
                for ent in rd.flatten() {
                    let name = ent.file_name().to_string_lossy().into_owned();
                    if name.starts_with("client_secret") && name.ends_with(".json") {
                        candidates.insert(0, name);
                    }
                }
            }
            for c in candidates {
                let p = dir.join(c);
                if p.is_file() {
                    if let Ok(txt) = fs::read_to_string(&p) {
                        if let Ok(parsed) = serde_json::from_str::<OAuthClientFile>(&txt) {
                            if parsed.inner().is_some() {
                                return Some(p);
                            }
                        }
                    }
                }
            }
        }
        None
    }

    fn load_client_config(drive_path: Option<&Path>) -> OAuthClientFile {
        if let Ok(raw_json) = std::env::var("CRYPTON_GDRIVE_CLIENT_CONFIG") {
            if let Ok(parsed) = serde_json::from_str::<OAuthClientFile>(&raw_json) {
                if parsed.inner().is_some() {
                    return parsed;
                }
            }
        }
        if let Some(path) = Self::find_client_config_file(drive_path) {
            if let Ok(txt) = fs::read_to_string(path) {
                if let Ok(parsed) = serde_json::from_str::<OAuthClientFile>(&txt) {
                    if parsed.inner().is_some() {
                        return parsed;
                    }
                }
            }
        }
        let cid = std::env::var("CRYPTON_GDRIVE_CLIENT_ID").unwrap_or_default();
        let csec = std::env::var("CRYPTON_GDRIVE_CLIENT_SECRET").unwrap_or_default();
        let (client_id, client_secret) = if !cid.trim().is_empty() && !csec.trim().is_empty() {
            (cid.trim().to_string(), csec.trim().to_string())
        } else {
            (
                "108394857291-placeholder.apps.googleusercontent.com".to_string(),
                "GOCSPX-placeholder".to_string(),
            )
        };
        OAuthClientFile {
            installed: Some(OAuthClientInner {
                client_id,
                client_secret,
                auth_uri: default_auth_uri(),
                token_uri: default_token_uri(),
            }),
            web: None,
        }
    }

    pub fn has_valid_client_config(&self) -> bool {
        self.client_config
            .inner()
            .map(|c| !c.client_id.is_empty() && !c.client_id.contains("placeholder"))
            .unwrap_or(false)
    }

    pub fn set_client_config_from_file(&mut self, path: &Path) -> bool {
        if let Ok(txt) = fs::read_to_string(path) {
            if let Ok(parsed) = serde_json::from_str::<OAuthClientFile>(&txt) {
                if parsed.inner().is_some() {
                    self.client_config = parsed;
                    self.wipe_credentials();
                    return true;
                }
            }
        }
        false
    }

    pub fn is_authenticated(&self) -> bool {
        self.tokens.as_ref().map(|t| t.is_valid()).unwrap_or(false)
    }

    pub fn wipe_credentials(&mut self) {
        self.tokens = None;
        self.auth_epoch += 1;
    }

    pub fn authenticate(&mut self) -> Result<String> {
        if !self.has_valid_client_config() {
            return Err(SyncError::Auth(
                "Download your client_secrets.json from Google Cloud Console and load it first.".into(),
            ));
        }

        if let Some(tok) = &self.tokens {
            if tok.is_valid() {
                return Ok(tok.access_token.clone());
            }
        }

        if let Some(refresh) = self
            .tokens
            .as_ref()
            .and_then(|t| t.refresh_token.clone())
        {
            if let Ok(new_tok) = self.refresh_access_token(&refresh) {
                let access = new_tok.access_token.clone();
                self.tokens = Some(new_tok);
                return Ok(access);
            }
            self.tokens = None;
        }

        let inner = self
            .client_config
            .inner()
            .ok_or_else(|| SyncError::Auth("Missing OAuth client details".into()))?
            .clone();

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let redirect_uri = format!("http://127.0.0.1:{port}");
        let state_bytes = crypton_core::crypto::random_bytes::<16>()
            .map_err(|e| SyncError::Auth(e.to_string()))?;
        let expected_state: String = state_bytes.iter().map(|b| format!("{b:02x}")).collect();

        let mut auth_url = Url::parse(&inner.auth_uri)
            .map_err(|e| SyncError::Auth(format!("Invalid auth_uri: {e}")))?;
        auth_url
            .query_pairs_mut()
            .append_pair("client_id", &inner.client_id)
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", DRIVE_SCOPE)
            .append_pair("access_type", "offline")
            .append_pair("prompt", "consent")
            .append_pair("state", &expected_state);

        open_browser(auth_url.as_str())?;

        // Accept browser callback with matching state
        listener.set_nonblocking(false)?;
        let (mut stream, _) = listener.accept()?;
        let mut req_buf = [0u8; 8192];
        let n = stream.read(&mut req_buf)?;
        let req_str = String::from_utf8_lossy(&req_buf[..n]);
        let first_line = req_str.lines().next().unwrap_or("");
        let path_part = first_line.split_whitespace().nth(1).unwrap_or("/");
        let parsed_cb = Url::parse(&format!("http://127.0.0.1:{port}{path_part}"))
            .map_err(|e| SyncError::Auth(format!("Invalid callback request: {e}")))?;

        let mut code = None;
        let mut state_got = None;
        let mut err_got = None;
        for (k, v) in parsed_cb.query_pairs() {
            match k.as_ref() {
                "code" => code = Some(v.into_owned()),
                "state" => state_got = Some(v.into_owned()),
                "error" => err_got = Some(v.into_owned()),
                _ => {}
            }
        }

        let html = if err_got.is_none() && code.is_some() && state_got.as_deref() == Some(expected_state.as_str()) {
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n\
            <html><body style='font-family:sans-serif;text-align:center;margin-top:60px'>\
            <h2>Crypton Authenticated</h2><p>You can close this browser tab and return to Crypton.</p>\
            </body></html>"
        } else {
            "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n\
            <html><body><h2>Authorization failed</h2></body></html>"
        };
        let _ = stream.write_all(html.as_bytes());
        let _ = stream.flush();

        if let Some(e) = err_got {
            return Err(SyncError::Auth(format!("OAuth error: {e}")));
        }
        if state_got.as_deref() != Some(expected_state.as_str()) {
            return Err(SyncError::Auth("OAuth state mismatch.".into()));
        }
        let auth_code = code.ok_or_else(|| SyncError::Auth("Missing OAuth code.".into()))?;

        #[derive(Deserialize)]
        struct TokenResp {
            access_token: String,
            refresh_token: Option<String>,
            expires_in: Option<u64>,
        }

        let mut form = HashMap::new();
        form.insert("code", auth_code);
        form.insert("client_id", inner.client_id);
        form.insert("client_secret", inner.client_secret);
        form.insert("redirect_uri", redirect_uri);
        form.insert("grant_type", "authorization_code".to_string());

        let resp = self.http.post(&inner.token_uri).form(&form).send()?;
        if !resp.status().is_success() {
            let txt = resp.text().unwrap_or_default();
            return Err(SyncError::Auth(format!("Token exchange failed: {txt}")));
        }
        let parsed: TokenResp = resp.json()?;
        let access = parsed.access_token.clone();
        self.tokens = Some(EphemeralTokens {
            access_token: parsed.access_token,
            refresh_token: parsed.refresh_token,
            expires_at: parsed
                .expires_in
                .map(|s| Instant::now() + Duration::from_secs(s)),
        });
        Ok(access)
    }

    fn refresh_access_token(&self, refresh_token: &str) -> Result<EphemeralTokens> {
        let inner = self
            .client_config
            .inner()
            .ok_or_else(|| SyncError::Auth("Missing OAuth client details".into()))?;
        #[derive(Deserialize)]
        struct RefreshResp {
            access_token: String,
            expires_in: Option<u64>,
        }
        let mut form = HashMap::new();
        form.insert("client_id", inner.client_id.as_str());
        form.insert("client_secret", inner.client_secret.as_str());
        form.insert("refresh_token", refresh_token);
        form.insert("grant_type", "refresh_token");

        let resp = self.http.post(&inner.token_uri).form(&form).send()?;
        if !resp.status().is_success() {
            return Err(SyncError::Auth("Token refresh rejected".into()));
        }
        let parsed: RefreshResp = resp.json()?;
        Ok(EphemeralTokens {
            access_token: parsed.access_token,
            refresh_token: Some(refresh_token.to_string()),
            expires_at: parsed
                .expires_in
                .map(|s| Instant::now() + Duration::from_secs(s)),
        })
    }
}

fn open_browser(url: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    let cmd_res = Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "macos")]
    let cmd_res = Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let cmd_res = Command::new("cmd").args(["/C", "start", "", url]).spawn();

    cmd_res.map_err(|e| SyncError::Auth(format!("Failed to launch browser for OAuth: {e}")))?;
    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
pub struct DriveFileItem {
    pub id: String,
    pub name: String,
    #[serde(rename = "mimeType", default)]
    pub mime_type: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DriveListResp {
    #[serde(rename = "nextPageToken")]
    pub next_page_token: Option<String>,
    #[serde(default)]
    pub files: Vec<DriveFileItem>,
}

#[derive(Debug, Clone)]
pub struct SyncStatus {
    pub local_chunks: usize,
    pub cloud_chunks: usize,
    pub pending_upload: usize,
    pub pending_download: usize,
    pub in_sync: usize,
    pub root_folder_id: String,
    pub data_folder_id: String,
}

#[derive(Debug, Clone)]
pub struct ManifestDiffSummary {
    pub cloud_exists: bool,
    pub key_mismatch: bool,
    pub local_files: usize,
    pub local_bytes: u64,
    pub cloud_files: usize,
    pub cloud_bytes: u64,
    pub local_only: Vec<String>,
    pub cloud_only: Vec<String>,
    pub modified: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SyncLocalStats {
    pub uploaded_chunks: usize,
    pub deleted_remote_chunks: usize,
    pub already_synced: usize,
    pub total_local_chunks: usize,
}

#[derive(Debug, Clone)]
pub struct SyncCloudStats {
    pub downloaded_chunks: usize,
    pub deleted_local_chunks: usize,
    pub already_present: usize,
    pub total_remote_chunks: usize,
}

pub trait DriveApiBackend {
    fn list_files(&mut self, q: &str, fields: &str, page_size: u32, page_token: Option<&str>) -> Result<DriveListResp>;
    fn create_folder(&mut self, name: &str, parent_id: Option<&str>) -> Result<String>;
    fn upload_file(&mut self, name: &str, parent_id: &str, existing_id: Option<&str>, local_path: &Path) -> Result<String>;
    fn download_file(&mut self, file_id: &str) -> Result<Vec<u8>>;
    fn delete_file(&mut self, file_id: &str) -> Result<()>;
}

pub struct RealDriveBackend<'a> {
    pub auth: &'a mut GDriveAuth,
    pub client: Client,
}

impl<'a> RealDriveBackend<'a> {
    fn retry_http<F>(&mut self, mut make_req: F) -> Result<reqwest::blocking::Response>
    where
        F: FnMut(&Client, &str) -> reqwest::blocking::RequestBuilder,
    {
        let mut delay_ms = 600u64;
        for attempt in 1..=4 {
            let token = self.auth.authenticate()?;
            let res = make_req(&self.client, &token).send();
            match res {
                Ok(resp) => {
                    let st = resp.status();
                    if st.is_success() {
                        return Ok(resp);
                    }
                    let retryable = st == StatusCode::TOO_MANY_REQUESTS || st.is_server_error();
                    if !retryable || attempt == 4 {
                        let body = resp.text().unwrap_or_default();
                        return Err(SyncError::Sync(format!("Drive HTTP {st}: {body}")));
                    }
                }
                Err(e) => {
                    if attempt == 4 {
                        return Err(SyncError::Http(e));
                    }
                }
            }
            let jitter: u64 = rand::thread_rng().gen_range(0..250);
            std::thread::sleep(Duration::from_millis(delay_ms + jitter));
            delay_ms *= 2;
        }
        unreachable!()
    }
}

impl<'a> DriveApiBackend for RealDriveBackend<'a> {
    fn list_files(&mut self, q: &str, fields: &str, page_size: u32, page_token: Option<&str>) -> Result<DriveListResp> {
        let q_owned = q.to_string();
        let f_owned = fields.to_string();
        let ps = page_size.to_string();
        let pt = page_token.map(str::to_string);
        let resp = self.retry_http(|client, token| {
            let mut req = client
                .get("https://www.googleapis.com/drive/v3/files")
                .bearer_auth(token)
                .query(&[
                    ("q", q_owned.as_str()),
                    ("spaces", "drive"),
                    ("fields", f_owned.as_str()),
                    ("pageSize", ps.as_str()),
                ]);
            if let Some(p) = &pt {
                req = req.query(&[("pageToken", p.as_str())]);
            }
            req
        })?;
        Ok(resp.json()?)
    }

    fn create_folder(&mut self, name: &str, parent_id: Option<&str>) -> Result<String> {
        #[derive(Serialize)]
        struct Meta<'s> {
            name: &'s str,
            #[serde(rename = "mimeType")]
            mime_type: &'s str,
            #[serde(skip_serializing_if = "Option::is_none")]
            parents: Option<Vec<&'s str>>,
        }
        #[derive(Deserialize)]
        struct IdOnly {
            id: String,
        }
        let body = serde_json::to_vec(&Meta {
            name,
            mime_type: "application/vnd.google-apps.folder",
            parents: parent_id.map(|p| vec![p]),
        })?;
        let resp = self.retry_http(|client, token| {
            client
                .post("https://www.googleapis.com/drive/v3/files")
                .bearer_auth(token)
                .query(&[("fields", "id")])
                .header("Content-Type", "application/json")
                .body(body.clone())
        })?;
        let parsed: IdOnly = resp.json()?;
        Ok(parsed.id)
    }

    fn upload_file(&mut self, name: &str, parent_id: &str, existing_id: Option<&str>, local_path: &Path) -> Result<String> {
        #[derive(Deserialize)]
        struct IdOnly {
            id: String,
        }
        if let Some(fid) = existing_id {
            let bytes = fs::read(local_path)?;
            let url = format!("https://www.googleapis.com/upload/drive/v3/files/{fid}");
            let resp = self.retry_http(|client, token| {
                client
                    .patch(&url)
                    .bearer_auth(token)
                    .query(&[("uploadType", "media"), ("fields", "id")])
                    .header("Content-Type", "application/octet-stream")
                    .body(bytes.clone())
            })?;
            let parsed: IdOnly = resp.json()?;
            return Ok(parsed.id);
        }

        let meta_json = serde_json::json!({
            "name": name,
            "parents": [parent_id]
        })
        .to_string();
        let file_bytes = fs::read(local_path)?;
        let resp = self.retry_http(|client, token| {
            let meta_part = multipart::Part::text(meta_json.clone())
                .mime_str("application/json; charset=UTF-8")
                .unwrap();
            let media_part = multipart::Part::bytes(file_bytes.clone())
                .mime_str("application/octet-stream")
                .unwrap();
            let form = multipart::Form::new()
                .part("metadata", meta_part)
                .part("file", media_part);
            client
                .post("https://www.googleapis.com/upload/drive/v3/files")
                .bearer_auth(token)
                .query(&[("uploadType", "multipart"), ("fields", "id")])
                .multipart(form)
        })?;
        let parsed: IdOnly = resp.json()?;
        Ok(parsed.id)
    }

    fn download_file(&mut self, file_id: &str) -> Result<Vec<u8>> {
        let url = format!("https://www.googleapis.com/drive/v3/files/{file_id}");
        let resp = self.retry_http(|client, token| {
            client
                .get(&url)
                .bearer_auth(token)
                .query(&[("alt", "media")])
        })?;
        Ok(resp.bytes()?.to_vec())
    }

    fn delete_file(&mut self, file_id: &str) -> Result<()> {
        let url = format!("https://www.googleapis.com/drive/v3/files/{file_id}");
        self.retry_http(|client, token| client.delete(&url).bearer_auth(token))?;
        Ok(())
    }
}

pub struct GDriveEngine<B: DriveApiBackend> {
    pub backend: B,
    remote_folder_cache: HashMap<String, String>,
}

impl<'a> GDriveEngine<RealDriveBackend<'a>> {
    pub fn from_auth(auth: &'a mut GDriveAuth) -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(180))
            .build()
            .unwrap_or_else(|_| Client::new());
        Self::new(RealDriveBackend { auth, client })
    }
}

impl<B: DriveApiBackend> GDriveEngine<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            remote_folder_cache: HashMap::new(),
        }
    }

    pub fn get_all_local_chunks(local_data_dir: &Path) -> Vec<String> {
        let mut chunks = Vec::new();
        if !local_data_dir.is_dir() {
            return chunks;
        }
        let mut stack = vec![local_data_dir.to_path_buf()];
        while let Some(dir) = stack.pop() {
            if let Ok(rd) = fs::read_dir(&dir) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p.is_file() {
                        if let Ok(rel) = p.strip_prefix(local_data_dir) {
                            chunks.push(rel.to_string_lossy().replace('\\', "/"));
                        }
                    }
                }
            }
        }
        chunks.sort();
        chunks
    }

    pub fn get_or_create_remote_folders(&mut self) -> Result<(String, String)> {
        let root_q = format!(
            "name = '{REMOTE_ROOT_FOLDER_NAME}' and mimeType = 'application/vnd.google-apps.folder' and trashed = false"
        );
        let res = self.backend.list_files(&root_q, "files(id, name)", 10, None)?;
        let root_id = if let Some(first) = res.files.first() {
            first.id.clone()
        } else {
            self.backend.create_folder(REMOTE_ROOT_FOLDER_NAME, None)?
        };

        let sub_q = format!(
            "name = '{REMOTE_DATA_FOLDER_NAME}' and '{root_id}' in parents and mimeType = 'application/vnd.google-apps.folder' and trashed = false"
        );
        let sub_res = self.backend.list_files(&sub_q, "files(id, name)", 10, None)?;
        let data_id = if let Some(first) = sub_res.files.first() {
            first.id.clone()
        } else {
            self.backend.create_folder(REMOTE_DATA_FOLDER_NAME, Some(&root_id))?
        };
        Ok((root_id, data_id))
    }

    fn get_or_create_remote_path(&mut self, base_id: &str, rel_dir: &str) -> Result<String> {
        if rel_dir.is_empty() {
            return Ok(base_id.to_string());
        }
        let mut current = base_id.to_string();
        for part in rel_dir.replace('\\', "/").split('/').filter(|s| !s.is_empty()) {
            let key = format!("{current}/{part}");
            if let Some(cached) = self.remote_folder_cache.get(&key) {
                current = cached.clone();
                continue;
            }
            let safe_part = part.replace('\'', "\\'");
            let q = format!(
                "name = '{safe_part}' and '{current}' in parents and mimeType = 'application/vnd.google-apps.folder' and trashed = false"
            );
            let res = self.backend.list_files(&q, "files(id, name)", 10, None)?;
            let folder_id = if let Some(first) = res.files.first() {
                first.id.clone()
            } else {
                self.backend.create_folder(part, Some(&current))?
            };
            self.remote_folder_cache.insert(key, folder_id.clone());
            current = folder_id;
        }
        Ok(current)
    }

    pub fn list_remote_chunks(&mut self, data_folder_id: &str) -> Result<HashMap<String, String>> {
        let mut chunks = HashMap::new();
        let mut queue: VecDeque<(String, String)> = VecDeque::new();
        queue.push_back((String::new(), data_folder_id.to_string()));

        while let Some((rel_dir, parent_id)) = queue.pop_front() {
            let mut page_token: Option<String> = None;
            let q = format!("'{parent_id}' in parents and trashed = false");
            loop {
                let res = self.backend.list_files(
                    &q,
                    "nextPageToken, files(id, name, mimeType)",
                    1000,
                    page_token.as_deref(),
                )?;
                for f in res.files {
                    if f.mime_type == "application/vnd.google-apps.folder" {
                        let sub = if rel_dir.is_empty() {
                            f.name
                        } else {
                            format!("{rel_dir}/{}", f.name)
                        };
                        queue.push_back((sub, f.id));
                    } else {
                        if parent_id == data_folder_id && f.name.contains('/') {
                            continue;
                        }
                        let c_rel = if rel_dir.is_empty() {
                            f.name
                        } else {
                            format!("{rel_dir}/{}", f.name)
                        };
                        chunks.insert(c_rel, f.id);
                    }
                }
                page_token = res.next_page_token;
                if page_token.is_none() {
                    break;
                }
            }
        }
        Ok(chunks)
    }

    fn upload_or_update(&mut self, local_path: &Path, filename: &str, parent_id: &str) -> Result<String> {
        let safe_name = filename.replace('\'', "\\'");
        let q = format!("name = '{safe_name}' and '{parent_id}' in parents and trashed = false");
        let res = self.backend.list_files(&q, "files(id, name)", 10, None)?;
        let existing_id = res.files.first().map(|f| f.id.as_str());
        self.backend.upload_file(filename, parent_id, existing_id, local_path)
    }

    fn clean_empty_remote_folders(&mut self, data_folder_id: &str) -> Result<()> {
        let q = format!(
            "'{data_folder_id}' in parents and mimeType = 'application/vnd.google-apps.folder' and trashed = false"
        );
        let res = self.backend.list_files(&q, "files(id, name)", 1000, None)?;
        for folder in res.files {
            self.clean_empty_remote_folders(&folder.id)?;
            let cq = format!("'{}' in parents and trashed = false", folder.id);
            let cres = self.backend.list_files(&cq, "files(id, name)", 1, None)?;
            if cres.files.is_empty() && self.backend.delete_file(&folder.id).is_ok() {
                self.remote_folder_cache.retain(|_, v| v != &folder.id);
            }
        }
        Ok(())
    }

    pub fn get_sync_status(&mut self, drive_path: &Path) -> Result<SyncStatus> {
        let local_vec = Self::get_all_local_chunks(&VaultManager::get_data_dir(drive_path));
        let local_set: HashSet<String> = local_vec.into_iter().collect();
        let (root_id, data_id) = self.get_or_create_remote_folders()?;
        let remote_chunks = self.list_remote_chunks(&data_id)?;
        let remote_set: HashSet<String> = remote_chunks.keys().cloned().collect();

        let pending_upload = local_set.difference(&remote_set).count();
        let pending_download = remote_set.difference(&local_set).count();
        let in_sync = local_set.intersection(&remote_set).count();

        Ok(SyncStatus {
            local_chunks: local_set.len(),
            cloud_chunks: remote_set.len(),
            pending_upload,
            pending_download,
            in_sync,
            root_folder_id: root_id,
            data_folder_id: data_id,
        })
    }

    pub fn get_manifest_diff_summary(
        &mut self,
        drive_path: &Path,
        mvk: &SecretKey,
    ) -> Result<ManifestDiffSummary> {
        let local_manifest = if VaultManager::is_vault(drive_path) {
            VaultManager::load_manifest(drive_path, mvk)?
        } else {
            HashMap::new()
        };
        let local_bytes: u64 = local_manifest.values().map(|r| r.size).sum();

        let (root_id, _) = self.get_or_create_remote_folders()?;
        let q = format!(
            "name = '{}' and '{}' in parents and trashed = false",
            crypton_core::vault::MANIFEST_NAME,
            root_id
        );
        let res = self.backend.list_files(&q, "files(id, name)", 10, None)?;
        let Some(m_file) = res.files.first() else {
            let mut local_only: Vec<String> = local_manifest.keys().cloned().collect();
            local_only.sort();
            return Ok(ManifestDiffSummary {
                cloud_exists: false,
                key_mismatch: false,
                local_files: local_manifest.len(),
                local_bytes,
                cloud_files: 0,
                cloud_bytes: 0,
                local_only,
                cloud_only: vec![],
                modified: vec![],
            });
        };

        let raw = self.backend.download_file(&m_file.id)?;
        let Ok(cloud_manifest) = VaultManager::decrypt_manifest_bytes(mvk, &raw) else {
            return Ok(ManifestDiffSummary {
                cloud_exists: true,
                key_mismatch: true,
                local_files: local_manifest.len(),
                local_bytes,
                cloud_files: 0,
                cloud_bytes: 0,
                local_only: vec![],
                cloud_only: vec![],
                modified: vec![],
            });
        };

        let cloud_bytes: u64 = cloud_manifest.values().map(|r| r.size).sum();
        let local_keys: BTreeSet<String> = local_manifest.keys().cloned().collect();
        let cloud_keys: BTreeSet<String> = cloud_manifest.keys().cloned().collect();

        let local_only: Vec<String> = local_keys.difference(&cloud_keys).cloned().collect();
        let cloud_only: Vec<String> = cloud_keys.difference(&local_keys).cloned().collect();
        let mut modified = Vec::new();
        for k in local_keys.intersection(&cloud_keys) {
            let lr = &local_manifest[k];
            let cr = &cloud_manifest[k];
            if lr.file_id != cr.file_id || lr.sha256 != cr.sha256 {
                modified.push(k.clone());
            }
        }

        Ok(ManifestDiffSummary {
            cloud_exists: true,
            key_mismatch: false,
            local_files: local_manifest.len(),
            local_bytes,
            cloud_files: cloud_manifest.len(),
            cloud_bytes,
            local_only,
            cloud_only,
            modified,
        })
    }

    /// Push USB -> Cloud: always uploads chunks FIRST before overwriting remote manifest/header.
    pub fn sync_with_local<F>(
        &mut self,
        drive_path: &Path,
        mut progress: F,
    ) -> Result<SyncLocalStats>
    where
        F: FnMut(&str, usize, usize),
    {
        if !VaultManager::is_vault(drive_path) {
            return Err(SyncError::Sync(format!(
                "No Crypton vault found at '{}'",
                drive_path.display()
            )));
        }
        let header_path = VaultManager::get_header_path(drive_path);
        let manifest_path = VaultManager::get_manifest_path(drive_path);
        let dirs_path = VaultManager::get_dirs_path(drive_path);
        let local_data_dir = VaultManager::get_data_dir(drive_path);

        progress("Connecting to Google Drive...", 0, 100);
        let (root_id, data_id) = self.get_or_create_remote_folders()?;

        progress("Calculating differences between USB and Cloud...", 8, 100);
        let remote_chunks = self.list_remote_chunks(&data_id)?;
        let local_chunks = Self::get_all_local_chunks(&local_data_dir);
        let local_set: HashSet<String> = local_chunks.iter().cloned().collect();

        let to_upload: Vec<String> = local_chunks
            .iter()
            .filter(|c| !remote_chunks.contains_key(*c))
            .cloned()
            .collect();
        let to_delete_remote: Vec<String> = remote_chunks
            .keys()
            .filter(|c| !local_set.contains(*c))
            .cloned()
            .collect();

        let total_ops = (to_upload.len() + to_delete_remote.len()).max(1);
        let mut uploaded_count = 0usize;

        for (idx, c) in to_upload.iter().enumerate() {
            let pct = (12 + ((idx + 1) * 68) / total_ops).min(80);
            let fname = Path::new(c)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(c);
            progress(
                &format!("Uploading chunk {}/{}: {fname}...", idx + 1, to_upload.len()),
                pct,
                100,
            );
            let mut local_p = local_data_dir.clone();
            for comp in c.split('/').filter(|s| !s.is_empty()) {
                local_p.push(comp);
            }
            if !local_p.is_file() {
                continue;
            }
            let dir_part = Path::new(c)
                .parent()
                .and_then(|p| p.to_str())
                .unwrap_or("");
            let parent_id = self.get_or_create_remote_path(&data_id, dir_part)?;
            self.upload_or_update(&local_p, fname, &parent_id)?;
            uploaded_count += 1;
        }

        progress("Syncing encrypted vault header...", 82, 100);
        self.upload_or_update(&header_path, crypton_core::vault::HEADER_NAME, &root_id)?;

        progress("Syncing encrypted manifest...", 86, 100);
        self.upload_or_update(&manifest_path, crypton_core::vault::MANIFEST_NAME, &root_id)?;

        if dirs_path.is_file() {
            self.upload_or_update(&dirs_path, crypton_core::vault::DIRS_NAME, &root_id)?;
        }

        let mut deleted_count = 0usize;
        for (idx, c) in to_delete_remote.iter().enumerate() {
            let pct = (86 + ((idx + 1) * 12) / to_delete_remote.len().max(1)).min(98);
            progress(
                &format!("Deleting obsolete cloud chunk {}/{}...", idx + 1, to_delete_remote.len()),
                pct,
                100,
            );
            if let Some(fid) = remote_chunks.get(c) {
                if self.backend.delete_file(fid).is_ok() {
                    deleted_count += 1;
                }
            }
        }
        if deleted_count > 0 {
            let _ = self.clean_empty_remote_folders(&data_id);
        }

        progress("Local sync complete! Google Drive updated to match USB.", 100, 100);
        Ok(SyncLocalStats {
            uploaded_chunks: uploaded_count,
            deleted_remote_chunks: deleted_count,
            already_synced: local_chunks.len().saturating_sub(to_upload.len()),
            total_local_chunks: local_chunks.len(),
        })
    }

    pub fn sync_with_cloud<F>(
        &mut self,
        target_drive: &Path,
        mut progress: F,
    ) -> Result<SyncCloudStats>
    where
        F: FnMut(&str, usize, usize),
    {
        progress("Connecting to Google Drive...", 0, 100);
        let (root_id, data_id) = self.get_or_create_remote_folders()?;
        let crypton_dir = VaultManager::get_crypton_dir(target_drive);
        let data_dir = VaultManager::get_data_dir(target_drive);
        fs::create_dir_all(&data_dir)?;

        for fname in [crypton_core::vault::HEADER_NAME, crypton_core::vault::MANIFEST_NAME] {
            let q = format!("name = '{fname}' and '{root_id}' in parents and trashed = false");
            let res = self.backend.list_files(&q, "files(id, name)", 10, None)?;
            let Some(f) = res.files.first() else {
                return Err(SyncError::Sync(format!("Cloud backup missing required file: {fname}")));
            };
            let bytes = self.backend.download_file(&f.id)?;
            VaultManager::atomic_write_bytes(&crypton_dir.join(fname), &bytes)?;
        }

        let dirs_name = crypton_core::vault::DIRS_NAME;
        let dirs_q = format!("name = '{dirs_name}' and '{root_id}' in parents and trashed = false");
        let dirs_res = self.backend.list_files(&dirs_q, "files(id, name)", 10, None)?;
        let dirs_local = VaultManager::get_dirs_path(target_drive);
        if let Some(df) = dirs_res.files.first() {
            let bytes = self.backend.download_file(&df.id)?;
            VaultManager::atomic_write_bytes(&dirs_local, &bytes)?;
        } else if dirs_local.is_file() {
            let _ = fs::remove_file(&dirs_local);
        }

        let remote_chunks = self.list_remote_chunks(&data_id)?;
        let local_chunks = Self::get_all_local_chunks(&data_dir);
        let local_set: HashSet<String> = local_chunks.iter().cloned().collect();
        let remote_set: HashSet<String> = remote_chunks.keys().cloned().collect();

        let to_download: Vec<(String, String)> = remote_chunks
            .iter()
            .filter(|(k, _)| !local_set.contains(*k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let to_delete_local: Vec<String> = local_chunks
            .iter()
            .filter(|c| !remote_set.contains(*c))
            .cloned()
            .collect();

        let total_ops = (to_download.len() + to_delete_local.len()).max(1);
        let mut downloaded_count = 0usize;

        for (idx, (name, fid)) in to_download.iter().enumerate() {
            let pct = (15 + ((idx + 1) * 70) / total_ops).min(85);
            progress(
                &format!("Downloading chunk {}/{}...", idx + 1, to_download.len()),
                pct,
                100,
            );
            let clean = clean_rel_path(name)?;
            let mut dst = data_dir.clone();
            for comp in clean.split('/').filter(|s| !s.is_empty()) {
                dst.push(comp);
            }
            let bytes = self.backend.download_file(fid)?;
            VaultManager::atomic_write_bytes(&dst, &bytes)?;
            downloaded_count += 1;
        }

        let mut deleted_count = 0usize;
        for (idx, c) in to_delete_local.iter().enumerate() {
            let pct = (85 + ((idx + 1) * 14) / to_delete_local.len().max(1)).min(99);
            progress(
                &format!("Removing obsolete local chunk {}/{}...", idx + 1, to_delete_local.len()),
                pct,
                100,
            );
            let mut lp = data_dir.clone();
            for comp in c.split('/').filter(|s| !s.is_empty()) {
                lp.push(comp);
            }
            if lp.is_file() && fs::remove_file(&lp).is_ok() {
                deleted_count += 1;
            }
        }
        if deleted_count > 0 {
            VaultManager::clean_empty_dirs(&data_dir);
        }

        progress("Cloud sync complete! USB updated to match Google Drive.", 100, 100);
        Ok(SyncCloudStats {
            downloaded_chunks: downloaded_count,
            deleted_local_chunks: deleted_count,
            already_present: remote_chunks.len().saturating_sub(downloaded_count),
            total_remote_chunks: remote_chunks.len(),
        })
    }
}
