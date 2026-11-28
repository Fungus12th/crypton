use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::{Arc, Mutex};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Result, VaultError};

pub const DEFAULT_TIME_COST: u32 = 3;
pub const DEFAULT_MEMORY_COST_KB: u32 = 65_536; // 64 MiB
pub const DEFAULT_PARALLELISM: u32 = 4;
pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const CHUNK_SIZE: usize = 64 * 1024; // 64 KiB
pub const GCM_TAG_LEN: usize = 16;
pub const FRAME_HDR_LEN: usize = 9; // 4B chunk_idx + 1B is_last + 4B payload_len

/// Zeroize-on-drop 256-bit secret key buffer (Master Vault Key or File Key).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey(pub [u8; KEY_LEN]);

impl SecretKey {
    pub fn generate() -> Result<Self> {
        let mut bytes = [0u8; KEY_LEN];
        getrandom::getrandom(&mut bytes).map_err(|e| VaultError::Crypto(e.to_string()))?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).map_err(|e| VaultError::Crypto(e.to_string()))?;
    Ok(buf)
}

/// Derive 256-bit Key Encryption Key (KEK) via Argon2id matching crypton v1 parameters.
pub fn derive_kek(
    password: &str,
    salt: &[u8],
    time_cost: u32,
    memory_cost_kb: u32,
    parallelism: u32,
) -> Result<SecretKey> {
    let params = Params::new(memory_cost_kb, time_cost, parallelism, Some(KEY_LEN))
        .map_err(|e| VaultError::Crypto(format!("Invalid Argon2id params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; KEY_LEN];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .map_err(|e| VaultError::Crypto(format!("Argon2id KDF failed: {e}")))?;
    Ok(SecretKey(out))
}

/// Wrap MVK under KEK using AES-256-GCM (nonce=12B, wrapped=48B).
pub fn wrap_key(master_key: &SecretKey, kek: &SecretKey) -> Result<([u8; NONCE_LEN], [u8; 48])> {
    let nonce_bytes = random_bytes::<NONCE_LEN>()?;
    let cipher = Aes256Gcm::new_from_slice(kek.as_bytes())
        .map_err(|e| VaultError::Crypto(e.to_string()))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), master_key.as_bytes().as_slice())
        .map_err(|e| VaultError::Crypto(e.to_string()))?;
    let mut wrapped = [0u8; 48];
    wrapped.copy_from_slice(&ciphertext);
    Ok((nonce_bytes, wrapped))
}

/// Unwrap MVK using KEK. Returns VaultError::InvalidPassword on auth tag mismatch.
pub fn unwrap_key(
    nonce: &[u8; NONCE_LEN],
    wrapped_key: &[u8; 48],
    kek: &SecretKey,
) -> Result<SecretKey> {
    let cipher = Aes256Gcm::new_from_slice(kek.as_bytes())
        .map_err(|e| VaultError::Crypto(e.to_string()))?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce), wrapped_key.as_slice())
        .map_err(|_| VaultError::InvalidPassword)?;
    if plaintext.len() != KEY_LEN {
        return Err(VaultError::InvalidPassword);
    }
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&plaintext);
    let mut plain_zero = plaintext;
    plain_zero.zeroize();
    Ok(SecretKey(key))
}

/// Derive independent 256-bit subkey via HKDF-SHA256 (empty salt, matching Python cryptography).
pub fn derive_file_key(master_key: &SecretKey, info: &str) -> Result<SecretKey> {
    let hk = Hkdf::<Sha256>::new(None, master_key.as_bytes());
    let mut okm = [0u8; KEY_LEN];
    hk.expand(info.as_bytes(), &mut okm)
        .map_err(|e| VaultError::Crypto(format!("HKDF expand failed: {e}")))?;
    Ok(SecretKey(okm))
}

#[inline]
pub fn make_chunk_nonce(base_nonce: &[u8; 8], chunk_idx: u32) -> [u8; NONCE_LEN] {
    let mut out = [0u8; NONCE_LEN];
    out[..8].copy_from_slice(base_nonce);
    out[8..12].copy_from_slice(&chunk_idx.to_be_bytes());
    out
}

#[inline]
pub fn make_chunk_aad(chunk_idx: u32, is_last: u8) -> [u8; 5] {
    let mut aad = [0u8; 5];
    aad[..4].copy_from_slice(&chunk_idx.to_be_bytes());
    aad[4] = is_last;
    aad
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let n = reader.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

/// Encrypt binary stream into Crypton chunked AES-256-GCM frames.
pub fn encrypt_stream<R: Read, W: Write, F>(
    in_file: &mut R,
    out_file: &mut W,
    file_key: &SecretKey,
    mut chunk_callback: Option<F>,
) -> Result<u64>
where
    F: FnMut(u32, usize) -> Result<()>,
{
    let cipher = Aes256Gcm::new_from_slice(file_key.as_bytes())
        .map_err(|e| VaultError::Crypto(e.to_string()))?;
    let base_nonce = random_bytes::<8>()?;
    out_file.write_all(&base_nonce)?;

    let mut chunk_idx: u32 = 0;
    let mut total_plaintext: u64 = 0;
    let mut current_buf = vec![0u8; CHUNK_SIZE];
    let mut next_buf = vec![0u8; CHUNK_SIZE];
    let mut cur_len = read_exact_or_eof(in_file, &mut current_buf)?;

    loop {
        total_plaintext += cur_len as u64;
        let next_len = read_exact_or_eof(in_file, &mut next_buf)?;
        let is_last: u8 = if next_len == 0 { 1 } else { 0 };

        let nonce = make_chunk_nonce(&base_nonce, chunk_idx);
        let aad = make_chunk_aad(chunk_idx, is_last);
        let encrypted_chunk = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &current_buf[..cur_len],
                    aad: &aad,
                },
            )
            .map_err(|e| VaultError::Crypto(format!("Chunk encryption failed: {e}")))?;

        let enc_len = encrypted_chunk.len() as u32;
        let mut frame_hdr = [0u8; FRAME_HDR_LEN];
        frame_hdr[..4].copy_from_slice(&chunk_idx.to_be_bytes());
        frame_hdr[4] = is_last;
        frame_hdr[5..9].copy_from_slice(&enc_len.to_be_bytes());
        out_file.write_all(&frame_hdr)?;
        out_file.write_all(&encrypted_chunk)?;

        if let Some(cb) = chunk_callback.as_mut() {
            cb(chunk_idx, encrypted_chunk.len())?;
        }

        if is_last == 1 {
            break;
        }
        std::mem::swap(&mut current_buf, &mut next_buf);
        cur_len = next_len;
        chunk_idx = chunk_idx
            .checked_add(1)
            .ok_or_else(|| VaultError::Crypto("File exceeds maximum 2^32 chunk count".into()))?;
    }

    current_buf.zeroize();
    next_buf.zeroize();
    out_file.flush()?;
    Ok(total_plaintext)
}

/// Decrypt chunked AES-256-GCM stream, validating monotonic order, AAD, and EOF flag.
pub fn decrypt_stream<R: Read, W: Write>(
    in_file: &mut R,
    out_file: &mut W,
    file_key: &SecretKey,
) -> Result<u64> {
    let cipher = Aes256Gcm::new_from_slice(file_key.as_bytes())
        .map_err(|e| VaultError::Crypto(e.to_string()))?;
    let mut base_nonce = [0u8; 8];
    in_file.read_exact(&mut base_nonce).map_err(|_| {
        VaultError::Crypto("Invalid or corrupted encrypted file: missing header.".into())
    })?;

    let mut expected_idx: u32 = 0;
    let mut total_plaintext: u64 = 0;

    loop {
        let mut hdr = [0u8; FRAME_HDR_LEN];
        let n = read_exact_or_eof(in_file, &mut hdr)?;
        if n == 0 {
            return Err(VaultError::Crypto(
                "Corrupted encrypted file: unexpected EOF before final chunk.".into(),
            ));
        }
        if n < FRAME_HDR_LEN {
            return Err(VaultError::Crypto(
                "Corrupted encrypted file: truncated chunk header.".into(),
            ));
        }

        let chunk_idx = u32::from_be_bytes(hdr[..4].try_into().unwrap());
        let is_last = hdr[4];
        let chunk_len = u32::from_be_bytes(hdr[5..9].try_into().unwrap()) as usize;

        if chunk_idx != expected_idx {
            return Err(VaultError::Crypto(format!(
                "Chunk order violation! Expected {expected_idx}, got {chunk_idx}"
            )));
        }
        if chunk_len < GCM_TAG_LEN || chunk_len > CHUNK_SIZE + GCM_TAG_LEN + 1024 {
            return Err(VaultError::Crypto(format!(
                "Corrupted encrypted file: invalid chunk payload length {chunk_len}"
            )));
        }

        let mut enc_buf = vec![0u8; chunk_len];
        if read_exact_or_eof(in_file, &mut enc_buf)? < chunk_len {
            return Err(VaultError::Crypto(
                "Corrupted encrypted file: truncated chunk payload.".into(),
            ));
        }

        let nonce = make_chunk_nonce(&base_nonce, chunk_idx);
        let aad = make_chunk_aad(chunk_idx, is_last);
        let mut plain = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &enc_buf,
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::Crypto("AES-GCM authentication failed (tampered or wrong key).".into()))?;

        out_file.write_all(&plain)?;
        total_plaintext += plain.len() as u64;
        plain.zeroize();

        expected_idx = expected_idx.saturating_add(1);
        if is_last != 0 {
            break;
        }
    }

    out_file.flush()?;
    Ok(total_plaintext)
}

const STREAM_CACHE_SLOTS: usize = 8;

/// Seekable on-demand O(1) decrypting reader over chunked AES-256-GCM files.
pub struct VaultStreamReader {
    file: std::fs::File,
    cipher: Aes256Gcm,
    base_nonce: [u8; 8],
    pub file_size: u64,
    pos: u64,
    chunk_cache: Vec<(u32, Vec<u8>)>,
}

impl Drop for VaultStreamReader {
    fn drop(&mut self) {
        for (_, buf) in &mut self.chunk_cache {
            buf.zeroize();
        }
        self.chunk_cache.clear();
    }
}

impl VaultStreamReader {
    pub fn open(enc_path: &std::path::Path, file_key: &SecretKey, file_size: u64) -> Result<Self> {
        let mut file = std::fs::File::open(enc_path)?;
        let mut base_nonce = [0u8; 8];
        file.read_exact(&mut base_nonce).map_err(|_| {
            VaultError::Crypto("Invalid encrypted file: missing nonce prefix".into())
        })?;
        let cipher = Aes256Gcm::new_from_slice(file_key.as_bytes())
            .map_err(|e| VaultError::Crypto(e.to_string()))?;
        Ok(Self {
            file,
            cipher,
            base_nonce,
            file_size,
            pos: 0,
            chunk_cache: Vec::with_capacity(STREAM_CACHE_SLOTS),
        })
    }

    fn get_chunk(&mut self, chunk_idx: u32) -> Result<&[u8]> {
        if let Some(pos) = self.chunk_cache.iter().position(|(idx, _)| *idx == chunk_idx) {
            let last = self.chunk_cache.len() - 1;
            if pos != last {
                let entry = self.chunk_cache.remove(pos);
                self.chunk_cache.push(entry);
            }
            return Ok(&self.chunk_cache.last().unwrap().1);
        }

        let stride = (FRAME_HDR_LEN + CHUNK_SIZE + GCM_TAG_LEN) as u64;
        let frame_offset = 8u64 + (chunk_idx as u64) * stride;
        self.file.seek(SeekFrom::Start(frame_offset))?;
        let mut hdr = [0u8; FRAME_HDR_LEN];
        if read_exact_or_eof(&mut self.file, &mut hdr)? < FRAME_HDR_LEN {
            return Ok(&[]);
        }
        let c_idx = u32::from_be_bytes(hdr[..4].try_into().unwrap());
        let is_last = hdr[4];
        let chunk_len = u32::from_be_bytes(hdr[5..9].try_into().unwrap()) as usize;
        if chunk_len < GCM_TAG_LEN || chunk_len > CHUNK_SIZE + GCM_TAG_LEN + 1024 {
            return Err(VaultError::Crypto("Invalid chunk frame length in stream".into()));
        }
        let mut enc_buf = vec![0u8; chunk_len];
        if read_exact_or_eof(&mut self.file, &mut enc_buf)? < chunk_len {
            return Ok(&[]);
        }

        let nonce = make_chunk_nonce(&self.base_nonce, c_idx);
        let aad = make_chunk_aad(c_idx, is_last);
        let decrypted = self
            .cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &enc_buf,
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::Crypto("AES-GCM chunk authentication failed".into()))?;

        if self.chunk_cache.len() >= STREAM_CACHE_SLOTS {
            let (_, mut evicted) = self.chunk_cache.remove(0);
            evicted.zeroize();
        }
        self.chunk_cache.push((chunk_idx, decrypted));
        Ok(&self.chunk_cache.last().unwrap().1)
    }

    pub fn read_at(&mut self, offset: u64, size: usize) -> Result<Vec<u8>> {
        self.seek(SeekFrom::Start(offset))?;
        let mut out = vec![0u8; size];
        let n = self.read(&mut out)?;
        out.truncate(n);
        Ok(out)
    }
}

impl Read for VaultStreamReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.file_size || buf.is_empty() {
            return Ok(0);
        }
        let max_to_read = (self.file_size - self.pos).min(buf.len() as u64) as usize;
        let mut written = 0usize;
        while written < max_to_read && self.pos < self.file_size {
            let chunk_idx = (self.pos / CHUNK_SIZE as u64) as u32;
            let offset_in_chunk = (self.pos % CHUNK_SIZE as u64) as usize;
            let chunk = self
                .get_chunk(chunk_idx)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            if chunk.is_empty() || offset_in_chunk >= chunk.len() {
                break;
            }
            let take = (max_to_read - written).min(chunk.len() - offset_in_chunk);
            buf[written..written + take]
                .copy_from_slice(&chunk[offset_in_chunk..offset_in_chunk + take]);
            self.pos += take as u64;
            written += take;
        }
        Ok(written)
    }
}

impl Seek for VaultStreamReader {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let new_pos: i128 = match style {
            SeekFrom::Start(o) => o as i128,
            SeekFrom::Current(o) => self.pos as i128 + o as i128,
            SeekFrom::End(o) => self.file_size as i128 + o as i128,
        };
        if new_pos < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Seek before start"));
        }
        self.pos = (new_pos as u64).min(self.file_size);
        Ok(self.pos)
    }
}

/// Thread-safe background write-back tracker for USB flush telemetry.
#[derive(Debug, Clone)]
pub struct FlushStatus {
    pub is_flushing: bool,
    pub progress_pct: f64,
    pub pending_chunks: usize,
    pub active_files: usize,
}

#[derive(Debug, Default)]
struct FlushState {
    total_chunks_queued: usize,
    chunks_completed: usize,
    active_files: usize,
}

#[derive(Debug, Clone, Default)]
pub struct FlushTracker {
    inner: Arc<Mutex<FlushState>>,
}

impl FlushTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_work(&self, chunks_count: usize) {
        let mut s = self.inner.lock().unwrap();
        s.total_chunks_queued += chunks_count.max(1);
        s.active_files += 1;
    }

    pub fn chunk_done(&self) {
        let mut s = self.inner.lock().unwrap();
        s.chunks_completed += 1;
    }

    pub fn file_done(&self) {
        let mut s = self.inner.lock().unwrap();
        if s.active_files > 0 {
            s.active_files -= 1;
        }
        if s.active_files == 0 {
            s.total_chunks_queued = 0;
            s.chunks_completed = 0;
        }
    }

    pub fn status(&self) -> FlushStatus {
        let s = self.inner.lock().unwrap();
        if s.active_files == 0 && s.chunks_completed >= s.total_chunks_queued {
            return FlushStatus {
                is_flushing: false,
                progress_pct: 100.0,
                pending_chunks: 0,
                active_files: 0,
            };
        }
        let total = s.total_chunks_queued.max(1);
        let pct = ((s.chunks_completed as f64 / total as f64) * 100.0).clamp(0.0, 99.0);
        FlushStatus {
            is_flushing: true,
            progress_pct: pct,
            pending_chunks: s.total_chunks_queued.saturating_sub(s.chunks_completed),
            active_files: s.active_files,
        }
    }
}
