use crate::error::{Result, VaultError};

pub const MAGIC: &[u8; 8] = b"CRYPTON1";
pub const HEADER_BASE_SIZE: usize = 8 + 16 + 4 + 4 + 4 + 12 + 48 + 8; // 104 bytes
pub const MAX_CLOUD_TOKEN_LEN: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct VaultHeader {
    pub salt: [u8; 16],
    pub time_cost: u32,
    pub memory_cost: u32,
    pub parallelism: u32,
    pub mvk_nonce: [u8; 12],
    pub wrapped_mvk: [u8; 48],
    pub created_at: f64,
    pub wrapped_cloud_token: Option<Vec<u8>>,
}

impl VaultHeader {
    /// Pack vault header into exact CRYPTON1 big-endian binary layout.
    pub fn serialize(&self) -> Vec<u8> {
        let token_len = self.wrapped_cloud_token.as_ref().map(|t| t.len()).unwrap_or(0);
        let mut out = Vec::with_capacity(HEADER_BASE_SIZE + 4 + token_len);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.time_cost.to_be_bytes());
        out.extend_from_slice(&self.memory_cost.to_be_bytes());
        out.extend_from_slice(&self.parallelism.to_be_bytes());
        out.extend_from_slice(&self.mvk_nonce);
        out.extend_from_slice(&self.wrapped_mvk);
        out.extend_from_slice(&self.created_at.to_be_bytes());
        out.extend_from_slice(&(token_len as u32).to_be_bytes());
        if let Some(tok) = &self.wrapped_cloud_token {
            out.extend_from_slice(tok);
        }
        out
    }

    /// Unpack vault header from CRYPTON1 binary data.
    pub fn deserialize(data: &[u8]) -> Result<Self> {
        if data.len() < HEADER_BASE_SIZE + 4 {
            return Err(VaultError::Crypto(
                "Corrupted vault header: file size too small.".into(),
            ));
        }

        if &data[0..8] != MAGIC {
            return Err(VaultError::Crypto(format!(
                "Invalid vault signature: {:?} (expected CRYPTON1)",
                &data[0..8]
            )));
        }

        let mut salt = [0u8; 16];
        salt.copy_from_slice(&data[8..24]);

        let time_cost = u32::from_be_bytes(data[24..28].try_into().unwrap());
        let memory_cost = u32::from_be_bytes(data[28..32].try_into().unwrap());
        let parallelism = u32::from_be_bytes(data[32..36].try_into().unwrap());

        let mut mvk_nonce = [0u8; 12];
        mvk_nonce.copy_from_slice(&data[36..48]);

        let mut wrapped_mvk = [0u8; 48];
        wrapped_mvk.copy_from_slice(&data[48..96]);

        let created_at = f64::from_be_bytes(data[96..104].try_into().unwrap());
        let token_len = u32::from_be_bytes(data[104..108].try_into().unwrap()) as usize;

        let wrapped_cloud_token = if token_len > 0 {
            if token_len > MAX_CLOUD_TOKEN_LEN || data.len() < HEADER_BASE_SIZE + 4 + token_len {
                return Err(VaultError::Crypto(
                    "Corrupted vault header: truncated or oversized cloud token payload.".into(),
                ));
            }
            Some(data[108..108 + token_len].to_vec())
        } else {
            None
        };

        Ok(Self {
            salt,
            time_cost,
            memory_cost,
            parallelism,
            mvk_nonce,
            wrapped_mvk,
            created_at,
            wrapped_cloud_token,
        })
    }
}
