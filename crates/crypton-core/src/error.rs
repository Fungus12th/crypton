use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("Incorrect password or corrupted vault header.")]
    InvalidPassword,

    #[error("Vault integrity/decryption error: {0}")]
    Crypto(String),

    #[error("File not found in vault: {0}")]
    NotFound(String),

    #[error("{0}")]
    InvalidInput(String),

    #[error("{0}")]
    Io(#[from] std::io::Error),

    #[error("Failed to parse vault JSON metadata: {0}")]
    Json(#[from] serde_json::Error),

    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, VaultError>;
