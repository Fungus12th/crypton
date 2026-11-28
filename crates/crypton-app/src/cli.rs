use clap::{Parser, Subcommand};
use crypton_core::{
    crypto::{DEFAULT_MEMORY_COST_KB, DEFAULT_PARALLELISM, DEFAULT_TIME_COST},
    format_size, VaultError, VaultManager,
};
use crypton_sync::{GDriveAuth, GDriveEngine};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "crypton",
    version = env!("CARGO_PKG_VERSION"),
    about = "Crypton - Cross-Platform Portable Encrypted USB Vault & Cloud Sync Tool"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new Crypton secure vault on a pendrive or directory
    Init {
        #[arg(default_value = ".")]
        drive_path: PathBuf,
        #[arg(long, default_value_t = DEFAULT_TIME_COST)]
        time_cost: u32,
        #[arg(long, default_value_t = DEFAULT_MEMORY_COST_KB)]
        memory_cost: u32,
        #[arg(long, default_value_t = DEFAULT_PARALLELISM)]
        parallelism: u32,
    },
    /// Display public vault header metadata
    Info {
        #[arg(default_value = ".")]
        drive_path: PathBuf,
    },
    /// Verify master password and unwrap vault key in RAM
    Unlock {
        #[arg(default_value = ".")]
        drive_path: PathBuf,
    },
    /// Encrypt and add a file into the Crypton vault
    Add {
        src_file: PathBuf,
        #[arg(long = "drive", short = 'd', default_value = ".")]
        drive_path: PathBuf,
        #[arg(long = "as", short = 'a')]
        as_path: Option<String>,
    },
    /// List all encrypted files stored in the vault
    List {
        #[arg(default_value = ".")]
        drive_path: PathBuf,
    },
    /// Decrypt and extract a file from the vault
    Extract {
        vault_file: String,
        dest_path: PathBuf,
        #[arg(long = "drive", short = 'd', default_value = ".")]
        drive_path: PathBuf,
    },
    /// Instantly rotate the master vault password without re-encrypting files
    ChangePassword {
        #[arg(default_value = ".")]
        drive_path: PathBuf,
    },
    /// View or update vault RAM staging limit
    Config {
        #[arg(default_value = ".")]
        drive_path: PathBuf,
        #[arg(long = "ram-limit", short = 'r')]
        ram_limit: Option<u64>,
    },
    /// Synchronize encrypted vault chunks with Google Drive
    Sync {
        #[arg(default_value = ".")]
        drive_path: PathBuf,
        #[arg(long, short = 'l')]
        local: bool,
        #[arg(long, short = 'c')]
        cloud: bool,
        #[arg(long, short = 's')]
        status: bool,
    },
}

fn prompt_password(msg: &str) -> String {
    use std::io::{IsTerminal, Read, Write};
    if std::io::stdin().is_terminal() {
        return rpassword::prompt_password(msg).unwrap_or_else(|e| {
            eprintln!("Failed reading password: {e}");
            std::process::exit(1);
        });
    }
    let _ = std::io::stderr().write_all(msg.as_bytes());
    let _ = std::io::stderr().flush();
    let mut bytes = Vec::new();
    let mut stdin = std::io::stdin().lock();
    let mut b = [0u8; 1];
    while let Ok(n) = stdin.read(&mut b) {
        if n == 0 || b[0] == b'\n' {
            break;
        }
        if b[0] != b'\r' {
            bytes.push(b[0]);
        }
    }
    String::from_utf8(bytes).unwrap_or_else(|_| {
        eprintln!("Failed reading password: invalid UTF-8 input");
        std::process::exit(1);
    })
}

pub fn run_cli() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Init {
            drive_path,
            time_cost,
            memory_cost,
            parallelism,
        } => {
            if !drive_path.exists() {
                eprintln!("Error: Target directory '{}' does not exist.", drive_path.display());
                std::process::exit(1);
            }
            if VaultManager::is_vault(&drive_path) {
                eprintln!("Vault already exists at '{}'.", drive_path.display());
                std::process::exit(1);
            }
            let pwd = prompt_password("Enter master vault password: ");
            let confirm = prompt_password("Confirm master vault password: ");
            if pwd != confirm {
                eprintln!("Error: Passwords do not match.");
                std::process::exit(1);
            }
            if pwd.chars().count() < 6 {
                eprintln!("Error: Password must be at least 6 characters long.");
                std::process::exit(1);
            }
            match VaultManager::init_vault(&drive_path, &pwd, time_cost, memory_cost, parallelism) {
                Ok(h) => println!(
                    "Vault initialized at {} (Argon2id mem={}KB, time={}, lanes={})",
                    drive_path.display(),
                    h.memory_cost,
                    h.time_cost,
                    h.parallelism
                ),
                Err(e) => {
                    eprintln!("Failed to initialize vault: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Info { drive_path } => match VaultManager::read_header(&drive_path) {
            Ok(h) => {
                println!("Vault Location:        {}", drive_path.display());
                println!("KDF Algorithm:         Argon2id");
                println!("Memory Cost:           {} KB ({} MB)", h.memory_cost, h.memory_cost / 1024);
                println!("Time Cost:             {}", h.time_cost);
                println!("Parallelism Lanes:     {}", h.parallelism);
                println!("Salt (hex):            {}", hex_bytes(&h.salt));
                println!("MVK Nonce (hex):       {}", hex_bytes(&h.mvk_nonce));
                println!(
                    "Cloud Token Attached:  {}",
                    if h.wrapped_cloud_token.is_some() { "Yes" } else { "No" }
                );
            }
            Err(e) => {
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
        },
        Commands::Unlock { drive_path } => {
            let pwd = prompt_password("Enter master vault password: ");
            match VaultManager::unlock_vault(&drive_path, &pwd) {
                Ok(_mvk) => println!("Password verified! Master Vault Key unwrapped & scrubbed on drop."),
                Err(VaultError::InvalidPassword) => {
                    eprintln!("Access Denied: Incorrect password or corrupted vault header.");
                    std::process::exit(1);
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Add {
            src_file,
            drive_path,
            as_path,
        } => {
            let pwd = prompt_password("Enter master vault password: ");
            let mvk = match VaultManager::unlock_vault(&drive_path, &pwd) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("Access Denied: {e}");
                    std::process::exit(1);
                }
            };
            match VaultManager::add_file(&drive_path, &mvk, &src_file, as_path.as_deref(), None) {
                Ok(rec) => println!(
                    "Added {} ({}) -> Block ID: {}",
                    rec.rel_path,
                    format_size(rec.size),
                    rec.file_id
                ),
                Err(e) => {
                    eprintln!("Failed to add file: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::List { drive_path } => {
            let pwd = prompt_password("Enter master vault password: ");
            let mvk = match VaultManager::unlock_vault(&drive_path, &pwd) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("Access Denied: {e}");
                    std::process::exit(1);
                }
            };
            match VaultManager::list_files(&drive_path, &mvk) {
                Ok(files) if files.is_empty() => println!("The vault is currently empty."),
                Ok(files) => {
                    for f in files {
                        let sha_short = &f.sha256[..f.sha256.len().min(16)];
                        let id_short = &f.file_id[..f.file_id.len().min(12)];
                        println!("{}  |  {}  |  {}...  |  {}...", f.rel_path, format_size(f.size), id_short, sha_short);
                    }
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Extract {
            vault_file,
            dest_path,
            drive_path,
        } => {
            let pwd = prompt_password("Enter master vault password: ");
            let mvk = match VaultManager::unlock_vault(&drive_path, &pwd) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("Access Denied: {e}");
                    std::process::exit(1);
                }
            };
            match VaultManager::extract_file(&drive_path, &mvk, &vault_file, &dest_path) {
                Ok(()) => println!("Successfully decrypted '{}' -> '{}'", vault_file, dest_path.display()),
                Err(e) => {
                    eprintln!("Extraction failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::ChangePassword { drive_path } => {
            let old_p = prompt_password("Enter CURRENT master vault password: ");
            let new_p = prompt_password("Enter NEW master vault password: ");
            let conf = prompt_password("Confirm NEW master vault password: ");
            if new_p != conf {
                eprintln!("Error: New passwords do not match.");
                std::process::exit(1);
            }
            if new_p.chars().count() < 6 {
                eprintln!("Error: New password must be at least 6 characters.");
                std::process::exit(1);
            }
            match VaultManager::change_password(&drive_path, &old_p, &new_p) {
                Ok(()) => println!("Password changed successfully!"),
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Config {
            drive_path,
            ram_limit,
        } => {
            let mut settings = VaultManager::get_settings(&drive_path);
            if let Some(lim) = ram_limit {
                settings.ram_limit_mb = lim;
                if let Err(e) = VaultManager::save_settings(&drive_path, &settings) {
                    eprintln!("Failed to save settings: {e}");
                    std::process::exit(1);
                }
                println!("RAM staging buffer limit set to {} MB.", lim);
            } else {
                println!(
                    "Crypton Settings ({}): RAM Limit = {} MB, Auto-Lock = {} min",
                    drive_path.display(),
                    settings.ram_limit_mb,
                    settings.auto_lock_minutes
                );
            }
        }
        Commands::Sync {
            drive_path,
            local: _local,
            cloud,
            status,
        } => {
            let mut auth = GDriveAuth::new(Some(&drive_path));
            let res: Result<(), String> = (|| {
                let mut engine = GDriveEngine::from_auth(&mut auth);
                if status {
                    let st = engine.get_sync_status(&drive_path).map_err(|e| e.to_string())?;
                    println!(
                        "Local: {} chunks | Cloud: {} chunks | +{} upload | +{} download | {} synced",
                        st.local_chunks, st.cloud_chunks, st.pending_upload, st.pending_download, st.in_sync
                    );
                } else if cloud {
                    let st = engine
                        .sync_with_cloud(&drive_path, |msg, pct, _| println!("[{pct}%] {msg}"))
                        .map_err(|e| e.to_string())?;
                    println!(
                        "Cloud sync complete! Downloaded: {} | Removed local: {}",
                        st.downloaded_chunks, st.deleted_local_chunks
                    );
                } else {
                    let st = engine
                        .sync_with_local(&drive_path, |msg, pct, _| println!("[{pct}%] {msg}"))
                        .map_err(|e| e.to_string())?;
                    println!(
                        "Local sync complete! Uploaded: {} | Removed remote: {}",
                        st.uploaded_chunks, st.deleted_remote_chunks
                    );
                }
                Ok(())
            })();
            auth.wipe_credentials();
            if let Err(e) = res {
                eprintln!("Sync failed: {e}");
                std::process::exit(1);
            }
        }
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
