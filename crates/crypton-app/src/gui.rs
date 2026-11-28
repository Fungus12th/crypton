use crate::explorer::{ExplorerHostCommand, ExplorerState};
use crate::mount_bridge::{
    open_in_file_manager, pick_directory, pick_json_file, system_ram_telemetry, VaultMountBridge,
};
use crypton_core::{
    crypto::DEFAULT_PARALLELISM, format_size, FlushStatus, RepairReport, SecretKey, VaultError,
    VaultManager, VaultSettings,
};
use crypton_sync::{GDriveAuth, GDriveEngine, ManifestDiffSummary, SyncStatus};
use eframe::egui::{self, Color32, Margin, RichText, Rounding, Stroke, Vec2};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

// Grass-Green theme matching Crypton v1.1.1 desktop UI
const BG: Color32 = Color32::from_rgb(184, 235, 184); // #B8EBB8
const CARD_BG: Color32 = Color32::from_rgb(208, 245, 210); // #D0F5D2
const BORDER: Color32 = Color32::from_rgb(123, 200, 131); // #7BC883
const TEXT_DARK: Color32 = Color32::from_rgb(11, 51, 20); // #0B3314
const TEXT_MUTED: Color32 = Color32::from_rgb(27, 82, 38); // #1B5226
const ENTRY_BG: Color32 = Color32::from_rgb(226, 249, 228); // #E2F9E4
const ENTRY_BORDER: Color32 = Color32::from_rgb(86, 190, 99); // #56BE63
const BTN_PRIMARY: Color32 = Color32::from_rgb(25, 135, 84); // #198754
const BTN_SECONDARY: Color32 = Color32::from_rgb(36, 104, 53); // #246835
const BTN_DANGER: Color32 = Color32::from_rgb(217, 83, 79); // #D9534F
const BTN_CLOUD: Color32 = Color32::from_rgb(20, 122, 101); // #147A65
const WARN_BG: Color32 = Color32::from_rgb(255, 243, 205); // #FFF3CD
const WARN_TEXT: Color32 = Color32::from_rgb(138, 75, 8); // #8A4B08
const ERR_BG: Color32 = Color32::from_rgb(253, 231, 233);
const ERR_TEXT: Color32 = Color32::from_rgb(165, 29, 36);
const SUCCESS_BG: Color32 = Color32::from_rgb(212, 244, 221);

const KDF_PRESETS: [(&str, u32, u32); 3] = [
    ("Standard (64 MB, t=3) — Recommended", 3, 65536),
    ("High Security (128 MB, t=4)", 4, 131072),
    ("Paranoia KDF (256 MB, t=5)", 5, 262144),
];

const RAM_LIMIT_CHOICES: [u64; 6] = [8, 16, 32, 64, 128, 256];
const AUTO_LOCK_CHOICES: [(u64, &str); 5] = [
    (0, "Off (Disabled)"),
    (5, "5 minutes"),
    (10, "10 minutes"),
    (15, "15 minutes"),
    (30, "30 minutes"),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum VaultView {
    Init,
    Locked,
    Unlocked,
}

#[derive(Clone)]
enum BgResult {
    InitDone(Result<(), String>),
    UnlockDone(Result<(SecretKey, PathBuf, RepairReport, VaultSettings, bool), String>),
    LockDone {
        close_after: bool,
        auto_locked: bool,
    },
    VerifyDone(Result<RepairReport, String>),
    ChangePasswordDone(Result<(), String>),
    SyncStatusDone {
        epoch: u64,
        res: Result<(SyncStatus, Option<ManifestDiffSummary>), String>,
    },
    SyncTransferDone {
        epoch: u64,
        res: Result<String, String>,
    },
}

enum ProgressEvent {
    Update(String, f32),
}

struct Banner {
    text: String,
    is_error: bool,
    is_warn: bool,
}

impl Banner {
    fn ok(msg: impl Into<String>) -> Self {
        Self {
            text: msg.into(),
            is_error: false,
            is_warn: false,
        }
    }
    fn warn(msg: impl Into<String>) -> Self {
        Self {
            text: msg.into(),
            is_error: false,
            is_warn: true,
        }
    }
    fn err(msg: impl Into<String>) -> Self {
        Self {
            text: msg.into(),
            is_error: true,
            is_warn: false,
        }
    }
}

struct SyncModalState {
    open: bool,
    progress_msg: String,
    progress_pct: f32,
    status: Option<SyncStatus>,
    diff: Option<ManifestDiffSummary>,
    confirm_cloud_overwrite: bool,
    error_text: Option<String>,
    result_text: Option<String>,
}

impl Default for SyncModalState {
    fn default() -> Self {
        Self {
            open: false,
            progress_msg: String::new(),
            progress_pct: 0.0,
            status: None,
            diff: None,
            confirm_cloud_overwrite: false,
            error_text: None,
            result_text: None,
        }
    }
}

struct DevSettingsModalState {
    open: bool,
    ram_limit_mb: u64,
    auto_lock_minutes: u64,
}

struct ChangePasswordModalState {
    open: bool,
    current_pwd: String,
    new_pwd: String,
    confirm_pwd: String,
    show_passwords: bool,
    error_text: Option<String>,
}

impl Default for ChangePasswordModalState {
    fn default() -> Self {
        Self {
            open: false,
            current_pwd: String::new(),
            new_pwd: String::new(),
            confirm_pwd: String::new(),
            show_passwords: false,
            error_text: None,
        }
    }
}

struct VerifyModalState {
    open: bool,
    report: Option<RepairReport>,
}

struct CryptonGuiApp {
    drive_path: PathBuf,
    view: VaultView,
    logo_tex: Option<egui::TextureHandle>,

    // Init & Unlock inputs
    password: String,
    confirm_password: String,
    show_password: bool,
    kdf_preset_idx: usize,
    read_only_mode: bool,

    // Unlocked session state
    mvk: Option<SecretKey>,
    mountpoint: Option<PathBuf>,
    settings: VaultSettings,
    last_activity: Instant,
    was_flushing: bool,

    // Async messaging
    busy_label: Option<String>,
    banner: Option<Banner>,
    tx: Sender<BgResult>,
    rx: Receiver<BgResult>,
    prog_tx: Sender<ProgressEvent>,
    prog_rx: Receiver<ProgressEvent>,
    close_approved: bool,

    // GDrive & modals
    gdrive_auth: Arc<Mutex<GDriveAuth>>,
    sync_modal: SyncModalState,
    dev_modal: DevSettingsModalState,
    chg_pwd_modal: ChangePasswordModalState,
    verify_modal: VerifyModalState,

    // In-app Windows 10 Explorer mode
    explorer: Option<ExplorerState>,
    show_explorer: bool,
    theme_is_explorer: bool,
    limit_alert_tx: Sender<(String, u64)>,
    limit_alert_rx: Receiver<(String, u64)>,
}

impl Drop for CryptonGuiApp {
    fn drop(&mut self) {
        self.password.zeroize();
        self.confirm_password.zeroize();
        self.chg_pwd_modal.current_pwd.zeroize();
        self.chg_pwd_modal.new_pwd.zeroize();
        self.chg_pwd_modal.confirm_pwd.zeroize();
        if let Some(ex) = self.explorer.take() {
            ex.cleanup_preview_temp();
        }
        VaultMountBridge::set_limit_callback(None);
        self.mvk = None;
    }
}

fn configure_explorer_light_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::light();
    visuals.window_fill = Color32::WHITE;
    visuals.window_stroke = Stroke::new(1.0_f32, Color32::from_rgb(217, 217, 217));
    visuals.window_rounding = Rounding::same(6.0);
    ctx.set_visuals(visuals);
}

fn configure_grass_green_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::light();
    visuals.panel_fill = BG;
    visuals.window_fill = CARD_BG;
    visuals.faint_bg_color = BG;
    visuals.extreme_bg_color = ENTRY_BG;
    visuals.override_text_color = Some(TEXT_DARK);
    visuals.selection.bg_fill = BTN_PRIMARY;
    visuals.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);

    visuals.widgets.noninteractive.bg_fill = CARD_BG;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_DARK);

    visuals.widgets.inactive.bg_fill = ENTRY_BG;
    visuals.widgets.inactive.weak_bg_fill = ENTRY_BG;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, ENTRY_BORDER);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_DARK);

    visuals.widgets.hovered.bg_fill = CARD_BG;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.5_f32, BTN_PRIMARY);

    visuals.widgets.active.bg_fill = BG;
    visuals.widgets.active.bg_stroke = Stroke::new(1.5_f32, BTN_PRIMARY);

    visuals.window_stroke = Stroke::new(1.5_f32, BORDER);
    visuals.window_rounding = Rounding::same(10.0);

    ctx.set_visuals(visuals);
}

fn load_logo_texture(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let img = image::load_from_memory_with_format(
        include_bytes!("../../../crypton.png"),
        image::ImageFormat::Png,
    )
    .ok()?;
    let rgba = img.to_rgba8();
    let size = [rgba.width() as usize, rgba.height() as usize];
    let color_image = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
    Some(ctx.load_texture("crypton_logo", color_image, egui::TextureOptions::LINEAR))
}

impl CryptonGuiApp {
    fn new(cc: &eframe::CreationContext<'_>, initial_dir: PathBuf) -> Self {
        let view = if VaultManager::is_vault(&initial_dir) {
            VaultView::Locked
        } else {
            VaultView::Init
        };
        let settings = VaultManager::get_settings(&initial_dir);
        let gdrive_auth = Arc::new(Mutex::new(GDriveAuth::new(Some(&initial_dir))));
        let (tx, rx) = mpsc::channel();
        let (prog_tx, prog_rx) = mpsc::channel();
        let (limit_alert_tx, limit_alert_rx) = mpsc::channel();
        let logo_tex = load_logo_texture(&cc.egui_ctx);

        Self {
            drive_path: initial_dir,
            view,
            logo_tex,
            password: String::new(),
            confirm_password: String::new(),
            show_password: false,
            kdf_preset_idx: 0,
            read_only_mode: false,
            mvk: None,
            mountpoint: None,
            dev_modal: DevSettingsModalState {
                open: false,
                ram_limit_mb: settings.ram_limit_mb,
                auto_lock_minutes: settings.auto_lock_minutes,
            },
            settings,
            last_activity: Instant::now(),
            was_flushing: false,
            busy_label: None,
            banner: None,
            tx,
            rx,
            prog_tx,
            prog_rx,
            close_approved: false,
            gdrive_auth,
            sync_modal: SyncModalState::default(),
            chg_pwd_modal: ChangePasswordModalState::default(),
            verify_modal: VerifyModalState {
                open: false,
                report: None,
            },
            explorer: None,
            show_explorer: false,
            theme_is_explorer: false,
            limit_alert_tx,
            limit_alert_rx,
        }
    }

    fn set_explorer_mode(&mut self, ctx: &egui::Context, enable: bool) {
        self.show_explorer = enable;
        if enable != self.theme_is_explorer {
            self.theme_is_explorer = enable;
            if enable {
                configure_explorer_light_theme(ctx);
                ctx.send_viewport_cmd(egui::ViewportCommand::MinInnerSize(Vec2::new(800.0, 500.0)));
                ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(Vec2::new(980.0, 620.0)));
            } else {
                configure_grass_green_theme(ctx);
                ctx.send_viewport_cmd(egui::ViewportCommand::MinInnerSize(Vec2::new(440.0, 580.0)));
                ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(Vec2::new(510.0, 660.0)));
            }
        }
    }

    fn refresh_drive_selection(&mut self, new_dir: PathBuf) {
        self.drive_path = new_dir;
        self.password.zeroize();
        self.confirm_password.zeroize();
        self.settings = VaultManager::get_settings(&self.drive_path);
        self.dev_modal.ram_limit_mb = self.settings.ram_limit_mb;
        self.dev_modal.auto_lock_minutes = self.settings.auto_lock_minutes;
        if let Ok(mut auth) = self.gdrive_auth.lock() {
            *auth = GDriveAuth::new(Some(&self.drive_path));
        }
        self.sync_modal = SyncModalState::default();
        self.view = if VaultManager::is_vault(&self.drive_path) {
            VaultView::Locked
        } else {
            VaultView::Init
        };
        self.banner = None;
    }

    fn poll_background(&mut self, ctx: &egui::Context) {
        while let Ok((rel, sz)) = self.limit_alert_rx.try_recv() {
            if let Some(ex) = &mut self.explorer {
                ex.set_limit_warning(&rel, sz);
            }
        }
        while let Ok(ProgressEvent::Update(msg, pct)) = self.prog_rx.try_recv() {
            self.sync_modal.progress_msg = msg;
            self.sync_modal.progress_pct = pct.clamp(0.0, 1.0);
        }

        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                BgResult::InitDone(res) => {
                    self.busy_label = None;
                    self.password.zeroize();
                    self.confirm_password.zeroize();
                    match res {
                        Ok(()) => {
                            self.view = VaultView::Locked;
                            self.banner = Some(Banner::ok(
                                "Vault initialized! Enter your master password to unlock.",
                            ));
                        }
                        Err(e) => self.banner = Some(Banner::err(e)),
                    }
                }
                BgResult::UnlockDone(res) => {
                    self.busy_label = None;
                    self.password.zeroize();
                    match res {
                        Ok((mvk, mp, rep, settings, ro)) => {
                            if cfg!(target_os = "windows") {
                                let ltx = self.limit_alert_tx.clone();
                                VaultMountBridge::set_limit_callback(Some(Arc::new(move |rel, sz, _act| {
                                    let _ = ltx.send((rel.to_string(), sz));
                                })));
                                self.explorer = Some(ExplorerState::new(
                                    self.drive_path.clone(),
                                    mvk.clone(),
                                    mp.clone(),
                                    ro,
                                ));
                            } else {
                                VaultMountBridge::set_limit_callback(None);
                                self.explorer = None;
                            }
                            self.mvk = Some(mvk);
                            self.mountpoint = Some(mp);
                            self.settings = settings.clone();
                            self.dev_modal.ram_limit_mb = settings.ram_limit_mb;
                            self.dev_modal.auto_lock_minutes = settings.auto_lock_minutes;
                            self.last_activity = Instant::now();
                            self.view = VaultView::Unlocked;
                            if rep.cleaned_count > 0 || rep.orphan_count > 0 {
                                self.banner = Some(Banner::warn(format!(
                                    "Vault mounted{}. Startup check repaired {} stale index item(s) and found {} orphan blob(s).",
                                    if ro { " (Read-Only)" } else { "" },
                                    rep.cleaned_count,
                                    rep.orphan_count
                                )));
                            } else {
                                self.banner = Some(Banner::ok(format!(
                                    "Vault verified and mounted{}.",
                                    if ro { " in Paranoia Read-Only mode" } else { "" }
                                )));
                            }
                        }
                        Err(e) => {
                            self.banner = Some(Banner::err(e));
                        }
                    }
                }
                BgResult::LockDone {
                    close_after,
                    auto_locked,
                } => {
                    self.busy_label = None;
                    VaultMountBridge::set_limit_callback(None);
                    if let Some(ex) = self.explorer.take() {
                        ex.cleanup_preview_temp();
                    }
                    self.set_explorer_mode(ctx, false);
                    self.mvk = None;
                    self.mountpoint = None;
                    self.verify_modal.open = false;
                    self.chg_pwd_modal.open = false;
                    self.dev_modal.open = false;
                    self.sync_modal.open = false;
                    if let Ok(mut auth) = self.gdrive_auth.lock() {
                        auth.wipe_credentials();
                    }
                    self.view = VaultView::Locked;
                    if close_after {
                        self.close_approved = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    } else if auto_locked {
                        self.banner = Some(Banner::warn(
                            "Vault auto-locked & safely unmounted due to inactivity.",
                        ));
                    } else {
                        self.banner = Some(Banner::ok(
                            "All chunks flushed, keys zeroized, and vault safely locked.",
                        ));
                    }
                }
                BgResult::VerifyDone(res) => {
                    self.busy_label = None;
                    match res {
                        Ok(rep) => {
                            if rep.pruned_orphans_count > 0 {
                                if rep.cleaned_count > 0 {
                                    self.banner = Some(Banner::ok(format!(
                                        "Integrity repaired: cleaned {} stale index item(s) and pruned {} orphan blob(s) ({} reclaimed).",
                                        rep.cleaned_count,
                                        rep.pruned_orphans_count,
                                        format_size(rep.reclaimed_bytes)
                                    )));
                                } else {
                                    self.banner = Some(Banner::ok(format!(
                                        "Orphans cleared: pruned {} unreferenced blob(s), reclaimed {}.",
                                        rep.pruned_orphans_count,
                                        format_size(rep.reclaimed_bytes)
                                    )));
                                }
                            } else if rep.orphan_count > 0 {
                                self.banner = Some(Banner::warn(format!(
                                    "Integrity audit found {} orphan blob(s) ({}). Use Prune Orphans to reclaim space.",
                                    rep.orphan_count,
                                    format_size(rep.orphan_bytes)
                                )));
                            } else if rep.cleaned_count > 0 {
                                self.banner = Some(Banner::ok(format!(
                                    "Integrity repaired: cleaned {} stale index item(s); {} healthy file(s), 0 orphans.",
                                    rep.cleaned_count,
                                    rep.remaining_files
                                )));
                            } else {
                                self.banner = Some(Banner::ok(format!(
                                    "Vault integrity verified cleanly ({} healthy file(s), 0 orphans).",
                                    rep.remaining_files
                                )));
                            }
                            self.verify_modal.report = Some(rep);
                            self.verify_modal.open = true;
                        }
                        Err(e) => self.banner = Some(Banner::err(e)),
                    }
                }
                BgResult::ChangePasswordDone(res) => {
                    self.busy_label = None;
                    self.chg_pwd_modal.current_pwd.zeroize();
                    self.chg_pwd_modal.new_pwd.zeroize();
                    self.chg_pwd_modal.confirm_pwd.zeroize();
                    match res {
                        Ok(()) => {
                            self.chg_pwd_modal.open = false;
                            self.chg_pwd_modal.error_text = None;
                            self.banner = Some(Banner::ok(
                                "Master password rotated cleanly without re-encrypting files.",
                            ));
                        }
                        Err(e) => {
                            self.chg_pwd_modal.error_text = Some(e);
                        }
                    }
                }
                BgResult::SyncStatusDone { epoch, res } => {
                    self.busy_label = None;
                    let current_epoch = self.gdrive_auth.lock().map(|a| a.auth_epoch).unwrap_or(0);
                    if epoch != current_epoch {
                        continue;
                    }
                    match res {
                        Ok((st, diff)) => {
                            self.sync_modal.status = Some(st);
                            self.sync_modal.diff = diff;
                            self.sync_modal.error_text = None;
                        }
                        Err(e) => {
                            self.sync_modal.error_text = Some(e);
                        }
                    }
                }
                BgResult::SyncTransferDone { epoch, res } => {
                    self.busy_label = None;
                    let current_epoch = self.gdrive_auth.lock().map(|a| a.auth_epoch).unwrap_or(0);
                    if epoch != current_epoch {
                        continue;
                    }
                    match res {
                        Ok(summary) => {
                            self.sync_modal.progress_pct = 1.0;
                            self.sync_modal.result_text = Some(summary);
                            self.sync_modal.error_text = None;
                            self.sync_modal.confirm_cloud_overwrite = false;
                            self.refresh_drive_after_sync_if_locked();
                        }
                        Err(e) => {
                            self.sync_modal.error_text = Some(e);
                        }
                    }
                }
            }
        }
    }

    fn refresh_drive_after_sync_if_locked(&mut self) {
        if self.view != VaultView::Unlocked {
            self.view = if VaultManager::is_vault(&self.drive_path) {
                VaultView::Locked
            } else {
                VaultView::Init
            };
        }
    }

    fn start_init(&mut self) {
        if self.busy_label.is_some() {
            return;
        }
        if self.password.is_empty() {
            self.banner = Some(Banner::err("Password cannot be empty."));
            return;
        }
        if self.password != self.confirm_password {
            self.banner = Some(Banner::err("Passwords do not match."));
            return;
        }
        let (_, t, m) = KDF_PRESETS[self.kdf_preset_idx];
        let pwd = self.password.clone();
        let drive = self.drive_path.clone();
        let tx = self.tx.clone();
        self.banner = None;
        self.busy_label = Some("Deriving Argon2id master keys & initializing vault...".into());
        thread::spawn(move || {
            let mut pwd_owned = pwd;
            let res = VaultManager::init_vault(&drive, &pwd_owned, t, m, DEFAULT_PARALLELISM)
                .map(|_| ())
                .map_err(|e| format!("Initialization failed: {e}"));
            pwd_owned.zeroize();
            let _ = tx.send(BgResult::InitDone(res));
        });
    }

    fn start_unlock(&mut self) {
        if self.busy_label.is_some() {
            return;
        }
        if self.password.is_empty() {
            self.banner = Some(Banner::err("Enter your master password."));
            return;
        }
        let pwd = self.password.clone();
        let drive = self.drive_path.clone();
        let ro = self.read_only_mode;
        let tx = self.tx.clone();
        self.banner = None;
        self.busy_label = Some("Deriving Argon2id key & mounting encrypted vault...".into());
        thread::spawn(move || {
            let mut pwd_owned = pwd;
            let res = (|| {
                let mvk = VaultManager::unlock_vault(&drive, &pwd_owned).map_err(|e| match e {
                    VaultError::InvalidPassword => "Incorrect password! Decryption failed.".to_string(),
                    other => format!("Unlock failed: {other}"),
                })?;
                pwd_owned.zeroize();
                let rep = VaultManager::verify_and_repair_vault(&drive, &mvk, false)
                    .map_err(|e| format!("Vault integrity check failed: {e}"))?;
                let mp = VaultMountBridge::mount(&drive, mvk.clone(), ro)
                    .map_err(|e| format!("Mount failed: {e}"))?;
                let settings = VaultManager::get_settings(&drive);
                Ok((mvk, mp, rep, settings, ro))
            })();
            pwd_owned.zeroize();
            let _ = tx.send(BgResult::UnlockDone(res));
        });
    }

    fn start_lock_and_unmount(&mut self, close_after: bool, auto_locked: bool) {
        if self.busy_label.is_some() {
            return;
        }
        let mp = self
            .mountpoint
            .clone()
            .unwrap_or_else(|| VaultMountBridge::default_mountpoint(&self.drive_path));
        let tx = self.tx.clone();
        self.busy_label = Some("Flushing encrypted chunks & unmounting vault...".into());
        thread::spawn(move || {
            let start = Instant::now();
            while VaultMountBridge::get_flush_status().is_flushing
                && start.elapsed() < Duration::from_secs(60)
            {
                thread::sleep(Duration::from_millis(100));
            }
            let _ = VaultMountBridge::unmount(&mp);
            let _ = tx.send(BgResult::LockDone {
                close_after,
                auto_locked,
            });
        });
    }

    fn start_verify(&mut self, prune_orphans: bool) {
        let Some(mvk) = self.mvk.clone() else {
            return;
        };
        if self.busy_label.is_some() {
            return;
        }
        let drive = self.drive_path.clone();
        let tx = self.tx.clone();
        self.busy_label = Some(if prune_orphans {
            "Pruning orphaned encrypted blobs..."
        } else {
            "Auditing manifest & scanning vault blobs..."
        }
        .into());
        thread::spawn(move || {
            let res = VaultManager::verify_and_repair_vault(&drive, &mvk, prune_orphans)
                .map_err(|e| format!("Verification error: {e}"));
            if res.is_ok() {
                VaultMountBridge::reload_manifest();
            }
            let _ = tx.send(BgResult::VerifyDone(res));
        });
    }

    fn start_change_password(&mut self) {
        if self.busy_label.is_some() {
            return;
        }
        if self.chg_pwd_modal.current_pwd.is_empty() || self.chg_pwd_modal.new_pwd.is_empty() {
            self.chg_pwd_modal.error_text = Some("All password fields are required.".into());
            return;
        }
        if self.chg_pwd_modal.new_pwd != self.chg_pwd_modal.confirm_pwd {
            self.chg_pwd_modal.error_text = Some("New passwords do not match.".into());
            return;
        }
        if self.chg_pwd_modal.new_pwd.chars().count() < 6 {
            self.chg_pwd_modal.error_text =
                Some("New password must be at least 6 characters long.".into());
            return;
        }
        let drive = self.drive_path.clone();
        let old_p = self.chg_pwd_modal.current_pwd.clone();
        let new_p = self.chg_pwd_modal.new_pwd.clone();
        let tx = self.tx.clone();
        self.chg_pwd_modal.error_text = None;
        self.busy_label = Some("Re-wrapping master key with new password...".into());
        thread::spawn(move || {
            let mut old_owned = old_p;
            let mut new_owned = new_p;
            let res = VaultManager::change_password(&drive, &old_owned, &new_owned).map_err(|e| {
                match e {
                    VaultError::InvalidPassword => "Current password is incorrect.".into(),
                    other => format!("Password change failed: {other}"),
                }
            });
            old_owned.zeroize();
            new_owned.zeroize();
            let _ = tx.send(BgResult::ChangePasswordDone(res));
        });
    }

    fn start_sync_check(&mut self) {
        if self.busy_label.is_some() {
            return;
        }
        let auth = Arc::clone(&self.gdrive_auth);
        let drive = self.drive_path.clone();
        let mvk = self.mvk.clone();
        let tx = self.tx.clone();
        self.sync_modal.error_text = None;
        self.sync_modal.result_text = None;
        self.busy_label = Some("Checking Google Drive backup status...".into());
        thread::spawn(move || {
            let mut guard = auth.lock().unwrap();
            let epoch = guard.auth_epoch;
            let res = (|| {
                let mut engine = GDriveEngine::from_auth(&mut guard);
                let st = engine.get_sync_status(&drive).map_err(|e| e.to_string())?;
                let diff = match &mvk {
                    Some(k) => Some(
                        engine
                            .get_manifest_diff_summary(&drive, k)
                            .map_err(|e| e.to_string())?,
                    ),
                    None => None,
                };
                Ok((st, diff))
            })();
            let _ = tx.send(BgResult::SyncStatusDone { epoch, res });
        });
    }

    fn start_sync_transfer(&mut self, upload_local_to_cloud: bool) {
        if self.busy_label.is_some() {
            return;
        }
        let auth = Arc::clone(&self.gdrive_auth);
        let drive = self.drive_path.clone();
        let tx = self.tx.clone();
        let ptx = self.prog_tx.clone();
        self.sync_modal.error_text = None;
        self.sync_modal.result_text = None;
        self.sync_modal.progress_msg = "Connecting to Google Drive...".into();
        self.sync_modal.progress_pct = 0.02;
        self.busy_label = Some(if upload_local_to_cloud {
            "Uploading encrypted vault chunks to Google Drive..."
        } else {
            "Restoring encrypted vault chunks from Google Drive..."
        }
        .into());
        thread::spawn(move || {
            let mut guard = auth.lock().unwrap();
            let epoch = guard.auth_epoch;
            let res = (|| {
                let mut engine = GDriveEngine::from_auth(&mut guard);
                if upload_local_to_cloud {
                    let st = engine
                        .sync_with_local(&drive, |msg, pct, total| {
                            let frac = if total > 0 {
                                pct as f32 / total as f32
                            } else {
                                0.0
                            };
                            let _ = ptx.send(ProgressEvent::Update(msg.to_string(), frac));
                        })
                        .map_err(|e| e.to_string())?;
                    Ok(format!(
                        "Upload complete: {} chunk(s) uploaded, {} remote chunk(s) removed ({} already in sync).",
                        st.uploaded_chunks, st.deleted_remote_chunks, st.already_synced
                    ))
                } else {
                    let st = engine
                        .sync_with_cloud(&drive, |msg, pct, total| {
                            let frac = if total > 0 {
                                pct as f32 / total as f32
                            } else {
                                0.0
                            };
                            let _ = ptx.send(ProgressEvent::Update(msg.to_string(), frac));
                        })
                        .map_err(|e| e.to_string())?;
                    Ok(format!(
                        "Restore complete: {} chunk(s) downloaded, {} obsolete local chunk(s) removed.",
                        st.downloaded_chunks, st.deleted_local_chunks
                    ))
                }
            })();
            let _ = tx.send(BgResult::SyncTransferDone { epoch, res });
        });
    }

    fn render_header(&self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            if let Some(tex) = &self.logo_tex {
                ui.add(egui::Image::new(tex).fit_to_exact_size(Vec2::splat(52.0)));
                ui.add_space(4.0);
            }
            ui.label(
                RichText::new("CRYPTON")
                    .size(24.0)
                    .strong()
                    .color(TEXT_DARK),
            );
            ui.label(
                RichText::new("Portable Encrypted USB Vault — Native Rust (v2.1.2)")
                    .size(12.0)
                    .color(TEXT_MUTED),
            );
        });
    }

    fn render_drive_bar(&mut self, ui: &mut egui::Ui) {
        let locked = self.view != VaultView::Unlocked && self.busy_label.is_none();
        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Vault Drive:").strong().color(TEXT_DARK));
                let display_str = self.drive_path.to_string_lossy();
                let short = if display_str.len() > 34 {
                    format!("...{}", &display_str[display_str.len() - 31..])
                } else {
                    display_str.to_string()
                };
                ui.label(RichText::new(short).monospace().color(TEXT_MUTED))
                    .on_hover_text(display_str.as_ref());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(
                            locked,
                            themed_button("Change...", BTN_SECONDARY, Vec2::new(86.0, 26.0)),
                        )
                        .clicked()
                    {
                        if let Some(chosen) = pick_directory("Select USB Drive / Crypton Vault Directory", &self.drive_path) {
                            self.refresh_drive_selection(chosen);
                        }
                    }
                });
            });
        });
    }

    fn render_banner(&self, ui: &mut egui::Ui) {
        let Some(b) = &self.banner else {
            return;
        };
        let (fill, fg) = if b.is_error {
            (ERR_BG, ERR_TEXT)
        } else if b.is_warn {
            (WARN_BG, WARN_TEXT)
        } else {
            (SUCCESS_BG, TEXT_DARK)
        };
        egui::Frame::none()
            .fill(fill)
            .stroke(Stroke::new(1.0_f32, fg))
            .rounding(Rounding::same(8.0))
            .inner_margin(Margin::symmetric(12.0, 8.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new(&b.text).color(fg).size(12.5));
            });
    }

    fn render_init_view(&mut self, ui: &mut egui::Ui) {
        let busy = self.busy_label.is_some();
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new("No Vault Found — Create New Vault")
                        .size(16.0)
                        .strong()
                        .color(TEXT_DARK),
                );
                ui.label(
                    RichText::new(
                        "Files stored here will be encrypted chunk-by-chunk with AES-256-GCM and Argon2id.",
                    )
                    .size(12.0)
                    .color(TEXT_MUTED),
                );
            });
            ui.add_space(10.0);

            ui.label(RichText::new("Master Password").strong().color(TEXT_DARK));
            ui.horizontal(|ui| {
                ui.add_enabled(
                    !busy,
                    egui::TextEdit::singleline(&mut self.password)
                        .password(!self.show_password)
                        .desired_width(ui.available_width() - 62.0),
                );
                let eye_lbl = if self.show_password { "Hide" } else { "Show" };
                if ui.button(eye_lbl).clicked() {
                    self.show_password = !self.show_password;
                }
            });
            ui.add_space(6.0);

            ui.label(RichText::new("Confirm Password").strong().color(TEXT_DARK));
            let confirm_resp = ui.add_enabled(
                !busy,
                egui::TextEdit::singleline(&mut self.confirm_password)
                    .password(!self.show_password)
                    .desired_width(ui.available_width()),
            );
            let enter_pressed =
                confirm_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

            ui.add_space(8.0);
            ui.label(
                RichText::new("Argon2id Key Derivation Strength")
                    .strong()
                    .color(TEXT_DARK),
            );
            egui::ComboBox::from_id_salt("kdf_preset_combo")
                .width(ui.available_width())
                .selected_text(KDF_PRESETS[self.kdf_preset_idx].0)
                .show_ui(ui, |ui| {
                    for (idx, (label, _, _)) in KDF_PRESETS.iter().enumerate() {
                        ui.selectable_value(&mut self.kdf_preset_idx, idx, *label);
                    }
                });

            ui.add_space(14.0);
            let init_clicked = ui
                .add_enabled(
                    !busy,
                    themed_button(
                        "Initialize Encrypted Vault",
                        BTN_PRIMARY,
                        Vec2::new(ui.available_width(), 38.0),
                    ),
                )
                .clicked();
            if init_clicked || enter_pressed {
                self.start_init();
            }

            ui.add_space(8.0);
            if ui
                .add_enabled(
                    !busy,
                    themed_button(
                        "Restore Existing Vault from Google Drive...",
                        BTN_CLOUD,
                        Vec2::new(ui.available_width(), 32.0),
                    ),
                )
                .clicked()
            {
                self.sync_modal.open = true;
            }
        });
    }

    fn render_locked_view(&mut self, ui: &mut egui::Ui) {
        let busy = self.busy_label.is_some();

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new("VAULT LOCKED")
                        .size(16.0)
                        .strong()
                        .color(TEXT_DARK),
                );
            });
            ui.add_space(10.0);

            ui.label(RichText::new("Master Password").strong().color(TEXT_DARK));
            let mut enter_unlock = false;
            ui.horizontal(|ui| {
                let resp = ui.add_enabled(
                    !busy,
                    egui::TextEdit::singleline(&mut self.password)
                        .password(!self.show_password)
                        .desired_width(ui.available_width() - 62.0),
                );
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    enter_unlock = true;
                }
                let eye_lbl = if self.show_password { "Hide" } else { "Show" };
                if ui.button(eye_lbl).clicked() {
                    self.show_password = !self.show_password;
                }
            });

            ui.add_space(8.0);
            ui.checkbox(
                &mut self.read_only_mode,
                RichText::new("Paranoia Read-Only Mode (block writes & modifications)")
                    .size(12.5)
                    .color(TEXT_DARK),
            );

            ui.add_space(12.0);
            let unlock_clicked = ui
                .add_enabled(
                    !busy,
                    themed_button(
                        "Unlock Vault & Mount",
                        BTN_PRIMARY,
                        Vec2::new(ui.available_width(), 38.0),
                    ),
                )
                .clicked();
            if unlock_clicked || enter_unlock {
                self.start_unlock();
            }

            ui.add_space(8.0);
            if ui
                .add_enabled(
                    !busy,
                    themed_button(
                        "Cloud Sync / Restore (Google Drive)...",
                        BTN_CLOUD,
                        Vec2::new(ui.available_width(), 32.0),
                    ),
                )
                .clicked()
            {
                self.sync_modal.open = true;
            }
        });
    }

    fn render_unlocked_view(
        &mut self,
        ctx: &egui::Context,
        ui: &mut egui::Ui,
        flush_status: &FlushStatus,
    ) {
        let busy = self.busy_label.is_some();
        let mp_str = self
            .mountpoint
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "Mounted".into());

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical_centered(|ui| {
                if self.read_only_mode {
                    pill_badge(
                        ui,
                        "VAULT UNLOCKED — PARANOIA READ-ONLY",
                        WARN_BG,
                        WARN_TEXT,
                    );
                } else {
                    pill_badge(ui, "VAULT UNLOCKED & MOUNTED", SUCCESS_BG, BTN_PRIMARY);
                }
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Mount Path:").strong().color(TEXT_DARK));
                ui.label(RichText::new(&mp_str).monospace().color(TEXT_MUTED));
            });

            if self.settings.auto_lock_minutes > 0 {
                let total_secs = self.settings.auto_lock_minutes * 60;
                let elapsed = self.last_activity.elapsed().as_secs();
                let rem = total_secs.saturating_sub(elapsed);
                ui.label(
                    RichText::new(format!(
                        "Idle Auto-Lock: {} min enabled ({}:{:02} remaining)",
                        self.settings.auto_lock_minutes,
                        rem / 60,
                        rem % 60
                    ))
                    .size(11.5)
                    .color(TEXT_MUTED),
                );
            }

            ui.add_space(10.0);
            egui::Frame::none()
                .fill(ENTRY_BG)
                .stroke(Stroke::new(1.0_f32, ENTRY_BORDER))
                .rounding(Rounding::same(8.0))
                .inner_margin(Margin::same(10.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let frac = (flush_status.progress_pct as f32 / 100.0).clamp(0.0, 1.0);
                    ui.label(RichText::new("Live Flush Telemetry").strong().size(12.5));
                    ui.add_space(4.0);
                    ui.add(egui::ProgressBar::new(frac).show_percentage());
                    let status_line = if flush_status.is_flushing {
                        format!(
                            "Encrypting & writing to USB... {} chunk(s) pending across {} file(s)",
                            flush_status.pending_chunks, flush_status.active_files
                        )
                    } else {
                        "All writes encrypted & flushed to USB (Idle).".to_string()
                    };
                    ui.label(RichText::new(status_line).size(11.5).color(TEXT_MUTED));
                });

            ui.add_space(12.0);
            if ui
                .add_enabled(
                    !busy,
                    themed_button(
                        "Open Vault Folder in OS File Manager",
                        BTN_PRIMARY,
                        Vec2::new(ui.available_width(), 36.0),
                    ),
                )
                .clicked()
            {
                if let Some(mp) = &self.mountpoint {
                    open_in_file_manager(mp);
                }
            }
            if cfg!(target_os = "windows") {
                ui.add_space(6.0);
                if ui
                    .add_enabled(
                        !busy && self.explorer.is_some(),
                        themed_button(
                            "Open Built-in Crypton Explorer (RAM Preview / >50 MB Files)",
                            BTN_CLOUD,
                            Vec2::new(ui.available_width(), 34.0),
                        ),
                    )
                    .clicked()
                {
                    self.set_explorer_mode(ctx, true);
                }
                ui.add_space(4.0);
                egui::Frame::none()
                    .fill(WARN_BG)
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(245, 158, 11)))
                    .rounding(Rounding::same(6.0))
                    .inner_margin(Margin::symmetric(8.0, 5.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(
                                "Use Built-in Crypton Explorer ONLY for >50 MB file uploads/transfers (Windows WebClient cap). For files up to 50 MB, native Windows Explorer is fine.",
                            )
                            .size(11.0)
                            .color(WARN_TEXT),
                        );
                    });
            }

            ui.add_space(8.0);
            ui.columns(2, |cols| {
                if cols[0]
                    .add_enabled(
                        !busy,
                        themed_button(
                            "Verify Integrity",
                            BTN_SECONDARY,
                            Vec2::new(cols[0].available_width(), 34.0),
                        ),
                    )
                    .clicked()
                {
                    self.start_verify(false);
                }
                if cols[1]
                    .add_enabled(
                        !busy,
                        themed_button(
                            "Sync Google Drive",
                            BTN_CLOUD,
                            Vec2::new(cols[1].available_width(), 34.0),
                        ),
                    )
                    .clicked()
                {
                    self.sync_modal.open = true;
                }
            });

            ui.add_space(6.0);
            ui.columns(2, |cols| {
                if cols[0]
                    .add_enabled(
                        !busy,
                        themed_button(
                            "Dev Settings",
                            BTN_SECONDARY,
                            Vec2::new(cols[0].available_width(), 34.0),
                        ),
                    )
                    .clicked()
                {
                    self.dev_modal.ram_limit_mb = self.settings.ram_limit_mb;
                    self.dev_modal.auto_lock_minutes = self.settings.auto_lock_minutes;
                    self.dev_modal.open = true;
                }
                if cols[1]
                    .add_enabled(
                        !busy,
                        themed_button(
                            "Change Password",
                            BTN_SECONDARY,
                            Vec2::new(cols[1].available_width(), 34.0),
                        ),
                    )
                    .clicked()
                {
                    self.chg_pwd_modal.open = true;
                    self.chg_pwd_modal.error_text = None;
                }
            });

            ui.add_space(12.0);
            if ui
                .add_enabled(
                    !busy,
                    themed_button(
                        "Lock Vault & Safely Unmount",
                        BTN_DANGER,
                        Vec2::new(ui.available_width(), 38.0),
                    ),
                )
                .clicked()
            {
                self.start_lock_and_unmount(false, false);
            }
        });
    }

    fn render_dev_settings_modal(&mut self, ctx: &egui::Context) {
        if !self.dev_modal.open {
            return;
        }
        let mut open = self.dev_modal.open;
        let mut close_now = false;
        let mut save_now = false;
        egui::Window::new("Dev Settings & Staging Telemetry")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(390.0)
            .show(ctx, |ui| {
                if let Some((total_mb, avail_mb, shmem_opt)) = system_ram_telemetry() {
                    let msg = match shmem_opt {
                        Some(shm) => format!(
                            "System RAM: {avail_mb} MB available / {total_mb} MB total (tmpfs in use: {shm} MB)"
                        ),
                        None => format!(
                            "System RAM: {avail_mb} MB available / {total_mb} MB total"
                        ),
                    };
                    ui.label(RichText::new(msg).size(12.0).color(TEXT_MUTED));
                    ui.add_space(6.0);
                }

                ui.label(
                    RichText::new(if cfg!(target_os = "linux") {
                        "FUSE Write Staging RAM Limit (/dev/shm spill threshold):"
                    } else {
                        "Write Staging RAM Limit (disk spill threshold):"
                    })
                    .strong(),
                );
                egui::ComboBox::from_id_salt("ram_limit_combo")
                    .selected_text(format!("{} MB per open file", self.dev_modal.ram_limit_mb))
                    .show_ui(ui, |ui| {
                        for lim in RAM_LIMIT_CHOICES {
                            ui.selectable_value(
                                &mut self.dev_modal.ram_limit_mb,
                                lim,
                                format!("{lim} MB per open file"),
                            );
                        }
                    });
                ui.label(
                    RichText::new("Writes larger than this limit automatically spill staging to .crypton/tmp. Reads stream directly without writing temp files.")
                        .size(11.5)
                        .color(TEXT_MUTED),
                );
                ui.add_space(10.0);

                ui.label(RichText::new("Idle Auto-Lock Timeout:").strong());
                let cur_lock_label = AUTO_LOCK_CHOICES
                    .iter()
                    .find(|(m, _)| *m == self.dev_modal.auto_lock_minutes)
                    .map(|(_, l)| *l)
                    .unwrap_or("Custom");
                egui::ComboBox::from_id_salt("autolock_combo")
                    .selected_text(cur_lock_label)
                    .show_ui(ui, |ui| {
                        for (mins, lbl) in AUTO_LOCK_CHOICES {
                            ui.selectable_value(&mut self.dev_modal.auto_lock_minutes, mins, lbl);
                        }
                    });

                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(themed_button("Save Settings", BTN_PRIMARY, Vec2::new(130.0, 32.0)))
                        .clicked()
                    {
                        save_now = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close_now = true;
                    }
                });
            });

        if save_now {
            self.settings.ram_limit_mb = self.dev_modal.ram_limit_mb;
            self.settings.auto_lock_minutes = self.dev_modal.auto_lock_minutes;
            match VaultManager::save_settings(&self.drive_path, &self.settings) {
                Ok(()) => {
                    VaultMountBridge::update_ram_limit(self.settings.ram_limit_mb);
                    self.last_activity = Instant::now();
                    self.banner = Some(Banner::ok("Vault settings saved and applied live."));
                    self.dev_modal.open = false;
                }
                Err(e) => {
                    self.banner = Some(Banner::err(format!("Failed saving settings: {e}")));
                }
            }
        } else {
            self.dev_modal.open = open && !close_now;
        }
    }

    fn render_change_password_modal(&mut self, ctx: &egui::Context) {
        if !self.chg_pwd_modal.open {
            return;
        }
        let mut open = self.chg_pwd_modal.open;
        let busy = self.busy_label.is_some();
        let mut submit = false;
        let mut cancel = false;

        egui::Window::new("Change Master Password")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(370.0)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new("Re-wraps your Master Vault Key instantly — existing encrypted files stay untouched.")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
                ui.add_space(8.0);
                ui.label("Current Password:");
                ui.add_enabled(
                    !busy,
                    egui::TextEdit::singleline(&mut self.chg_pwd_modal.current_pwd)
                        .password(!self.chg_pwd_modal.show_passwords)
                        .desired_width(ui.available_width()),
                );
                ui.add_space(6.0);
                ui.label("New Password (min 6 chars):");
                ui.add_enabled(
                    !busy,
                    egui::TextEdit::singleline(&mut self.chg_pwd_modal.new_pwd)
                        .password(!self.chg_pwd_modal.show_passwords)
                        .desired_width(ui.available_width()),
                );
                ui.add_space(6.0);
                ui.label("Confirm New Password:");
                ui.add_enabled(
                    !busy,
                    egui::TextEdit::singleline(&mut self.chg_pwd_modal.confirm_pwd)
                        .password(!self.chg_pwd_modal.show_passwords)
                        .desired_width(ui.available_width()),
                );
                ui.checkbox(&mut self.chg_pwd_modal.show_passwords, "Show passwords");

                if let Some(err) = &self.chg_pwd_modal.error_text {
                    ui.add_space(6.0);
                    ui.label(RichText::new(err).color(ERR_TEXT));
                }

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            !busy,
                            themed_button("Update Password", BTN_PRIMARY, Vec2::new(140.0, 32.0)),
                        )
                        .clicked()
                    {
                        submit = true;
                    }
                    if ui.add_enabled(!busy, egui::Button::new("Cancel")).clicked() {
                        cancel = true;
                    }
                });
            });

        if submit {
            self.start_change_password();
        } else if !open || cancel {
            self.chg_pwd_modal.current_pwd.zeroize();
            self.chg_pwd_modal.new_pwd.zeroize();
            self.chg_pwd_modal.confirm_pwd.zeroize();
            self.chg_pwd_modal.error_text = None;
            self.chg_pwd_modal.open = false;
        }
    }

    fn render_verify_modal(&mut self, ctx: &egui::Context) {
        if !self.verify_modal.open {
            return;
        }
        let mut open = self.verify_modal.open;
        let busy = self.busy_label.is_some();
        let mut prune_clicked = false;
        egui::Window::new("Vault Integrity & Orphan Report")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(390.0)
            .show(ctx, |ui| {
                if let Some(rep) = &self.verify_modal.report {
                    ui.label(RichText::new(format!("Verified files in manifest: {}", rep.remaining_files)).strong());
                    ui.label(format!("Stale index entries cleaned: {}", rep.cleaned_count));
                    ui.label(format!(
                        "Orphaned unreferenced encrypted blobs: {} ({})",
                        rep.orphan_count,
                        format_size(rep.orphan_bytes)
                    ));
                    if rep.pruned_orphans_count > 0 {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(format!(
                                "Pruned {} orphan(s), reclaimed {}.",
                                rep.pruned_orphans_count,
                                format_size(rep.reclaimed_bytes)
                            ))
                            .color(BTN_PRIMARY)
                            .strong(),
                        );
                    }
                    if rep.orphan_count > 0 && rep.pruned_orphans_count == 0 && !self.read_only_mode {
                        ui.add_space(10.0);
                        if ui
                            .add_enabled(
                                !busy,
                                themed_button(
                                    &format!("Prune Orphans & Reclaim {}", format_size(rep.orphan_bytes)),
                                    BTN_DANGER,
                                    Vec2::new(ui.available_width(), 34.0),
                                ),
                            )
                            .clicked()
                        {
                            prune_clicked = true;
                        }
                    }
                }
                ui.add_space(10.0);
                if ui.button("Close").clicked() {
                    self.verify_modal.open = false;
                }
            });
        self.verify_modal.open &= open;
        if prune_clicked {
            self.start_verify(true);
        }
    }

    fn render_sync_modal(&mut self, ctx: &egui::Context) {
        if !self.sync_modal.open {
            return;
        }
        let mut open = self.sync_modal.open;
        let busy = self.busy_label.is_some();
        let (has_cfg, is_auth) = self
            .gdrive_auth
            .lock()
            .map(|a| (a.has_valid_client_config(), a.is_authenticated()))
            .unwrap_or((false, false));

        let mut action: Option<u8> = None; // 1=check, 2=push, 3=pull, 4=load_cfg, 5=disconnect

        egui::Window::new("Google Drive Encrypted Vault Sync")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(430.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("OAuth Client JSON:").strong());
                    if has_cfg {
                        ui.label(RichText::new("Loaded").color(BTN_PRIMARY));
                    } else {
                        ui.label(RichText::new("Not found").color(WARN_TEXT));
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add_enabled(!busy, egui::Button::new("Load client_secrets.json...")).clicked() {
                            action = Some(4);
                        }
                    });
                });

                ui.horizontal(|ui| {
                    ui.label(RichText::new("Session:").strong());
                    if is_auth {
                        ui.label(RichText::new("Authenticated (RAM-only token)").color(BTN_PRIMARY));
                        if ui.add_enabled(!busy, egui::Button::new("Disconnect")).clicked() {
                            action = Some(5);
                        }
                    } else {
                        ui.label(RichText::new("Will authorize in browser on sync").color(TEXT_MUTED));
                    }
                });

                ui.add_space(8.0);
                if ui
                    .add_enabled(
                        !busy,
                        themed_button(
                            "Check Status & Manifest Diff",
                            BTN_SECONDARY,
                            Vec2::new(ui.available_width(), 32.0),
                        ),
                    )
                    .clicked()
                {
                    action = Some(1);
                }

                if let Some(st) = &self.sync_modal.status {
                    ui.add_space(8.0);
                    egui::Frame::none()
                        .fill(ENTRY_BG)
                        .stroke(Stroke::new(1.0_f32, ENTRY_BORDER))
                        .rounding(Rounding::same(6.0))
                        .inner_margin(Margin::same(8.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(format!(
                                "Chunks: {} local | {} cloud | {} in sync | +{} upload | +{} download",
                                st.local_chunks,
                                st.cloud_chunks,
                                st.in_sync,
                                st.pending_upload,
                                st.pending_download
                            ));
                            if let Some(diff) = &self.sync_modal.diff {
                                if diff.key_mismatch {
                                    ui.label(
                                        RichText::new("WARNING: Cloud manifest does not match current vault key!")
                                            .color(ERR_TEXT)
                                            .strong(),
                                    );
                                } else {
                                    ui.label(format!(
                                        "Files: {} local ({}) vs {} cloud ({}) | +{} local-only, +{} cloud-only, {} modified",
                                        diff.local_files,
                                        format_size(diff.local_bytes),
                                        diff.cloud_files,
                                        format_size(diff.cloud_bytes),
                                        diff.local_only.len(),
                                        diff.cloud_only.len(),
                                        diff.modified.len()
                                    ));
                                }
                            }
                        });
                }

                if busy || self.sync_modal.progress_pct > 0.0 {
                    ui.add_space(8.0);
                    ui.add(egui::ProgressBar::new(self.sync_modal.progress_pct).show_percentage());
                    if !self.sync_modal.progress_msg.is_empty() {
                        ui.label(RichText::new(&self.sync_modal.progress_msg).size(11.5).color(TEXT_MUTED));
                    }
                }

                if let Some(err) = &self.sync_modal.error_text {
                    ui.add_space(6.0);
                    ui.label(RichText::new(err).color(ERR_TEXT));
                }
                if let Some(ok_msg) = &self.sync_modal.result_text {
                    ui.add_space(6.0);
                    ui.label(RichText::new(ok_msg).color(BTN_PRIMARY).strong());
                }

                ui.add_space(10.0);
                ui.columns(2, |cols| {
                    if cols[0]
                        .add_enabled(
                            !busy,
                            themed_button(
                                "Upload USB -> Cloud",
                                BTN_PRIMARY,
                                Vec2::new(cols[0].available_width(), 34.0),
                            ),
                        )
                        .clicked()
                    {
                        action = Some(2);
                    }
                    let pull_label = if self.sync_modal.confirm_cloud_overwrite {
                        "Click Again to Confirm Overwrite"
                    } else {
                        "Restore Cloud -> USB"
                    };
                    if cols[1]
                        .add_enabled(
                            !busy,
                            themed_button(
                                pull_label,
                                if self.sync_modal.confirm_cloud_overwrite {
                                    BTN_DANGER
                                } else {
                                    BTN_CLOUD
                                },
                                Vec2::new(cols[1].available_width(), 34.0),
                            ),
                        )
                        .clicked()
                    {
                        if self.sync_modal.confirm_cloud_overwrite {
                            action = Some(3);
                        } else {
                            self.sync_modal.confirm_cloud_overwrite = true;
                        }
                    }
                });
            });

        self.sync_modal.open &= open;

        match action {
            Some(1) => self.start_sync_check(),
            Some(2) => self.start_sync_transfer(true),
            Some(3) => self.start_sync_transfer(false),
            Some(4) => {
                if let Some(path) = pick_json_file(&self.drive_path) {
                    if let Ok(mut guard) = self.gdrive_auth.lock() {
                        if guard.set_client_config_from_file(&path) {
                            self.sync_modal.error_text = None;
                            self.sync_modal.result_text =
                                Some("OAuth client_secrets.json loaded into RAM.".into());
                        } else {
                            self.sync_modal.error_text =
                                Some("Selected file is not a valid Google OAuth JSON.".into());
                        }
                    }
                }
            }
            Some(5) => {
                if let Ok(mut guard) = self.gdrive_auth.lock() {
                    guard.wipe_credentials();
                }
                self.sync_modal.status = None;
                self.sync_modal.diff = None;
                self.sync_modal.result_text = Some("Google Drive OAuth tokens wiped from RAM.".into());
            }
            _ => {}
        }
    }
}

impl eframe::App for CryptonGuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_background(ctx);

        // Protect window close while mounted so FUSE unmount & flush drain complete cleanly
        if ctx.input(|i| i.viewport().close_requested()) && !self.close_approved {
            if self.view == VaultView::Unlocked || self.busy_label.is_some() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                if self.view == VaultView::Unlocked && self.busy_label.is_none() {
                    self.start_lock_and_unmount(true, false);
                }
            }
        }

        let flush_status = if self.view == VaultView::Unlocked {
            let st = VaultMountBridge::get_flush_status();
            let user_active = ctx.input(|i| {
                !i.events.is_empty()
                    || i.pointer.any_down()
                    || i.pointer.delta().length_sq() > 0.0
            });
            if user_active || st.is_flushing || self.was_flushing {
                self.last_activity = Instant::now();
            }
            self.was_flushing = st.is_flushing;

            if self.settings.auto_lock_minutes > 0
                && !st.is_flushing
                && self.busy_label.is_none()
                && self.last_activity.elapsed()
                    >= Duration::from_secs(self.settings.auto_lock_minutes * 60)
            {
                self.start_lock_and_unmount(false, true);
            }

            let interval = if st.is_flushing || self.busy_label.is_some() {
                Duration::from_millis(80)
            } else {
                Duration::from_millis(250)
            };
            ctx.request_repaint_after(interval);
            st
        } else {
            if self.busy_label.is_some() {
                ctx.request_repaint_after(Duration::from_millis(80));
            }
            FlushStatus {
                is_flushing: false,
                progress_pct: 100.0,
                pending_chunks: 0,
                active_files: 0,
            }
        };

        if self.view == VaultView::Unlocked && self.show_explorer {
            let host_cmd = if let Some(ex) = &mut self.explorer {
                ex.render(ctx, &flush_status)
            } else {
                ExplorerHostCommand::SwitchToCompact
            };
            match host_cmd {
                ExplorerHostCommand::None => {}
                ExplorerHostCommand::OpenOsMount => {
                    if let Some(mp) = &self.mountpoint {
                        open_in_file_manager(mp);
                    }
                }
                ExplorerHostCommand::VerifyVault => self.start_verify(false),
                ExplorerHostCommand::SyncCloud => self.sync_modal.open = true,
                ExplorerHostCommand::DevSettings => {
                    self.dev_modal.ram_limit_mb = self.settings.ram_limit_mb;
                    self.dev_modal.auto_lock_minutes = self.settings.auto_lock_minutes;
                    self.dev_modal.open = true;
                }
                ExplorerHostCommand::ChangePassword => {
                    self.chg_pwd_modal.open = true;
                    self.chg_pwd_modal.error_text = None;
                }
                ExplorerHostCommand::SwitchToCompact => self.set_explorer_mode(ctx, false),
                ExplorerHostCommand::LockVault => self.start_lock_and_unmount(false, false),
            }
        } else {
            egui::CentralPanel::default()
                .frame(egui::Frame::none().fill(BG).inner_margin(Margin::same(16.0)))
                .show(ctx, |ui| {
                    self.render_header(ui);
                    ui.add_space(10.0);
                    self.render_drive_bar(ui);
                    ui.add_space(10.0);

                    if let Some(msg) = &self.busy_label {
                        egui::Frame::none()
                            .fill(CARD_BG)
                            .stroke(Stroke::new(1.0_f32, BORDER))
                            .rounding(Rounding::same(8.0))
                            .inner_margin(Margin::symmetric(12.0, 8.0))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.spinner();
                                    ui.label(RichText::new(msg).strong().color(TEXT_DARK));
                                });
                            });
                        ui.add_space(8.0);
                    }

                    self.render_banner(ui);
                    if self.banner.is_some() {
                        ui.add_space(8.0);
                    }

                    match self.view {
                        VaultView::Init => self.render_init_view(ui),
                        VaultView::Locked => self.render_locked_view(ui),
                        VaultView::Unlocked => self.render_unlocked_view(ctx, ui, &flush_status),
                    }
                });
        }

        self.render_dev_settings_modal(ctx);
        self.render_change_password_modal(ctx);
        self.render_verify_modal(ctx);
        self.render_sync_modal(ctx);
    }
}

fn card_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(CARD_BG)
        .stroke(Stroke::new(1.5_f32, BORDER))
        .rounding(Rounding::same(10.0))
        .inner_margin(Margin::same(14.0))
}

fn themed_button(text: &str, fill: Color32, min_size: Vec2) -> egui::Button<'_> {
    egui::Button::new(RichText::new(text).color(Color32::WHITE).strong())
        .fill(fill)
        .min_size(min_size)
        .rounding(Rounding::same(6.0))
}

fn pill_badge(ui: &mut egui::Ui, text: &str, bg: Color32, fg: Color32) {
    egui::Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, fg))
        .rounding(Rounding::same(20.0))
        .inner_margin(Margin::symmetric(14.0, 5.0))
        .show(ui, |ui| {
            ui.label(RichText::new(text).strong().size(13.0).color(fg));
        });
}

pub fn launch_gui(initial_dir: PathBuf) -> eframe::Result<()> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([510.0, 660.0])
        .with_min_inner_size([440.0, 580.0]);
    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../../../crypton.png")) {
        viewport = viewport.with_icon(Arc::new(icon));
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "Crypton — Encrypted USB Vault",
        options,
        Box::new(move |cc| {
            configure_grass_green_theme(&cc.egui_ctx);
            Ok(Box::new(CryptonGuiApp::new(cc, initial_dir)))
        }),
    )
}
