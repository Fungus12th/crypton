use crate::mount_bridge::{
    open_file_with_os, pick_directory, pick_files, VaultMountBridge,
};
use crypton_core::{format_size, FileRecord, FlushStatus, SecretKey, VaultManager};
use eframe::egui::{self, Color32, Margin, RichText, Rounding, Stroke, Vec2};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use zeroize::Zeroize;

// Windows 10 File Explorer Palette
const WIN_BG: Color32 = Color32::WHITE;
const WIN_CHROME: Color32 = Color32::from_rgb(245, 246, 247); // #F5F6F7
const WIN_SIDEBAR: Color32 = Color32::from_rgb(249, 249, 249); // #F9F9F9
const WIN_BORDER: Color32 = Color32::from_rgb(217, 217, 217); // #D9D9D9
const WIN_ACCENT: Color32 = Color32::from_rgb(0, 120, 215); // #0078D7
const WIN_SELECT: Color32 = Color32::from_rgb(204, 232, 255); // #CCE8FF
const WIN_HOVER: Color32 = Color32::from_rgb(229, 243, 255); // #E5F3FF
const WIN_TEXT: Color32 = Color32::from_rgb(30, 30, 30);
const WIN_MUTED: Color32 = Color32::from_rgb(102, 102, 102);
const WIN_DANGER: Color32 = Color32::from_rgb(209, 52, 56);
const WIN_SAFE: Color32 = Color32::from_rgb(16, 124, 16);
const WIN_WARN_BG: Color32 = Color32::from_rgb(255, 244, 206);
const WIN_WARN_FG: Color32 = Color32::from_rgb(157, 93, 0);

const MAX_RAM_PREVIEW_BYTES: u64 = 24 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum RibbonTab {
    Home,
    Share,
    View,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ViewMode {
    Details,
    Tiles,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortKey {
    Name,
    Type,
    Size,
    Date,
}

#[derive(Clone)]
pub struct VaultEntry {
    pub name: String,
    pub rel_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub mtime: f64,
    pub item_count: usize,
    pub item_type: String,
    pub badge_text: &'static str,
    pub badge_color: Color32,
}

#[derive(Clone)]
struct ClipboardState {
    rel_paths: Vec<String>,
    is_cut: bool,
}

pub enum ExplorerHostCommand {
    None,
    OpenOsMount,
    VerifyVault,
    SyncCloud,
    DevSettings,
    ChangePassword,
    SwitchToCompact,
    LockVault,
}

enum ExplorerBgDone {
    RefreshRequired { status: String, is_err: bool },
    PreviewReady {
        name: String,
        rel_path: String,
        bytes: Vec<u8>,
        is_image: bool,
        is_text: bool,
    },
    TempOpenReady {
        path: PathBuf,
        status: String,
    },
    OpError(String),
}

struct InRamPreviewModal {
    name: String,
    rel_path: String,
    bytes: Vec<u8>,
    text_cached: Option<String>,
    texture: Option<egui::TextureHandle>,
    is_image: bool,
}

impl Drop for InRamPreviewModal {
    fn drop(&mut self) {
        self.bytes.zeroize();
        if let Some(ref mut s) = self.text_cached {
            s.zeroize();
        }
    }
}

pub struct ExplorerState {
    pub drive_path: PathBuf,
    pub mvk: SecretKey,
    pub mountpoint: PathBuf,
    pub read_only: bool,
    pub webdav_active: bool,
    pub webclient_limit: Option<u64>,
    pub limit_warning: Option<String>,

    manifest: HashMap<String, FileRecord>,
    all_dirs: BTreeSet<String>,
    last_change_token: Option<u64>,

    current_dir: String,
    address_editing: bool,
    address_text: String,
    address_request_focus: bool,
    back_stack: Vec<String>,
    forward_stack: Vec<String>,
    search_query: String,
    ribbon_tab: RibbonTab,
    view_mode: ViewMode,
    sort_key: SortKey,
    sort_asc: bool,

    selected: BTreeSet<String>,
    last_clicked_rel: Option<String>,
    marquee_anchor: Option<egui::Pos2>,
    marquee_active: bool,
    marquee_base_selected: BTreeSet<String>,
    clipboard: Option<ClipboardState>,
    skip_next_v_release: bool,
    expanded_dirs: BTreeSet<String>,

    // Dialogs inside Explorer
    new_folder_open: bool,
    new_folder_name: String,
    rename_target: Option<VaultEntry>,
    rename_text: String,
    delete_confirm: Option<Vec<VaultEntry>>,
    properties_entry: Option<VaultEntry>,
    preview_modal: Option<InRamPreviewModal>,

    // Volatile temp directory cleaned on Lock / Exit
    pub temp_preview_dir: PathBuf,

    // Worker messaging
    busy_msg: Option<String>,
    status_msg: String,
    status_is_err: bool,
    tx: Sender<ExplorerBgDone>,
    rx: Receiver<ExplorerBgDone>,
}

impl ExplorerState {
    pub fn new(drive_path: PathBuf, mvk: SecretKey, mountpoint: PathBuf, read_only: bool) -> Self {
        let (tx, rx) = mpsc::channel();
        let temp_preview_dir =
            std::env::temp_dir().join(format!("crypton_preview_{}", uuid::Uuid::new_v4().simple()));
        let mut st = Self {
            drive_path,
            mvk,
            mountpoint,
            read_only,
            webdav_active: VaultMountBridge::is_webdav_active(),
            webclient_limit: VaultMountBridge::webclient_limit_bytes(),
            limit_warning: None,
            manifest: HashMap::new(),
            all_dirs: BTreeSet::new(),
            last_change_token: None,
            current_dir: String::new(),
            address_editing: false,
            address_text: String::new(),
            address_request_focus: false,
            back_stack: Vec::new(),
            forward_stack: Vec::new(),
            search_query: String::new(),
            ribbon_tab: RibbonTab::Home,
            view_mode: ViewMode::Details,
            sort_key: SortKey::Name,
            sort_asc: true,
            selected: BTreeSet::new(),
            last_clicked_rel: None,
            marquee_anchor: None,
            marquee_active: false,
            marquee_base_selected: BTreeSet::new(),
            clipboard: None,
            skip_next_v_release: false,
            expanded_dirs: BTreeSet::from([String::new()]),
            new_folder_open: false,
            new_folder_name: String::new(),
            rename_target: None,
            rename_text: String::new(),
            delete_confirm: None,
            properties_entry: None,
            preview_modal: None,
            temp_preview_dir,
            busy_msg: None,
            status_msg: "Ready".into(),
            status_is_err: false,
            tx,
            rx,
        };
        st.reload_snapshot();
        st
    }

    pub fn cleanup_preview_temp(&self) {
        if self.temp_preview_dir.is_dir() {
            let _ = std::fs::remove_dir_all(&self.temp_preview_dir);
        }
    }

    pub fn reload_snapshot(&mut self) {
        if let Some((m, d)) = VaultMountBridge::load_snapshot(&self.drive_path, &self.mvk) {
            self.manifest = m;
            self.all_dirs = d;
            self.last_change_token = VaultMountBridge::get_change_token();
        }
    }

    pub fn set_limit_warning(&mut self, rel: &str, sz: u64) {
        let name = rel.rsplit('/').next().unwrap_or(rel);
        self.limit_warning = Some(format!(
            "'{name}' ({}) exceeds Windows WebClient 50 MB limit for Z:\\ — upload, open, or export it here in Crypton Explorer (zero size limit).",
            format_size(sz)
        ));
    }

    fn reveal_ancestors(&mut self, dir: &str) {
        self.expanded_dirs.insert(String::new());
        let parts: Vec<&str> = dir.split('/').filter(|s| !s.is_empty()).collect();
        for i in 1..parts.len() {
            self.expanded_dirs.insert(parts[..i].join("/"));
        }
    }

    fn set_vault_clipboard(&mut self, ctx: &egui::Context, rel_paths: Vec<String>, is_cut: bool) {
        let count = rel_paths.len();
        let marker = format!(
            "crypton:{}:{count}:{}",
            if is_cut { "cut" } else { "copy" },
            rel_paths.first().map(String::as_str).unwrap_or("")
        );
        self.clipboard = Some(ClipboardState { rel_paths, is_cut });
        self.status_is_err = false;
        self.status_msg = if is_cut {
            format!("Cut {count} item(s) — press Ctrl+V in target folder")
        } else {
            format!("Copied {count} item(s) to vault clipboard")
        };
        // Seed OS clipboard with a marker so egui-winit emits Event::Paste immediately on Ctrl+V.
        ctx.copy_text(marker);
    }

    fn handle_item_click(
        &mut self,
        entries: &[VaultEntry],
        idx: usize,
        ctrl: bool,
        shift: bool,
    ) {
        let Some(ent) = entries.get(idx) else {
            return;
        };
        if shift {
            let anchor_idx = self
                .last_clicked_rel
                .as_deref()
                .and_then(|a| entries.iter().position(|e| e.rel_path == a))
                .unwrap_or(idx);
            let (lo, hi) = if anchor_idx <= idx {
                (anchor_idx, idx)
            } else {
                (idx, anchor_idx)
            };
            if !ctrl {
                self.selected.clear();
            }
            for e in &entries[lo..=hi] {
                self.selected.insert(e.rel_path.clone());
            }
            if self.last_clicked_rel.is_none() {
                self.last_clicked_rel = Some(ent.rel_path.clone());
            }
        } else if ctrl {
            if !self.selected.remove(&ent.rel_path) {
                self.selected.insert(ent.rel_path.clone());
            }
            self.last_clicked_rel = Some(ent.rel_path.clone());
        } else {
            self.selected.clear();
            self.selected.insert(ent.rel_path.clone());
            self.last_clicked_rel = Some(ent.rel_path.clone());
        }
    }

    fn navigate_to(&mut self, dest: String, record_history: bool) {
        let clean = dest.trim_matches('/').to_string();
        if clean == self.current_dir {
            return;
        }
        if record_history {
            self.back_stack.push(self.current_dir.clone());
            self.forward_stack.clear();
        }
        self.reveal_ancestors(&clean);
        self.current_dir = clean;
        self.address_editing = false;
        self.selected.clear();
        self.last_clicked_rel = None;
        self.marquee_anchor = None;
        self.marquee_active = false;
    }

    fn current_entries(&self) -> Vec<VaultEntry> {
        let prefix = if self.current_dir.is_empty() {
            String::new()
        } else {
            format!("{}/", self.current_dir)
        };
        let q = self.search_query.trim().to_ascii_lowercase();

        let mut dir_names = BTreeSet::new();
        for d in &self.all_dirs {
            if let Some(rest) = d.strip_prefix(&prefix) {
                if let Some(first) = rest.split('/').find(|s| !s.is_empty()) {
                    dir_names.insert(first.to_string());
                }
            }
        }
        for k in self.manifest.keys() {
            if let Some(rest) = k.strip_prefix(&prefix) {
                if rest.contains('/') {
                    if let Some(first) = rest.split('/').next() {
                        if !first.is_empty() {
                            dir_names.insert(first.to_string());
                        }
                    }
                }
            }
        }

        let mut dirs: Vec<VaultEntry> = Vec::new();
        for dname in dir_names {
            if !q.is_empty() && !dname.to_ascii_lowercase().contains(&q) {
                continue;
            }
            let drel = if prefix.is_empty() {
                dname.clone()
            } else {
                format!("{prefix}{dname}")
            };
            let dpref = format!("{drel}/");
            let count = self
                .manifest
                .keys()
                .filter(|k| k.starts_with(&dpref))
                .count();
            dirs.push(VaultEntry {
                name: dname,
                rel_path: drel,
                is_dir: true,
                size: 0,
                mtime: 0.0,
                item_count: count,
                item_type: "File folder".into(),
                badge_text: "DIR",
                badge_color: Color32::from_rgb(235, 180, 45),
            });
        }

        let mut files: Vec<VaultEntry> = Vec::new();
        for (rel, rec) in &self.manifest {
            if let Some(rest) = rel.strip_prefix(&prefix) {
                if !rest.contains('/') && !rest.is_empty() {
                    if !q.is_empty() && !rest.to_ascii_lowercase().contains(&q) {
                        continue;
                    }
                    let (item_type, badge_text, badge_color) = infer_meta(rest);
                    files.push(VaultEntry {
                        name: rest.to_string(),
                        rel_path: rel.clone(),
                        is_dir: false,
                        size: rec.size,
                        mtime: rec.mtime,
                        item_count: 0,
                        item_type,
                        badge_text,
                        badge_color,
                    });
                }
            }
        }

        let cmp_entry = |a: &VaultEntry, b: &VaultEntry| {
            let ord = match self.sort_key {
                SortKey::Name => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()),
                SortKey::Type => a.item_type.cmp(&b.item_type).then_with(|| a.name.cmp(&b.name)),
                SortKey::Size => a.size.cmp(&b.size).then_with(|| a.name.cmp(&b.name)),
                SortKey::Date => a
                    .mtime
                    .partial_cmp(&b.mtime)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.name.cmp(&b.name)),
            };
            if self.sort_asc {
                ord
            } else {
                ord.reverse()
            }
        };
        dirs.sort_by(cmp_entry);
        files.sort_by(cmp_entry);
        dirs.extend(files);
        dirs
    }

    fn selected_entries(&self, all: &[VaultEntry]) -> Vec<VaultEntry> {
        all.iter()
            .filter(|e| self.selected.contains(&e.rel_path))
            .cloned()
            .collect()
    }

    fn poll_background(&mut self, ctx: &egui::Context) {
        if let Some(cur_tok) = VaultMountBridge::get_change_token() {
            if Some(cur_tok) != self.last_change_token {
                self.reload_snapshot();
            }
        }
        while let Ok(msg) = self.rx.try_recv() {
            self.busy_msg = None;
            match msg {
                ExplorerBgDone::RefreshRequired { status, is_err } => {
                    VaultMountBridge::reload_manifest();
                    self.reload_snapshot();
                    self.status_msg = status;
                    self.status_is_err = is_err;
                }
                ExplorerBgDone::PreviewReady {
                    name,
                    rel_path,
                    bytes,
                    is_image,
                    is_text,
                } => {
                    let texture = if is_image {
                        image::load_from_memory(&bytes).ok().map(|img| {
                            let rgba = img.to_rgba8();
                            let size = [rgba.width() as usize, rgba.height() as usize];
                            let ci = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
                            ctx.load_texture("crypton_preview", ci, egui::TextureOptions::LINEAR)
                        })
                    } else {
                        None
                    };
                    let text_cached = if is_text && texture.is_none() {
                        Some(String::from_utf8_lossy(&bytes).into_owned())
                    } else {
                        None
                    };
                    let ok_render = texture.is_some() || text_cached.is_some();
                    self.preview_modal = Some(InRamPreviewModal {
                        name,
                        rel_path,
                        bytes,
                        text_cached,
                        texture,
                        is_image: ok_render && is_image,
                    });
                    self.status_msg = "In-RAM preview ready (zero disk trace)".into();
                    self.status_is_err = false;
                }
                ExplorerBgDone::TempOpenReady { path, status } => {
                    self.status_msg = status;
                    self.status_is_err = false;
                    open_file_with_os(&path);
                }
                ExplorerBgDone::OpError(err) => {
                    self.status_msg = err;
                    self.status_is_err = true;
                }
            }
        }
    }

    fn spawn_import_files(&mut self, files: Vec<PathBuf>) {
        if files.is_empty() || self.busy_msg.is_some() || self.read_only {
            return;
        }
        let drive = self.drive_path.clone();
        let mvk = self.mvk.clone();
        let target_dir = self.current_dir.clone();
        let tx = self.tx.clone();
        self.busy_msg = Some(format!("Encrypting {} file(s) into vault...", files.len()));
        thread::spawn(move || {
            let mut imported = 0usize;
            for src in files {
                if !src.is_file() {
                    continue;
                }
                let fname = src
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("imported_file");
                let rel = if target_dir.is_empty() {
                    fname.to_string()
                } else {
                    format!("{target_dir}/{fname}")
                };
                match VaultManager::add_file(&drive, &mvk, &src, Some(&rel), None) {
                    Ok(_) => imported += 1,
                    Err(e) => {
                        let _ = tx.send(ExplorerBgDone::RefreshRequired {
                            status: format!("Import failed on '{fname}': {e}"),
                            is_err: true,
                        });
                        return;
                    }
                }
            }
            let _ = tx.send(ExplorerBgDone::RefreshRequired {
                status: format!("Encrypted and imported {imported} file(s)."),
                is_err: false,
            });
        });
    }

    fn spawn_import_folder(&mut self, src_folder: PathBuf) {
        if self.busy_msg.is_some() || self.read_only {
            return;
        }
        let drive = self.drive_path.clone();
        let mvk = self.mvk.clone();
        let target_dir = self.current_dir.clone();
        let tx = self.tx.clone();
        let folder_name = src_folder
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("folder")
            .to_string();
        let vault_prefix = if target_dir.is_empty() {
            folder_name
        } else {
            format!("{target_dir}/{folder_name}")
        };
        self.busy_msg = Some(format!("Encrypting folder '{}'...", src_folder.display()));
        thread::spawn(move || {
            match VaultManager::add_folder(&drive, &mvk, &src_folder, Some(&vault_prefix), None) {
                Ok(recs) => {
                    let _ = tx.send(ExplorerBgDone::RefreshRequired {
                        status: format!("Encrypted folder ({} files added).", recs.len()),
                        is_err: false,
                    });
                }
                Err(e) => {
                    let _ = tx.send(ExplorerBgDone::RefreshRequired {
                        status: format!("Folder import failed: {e}"),
                        is_err: true,
                    });
                }
            }
        });
    }

    fn spawn_export(&mut self, entries: Vec<VaultEntry>, dest_dir: PathBuf) {
        if entries.is_empty() || self.busy_msg.is_some() {
            return;
        }
        let drive = self.drive_path.clone();
        let mvk = self.mvk.clone();
        let tx = self.tx.clone();
        self.busy_msg = Some(format!("Decrypting {} item(s) to '{}'...", entries.len(), dest_dir.display()));
        thread::spawn(move || {
            let mut count = 0usize;
            for ent in entries {
                let target = dest_dir.join(&ent.name);
                if let Err(e) = VaultManager::extract_path(&drive, &mvk, &ent.rel_path, &target, None) {
                    let _ = tx.send(ExplorerBgDone::OpError(format!("Export failed: {e}")));
                    return;
                }
                count += 1;
            }
            let _ = tx.send(ExplorerBgDone::RefreshRequired {
                status: format!("Decrypted & exported {count} item(s) to '{}'.", dest_dir.display()),
                is_err: false,
            });
        });
    }

    fn spawn_open_or_preview(&mut self, entry: &VaultEntry, force_ram_preview: bool) {
        if entry.is_dir {
            self.navigate_to(entry.rel_path.clone(), true);
            return;
        }
        if self.busy_msg.is_some() {
            return;
        }
        let (is_img, is_txt) = classify_preview_ext(&entry.name);
        let can_ram_preview = (is_img || is_txt) && entry.size <= MAX_RAM_PREVIEW_BYTES;
        let drive = self.drive_path.clone();
        let mvk = self.mvk.clone();
        let rel = entry.rel_path.clone();
        let name = entry.name.clone();
        let tx = self.tx.clone();

        if can_ram_preview || force_ram_preview {
            self.busy_msg = Some(format!("Decrypting '{name}' into RAM preview..."));
            thread::spawn(move || {
                let limit = if is_img || is_txt {
                    Some(MAX_RAM_PREVIEW_BYTES)
                } else {
                    Some(2 * 1024 * 1024)
                };
                match VaultManager::read_file_bytes(&drive, &mvk, &rel, limit) {
                    Ok(bytes) => {
                        let _ = tx.send(ExplorerBgDone::PreviewReady {
                            name,
                            rel_path: rel,
                            bytes,
                            is_image: is_img,
                            is_text: is_txt || !is_img,
                        });
                    }
                    Err(e) => {
                        let _ = tx.send(ExplorerBgDone::OpError(format!("Preview failed: {e}")));
                    }
                }
            });
        } else {
            self.spawn_external_temp_open(&entry.rel_path, &entry.name);
        }
    }

    fn spawn_external_temp_open(&mut self, rel: &str, name: &str) {
        let drive = self.drive_path.clone();
        let mvk = self.mvk.clone();
        let rel = rel.to_string();
        let name = name.to_string();
        let temp_dir = self.temp_preview_dir.clone();
        let tx = self.tx.clone();
        self.busy_msg = Some(format!("Opening '{name}'..."));
        thread::spawn(move || {
            let _ = std::fs::create_dir_all(&temp_dir);
            let out_path = temp_dir.join(format!("{}_{}", &uuid::Uuid::new_v4().simple().to_string()[..6], name));
            match VaultManager::extract_file(&drive, &mvk, &rel, &out_path) {
                Ok(()) => {
                    let _ = tx.send(ExplorerBgDone::TempOpenReady {
                        path: out_path,
                        status: format!("Opened volatile temporary copy of '{name}' (wiped on Lock)."),
                    });
                }
                Err(e) => {
                    let _ = tx.send(ExplorerBgDone::OpError(format!("Open failed: {e}")));
                }
            }
        });
    }

    fn spawn_paste(&mut self) {
        if self.read_only || self.busy_msg.is_some() {
            return;
        }
        let Some(clip) = self.clipboard.clone() else {
            return;
        };
        let drive = self.drive_path.clone();
        let mvk = self.mvk.clone();
        let dest_dir = self.current_dir.clone();
        let tx = self.tx.clone();
        let clear_clip = clip.is_cut;
        if clear_clip {
            self.clipboard = None;
        }
        self.busy_msg = Some(if clip.is_cut {
            "Moving items..."
        } else {
            "Copying items inside vault..."
        }
        .into());
        thread::spawn(move || {
            for src in &clip.rel_paths {
                let base = src.rsplit('/').next().unwrap_or(src);
                let mut target = if dest_dir.is_empty() {
                    base.to_string()
                } else {
                    format!("{dest_dir}/{base}")
                };
                if !clip.is_cut && target == *src {
                    target = if dest_dir.is_empty() {
                        format!("Copy of {base}")
                    } else {
                        format!("{dest_dir}/Copy of {base}")
                    };
                }
                let res = if clip.is_cut {
                    VaultManager::rename_path(&drive, &mvk, src, &target).map(|_| ())
                } else {
                    VaultManager::copy_path(&drive, &mvk, src, &target).map(|_| ())
                };
                if let Err(e) = res {
                    let _ = tx.send(ExplorerBgDone::RefreshRequired {
                        status: format!("Paste failed on '{base}': {e}"),
                        is_err: true,
                    });
                    return;
                }
            }
            let _ = tx.send(ExplorerBgDone::RefreshRequired {
                status: format!(
                    "{} {} item(s).",
                    if clip.is_cut { "Moved" } else { "Copied" },
                    clip.rel_paths.len()
                ),
                is_err: false,
            });
        });
    }

    fn spawn_delete(&mut self, entries: Vec<VaultEntry>) {
        if self.read_only || entries.is_empty() || self.busy_msg.is_some() {
            return;
        }
        let drive = self.drive_path.clone();
        let mvk = self.mvk.clone();
        let tx = self.tx.clone();
        self.selected.clear();
        self.busy_msg = Some(format!("Deleting {} item(s)...", entries.len()));
        thread::spawn(move || {
            for ent in &entries {
                if let Err(e) = VaultManager::delete_path(&drive, &mvk, &ent.rel_path) {
                    let _ = tx.send(ExplorerBgDone::RefreshRequired {
                        status: format!("Delete failed: {e}"),
                        is_err: true,
                    });
                    return;
                }
            }
            let _ = tx.send(ExplorerBgDone::RefreshRequired {
                status: format!("Permanently deleted {} item(s).", entries.len()),
                is_err: false,
            });
        });
    }

    pub fn render(
        &mut self,
        ctx: &egui::Context,
        flush_status: &FlushStatus,
    ) -> ExplorerHostCommand {
        self.poll_background(ctx);
        let mut cmd = ExplorerHostCommand::None;
        let entries = self.current_entries();
        let selected_list = self.selected_entries(&entries);
        let busy = self.busy_msg.is_some();

        // Address-bar focus shortcut (Ctrl+L or Alt+D, standard File Explorer behavior)
        if !busy
            && ctx.input(|i| {
                (i.modifiers.command && i.key_pressed(egui::Key::L))
                    || (i.modifiers.alt && i.key_pressed(egui::Key::D))
            })
        {
            self.address_text = format_windows_address_path(&self.mountpoint, &self.current_dir);
            self.address_editing = true;
            self.address_request_focus = true;
        }

        // Keyboard shortcuts when not focused on a text box
        if !ctx.wants_keyboard_input() && !busy {
            let (
                ctrl_c,
                ctrl_x,
                ctrl_v_down,
                ctrl_v_rel,
                ctrl_a,
                f2,
                f5,
                del,
                bs,
                enter,
            ) = ctx.input(|i| {
                let mut ev_copy = false;
                let mut ev_cut = false;
                let mut ev_paste = false;
                for ev in &i.events {
                    match ev {
                        egui::Event::Copy => ev_copy = true,
                        egui::Event::Cut => ev_cut = true,
                        egui::Event::Paste(_) => ev_paste = true,
                        _ => {}
                    }
                }
                (
                    ev_copy || (i.modifiers.command && i.key_pressed(egui::Key::C)),
                    ev_cut || (i.modifiers.command && i.key_pressed(egui::Key::X)),
                    ev_paste || (i.modifiers.command && i.key_pressed(egui::Key::V)),
                    i.modifiers.command && i.key_released(egui::Key::V),
                    i.modifiers.command && i.key_pressed(egui::Key::A),
                    i.key_pressed(egui::Key::F2),
                    i.key_pressed(egui::Key::F5),
                    i.key_pressed(egui::Key::Delete),
                    i.key_pressed(egui::Key::Backspace),
                    i.key_pressed(egui::Key::Enter),
                )
            });
            let ctrl_v = if ctrl_v_down {
                self.skip_next_v_release = true;
                true
            } else if ctrl_v_rel {
                let skip = self.skip_next_v_release;
                self.skip_next_v_release = false;
                !skip
            } else {
                false
            };

            if ctrl_a {
                self.selected = entries.iter().map(|e| e.rel_path.clone()).collect();
            } else if ctrl_c && !selected_list.is_empty() {
                if self.read_only {
                    self.status_msg = "Read-Only mode: copy/paste disabled.".into();
                } else {
                    let paths = selected_list.iter().map(|e| e.rel_path.clone()).collect();
                    self.set_vault_clipboard(ctx, paths, false);
                }
            } else if ctrl_x && !selected_list.is_empty() {
                if self.read_only {
                    self.status_msg = "Read-Only mode: cut/paste disabled.".into();
                } else {
                    let paths = selected_list.iter().map(|e| e.rel_path.clone()).collect();
                    self.set_vault_clipboard(ctx, paths, true);
                }
            } else if ctrl_v && self.clipboard.is_some() {
                if self.read_only {
                    self.status_msg = "Read-Only mode: paste disabled.".into();
                } else {
                    self.spawn_paste();
                }
            } else if f2 && selected_list.len() == 1 && !self.read_only {
                let first = selected_list[0].clone();
                self.rename_text = first.name.clone();
                self.rename_target = Some(first);
            } else if f5 {
                VaultMountBridge::reload_manifest();
                self.reload_snapshot();
                self.status_msg = "Refreshed".into();
            } else if del && !selected_list.is_empty() && !self.read_only {
                self.delete_confirm = Some(selected_list.clone());
            } else if bs {
                self.go_up();
            } else if enter && selected_list.len() == 1 {
                let target = selected_list[0].clone();
                self.spawn_open_or_preview(&target, false);
            }
        }

        // Top Ribbon & Navigation Chrome
        egui::TopBottomPanel::top("explorer_top_chrome")
            .frame(
                egui::Frame::none()
                    .fill(WIN_CHROME)
                    .stroke(Stroke::new(1.0_f32, WIN_BORDER))
                    .inner_margin(Margin::symmetric(8.0, 4.0)),
            )
            .show(ctx, |ui| {
                // Row 1: Tabs + Lock/Tools quick bar
                ui.horizontal(|ui| {
                    if ui
                        .add(
                            egui::Button::new(RichText::new("Vault").color(Color32::WHITE).strong())
                                .fill(WIN_ACCENT)
                                .rounding(Rounding::same(3.0)),
                        )
                        .clicked()
                    {
                        cmd = ExplorerHostCommand::SwitchToCompact;
                    }
                    ui.selectable_value(&mut self.ribbon_tab, RibbonTab::Home, "Home");
                    ui.selectable_value(&mut self.ribbon_tab, RibbonTab::Share, "Share");
                    ui.selectable_value(&mut self.ribbon_tab, RibbonTab::View, "View");

                    ui.separator();
                    let drive_lbl = format!(
                        "Drive: {} ({})",
                        self.drive_path.file_name().and_then(|n| n.to_str()).unwrap_or("Vault"),
                        self.mountpoint.display()
                    );
                    ui.label(RichText::new(drive_lbl).color(WIN_MUTED).size(11.5));

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(
                                !busy,
                                egui::Button::new(RichText::new("Lock & Unmount").color(Color32::WHITE).strong())
                                    .fill(WIN_DANGER)
                                    .rounding(Rounding::same(4.0)),
                            )
                            .clicked()
                        {
                            cmd = ExplorerHostCommand::LockVault;
                        }
                        if ui.button("Compact UI").clicked() {
                            cmd = ExplorerHostCommand::SwitchToCompact;
                        }
                        if ui.button("Dev Settings").clicked() {
                            cmd = ExplorerHostCommand::DevSettings;
                        }
                        if ui
                            .add_enabled(!self.read_only, egui::Button::new("Password"))
                            .clicked()
                        {
                            cmd = ExplorerHostCommand::ChangePassword;
                        }
                    });
                });

                ui.separator();

                // Row 2: Active Ribbon Commands
                ui.horizontal_wrapped(|ui| {
                    match self.ribbon_tab {
                        RibbonTab::Home => {
                            if ui
                                .add_enabled(!busy && !self.read_only, egui::Button::new("+ Import Files"))
                                .clicked()
                            {
                                let picked = pick_files("Select files to encrypt into vault", &self.drive_path);
                                self.spawn_import_files(picked);
                            }
                            if ui
                                .add_enabled(!busy && !self.read_only, egui::Button::new("+ Import Folder"))
                                .clicked()
                            {
                                if let Some(dir) = pick_directory("Select folder to encrypt into vault", &self.drive_path) {
                                    self.spawn_import_folder(dir);
                                }
                            }
                            if ui
                                .add_enabled(!busy && !self.read_only, egui::Button::new("New Folder"))
                                .clicked()
                            {
                                self.new_folder_name.clear();
                                self.new_folder_open = true;
                            }
                            ui.separator();
                            if ui
                                .add_enabled(!busy && selected_list.len() == 1, egui::Button::new("Open"))
                                .clicked()
                            {
                                self.spawn_open_or_preview(&selected_list[0], false);
                            }
                            if ui
                                .add_enabled(
                                    !busy && selected_list.len() == 1 && !selected_list[0].is_dir,
                                    egui::Button::new("Preview"),
                                )
                                .clicked()
                            {
                                self.spawn_open_or_preview(&selected_list[0], true);
                            }
                            if ui
                                .add_enabled(!busy && !selected_list.is_empty(), egui::Button::new("Export"))
                                .clicked()
                            {
                                if let Some(dest) = pick_directory("Export decrypted items to folder", &self.drive_path) {
                                    self.spawn_export(selected_list.clone(), dest);
                                }
                            }
                            ui.separator();
                            if ui
                                .add_enabled(!busy && !self.read_only && !selected_list.is_empty(), egui::Button::new("Copy"))
                                .clicked()
                            {
                                let paths = selected_list.iter().map(|e| e.rel_path.clone()).collect();
                                self.set_vault_clipboard(ctx, paths, false);
                            }
                            if ui
                                .add_enabled(!busy && !self.read_only && !selected_list.is_empty(), egui::Button::new("Cut"))
                                .clicked()
                            {
                                let paths = selected_list.iter().map(|e| e.rel_path.clone()).collect();
                                self.set_vault_clipboard(ctx, paths, true);
                            }
                            if ui
                                .add_enabled(!busy && !self.read_only && self.clipboard.is_some(), egui::Button::new("Paste"))
                                .clicked()
                            {
                                self.spawn_paste();
                            }
                            if ui
                                .add_enabled(!busy && !self.read_only && selected_list.len() == 1, egui::Button::new("Rename"))
                                .clicked()
                            {
                                let t = selected_list[0].clone();
                                self.rename_text = t.name.clone();
                                self.rename_target = Some(t);
                            }
                            if ui
                                .add_enabled(!busy && !self.read_only && !selected_list.is_empty(), egui::Button::new("Delete"))
                                .clicked()
                            {
                                self.delete_confirm = Some(selected_list.clone());
                            }
                            ui.separator();
                            if ui
                                .button(format!("Open {}", self.mountpoint.display()))
                                .clicked()
                            {
                                cmd = ExplorerHostCommand::OpenOsMount;
                            }
                        }
                        RibbonTab::Share => {
                            if ui
                                .add_enabled(!busy && !selected_list.is_empty(), egui::Button::new("Export Selected"))
                                .clicked()
                            {
                                if let Some(dest) = pick_directory("Export decrypted items to folder", &self.drive_path) {
                                    self.spawn_export(selected_list.clone(), dest);
                                }
                            }
                            ui.separator();
                            if ui.button("Google Drive Cloud Sync").clicked() {
                                cmd = ExplorerHostCommand::SyncCloud;
                            }
                            if ui.button("Verify Vault Integrity").clicked() {
                                cmd = ExplorerHostCommand::VerifyVault;
                            }
                        }
                        RibbonTab::View => {
                            ui.selectable_value(&mut self.view_mode, ViewMode::Details, "Details List");
                            ui.selectable_value(&mut self.view_mode, ViewMode::Tiles, "Tiles / Icons");
                            ui.separator();
                            ui.label("Sort:");
                            for (k, lbl) in [
                                (SortKey::Name, "Name"),
                                (SortKey::Type, "Type"),
                                (SortKey::Size, "Size"),
                                (SortKey::Date, "Date"),
                            ] {
                                if ui.selectable_label(self.sort_key == k, lbl).clicked() {
                                    if self.sort_key == k {
                                        self.sort_asc = !self.sort_asc;
                                    } else {
                                        self.sort_key = k;
                                        self.sort_asc = true;
                                    }
                                }
                            }
                            ui.separator();
                            if ui.button("Refresh").clicked() {
                                VaultMountBridge::reload_manifest();
                                self.reload_snapshot();
                                self.status_msg = "Refreshed vault listing".into();
                            }
                        }
                    }
                });

                ui.separator();

                // Row 3: Navigation, Editable Address Bar (Windows path schema) & Search
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!self.back_stack.is_empty(), egui::Button::new("<"))
                        .on_hover_text("Back")
                        .clicked()
                    {
                        if let Some(prev) = self.back_stack.pop() {
                            self.forward_stack.push(self.current_dir.clone());
                            self.reveal_ancestors(&prev);
                            self.current_dir = prev;
                            self.address_editing = false;
                            self.selected.clear();
                            self.last_clicked_rel = None;
                        }
                    }
                    if ui
                        .add_enabled(!self.forward_stack.is_empty(), egui::Button::new(">"))
                        .on_hover_text("Forward")
                        .clicked()
                    {
                        if let Some(nxt) = self.forward_stack.pop() {
                            self.back_stack.push(self.current_dir.clone());
                            self.reveal_ancestors(&nxt);
                            self.current_dir = nxt;
                            self.address_editing = false;
                            self.selected.clear();
                            self.last_clicked_rel = None;
                        }
                    }
                    if ui
                        .add_enabled(!self.current_dir.is_empty(), egui::Button::new("^"))
                        .on_hover_text("Up one folder")
                        .clicked()
                    {
                        self.go_up();
                    }

                    // Address Bar / Breadcrumbs <-> Editable Windows Path Input
                    let search_reserve = if self.search_query.is_empty() { 190.0 } else { 216.0 };
                    let bar_w = (ui.available_width() - search_reserve).max(160.0);
                    let stroke_col = if self.address_editing { WIN_ACCENT } else { WIN_BORDER };
                    egui::Frame::none()
                        .fill(WIN_BG)
                        .stroke(Stroke::new(1.0_f32, stroke_col))
                        .rounding(Rounding::same(3.0))
                        .inner_margin(Margin::symmetric(8.0, 3.0))
                        .show(ui, |ui| {
                            ui.set_min_width((bar_w - 16.0).max(120.0));
                            ui.set_max_width((bar_w - 16.0).max(120.0));
                            if self.address_editing {
                                let resp = ui.add(
                                    egui::TextEdit::singleline(&mut self.address_text)
                                        .frame(false)
                                        .hint_text(r"Type path e.g. Z:\folder\sub")
                                        .desired_width(ui.available_width()),
                                );
                                if self.address_request_focus {
                                    self.address_request_focus = false;
                                    resp.request_focus();
                                    let char_len = self.address_text.chars().count();
                                    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), resp.id) {
                                        state.cursor.set_char_range(Some(
                                            egui::text::CCursorRange::two(
                                                egui::text::CCursor::new(0),
                                                egui::text::CCursor::new(char_len),
                                            ),
                                        ));
                                        state.store(ui.ctx(), resp.id);
                                    }
                                }
                                let enter_hit = ui.input(|i| i.key_pressed(egui::Key::Enter));
                                let esc_hit = ui.input(|i| i.key_pressed(egui::Key::Escape));
                                if esc_hit {
                                    self.address_editing = false;
                                } else if enter_hit && (resp.has_focus() || resp.lost_focus()) {
                                    match resolve_windows_vault_path(
                                        &self.address_text,
                                        &self.current_dir,
                                        &self.mountpoint,
                                        &self.all_dirs,
                                        &self.manifest,
                                    ) {
                                        Some(dest) => {
                                            self.address_editing = false;
                                            self.status_is_err = false;
                                            self.navigate_to(dest, true);
                                        }
                                        None => {
                                            self.status_msg = format!(
                                                "Cannot find folder '{}'. Check path (e.g. Z:\\folder).",
                                                self.address_text.trim()
                                            );
                                            self.status_is_err = true;
                                            resp.request_focus();
                                        }
                                    }
                                } else if resp.lost_focus() {
                                    self.address_editing = false;
                                }
                            } else {
                                ui.horizontal(|ui| {
                                    if ui
                                        .selectable_label(self.current_dir.is_empty(), "Crypton Vault")
                                        .on_hover_text(if self.current_dir.is_empty() {
                                            r"Click to type Windows path (e.g. Z:\folder)"
                                        } else {
                                            "Go to vault root"
                                        })
                                        .clicked()
                                    {
                                        if self.current_dir.is_empty() {
                                            self.address_text =
                                                format_windows_address_path(&self.mountpoint, &self.current_dir);
                                            self.address_editing = true;
                                            self.address_request_focus = true;
                                        } else {
                                            self.navigate_to(String::new(), true);
                                        }
                                    }
                                    if !self.current_dir.is_empty() {
                                        let parts: Vec<String> = self
                                            .current_dir
                                            .split('/')
                                            .filter(|s| !s.is_empty())
                                            .map(str::to_string)
                                            .collect();
                                        let mut acc = String::new();
                                        for p in parts {
                                            if !acc.is_empty() {
                                                acc.push('/');
                                            }
                                            acc.push_str(&p);
                                            ui.label(">");
                                            let is_tail = acc == self.current_dir;
                                            if ui.selectable_label(is_tail, &p).clicked() {
                                                if is_tail {
                                                    self.address_text = format_windows_address_path(
                                                        &self.mountpoint,
                                                        &self.current_dir,
                                                    );
                                                    self.address_editing = true;
                                                    self.address_request_focus = true;
                                                } else {
                                                    let dest = acc.clone();
                                                    self.navigate_to(dest, true);
                                                }
                                            }
                                        }
                                    }
                                    let tail_w = ui.available_width().max(24.0);
                                    let (_, blank_resp) = ui.allocate_exact_size(
                                        Vec2::new(tail_w, 18.0),
                                        egui::Sense::click(),
                                    );
                                    let blank_resp = blank_resp
                                        .on_hover_cursor(egui::CursorIcon::Text)
                                        .on_hover_text(r"Click or press Ctrl+L / Alt+D to type Windows path (e.g. Z:\folder)");
                                    if blank_resp.clicked() {
                                        self.address_text =
                                            format_windows_address_path(&self.mountpoint, &self.current_dir);
                                        self.address_editing = true;
                                        self.address_request_focus = true;
                                    }
                                });
                            }
                        });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if !self.search_query.is_empty() && ui.button("x").clicked() {
                            self.search_query.clear();
                        }
                        ui.add(
                            egui::TextEdit::singleline(&mut self.search_query)
                                .hint_text("Search vault folder...")
                                .desired_width(170.0),
                        );
                    });
                });

                // Optional >50 MB WebClient advisory banner
                if let Some(warn) = self.limit_warning.clone() {
                    ui.add_space(4.0);
                    egui::Frame::none()
                        .fill(WIN_WARN_BG)
                        .stroke(Stroke::new(1.0_f32, WIN_WARN_FG))
                        .rounding(Rounding::same(4.0))
                        .inner_margin(Margin::symmetric(8.0, 4.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(warn).color(WIN_WARN_FG).size(12.0));
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.small_button("Dismiss").clicked() {
                                        self.limit_warning = None;
                                    }
                                });
                            });
                        });
                }
            });

        // Bottom Status Bar & Flush Progress
        egui::TopBottomPanel::bottom("explorer_status_bar")
            .frame(
                egui::Frame::none()
                    .fill(WIN_CHROME)
                    .stroke(Stroke::new(1.0_f32, WIN_BORDER))
                    .inner_margin(Margin::symmetric(10.0, 4.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let sel_bytes: u64 = selected_list.iter().map(|e| e.size).sum();
                    let summary = if selected_list.is_empty() {
                        format!("{} item(s)", entries.len())
                    } else {
                        format!(
                            "{} item(s)  |  {} selected ({})",
                            entries.len(),
                            selected_list.len(),
                            format_size(sel_bytes)
                        )
                    };
                    ui.label(RichText::new(summary).size(11.5).color(WIN_TEXT));
                    ui.separator();
                    if let Some(bmsg) = &self.busy_msg {
                        ui.spinner();
                        ui.label(RichText::new(bmsg).size(11.5).color(WIN_ACCENT));
                    } else {
                        let c = if self.status_is_err { WIN_DANGER } else { WIN_MUTED };
                        ui.label(RichText::new(&self.status_msg).size(11.5).color(c));
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if flush_status.is_flushing {
                            ui.add(
                                egui::ProgressBar::new((flush_status.progress_pct as f32 / 100.0).clamp(0.0, 1.0))
                                    .desired_width(130.0)
                                    .show_percentage(),
                            );
                            ui.label(
                                RichText::new(format!("Syncing ({} chunks)...", flush_status.pending_chunks))
                                    .size(11.5)
                                    .color(WIN_DANGER),
                            );
                        } else {
                            let badge = if self.read_only {
                                "Read-Only Paranoia Mode".to_string()
                            } else if self.webdav_active {
                                let mb = self.webclient_limit.unwrap_or(50_000_000) / 1_000_000;
                                format!("WebDAV Drive Active ({mb} MB OS limit / Unlimited here)")
                            } else {
                                "All Encrypted & Synced".to_string()
                            };
                            let col = if self.read_only { WIN_WARN_FG } else { WIN_SAFE };
                            ui.label(RichText::new(badge).size(11.5).color(col).strong());
                        }
                    });
                });
            });

        // Left Sidebar: VS Code-style Collapsible Folder Tree
        egui::SidePanel::left("explorer_sidebar")
            .default_width(220.0)
            .resizable(true)
            .frame(
                egui::Frame::none()
                    .fill(WIN_SIDEBAR)
                    .stroke(Stroke::new(1.0_f32, WIN_BORDER))
                    .inner_margin(Margin::same(8.0)),
            )
            .show(ctx, |ui| {
                ui.label(RichText::new("VAULT FOLDERS").strong().size(11.5).color(WIN_MUTED));
                ui.add_space(4.0);
                let children_map = build_folder_children_map(&self.all_dirs, &self.manifest);
                egui::ScrollArea::vertical().id_salt("sidebar_scroll").show(ui, |ui| {
                    self.render_folder_tree_node(ui, "", 0, &children_map);
                });
            });

        // Main File Pane
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(WIN_BG).inner_margin(Margin::same(8.0)))
            .show(ctx, |ui| {
                if entries.is_empty() {
                    self.marquee_anchor = None;
                    self.marquee_active = false;
                    ui.centered_and_justified(|ui| {
                        let empty_msg = if self.search_query.is_empty() {
                            "This folder is empty.\nUse '+ Import Files', '+ Import Folder', or drag files onto your mounted drive."
                        } else {
                            "No items match your search filter."
                        };
                        ui.label(RichText::new(empty_msg).color(WIN_MUTED).size(13.0));
                    });
                    return;
                }

                let ctrl_held = ui.input(|i| i.modifiers.command);
                let any_modal_open = self.preview_modal.is_some()
                    || self.new_folder_open
                    || self.rename_target.is_some()
                    || self.delete_confirm.is_some()
                    || self.properties_entry.is_some();

                let scroll_out = egui::ScrollArea::both().id_salt("explorer_main_scroll").show(ui, |ui| {
                    match self.view_mode {
                        ViewMode::Details => self.render_details_view(ui, &entries, &mut cmd),
                        ViewMode::Tiles => self.render_tiles_view(ui, &entries),
                    }
                });
                let (item_rects, any_item_clicked, items_start_y) = scroll_out.inner;
                let mut drag_zone = scroll_out.inner_rect;
                if let Some(y) = items_start_y {
                    drag_zone.min.y = drag_zone.min.y.max(y);
                }
                self.apply_marquee_and_bg_click(
                    ui,
                    &entries,
                    &item_rects,
                    drag_zone,
                    any_item_clicked,
                    ctrl_held,
                    any_modal_open,
                );
            });

        self.render_dialogs(ctx, &entries);
        cmd
    }

    fn render_folder_tree_node(
        &mut self,
        ui: &mut egui::Ui,
        path: &str,
        depth: usize,
        children_map: &BTreeMap<String, Vec<String>>,
    ) {
        let children = children_map.get(path);
        let has_children = children.is_some_and(|v| !v.is_empty());
        let is_expanded = self.expanded_dirs.contains(path);
        let is_cur = self.current_dir == path;
        let display_name = if path.is_empty() {
            "Crypton Vault"
        } else {
            path.rsplit('/').next().unwrap_or(path)
        };

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 3.0;
            if depth > 0 {
                ui.add_space(depth as f32 * 14.0);
            }
            if has_children {
                let (chev_rect, chev_resp) =
                    ui.allocate_exact_size(Vec2::new(14.0, 20.0), egui::Sense::click());
                if chev_resp.hovered() {
                    ui.painter().rect_filled(chev_rect, 2.0, WIN_HOVER);
                }
                let c = chev_rect.center();
                let pts = if is_expanded {
                    vec![
                        c + Vec2::new(-4.0, -2.0),
                        c + Vec2::new(4.0, -2.0),
                        c + Vec2::new(0.0, 3.0),
                    ]
                } else {
                    vec![
                        c + Vec2::new(-2.0, -4.0),
                        c + Vec2::new(3.0, 0.0),
                        c + Vec2::new(-2.0, 4.0),
                    ]
                };
                ui.painter()
                    .add(egui::Shape::convex_polygon(pts, WIN_MUTED, Stroke::NONE));
                if chev_resp.clicked() {
                    if is_expanded {
                        self.expanded_dirs.remove(path);
                    } else {
                        self.expanded_dirs.insert(path.to_string());
                    }
                }
            } else {
                ui.add_space(14.0);
            }

            let row_w = ui.available_width().max(60.0);
            let (row_rect, row_resp) =
                ui.allocate_exact_size(Vec2::new(row_w, 20.0), egui::Sense::click());
            if is_cur {
                ui.painter().rect_filled(row_rect, 3.0, WIN_SELECT);
            } else if row_resp.hovered() {
                ui.painter().rect_filled(row_rect, 3.0, WIN_HOVER);
            }

            let folder_col = if path.is_empty() {
                WIN_ACCENT
            } else {
                Color32::from_rgb(225, 175, 40)
            };
            let tab_rect = egui::Rect::from_min_size(
                row_rect.min + Vec2::new(4.0, 5.0),
                Vec2::new(6.0, 2.5),
            );
            let body_rect = egui::Rect::from_min_size(
                row_rect.min + Vec2::new(4.0, 7.0),
                Vec2::new(13.0, 8.0),
            );
            ui.painter().rect_filled(tab_rect, 1.0, folder_col);
            ui.painter().rect_filled(body_rect, 1.5, folder_col);

            ui.painter().text(
                row_rect.min + Vec2::new(22.0, 10.0),
                egui::Align2::LEFT_CENTER,
                truncate_label(display_name, 22),
                egui::FontId::proportional(12.5),
                WIN_TEXT,
            );

            if row_resp.clicked() {
                self.navigate_to(path.to_string(), true);
            }
            if row_resp.double_clicked() && has_children {
                if is_expanded {
                    self.expanded_dirs.remove(path);
                } else {
                    self.expanded_dirs.insert(path.to_string());
                }
            }
        });

        if has_children && is_expanded {
            if let Some(list) = children {
                let owned: Vec<String> = list.clone();
                for child in owned {
                    self.render_folder_tree_node(ui, &child, depth + 1, children_map);
                }
            }
        }
    }

    fn apply_marquee_and_bg_click(
        &mut self,
        ui: &egui::Ui,
        entries: &[VaultEntry],
        item_rects: &[(usize, egui::Rect)],
        drag_zone: egui::Rect,
        any_item_clicked: bool,
        ctrl_held: bool,
        any_modal_open: bool,
    ) {
        let no_popup = !ui.ctx().memory(|m| m.any_popup_open());
        if any_modal_open || !no_popup {
            self.marquee_anchor = None;
            self.marquee_active = false;
            return;
        }

        let (pressed, down, released, pos) = ui.input(|i| {
            (
                i.pointer.primary_pressed(),
                i.pointer.primary_down(),
                i.pointer.primary_released(),
                i.pointer.interact_pos(),
            )
        });
        let no_widget_drag = ui.ctx().dragged_id().is_none();

        if pressed && no_widget_drag {
            if pos.is_some_and(|p| drag_zone.contains(p)) {
                ui.memory_mut(|m| {
                    if let Some(id) = m.focused() {
                        m.surrender_focus(id);
                    }
                });
                self.marquee_anchor = pos;
                self.marquee_active = false;
                self.marquee_base_selected = if ctrl_held {
                    self.selected.clone()
                } else {
                    BTreeSet::new()
                };
            }
        }

        if down {
            if let (Some(anchor), Some(cur)) = (self.marquee_anchor, pos) {
                if !self.marquee_active && anchor.distance(cur) >= 5.0 {
                    self.marquee_active = true;
                }
                if self.marquee_active {
                    let sel_rect = egui::Rect::from_two_pos(anchor, cur).intersect(drag_zone);
                    let painter = ui.painter_at(drag_zone);
                    painter.rect_filled(
                        sel_rect,
                        1.0,
                        Color32::from_rgba_unmultiplied(0, 120, 215, 38),
                    );
                    painter.rect_stroke(sel_rect, 1.0, Stroke::new(1.0_f32, WIN_ACCENT));

                    self.selected = self.marquee_base_selected.clone();
                    for &(idx, rect) in item_rects {
                        if rect.intersects(sel_rect) {
                            if let Some(ent) = entries.get(idx) {
                                self.selected.insert(ent.rel_path.clone());
                            }
                        }
                    }
                }
            }
        }

        if released {
            if !self.marquee_active
                && !any_item_clicked
                && !ctrl_held
                && pos.is_some_and(|p| drag_zone.contains(p))
            {
                self.selected.clear();
                self.last_clicked_rel = None;
            }
            self.marquee_anchor = None;
            self.marquee_active = false;
        } else if !down {
            self.marquee_anchor = None;
            self.marquee_active = false;
        }
    }

    fn go_up(&mut self) {
        if self.current_dir.is_empty() {
            return;
        }
        let parent = match self.current_dir.rsplit_once('/') {
            Some((p, _)) => p.to_string(),
            None => String::new(),
        };
        self.navigate_to(parent, true);
    }

    fn render_details_view(
        &mut self,
        ui: &mut egui::Ui,
        entries: &[VaultEntry],
        _cmd: &mut ExplorerHostCommand,
    ) -> (Vec<(usize, egui::Rect)>, bool, Option<f32>) {
        let ctx = ui.ctx().clone();
        let mut action_open: Option<VaultEntry> = None;
        let mut action_preview: Option<VaultEntry> = None;
        let mut action_export: Option<VaultEntry> = None;
        let mut action_rename: Option<VaultEntry> = None;
        let mut action_delete: Option<VaultEntry> = None;
        let mut action_props: Option<VaultEntry> = None;
        let mut action_copy: Option<String> = None;
        let mut action_cut: Option<String> = None;

        // Header row
        ui.horizontal(|ui| {
            ui.set_min_width(ui.available_width());
            for (lbl, w, key) in [
                ("Name", 290.0_f32, SortKey::Name),
                ("Type", 145.0_f32, SortKey::Type),
                ("Size", 95.0_f32, SortKey::Size),
                ("Modified", 140.0_f32, SortKey::Date),
            ] {
                let arrow = if self.sort_key == key {
                    if self.sort_asc { " ^" } else { " v" }
                } else {
                    ""
                };
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 22.0), egui::Sense::click());
                if resp.hovered() {
                    ui.painter().rect_filled(rect, 2.0, WIN_HOVER);
                }
                ui.painter().text(
                    rect.left_center() + Vec2::new(6.0, 0.0),
                    egui::Align2::LEFT_CENTER,
                    format!("{lbl}{arrow}"),
                    egui::FontId::proportional(12.0),
                    WIN_MUTED,
                );
                if resp.clicked() {
                    if self.sort_key == key {
                        self.sort_asc = !self.sort_asc;
                    } else {
                        self.sort_key = key;
                        self.sort_asc = true;
                    }
                }
            }
        });
        ui.separator();
        let items_start_y = ui.cursor().top();

        let (multi_mod, shift_mod) = ui.input(|i| (i.modifiers.command, i.modifiers.shift));
        let row_w = ui.available_width().max(690.0);
        let mut item_rects = Vec::with_capacity(entries.len());
        let mut any_item_clicked = false;

        for (idx, ent) in entries.iter().enumerate() {
            let is_sel = self.selected.contains(&ent.rel_path);
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(row_w, 26.0), egui::Sense::click());
            item_rects.push((idx, rect));
            if is_sel {
                ui.painter().rect_filled(rect, 3.0, WIN_SELECT);
            } else if resp.hovered() {
                ui.painter().rect_filled(rect, 3.0, WIN_HOVER);
            }

            // Badge chip + text columns
            let badge_rect = egui::Rect::from_min_size(
                rect.min + Vec2::new(4.0, 4.0),
                Vec2::new(34.0, 18.0),
            );
            ui.painter().rect_filled(badge_rect, 3.0, ent.badge_color);
            ui.painter().text(
                badge_rect.center(),
                egui::Align2::CENTER_CENTER,
                ent.badge_text,
                egui::FontId::monospace(9.5),
                Color32::WHITE,
            );

            let max_name = truncate_label(&ent.name, 36);
            ui.painter().text(
                rect.min + Vec2::new(44.0, 13.0),
                egui::Align2::LEFT_CENTER,
                max_name,
                egui::FontId::proportional(12.5),
                WIN_TEXT,
            );
            ui.painter().text(
                rect.min + Vec2::new(298.0, 13.0),
                egui::Align2::LEFT_CENTER,
                &ent.item_type,
                egui::FontId::proportional(12.0),
                WIN_MUTED,
            );
            let sz_text = if ent.is_dir {
                format!("{} items", ent.item_count)
            } else {
                format_size(ent.size)
            };
            ui.painter().text(
                rect.min + Vec2::new(445.0, 13.0),
                egui::Align2::LEFT_CENTER,
                sz_text,
                egui::FontId::proportional(12.0),
                WIN_MUTED,
            );
            ui.painter().text(
                rect.min + Vec2::new(542.0, 13.0),
                egui::Align2::LEFT_CENTER,
                format_mtime_short(ent.mtime),
                egui::FontId::proportional(11.5),
                WIN_MUTED,
            );

            if resp.clicked() && !self.marquee_active {
                any_item_clicked = true;
                self.handle_item_click(entries, idx, multi_mod, shift_mod);
            }
            if resp.double_clicked() {
                action_open = Some(ent.clone());
            }

            resp.context_menu(|ui| {
                if ui.button("Open").clicked() {
                    action_open = Some(ent.clone());
                    ui.close_menu();
                }
                if !ent.is_dir && ui.button("Preview in RAM").clicked() {
                    action_preview = Some(ent.clone());
                    ui.close_menu();
                }
                if ui.button("Export Decrypted...").clicked() {
                    action_export = Some(ent.clone());
                    ui.close_menu();
                }
                if !self.read_only {
                    ui.separator();
                    if ui.button("Copy").clicked() {
                        action_copy = Some(ent.rel_path.clone());
                        ui.close_menu();
                    }
                    if ui.button("Cut").clicked() {
                        action_cut = Some(ent.rel_path.clone());
                        ui.close_menu();
                    }
                    if ui.button("Rename").clicked() {
                        action_rename = Some(ent.clone());
                        ui.close_menu();
                    }
                    if ui.button("Delete").clicked() {
                        action_delete = Some(ent.clone());
                        ui.close_menu();
                    }
                }
                ui.separator();
                if ui.button("Properties").clicked() {
                    action_props = Some(ent.clone());
                    ui.close_menu();
                }
            });
        }

        if let Some(e) = action_open {
            self.spawn_open_or_preview(&e, false);
        } else if let Some(e) = action_preview {
            self.spawn_open_or_preview(&e, true);
        } else if let Some(e) = action_export {
            if let Some(dest) = pick_directory("Export decrypted item to folder", &self.drive_path) {
                self.spawn_export(vec![e], dest);
            }
        } else if let Some(rel) = action_copy {
            self.set_vault_clipboard(&ctx, vec![rel], false);
        } else if let Some(rel) = action_cut {
            self.set_vault_clipboard(&ctx, vec![rel], true);
        } else if let Some(e) = action_rename {
            self.rename_text = e.name.clone();
            self.rename_target = Some(e);
        } else if let Some(e) = action_delete {
            self.delete_confirm = Some(vec![e]);
        } else if let Some(e) = action_props {
            self.properties_entry = Some(e);
        }

        (item_rects, any_item_clicked, Some(items_start_y))
    }

    fn render_tiles_view(
        &mut self,
        ui: &mut egui::Ui,
        entries: &[VaultEntry],
    ) -> (Vec<(usize, egui::Rect)>, bool, Option<f32>) {
        let tile_w = 185.0_f32;
        let tile_h = 56.0_f32;
        let cols = ((ui.available_width() / (tile_w + 8.0)).floor() as usize).max(1);
        let (multi_mod, shift_mod) = ui.input(|i| (i.modifiers.command, i.modifiers.shift));
        let mut to_open: Option<VaultEntry> = None;
        let items_start_y = ui.cursor().top();
        let mut item_rects = Vec::with_capacity(entries.len());
        let mut any_item_clicked = false;

        egui::Grid::new("tiles_grid")
            .spacing(Vec2::new(8.0, 8.0))
            .show(ui, |ui| {
                for (idx, ent) in entries.iter().enumerate() {
                    let is_sel = self.selected.contains(&ent.rel_path);
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(tile_w, tile_h), egui::Sense::click());
                    item_rects.push((idx, rect));
                    let bg = if is_sel {
                        WIN_SELECT
                    } else if resp.hovered() {
                        WIN_HOVER
                    } else {
                        WIN_BG
                    };
                    let stroke_col = if is_sel { WIN_ACCENT } else { WIN_BORDER };
                    ui.painter().rect_filled(rect, 5.0, bg);
                    ui.painter()
                        .rect_stroke(rect, 5.0, Stroke::new(1.0_f32, stroke_col));

                    let badge = egui::Rect::from_min_size(
                        rect.min + Vec2::new(8.0, 11.0),
                        Vec2::new(38.0, 34.0),
                    );
                    ui.painter().rect_filled(badge, 5.0, ent.badge_color);
                    ui.painter().text(
                        badge.center(),
                        egui::Align2::CENTER_CENTER,
                        ent.badge_text,
                        egui::FontId::monospace(11.0),
                        Color32::WHITE,
                    );

                    ui.painter().text(
                        rect.min + Vec2::new(54.0, 18.0),
                        egui::Align2::LEFT_CENTER,
                        truncate_label(&ent.name, 17),
                        egui::FontId::proportional(12.5),
                        WIN_TEXT,
                    );
                    let sub = if ent.is_dir {
                        format!("{} items", ent.item_count)
                    } else {
                        format_size(ent.size)
                    };
                    ui.painter().text(
                        rect.min + Vec2::new(54.0, 37.0),
                        egui::Align2::LEFT_CENTER,
                        sub,
                        egui::FontId::proportional(11.0),
                        WIN_MUTED,
                    );

                    if resp.clicked() && !self.marquee_active {
                        any_item_clicked = true;
                        self.handle_item_click(entries, idx, multi_mod, shift_mod);
                    }
                    if resp.double_clicked() {
                        to_open = Some(ent.clone());
                    }

                    if (idx + 1) % cols == 0 {
                        ui.end_row();
                    }
                }
            });

        if let Some(e) = to_open {
            self.spawn_open_or_preview(&e, false);
        }

        (item_rects, any_item_clicked, Some(items_start_y))
    }

    fn render_dialogs(&mut self, ctx: &egui::Context, _entries: &[VaultEntry]) {
        // 1. New Folder dialog
        if self.new_folder_open {
            let mut open = true;
            let mut create_name: Option<String> = None;
            egui::Window::new("Create New Folder")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.label("Folder name:");
                    let resp = ui.text_edit_singleline(&mut self.new_folder_name);
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        create_name = Some(self.new_folder_name.clone());
                    }
                    ui.horizontal(|ui| {
                        if ui.button("Create").clicked() {
                            create_name = Some(self.new_folder_name.clone());
                        }
                        if ui.button("Cancel").clicked() {
                            self.new_folder_open = false;
                        }
                    });
                });
            self.new_folder_open &= open;
            if let Some(raw) = create_name {
                let clean = raw.trim().to_string();
                self.new_folder_open = false;
                if is_valid_name(&clean) {
                    let rel = if self.current_dir.is_empty() {
                        clean
                    } else {
                        format!("{}/{clean}", self.current_dir)
                    };
                    if let Err(e) = VaultManager::create_folder(&self.drive_path, &self.mvk, &rel) {
                        self.status_msg = format!("New folder failed: {e}");
                        self.status_is_err = true;
                    } else {
                        VaultMountBridge::reload_manifest();
                        self.reload_snapshot();
                        self.reveal_ancestors(&rel);
                        self.status_msg = "Folder created.".into();
                        self.status_is_err = false;
                    }
                }
            }
        }

        // 2. Rename dialog
        if let Some(target) = self.rename_target.clone() {
            let mut open = true;
            let mut do_rename = false;
            egui::Window::new(format!("Rename '{}'", target.name))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    let resp = ui.text_edit_singleline(&mut self.rename_text);
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        do_rename = true;
                    }
                    ui.horizontal(|ui| {
                        if ui.button("Rename").clicked() {
                            do_rename = true;
                        }
                        if ui.button("Cancel").clicked() {
                            self.rename_target = None;
                        }
                    });
                });
            if !open {
                self.rename_target = None;
            } else if do_rename {
                let clean = self.rename_text.trim().to_string();
                self.rename_target = None;
                if is_valid_name(&clean) && clean != target.name {
                    let new_rel = match target.rel_path.rsplit_once('/') {
                        Some((parent, _)) => format!("{parent}/{clean}"),
                        None => clean,
                    };
                    match VaultManager::rename_path(&self.drive_path, &self.mvk, &target.rel_path, &new_rel) {
                        Ok(_) => {
                            VaultMountBridge::reload_manifest();
                            self.reload_snapshot();
                            self.status_msg = format!("Renamed to '{new_rel}'.");
                            self.status_is_err = false;
                        }
                        Err(e) => {
                            self.status_msg = format!("Rename failed: {e}");
                            self.status_is_err = true;
                        }
                    }
                }
            }
        }

        // 3. Delete confirm
        if let Some(items) = self.delete_confirm.clone() {
            let mut open = true;
            let mut confirmed = false;
            egui::Window::new("Confirm Permanent Delete")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.label(format!("Permanently delete {} encrypted item(s)?", items.len()));
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add(egui::Button::new(RichText::new("Delete").color(Color32::WHITE)).fill(WIN_DANGER))
                            .clicked()
                        {
                            confirmed = true;
                        }
                        if ui.button("Cancel").clicked() {
                            self.delete_confirm = None;
                        }
                    });
                });
            if !open {
                self.delete_confirm = None;
            } else if confirmed {
                self.delete_confirm = None;
                self.spawn_delete(items);
            }
        }

        // 4. Properties modal
        if let Some(ent) = self.properties_entry.clone() {
            let mut open = true;
            egui::Window::new(format!("Properties — {}", ent.name))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.label(format!("Vault Path: /{}", ent.rel_path));
                    ui.label(format!("Type: {}", ent.item_type));
                    if ent.is_dir {
                        ui.label(format!("Contains: {} file(s)", ent.item_count));
                    } else {
                        ui.label(format!("Plaintext Size: {} ({} bytes)", format_size(ent.size), ent.size));
                        ui.label(format!("Modified: {}", format_mtime_short(ent.mtime)));
                    }
                    ui.add_space(6.0);
                    if ui.button("Close").clicked() {
                        self.properties_entry = None;
                    }
                });
            if !open {
                self.properties_entry = None;
            }
        }

        // 5. In-RAM Zero-Footprint Preview modal
        let mut close_preview = false;
        let mut open_os: Option<(String, String)> = None;
        if let Some(pm) = &self.preview_modal {
            let mut open = true;
            egui::Window::new(format!("In-RAM Preview — {}", pm.name))
                .open(&mut open)
                .default_size(Vec2::new(720.0, 520.0))
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "RAM-Only Zero-Footprint Preview  |  {} ({})",
                                pm.name,
                                format_size(pm.bytes.len() as u64)
                            ))
                            .strong()
                            .color(WIN_SAFE),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("Close").clicked() {
                                close_preview = true;
                            }
                            if ui.button("Open in OS App").clicked() {
                                open_os = Some((pm.rel_path.clone(), pm.name.clone()));
                            }
                        });
                    });
                    ui.separator();
                    egui::ScrollArea::both().id_salt("preview_body_scroll").show(ui, |ui| {
                        if pm.is_image {
                            if let Some(tex) = &pm.texture {
                                ui.add(egui::Image::new(tex).max_size(ui.available_size()));
                            }
                        } else if let Some(txt) = &pm.text_cached {
                            ui.add(
                                egui::TextEdit::multiline(&mut txt.as_str())
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(f32::INFINITY),
                            );
                        } else {
                            ui.label("Binary file — click 'Open in OS App' to view externally.");
                        }
                    });
                });
            if !open {
                close_preview = true;
            }
        }
        if let Some((rel, name)) = open_os {
            self.preview_modal = None;
            self.spawn_external_temp_open(&rel, &name);
        } else if close_preview {
            self.preview_modal = None;
        }
    }
}

fn infer_meta(name: &str) -> (String, &'static str, Color32) {
    let lower = name.to_ascii_lowercase();
    let ext = lower.rsplit('.').next().unwrap_or("");
    match ext {
        "pdf" => ("PDF Document".into(), "PDF", Color32::from_rgb(209, 52, 56)),
        "txt" | "md" | "doc" | "docx" | "csv" => ("Document".into(), "DOC", Color32::from_rgb(43, 87, 154)),
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" => ("Image".into(), "IMG", Color32::from_rgb(0, 130, 114)),
        "mp4" | "mkv" | "mov" | "avi" | "webm" => ("Video".into(), "VID", Color32::from_rgb(116, 77, 169)),
        "mp3" | "wav" | "flac" => ("Audio".into(), "AUD", Color32::from_rgb(227, 0, 140)),
        "zip" | "tar" | "gz" | "7z" | "rar" => ("Archive".into(), "ZIP", Color32::from_rgb(202, 80, 16)),
        "rs" | "py" | "c" | "cpp" | "js" | "ts" | "json" | "toml" => {
            ("Source Code".into(), "</>", WIN_ACCENT)
        }
        _ => ("File".into(), "FILE", Color32::from_rgb(110, 110, 110)),
    }
}

fn classify_preview_ext(name: &str) -> (bool, bool) {
    let lower = name.to_ascii_lowercase();
    let ext = lower.rsplit('.').next().unwrap_or("");
    let is_img = matches!(ext, "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp");
    let is_txt = matches!(
        ext,
        "txt" | "md" | "json" | "py" | "rs" | "c" | "cpp" | "h" | "js" | "ts" | "csv" | "log"
            | "ini" | "cfg" | "yaml" | "yml" | "xml" | "html" | "css" | "bat" | "sh" | "toml"
    );
    (is_img, is_txt)
}

fn is_valid_name(name: &str) -> bool {
    let t = name.trim();
    if t.is_empty() || t == "." || t == ".." {
        return false;
    }
    !t.chars().any(|c| matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || (c as u32) < 32)
}

fn truncate_label(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        let mut prefix: String = s.chars().take(max_chars.saturating_sub(3)).collect();
        prefix.push_str("...");
        prefix
    }
}

fn format_mtime_short(epoch: f64) -> String {
    if epoch <= 0.0 || !epoch.is_finite() {
        return String::new();
    }
    let secs = epoch as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02} {:02}:{:02}", rem / 3600, (rem % 3600) / 60)
}

fn collect_all_vault_dirs(
    all_dirs: &BTreeSet<String>,
    manifest: &HashMap<String, FileRecord>,
) -> BTreeSet<String> {
    let mut normalized = BTreeSet::new();
    for raw in all_dirs {
        let parts: Vec<&str> = raw.split('/').filter(|s| !s.is_empty()).collect();
        for i in 1..=parts.len() {
            normalized.insert(parts[..i].join("/"));
        }
    }
    for rel in manifest.keys() {
        let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() > 1 {
            for i in 1..parts.len() {
                normalized.insert(parts[..i].join("/"));
            }
        }
    }
    normalized
}

fn build_folder_children_map(
    all_dirs: &BTreeSet<String>,
    manifest: &HashMap<String, FileRecord>,
) -> BTreeMap<String, Vec<String>> {
    let normalized = collect_all_vault_dirs(all_dirs, manifest);
    let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for dir in normalized {
        let parent = match dir.rsplit_once('/') {
            Some((p, _)) => p.to_string(),
            None => String::new(),
        };
        children.entry(parent).or_default().push(dir);
    }
    for list in children.values_mut() {
        list.sort_by_key(|d| d.rsplit('/').next().unwrap_or(d).to_ascii_lowercase());
    }
    children
}

fn extract_drive_prefix(mountpoint: &Path) -> Option<String> {
    let raw = mountpoint.to_string_lossy();
    let trimmed = raw.trim().trim_end_matches(['\\', '/']);
    let bytes = trimmed.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:\\", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

fn format_windows_address_path(mountpoint: &Path, current_dir: &str) -> String {
    let base = extract_drive_prefix(mountpoint).unwrap_or_else(|| r"Crypton Vault\".to_string());
    let clean = current_dir.trim_matches(['/', '\\']);
    if clean.is_empty() {
        base
    } else {
        format!("{base}{}", clean.replace('/', "\\"))
    }
}

fn normalize_dot_segments(base: &str, segs: &[&str]) -> String {
    let mut stack: Vec<&str> = if base.is_empty() {
        Vec::new()
    } else {
        base.split('/').filter(|s| !s.is_empty()).collect()
    };
    for &s in segs {
        match s {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    stack.join("/")
}

fn resolve_windows_vault_path(
    raw: &str,
    current_dir: &str,
    mountpoint: &Path,
    all_dirs: &BTreeSet<String>,
    manifest: &HashMap<String, FileRecord>,
) -> Option<String> {
    let mut s = raw.trim().trim_matches('"').replace('\\', "/");
    if s.is_empty() {
        return Some(String::new());
    }

    let mut is_absolute = false;
    if s.starts_with('/') {
        is_absolute = true;
    }

    // Strip Windows drive letter (e.g., Z:\... matching mountpoint or X:) or "Crypton Vault"
    let b = s.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        let drive_prefix_match = extract_drive_prefix(mountpoint)
            .map(|dp| dp.as_bytes()[0].to_ascii_uppercase() == b[0].to_ascii_uppercase())
            .unwrap_or(true);
        if drive_prefix_match {
            s = s[2..].to_string();
            is_absolute = true;
        }
    } else {
        let lower = s.to_ascii_lowercase();
        if lower == "crypton vault" {
            return Some(String::new());
        }
        if let Some(rest) = lower.strip_prefix("crypton vault/") {
            let offset = s.len() - rest.len();
            s = s[offset..].to_string();
            is_absolute = true;
        }
    }

    let trimmed = s.trim_matches('/');
    if trimmed.is_empty() {
        return Some(String::new());
    }
    let segs: Vec<&str> = trimmed.split('/').filter(|p| !p.is_empty()).collect();

    let known = collect_all_vault_dirs(all_dirs, manifest);
    let lookup = |cand: &str| -> Option<String> {
        if cand.is_empty() {
            return Some(String::new());
        }
        if known.contains(cand) {
            return Some(cand.to_string());
        }
        let target_lower = cand.to_ascii_lowercase();
        known
            .iter()
            .find(|d| d.to_ascii_lowercase() == target_lower)
            .cloned()
    };

    if is_absolute {
        let cand = normalize_dot_segments("", &segs);
        return lookup(&cand);
    }

    // For relative input (e.g. "work\\2026" or "..\\photos"), try current folder first, then vault root.
    if !current_dir.is_empty() {
        let rel_cand = normalize_dot_segments(current_dir, &segs);
        if let Some(found) = lookup(&rel_cand) {
            return Some(found);
        }
    }
    let root_cand = normalize_dot_segments("", &segs);
    lookup(&root_cand)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_record(rel: &str) -> FileRecord {
        FileRecord {
            file_id: "id".into(),
            enc_rel_path: "enc".into(),
            rel_path: rel.into(),
            size: 10,
            mtime: 0.0,
            sha256: "00".into(),
            encrypted_at: 0.0,
        }
    }

    fn dummy_entry(rel: &str) -> VaultEntry {
        VaultEntry {
            name: rel.to_string(),
            rel_path: rel.to_string(),
            is_dir: false,
            size: 10,
            mtime: 0.0,
            item_count: 0,
            item_type: "File".into(),
            badge_text: "FILE",
            badge_color: WIN_MUTED,
        }
    }

    #[test]
    fn collapsible_tree_builds_parents_from_dirs_and_manifest() {
        let mut dirs = BTreeSet::new();
        dirs.insert("work/2026/taxes".to_string());
        let mut manifest = HashMap::new();
        manifest.insert("photos/vacation/img.png".to_string(), dummy_record("photos/vacation/img.png"));

        let tree = build_folder_children_map(&dirs, &manifest);
        assert_eq!(
            tree.get("").cloned().unwrap_or_default(),
            vec!["photos".to_string(), "work".to_string()]
        );
        assert_eq!(
            tree.get("work").cloned().unwrap_or_default(),
            vec!["work/2026".to_string()]
        );
        assert_eq!(
            tree.get("work/2026").cloned().unwrap_or_default(),
            vec!["work/2026/taxes".to_string()]
        );
        assert_eq!(
            tree.get("photos").cloned().unwrap_or_default(),
            vec!["photos/vacation".to_string()]
        );
    }

    #[test]
    fn selection_supports_click_ctrl_and_shift_range() {
        let tmp = std::env::temp_dir().join("crypton_exp_sel_test");
        let _ = std::fs::create_dir_all(&tmp);
        let mut st = ExplorerState::new(tmp.clone(), SecretKey([0u8; 32]), tmp.clone(), false);
        assert!(st.expanded_dirs.contains(""));
        assert_eq!(st.expanded_dirs.len(), 1);

        let entries = vec![
            dummy_entry("a.txt"),
            dummy_entry("b.txt"),
            dummy_entry("c.txt"),
            dummy_entry("d.txt"),
        ];

        st.handle_item_click(&entries, 1, false, false);
        assert_eq!(st.selected, BTreeSet::from(["b.txt".to_string()]));

        st.handle_item_click(&entries, 3, false, true);
        assert_eq!(
            st.selected,
            BTreeSet::from(["b.txt".to_string(), "c.txt".to_string(), "d.txt".to_string()])
        );

        st.handle_item_click(&entries, 2, true, false);
        assert_eq!(
            st.selected,
            BTreeSet::from(["b.txt".to_string(), "d.txt".to_string()])
        );

        st.reveal_ancestors("alpha/beta/gamma");
        assert!(st.expanded_dirs.contains("alpha"));
        assert!(st.expanded_dirs.contains("alpha/beta"));
        assert!(!st.expanded_dirs.contains("alpha/beta/gamma"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn windows_address_bar_formats_and_resolves_paths() {
        let mp = PathBuf::from(r"Z:\");
        assert_eq!(format_windows_address_path(&mp, ""), r"Z:\");
        assert_eq!(
            format_windows_address_path(&mp, "Work/2026"),
            r"Z:\Work\2026"
        );

        let mut dirs = BTreeSet::new();
        dirs.insert("Work/2026/Invoices".to_string());
        dirs.insert("Photos/Trip".to_string());
        let manifest = HashMap::new();

        assert_eq!(
            resolve_windows_vault_path(r"Z:\", "Work", &mp, &dirs, &manifest),
            Some(String::new())
        );
        assert_eq!(
            resolve_windows_vault_path(r"z:\work\2026\invoices\", "", &mp, &dirs, &manifest),
            Some("Work/2026/Invoices".to_string())
        );
        assert_eq!(
            resolve_windows_vault_path(r"Crypton Vault\Photos\Trip", "", &mp, &dirs, &manifest),
            Some("Photos/Trip".to_string())
        );
        assert_eq!(
            resolve_windows_vault_path(r"..\Photos", "Work", &mp, &dirs, &manifest),
            Some("Photos".to_string())
        );
        assert_eq!(
            resolve_windows_vault_path(r"Z:\NonExistent", "", &mp, &dirs, &manifest),
            None
        );
    }
}
