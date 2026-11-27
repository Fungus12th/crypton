"""Windows 10 File Explorer-inspired in-app GUI component for Crypton Vault.

Can run standalone with mock vault data via ``python -m crypton.ui.explorer``
for visual inspection, or be embedded inside CryptonApp once unlocked.
"""

from __future__ import annotations

import os
import sys
import time
import tkinter as tk
from tkinter import ttk, simpledialog, messagebox
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple
import customtkinter as ctk
from PIL import Image, ImageDraw, ImageFont

from crypton.core.vault import format_size

# Windows 10 File Explorer visual palette
WIN10 = {
    "bg": "#FFFFFF",
    "chrome_bg": "#F5F6F7",
    "sidebar_bg": "#F9F9F9",
    "border": "#D9D9D9",
    "divider": "#E5E5E5",
    "accent": "#0078D7",
    "file_tab_bg": "#1979CA",
    "file_tab_hover": "#106EBE",
    "tab_hover": "#E5F3FF",
    "item_hover": "#E5F3FF",
    "item_hover_border": "#CCE8FF",
    "item_select": "#CCE8FF",
    "item_select_border": "#99D1FF",
    "text": "#1E1E1E",
    "text_muted": "#666666",
    "danger": "#D13438",
    "danger_hover": "#A4262C",
    "safe_green": "#107C10",
    "warn_amber": "#C55A11",
}

# Uniform extension -> (type label, icon key) mapping
EXT_TYPE_MAP: Dict[str, Tuple[str, str]] = {
    ".pdf": ("PDF Document", "pdf"),
    ".txt": ("Text Document", "doc"),
    ".md": ("Markdown File", "doc"),
    ".doc": ("Word Document", "doc"),
    ".docx": ("Word Document", "doc"),
    ".xls": ("Excel Worksheet", "doc"),
    ".xlsx": ("Excel Worksheet", "doc"),
    ".csv": ("CSV Data File", "doc"),
    ".png": ("PNG Image", "image"),
    ".jpg": ("JPEG Image", "image"),
    ".jpeg": ("JPEG Image", "image"),
    ".gif": ("GIF Image", "image"),
    ".webp": ("WebP Image", "image"),
    ".bmp": ("Bitmap Image", "image"),
    ".svg": ("SVG Graphic", "image"),
    ".mp4": ("MP4 Video", "video"),
    ".mkv": ("MKV Video", "video"),
    ".mov": ("QuickTime Video", "video"),
    ".avi": ("AVI Video", "video"),
    ".webm": ("WebM Video", "video"),
    ".mp3": ("MP3 Audio", "audio"),
    ".wav": ("WAV Audio", "audio"),
    ".flac": ("FLAC Audio", "audio"),
    ".zip": ("Compressed Archive", "archive"),
    ".tar": ("TAR Archive", "archive"),
    ".gz": ("GZip Archive", "archive"),
    ".7z": ("7-Zip Archive", "archive"),
    ".rar": ("RAR Archive", "archive"),
    ".py": ("Python Source", "code"),
    ".rs": ("Rust Source", "code"),
    ".c": ("C Source", "code"),
    ".cpp": ("C++ Source", "code"),
    ".js": ("JavaScript File", "code"),
    ".ts": ("TypeScript File", "code"),
    ".json": ("JSON Data", "code"),
    ".exe": ("Application", "archive"),
}

DOC_BADGE_COLORS: Dict[str, Tuple[str, str]] = {
    "pdf": ("#D13438", "PDF"),
    "doc": ("#2B579A", "DOC"),
    "image": ("#008272", "IMG"),
    "video": ("#744DA9", "VID"),
    "audio": ("#E3008C", "AUD"),
    "archive": ("#CA5010", "ZIP"),
    "code": ("#0078D7", "</>"),
    "file": ("#6E6E6E", ""),
}


@dataclass
class VaultEntry:
    """Normalized directory or file node rendered in the Explorer."""

    name: str
    rel_path: str
    is_dir: bool
    size: int = 0
    mtime: float = 0.0
    item_count: int = 0
    item_type: str = "File"
    icon_kind: str = "file"


def format_mtime(ts: float) -> str:
    """Format epoch timestamp in Windows Explorer short datetime style."""
    if not ts:
        return ""
    try:
        return time.strftime("%m/%d/%Y %I:%M %p", time.localtime(ts))
    except Exception:
        return ""


INVALID_WIN_CHARS = set('<>:"/\\|?*')

PREVIEW_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp"}
PREVIEW_TEXT_EXTS = {
    ".txt", ".md", ".json", ".py", ".rs", ".c", ".cpp", ".h",
    ".js", ".ts", ".csv", ".log", ".ini", ".cfg", ".yaml", ".yml",
    ".xml", ".html", ".css", ".bat", ".sh",
}
PREVIEW_EXTS = PREVIEW_IMAGE_EXTS | PREVIEW_TEXT_EXTS


def is_previewable_filename(name: str) -> bool:
    """Return True if filename extension is supported by the zero-footprint in-RAM previewer."""
    _, ext = os.path.splitext(name.lower())
    return ext in PREVIEW_EXTS


def is_valid_entry_name(name: str) -> bool:
    """Validate a single file or folder name across Windows and Linux."""
    clean = name.strip()
    if not clean or clean in (".", ".."):
        return False
    return not any(ch in INVALID_WIN_CHARS or ord(ch) < 32 for ch in clean)


def infer_file_meta(filename: str) -> Tuple[str, str]:
    """Return (Human Type Label, icon_kind) for a filename."""
    _, ext = os.path.splitext(filename.lower())
    if ext in EXT_TYPE_MAP:
        return EXT_TYPE_MAP[ext]
    if ext:
        return f"{ext.lstrip('.').upper()} File", "file"
    return "File", "file"


class ExplorerIconFactory:
    """Generates crisp antialiased Windows 10 Explorer icons in memory using PIL."""

    def __init__(self):
        self._ctk_cache: Dict[Tuple[str, int], ctk.CTkImage] = {}
        self._tk_cache: Dict[Tuple[str, int], tk.PhotoImage] = {}

    def get_ctk(self, kind: str, size: int = 44) -> ctk.CTkImage:
        key = (kind, size)
        if key not in self._ctk_cache:
            img = self._render(kind, size)
            self._ctk_cache[key] = ctk.CTkImage(light_image=img, dark_image=img, size=(size, size))
        return self._ctk_cache[key]

    def get_tk(self, kind: str, size: int = 18) -> tk.PhotoImage:
        """Keep PhotoImage reference cached for ttk.Treeview rows."""
        key = (kind, size)
        if key not in self._tk_cache:
            from PIL import ImageTk
            img = self._render(kind, size)
            self._tk_cache[key] = ImageTk.PhotoImage(img)
        return self._tk_cache[key]

    def _render(self, kind: str, size: int) -> Image.Image:
        # Render at 3x resolution for clean LANCZOS antialiasing
        s = max(size * 3, 64)
        canvas = Image.new("RGBA", (s, s), (0, 0, 0, 0))
        d = ImageDraw.Draw(canvas)

        if kind == "folder":
            self._draw_folder(d, s)
        elif kind == "quick_star":
            self._draw_star(d, s)
        elif kind == "vault_drive":
            self._draw_drive(d, s)
        elif kind == "pin":
            self._draw_pin(d, s)
        else:
            self._draw_doc(d, s, kind)

        return canvas.resize((size, size), Image.Resampling.LANCZOS)

    @staticmethod
    def _draw_folder(d: ImageDraw.ImageDraw, s: int) -> None:
        # Windows 10 manila yellow folder with back tab + inner sheet + angled front face
        tab_y = int(s * 0.16)
        back_top = int(s * 0.24)
        bottom = int(s * 0.84)
        left = int(s * 0.08)
        right = int(s * 0.92)

        # Back tab & back body
        d.rounded_rectangle(
            [left, tab_y, int(s * 0.44), int(s * 0.36)],
            radius=int(s * 0.05),
            fill="#E2B034",
            outline="#C4931E",
            width=max(2, s // 48),
        )
        d.rounded_rectangle(
            [left, back_top, right, bottom],
            radius=int(s * 0.05),
            fill="#E8B838",
            outline="#C4931E",
            width=max(2, s // 48),
        )
        # Subtle white paper edge peeking out
        d.rectangle(
            [int(s * 0.14), int(s * 0.28), int(s * 0.86), int(s * 0.36)],
            fill="#FDFDFD",
        )
        # Front bright yellow flap
        d.rounded_rectangle(
            [left, int(s * 0.33), right, bottom],
            radius=int(s * 0.05),
            fill="#FFE082",
            outline="#D7A72B",
            width=max(2, s // 48),
        )
        # Subtle top highlight on front flap
        d.line(
            [(left + int(s * 0.04), int(s * 0.35)), (right - int(s * 0.04), int(s * 0.35))],
            fill="#FFF3C4",
            width=max(2, s // 40),
        )

    @staticmethod
    def _draw_doc(d: ImageDraw.ImageDraw, s: int, kind: str) -> None:
        color, tag = DOC_BADGE_COLORS.get(kind, DOC_BADGE_COLORS["file"])
        l, t, r, b = int(s * 0.18), int(s * 0.10), int(s * 0.82), int(s * 0.90)
        fold = int(s * 0.18)

        # White page with dog-ear corner
        pts = [(l, t), (r - fold, t), (r, t + fold), (r, b), (l, b)]
        d.polygon(pts, fill="#FFFFFF", outline="#9A9A9A")
        d.line(pts + [pts[0]], fill="#8A8A8A", width=max(2, s // 42))

        # Folded corner triangle
        d.polygon([(r - fold, t), (r, t + fold), (r - fold, t + fold)], fill="#E2E2E2")
        d.line(
            [(r - fold, t), (r - fold, t + fold), (r, t + fold)],
            fill="#8A8A8A",
            width=max(2, s // 48),
        )

        # Subtle ruled lines on sheet
        for row in (0.36, 0.46):
            y = int(s * row)
            d.line([(l + int(s * 0.09), y), (r - int(s * 0.12), y)], fill="#D8D8D8", width=max(2, s // 42))

        # Colored file-type ribbon strip on bottom half
        if tag:
            band_t = int(s * 0.54)
            band_b = int(s * 0.82)
            d.rounded_rectangle(
                [int(s * 0.12), band_t, int(s * 0.88), band_b],
                radius=int(s * 0.05),
                fill=color,
            )
            try:
                font_px = max(10, int((band_b - band_t) * 0.62))
                font = ExplorerIconFactory._get_badge_font(font_px)
                cx = s / 2.0
                cy = (band_t + band_b) / 2.0
                d.text((cx, cy), tag, fill="#FFFFFF", font=font, anchor="mm")
            except Exception:
                pass

    @staticmethod
    def _get_badge_font(size_px: int):
        for name in ("segoeuib.ttf", "arialbd.ttf", "DejaVuSans-Bold.ttf", "LiberationSans-Bold.ttf"):
            try:
                return ImageFont.truetype(name, size_px)
            except Exception:
                continue
        try:
            return ImageFont.load_default(size=size_px)
        except TypeError:
            return ImageFont.load_default()

    @staticmethod
    def _draw_star(d: ImageDraw.ImageDraw, s: int) -> None:
        # Windows 10 Quick Access blue-gold star approximation
        import math
        cx, cy = s / 2, s / 2
        outer_r, inner_r = s * 0.42, s * 0.18
        pts = []
        for i in range(10):
            angle = math.radians(-90 + i * 36)
            r = outer_r if i % 2 == 0 else inner_r
            pts.append((cx + r * math.cos(angle), cy + r * math.sin(angle)))
        d.polygon(pts, fill="#3FA9F5", outline="#1979CA")

    @staticmethod
    def _draw_drive(d: ImageDraw.ImageDraw, s: int) -> None:
        l, t, r, b = int(s * 0.10), int(s * 0.28), int(s * 0.90), int(s * 0.72)
        d.rounded_rectangle([l, t, r, b], radius=int(s * 0.08), fill="#E1E4E8", outline="#8C9299", width=max(2, s // 40))
        d.rectangle([l + int(s * 0.08), b - int(s * 0.14), r - int(s * 0.08), b - int(s * 0.08)], fill="#107C10")
        d.ellipse([r - int(s * 0.20), t + int(s * 0.09), r - int(s * 0.10), t + int(s * 0.19)], fill="#0078D7")

    @staticmethod
    def _draw_pin(d: ImageDraw.ImageDraw, s: int) -> None:
        cx = s // 2
        d.rectangle([cx - int(s * 0.18), int(s * 0.18), cx + int(s * 0.18), int(s * 0.28)], fill="#7A869A")
        d.polygon(
            [(cx - int(s * 0.10), int(s * 0.28)), (cx + int(s * 0.10), int(s * 0.28)),
             (cx + int(s * 0.16), int(s * 0.54)), (cx - int(s * 0.16), int(s * 0.54))],
            fill="#5E6C84",
        )
        d.line([(cx, int(s * 0.54)), (cx, int(s * 0.84))], fill="#5E6C84", width=max(2, s // 30))


class WindowsExplorerFrame(ctk.CTkFrame):
    """Windows 10 File Explorer clone UI frame for browsing an unlocked Crypton Vault.

    Accepts a data-provider callback (`list_entries_cb`) so it works seamlessly with
    both live encrypted manifests (via VaultManager) and mock preview trees.
    """

    def __init__(
        self,
        master,
        vault_label: str = "Crypton Vault",
        mountpoint_label: Optional[str] = None,
        webdav_limit_bytes: Optional[int] = None,
        read_only: bool = False,
        list_entries_cb: Optional[Callable[[str], List[VaultEntry]]] = None,
        list_folders_tree_cb: Optional[Callable[[], List[str]]] = None,
        get_flush_status_cb: Optional[Callable[[], dict]] = None,
        get_change_token_cb: Optional[Callable[[], object]] = None,
        on_open_file: Optional[Callable[[VaultEntry], None]] = None,
        on_preview_file: Optional[Callable[[VaultEntry], None]] = None,
        on_import_files: Optional[Callable[[str], None]] = None,
        on_import_folder: Optional[Callable[[str], None]] = None,
        on_export_entries: Optional[Callable[[List[VaultEntry]], None]] = None,
        on_new_folder: Optional[Callable[[str, str], None]] = None,
        on_copy_entries: Optional[Callable[[List[VaultEntry], str], None]] = None,
        on_move_entries: Optional[Callable[[List[VaultEntry], str], None]] = None,
        on_rename_entry: Optional[Callable[[VaultEntry, str], None]] = None,
        on_delete_entries: Optional[Callable[[List[VaultEntry]], None]] = None,
        on_lock_vault: Optional[Callable[[], None]] = None,
        on_sync_cloud: Optional[Callable[[], None]] = None,
        on_verify_vault: Optional[Callable[[], None]] = None,
        on_open_os_explorer: Optional[Callable[[], None]] = None,
        on_change_password: Optional[Callable[[], None]] = None,
        on_dev_settings: Optional[Callable[[], None]] = None,
        app_version: str = "",
        **kwargs,
    ):
        super().__init__(master, fg_color=WIN10["bg"], corner_radius=0, **kwargs)

        self.vault_label = vault_label
        self.mountpoint_label = mountpoint_label
        self.webdav_limit_bytes = webdav_limit_bytes
        self.read_only = read_only
        self.list_entries_cb = list_entries_cb or (lambda _: [])
        self.list_folders_tree_cb = list_folders_tree_cb or (lambda: [])
        self.get_flush_status_cb = get_flush_status_cb
        self.get_change_token_cb = get_change_token_cb
        self.on_open_file = on_open_file
        self.on_preview_file = on_preview_file
        self.on_import_files = on_import_files
        self.on_import_folder = on_import_folder
        self.on_export_entries = on_export_entries
        self.on_new_folder = on_new_folder
        self.on_copy_entries = on_copy_entries
        self.on_move_entries = on_move_entries
        self.on_rename_entry = on_rename_entry
        self.on_delete_entries = on_delete_entries
        self.on_lock_vault = on_lock_vault
        self.on_sync_cloud = on_sync_cloud
        self.on_verify_vault = on_verify_vault
        self.on_open_os_explorer = on_open_os_explorer
        self.on_change_password = on_change_password
        self.on_dev_settings = on_dev_settings
        self.app_version = app_version

        self.icons = ExplorerIconFactory()
        self.current_path: str = ""  # "" = Vault Root; e.g. "Documents/Work"
        self.history_back: List[str] = []
        self.history_forward: List[str] = []
        self.view_mode: str = "tiles"  # "tiles" or "details"
        self.sort_key: str = "name"  # "name", "size", "mtime", "type"
        self.sort_reverse: bool = False
        self.active_ribbon_tab: str = "Home"

        self._entries: List[VaultEntry] = []
        self._filtered_entries: List[VaultEntry] = []
        self._selected_paths: set[str] = set()
        self._cut_entries: List[VaultEntry] = []
        self._copy_entries: List[VaultEntry] = []
        self._cancel_transfer_cb: Optional[Callable[[], None]] = None
        self._tile_widgets: Dict[str, ctk.CTkFrame] = {}
        self._tree_id_to_entry: Dict[str, VaultEntry] = {}
        self._poll_job: Optional[str] = None
        self._last_change_token: object = None
        self._last_flush_badge_state: Optional[tuple] = None
        self._file_menu: Optional[tk.Menu] = None
        self._last_grid_cols: int = 0
        self._resize_after_id: Optional[str] = None
        self._banner_frame: Optional[ctk.CTkFrame] = None
        self._top_shortcut_bindings: List[Tuple[str, str]] = []

        self._build_ui()
        self.refresh_view()
        if self.get_flush_status_cb or self.get_change_token_cb:
            self._start_flush_polling()

    # ================= LAYOUT CONSTRUCTION =================
    def _build_ui(self) -> None:
        self.grid_rowconfigure(4, weight=1)
        self.grid_columnconfigure(0, weight=1)

        # 1. Quick-Access Top Bar + Ribbon Tab Headers (File | Home | Share | View)
        self._build_ribbon_tabs()

        # 2. Active Ribbon Command Toolbar
        self._build_ribbon_toolbar()

        # 3. Navigation Arrows + Breadcrumb Address Bar + Search Box
        self._build_nav_and_address_bar()

        # 4. Optional WebDAV 50 MB Advisory Strip (row 3)
        self._build_advisory_banner()

        # 5. Split Pane: Left Quick Access Sidebar + Right Content Area (row 4)
        self._build_split_workspace()

        # 6. Bottom Status Bar (Item count, Transfer/Flush Telemetry, View Switcher) (row 5)
        self._build_status_bar()

        # Right-click Context Menu
        self._build_context_menu()

        # Explorer keyboard shortcuts
        self._bind_shortcuts()

    def _build_ribbon_tabs(self) -> None:
        tab_bar = ctk.CTkFrame(self, fg_color=WIN10["bg"], height=30, corner_radius=0)
        tab_bar.grid(row=0, column=0, sticky="ew")
        tab_bar.grid_propagate(False)

        # File (Windows Blue solid tab)
        self.btn_tab_file = ctk.CTkButton(
            tab_bar,
            text="File",
            width=56,
            height=26,
            corner_radius=0,
            fg_color=WIN10["file_tab_bg"],
            hover_color=WIN10["file_tab_hover"],
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Segoe UI", size=12),
            command=self._show_file_menu,
        )
        self.btn_tab_file.pack(side="left", padx=(2, 2), pady=(2, 0))

        self._ribbon_tab_buttons: Dict[str, ctk.CTkButton] = {}
        for tab_name in ("Home", "Share", "View"):
            btn = ctk.CTkButton(
                tab_bar,
                text=tab_name,
                width=62,
                height=26,
                corner_radius=0,
                fg_color=WIN10["chrome_bg"] if tab_name == self.active_ribbon_tab else WIN10["bg"],
                hover_color=WIN10["tab_hover"],
                text_color=WIN10["text"],
                font=ctk.CTkFont(family="Segoe UI", size=12),
                command=lambda n=tab_name: self._switch_ribbon_tab(n),
            )
            btn.pack(side="left", padx=1, pady=(2, 0))
            self._ribbon_tab_buttons[tab_name] = btn

        # Right side of top ribbon: Lock Vault CTA & Read-Only indicator
        self.btn_lock_top = ctk.CTkButton(
            tab_bar,
            text="Lock Vault",
            width=96,
            height=24,
            corner_radius=3,
            fg_color=WIN10["danger"],
            hover_color=WIN10["danger_hover"],
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            command=lambda: self.on_lock_vault() if self.on_lock_vault else None,
        )
        self.btn_lock_top.pack(side="right", padx=(6, 8), pady=2)

        if self.read_only:
            ro_badge = ctk.CTkLabel(
                tab_bar,
                text="READ-ONLY MODE",
                fg_color="#FFF4CE",
                text_color=WIN10["warn_amber"],
                font=ctk.CTkFont(family="Segoe UI", size=10, weight="bold"),
                corner_radius=3,
                height=22,
                padx=8,
            )
            ro_badge.pack(side="right", padx=4, pady=2)

    def _build_ribbon_toolbar(self) -> None:
        self.ribbon_container = ctk.CTkFrame(
            self,
            fg_color=WIN10["chrome_bg"],
            height=54,
            corner_radius=0,
        )
        self.ribbon_container.grid(row=1, column=0, sticky="ew")
        self.ribbon_container.grid_propagate(False)

        sep = ctk.CTkFrame(self, fg_color=WIN10["divider"], height=1, corner_radius=0)
        sep.grid(row=1, column=0, sticky="sew")

        self._render_ribbon_contents()

    def _switch_ribbon_tab(self, tab_name: str) -> None:
        self.active_ribbon_tab = tab_name
        for name, btn in self._ribbon_tab_buttons.items():
            btn.configure(fg_color=WIN10["chrome_bg"] if name == tab_name else WIN10["bg"])
        self._render_ribbon_contents()

    def _make_ribbon_btn(
        self,
        parent,
        label: str,
        command: Optional[Callable],
        disabled: bool = False,
        accent: bool = False,
        width: int = 86,
    ) -> ctk.CTkButton:
        fg = "#E6F2FB" if accent and not disabled else "transparent"
        border_c = WIN10["accent"] if accent and not disabled else WIN10["chrome_bg"]
        btn = ctk.CTkButton(
            parent,
            text=label,
            width=width,
            height=38,
            corner_radius=3,
            border_width=1 if accent else 0,
            border_color=border_c,
            fg_color=fg,
            hover_color=WIN10["tab_hover"],
            text_color="#9E9E9E" if disabled else WIN10["text"],
            font=ctk.CTkFont(family="Segoe UI", size=11),
            state="disabled" if disabled else "normal",
            command=command,
        )
        btn.pack(side="left", padx=2, pady=7)
        return btn

    def _make_ribbon_sep(self, parent) -> None:
        s = ctk.CTkFrame(parent, fg_color="#D8D8D8", width=1, height=34, corner_radius=0)
        s.pack(side="left", padx=6, pady=10)

    def _render_ribbon_contents(self) -> None:
        for child in self.ribbon_container.winfo_children():
            child.destroy()

        inner = ctk.CTkFrame(self.ribbon_container, fg_color="transparent")
        inner.pack(fill="both", expand=True, padx=8)

        if self.active_ribbon_tab == "Home":
            self._make_ribbon_btn(
                inner,
                "+ Import Files",
                lambda: self.on_import_files(self.current_path) if self.on_import_files else None,
                disabled=self.read_only,
                accent=not self.read_only,
                width=82,
            )
            self._make_ribbon_btn(
                inner,
                "+ Folder",
                lambda: self.on_import_folder(self.current_path) if self.on_import_folder else None,
                disabled=self.read_only,
                width=66,
            )
            self._make_ribbon_btn(
                inner,
                "New Folder",
                self._prompt_new_folder,
                disabled=self.read_only,
                width=74,
            )
            self._make_ribbon_sep(inner)
            self._make_ribbon_btn(inner, "Open", self._open_selected, width=46)
            if self.on_preview_file:
                self._make_ribbon_btn(inner, "Preview", self._preview_selected, width=56)
            self._make_ribbon_btn(inner, "Export", self._export_selected, width=54)
            self._make_ribbon_sep(inner)
            has_paste = (bool(self._copy_entries) and bool(self.on_copy_entries)) or (
                bool(self._cut_entries) and bool(self.on_move_entries)
            )
            self._make_ribbon_btn(
                inner,
                "Copy",
                self._copy_selected,
                disabled=self.read_only or not self.on_copy_entries,
                width=46,
            )
            self._make_ribbon_btn(inner, "Cut", self._cut_selected, disabled=self.read_only, width=40)
            self._make_ribbon_btn(
                inner,
                "Paste",
                self._paste_here,
                disabled=self.read_only or not has_paste,
                accent=bool(has_paste and not self.read_only),
                width=46,
            )
            self._make_ribbon_btn(
                inner,
                "Move",
                self._move_selected_dialog,
                disabled=self.read_only or not self.on_move_entries,
                width=46,
            )
            self._make_ribbon_btn(inner, "Rename", self._rename_selected, disabled=self.read_only, width=56)
            self._make_ribbon_btn(inner, "Delete", self._delete_selected, disabled=self.read_only, width=52)
            if self.on_open_os_explorer:
                self._make_ribbon_sep(inner)
                os_label = f"Open {self.mountpoint_label}" if self.mountpoint_label else "OS Folder"
                self._make_ribbon_btn(inner, os_label, self.on_open_os_explorer, width=76)

        elif self.active_ribbon_tab == "Share":
            self._make_ribbon_btn(
                inner,
                "Export Selected",
                self._export_selected,
                accent=True,
                width=112,
            )
            self._make_ribbon_sep(inner)
            self._make_ribbon_btn(
                inner,
                "Google Drive Sync",
                lambda: self.on_sync_cloud() if self.on_sync_cloud else None,
                width=124,
            )
            self._make_ribbon_btn(
                inner,
                "Verify Vault Integrity",
                lambda: self.on_verify_vault() if self.on_verify_vault else None,
                width=136,
            )

        elif self.active_ribbon_tab == "View":
            self._make_ribbon_btn(
                inner,
                "Tiles / Icons",
                lambda: self._set_view_mode("tiles"),
                accent=(self.view_mode == "tiles"),
                width=92,
            )
            self._make_ribbon_btn(
                inner,
                "Details List",
                lambda: self._set_view_mode("details"),
                accent=(self.view_mode == "details"),
                width=88,
            )
            self._make_ribbon_sep(inner)
            self._make_ribbon_btn(inner, "Sort: Name", lambda: self._set_sort("name"), width=84)
            self._make_ribbon_btn(inner, "Sort: Size", lambda: self._set_sort("size"), width=78)
            self._make_ribbon_btn(inner, "Sort: Date", lambda: self._set_sort("mtime"), width=78)
            self._make_ribbon_sep(inner)
            self._make_ribbon_btn(inner, "Refresh", self.refresh_view, width=72)

    def _show_file_menu(self) -> None:
        if self._file_menu is None:
            self._file_menu = tk.Menu(
                self,
                tearoff=0,
                bg="#FFFFFF",
                fg=WIN10["text"],
                activebackground=WIN10["item_hover"],
                activeforeground=WIN10["text"],
                relief="solid",
                bd=1,
            )
        menu = self._file_menu
        menu.delete(0, "end")
        menu.add_command(label="Import Files into Current Folder...", command=lambda: self.on_import_files(self.current_path) if self.on_import_files else None, state="disabled" if self.read_only else "normal")
        if self.on_open_os_explorer:
            os_lbl = f"Open in OS Explorer ({self.mountpoint_label})" if self.mountpoint_label else "Open in OS File Manager"
            menu.add_command(label=os_lbl, command=self.on_open_os_explorer)
        menu.add_command(label="Refresh Vault View", command=self.refresh_view)
        menu.add_separator()
        if self.on_change_password:
            menu.add_command(label="Change Master Password...", command=self.on_change_password, state="disabled" if self.read_only else "normal")
        if self.on_dev_settings:
            menu.add_command(label="RAM Staging & Performance Settings...", command=self.on_dev_settings)
        menu.add_command(label="Google Drive Backup...", command=lambda: self.on_sync_cloud() if self.on_sync_cloud else None)
        if self.app_version:
            menu.add_separator()
            menu.add_command(label=f"Crypton v{self.app_version}", state="disabled")
        menu.add_separator()
        menu.add_command(label="Lock & Close Vault", command=lambda: self.on_lock_vault() if self.on_lock_vault else None)
        bx = self.btn_tab_file.winfo_rootx()
        by = self.btn_tab_file.winfo_rooty() + self.btn_tab_file.winfo_height()
        menu.tk_popup(bx, by)

    def _build_nav_and_address_bar(self) -> None:
        nav_bar = ctk.CTkFrame(self, fg_color=WIN10["bg"], height=38, corner_radius=0)
        nav_bar.grid(row=2, column=0, sticky="ew", padx=6, pady=(4, 4))
        nav_bar.grid_propagate(False)
        nav_bar.grid_columnconfigure(3, weight=1)

        # Back / Forward / Up buttons
        self.btn_back = ctk.CTkButton(
            nav_bar,
            text="←",
            width=28,
            height=28,
            corner_radius=3,
            fg_color="transparent",
            hover_color=WIN10["tab_hover"],
            text_color=WIN10["text"],
            font=ctk.CTkFont(size=14, weight="bold"),
            command=self.go_back,
        )
        self.btn_back.grid(row=0, column=0, padx=(2, 1))

        self.btn_forward = ctk.CTkButton(
            nav_bar,
            text="→",
            width=28,
            height=28,
            corner_radius=3,
            fg_color="transparent",
            hover_color=WIN10["tab_hover"],
            text_color=WIN10["text"],
            font=ctk.CTkFont(size=14, weight="bold"),
            command=self.go_forward,
        )
        self.btn_forward.grid(row=0, column=1, padx=1)

        self.btn_up = ctk.CTkButton(
            nav_bar,
            text="↑",
            width=28,
            height=28,
            corner_radius=3,
            fg_color="transparent",
            hover_color=WIN10["tab_hover"],
            text_color=WIN10["text"],
            font=ctk.CTkFont(size=14, weight="bold"),
            command=self.go_up,
        )
        self.btn_up.grid(row=0, column=2, padx=(1, 6))

        # Windows-style Breadcrumb Address Box
        self.address_box = ctk.CTkFrame(
            nav_bar,
            fg_color=WIN10["bg"],
            border_width=1,
            border_color=WIN10["border"],
            corner_radius=2,
            height=28,
        )
        self.address_box.grid(row=0, column=3, sticky="ew", padx=(0, 6))
        self.address_box.grid_propagate(False)

        self.breadcrumb_container = ctk.CTkFrame(self.address_box, fg_color="transparent")
        self.breadcrumb_container.pack(side="left", fill="both", expand=True, padx=4, pady=2)

        btn_refresh = ctk.CTkButton(
            self.address_box,
            text="↻",
            width=26,
            height=24,
            corner_radius=0,
            fg_color="transparent",
            hover_color=WIN10["tab_hover"],
            text_color=WIN10["text_muted"],
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self.refresh_view,
        )
        btn_refresh.pack(side="right", padx=1, pady=1)

        # Search input box (matches top-right "Search Quick access")
        search_box = ctk.CTkFrame(
            nav_bar,
            fg_color=WIN10["bg"],
            border_width=1,
            border_color=WIN10["border"],
            corner_radius=2,
            width=210,
            height=28,
        )
        search_box.grid(row=0, column=4, sticky="e", padx=(0, 2))
        search_box.grid_propagate(False)

        self.var_search = tk.StringVar()
        self.var_search.trace_add("write", lambda *_: self._apply_search_filter())

        self.entry_search = ctk.CTkEntry(
            search_box,
            textvariable=self.var_search,
            placeholder_text=f"Search {self.vault_label}",
            border_width=0,
            fg_color="transparent",
            text_color=WIN10["text"],
            placeholder_text_color=WIN10["text_muted"],
            font=ctk.CTkFont(family="Segoe UI", size=11),
            height=24,
        )
        self.entry_search.pack(side="left", fill="both", expand=True, padx=(6, 0))

        self.btn_clear_search = ctk.CTkButton(
            search_box,
            text="🔍",
            width=24,
            height=24,
            corner_radius=0,
            fg_color="transparent",
            hover_color=WIN10["tab_hover"],
            text_color=WIN10["text_muted"],
            font=ctk.CTkFont(size=11),
            command=self._clear_or_focus_search,
        )
        self.btn_clear_search.pack(side="right", padx=1, pady=1)

    def _build_advisory_banner(self) -> None:
        if not self.webdav_limit_bytes or self.webdav_limit_bytes >= 2_000_000_000:
            return
        limit_str = format_size(self.webdav_limit_bytes)
        drv = self.mountpoint_label or "Z:\\"
        self._banner_frame = ctk.CTkFrame(
            self,
            fg_color="#FFF8E1",
            border_width=1,
            border_color="#F0D58C",
            corner_radius=0,
            height=30,
        )
        self._banner_frame.grid(row=3, column=0, sticky="ew")
        self._banner_frame.grid_propagate(False)

        msg = (
            f"Windows WebDAV ({drv}) limits reading files larger than {limit_str} (Error 0x800700DF). "
            f"Double-click or Export larger files directly inside this Crypton Explorer with zero size limit."
        )
        ctk.CTkLabel(
            self._banner_frame,
            text=msg,
            text_color="#7A5600",
            font=ctk.CTkFont(family="Segoe UI", size=11),
            anchor="w",
        ).pack(side="left", padx=12, fill="x", expand=True)

        ctk.CTkButton(
            self._banner_frame,
            text="Dismiss",
            width=58,
            height=20,
            corner_radius=2,
            fg_color="transparent",
            hover_color="#F2E4B5",
            text_color="#7A5600",
            font=ctk.CTkFont(family="Segoe UI", size=10, weight="bold"),
            command=lambda: self._banner_frame.grid_forget() if self._banner_frame else None,
        ).pack(side="right", padx=8, pady=4)

    def _build_split_workspace(self) -> None:
        workspace = ctk.CTkFrame(self, fg_color=WIN10["bg"], corner_radius=0)
        workspace.grid(row=4, column=0, sticky="nsew")
        workspace.grid_rowconfigure(0, weight=1)
        workspace.grid_columnconfigure(2, weight=1)

        # Left Navigation Pane (Quick Access + Vault Tree)
        self.sidebar = ctk.CTkScrollableFrame(
            workspace,
            fg_color=WIN10["sidebar_bg"],
            width=205,
            corner_radius=0,
            scrollbar_button_color="#DCDCDC",
            scrollbar_button_hover_color="#BEBEBE",
        )
        self.sidebar.grid(row=0, column=0, sticky="ns")

        v_div = ctk.CTkFrame(workspace, fg_color=WIN10["divider"], width=1, corner_radius=0)
        v_div.grid(row=0, column=1, sticky="ns")

        # Right Main Content Host
        self.content_host = ctk.CTkFrame(workspace, fg_color=WIN10["bg"], corner_radius=0)
        self.content_host.grid(row=0, column=2, sticky="nsew")
        self.content_host.grid_rowconfigure(0, weight=1)
        self.content_host.grid_columnconfigure(0, weight=1)

        # Tiles Scroll Frame
        self.tiles_scroll = ctk.CTkScrollableFrame(
            self.content_host,
            fg_color=WIN10["bg"],
            corner_radius=0,
            scrollbar_button_color="#D0D0D0",
            scrollbar_button_hover_color="#A8A8A8",
        )
        self.tiles_scroll.bind("<Button-1>", lambda e: self._clear_selection())
        self.tiles_scroll.bind("<Button-3>", self._on_empty_right_click)
        self.tiles_scroll.bind("<Configure>", self._on_content_resize)

        # Details Treeview Frame
        self.details_frame = ctk.CTkFrame(self.content_host, fg_color=WIN10["bg"], corner_radius=0)
        self._build_details_treeview()

    def _build_details_treeview(self) -> None:
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass

        style.configure(
            "Win10.Treeview",
            background="#FFFFFF",
            fieldbackground="#FFFFFF",
            foreground=WIN10["text"],
            rowheight=26,
            borderwidth=0,
            font=("Segoe UI", 10),
        )
        style.configure(
            "Win10.Treeview.Heading",
            background="#FFFFFF",
            foreground=WIN10["text_muted"],
            relief="flat",
            borderwidth=1,
            font=("Segoe UI", 9, "bold"),
        )
        style.map(
            "Win10.Treeview",
            background=[("selected", WIN10["item_select"])],
            foreground=[("selected", WIN10["text"])],
        )
        style.map(
            "Win10.Treeview.Heading",
            background=[("active", WIN10["chrome_bg"])],
        )

        vsb = ttk.Scrollbar(self.details_frame, orient="vertical")
        self.tree = ttk.Treeview(
            self.details_frame,
            style="Win10.Treeview",
            columns=("mtime", "type", "size"),
            show="tree headings",
            selectmode="extended",
            yscrollcommand=vsb.set,
        )
        vsb.config(command=self.tree.yview)

        self.tree.heading("#0", text="Name", anchor="w", command=lambda: self._set_sort("name"))
        self.tree.heading("mtime", text="Date modified", anchor="w", command=lambda: self._set_sort("mtime"))
        self.tree.heading("type", text="Type", anchor="w", command=lambda: self._set_sort("type"))
        self.tree.heading("size", text="Size", anchor="e", command=lambda: self._set_sort("size"))

        self.tree.column("#0", width=290, minwidth=160, stretch=True)
        self.tree.column("mtime", width=155, minwidth=110, stretch=False)
        self.tree.column("type", width=130, minwidth=90, stretch=False)
        self.tree.column("size", width=95, minwidth=70, anchor="e", stretch=False)

        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)
        self.tree.bind("<Double-1>", self._on_tree_double_click)
        self.tree.bind("<Button-3>", self._on_tree_right_click)
        self.tree.bind("<Return>", lambda e: self._open_selected())

    def _build_status_bar(self) -> None:
        top_border = ctk.CTkFrame(self, fg_color=WIN10["divider"], height=1, corner_radius=0)
        top_border.grid(row=5, column=0, sticky="new")

        status = ctk.CTkFrame(self, fg_color=WIN10["chrome_bg"], height=26, corner_radius=0)
        status.grid(row=5, column=0, sticky="ew", pady=(1, 0))
        status.grid_propagate(False)

        # Bottom-right view switcher buttons (pack right-aligned controls first so long status text never hides them)
        self.btn_mode_tiles = ctk.CTkButton(
            status,
            text="⊞",
            width=26,
            height=22,
            corner_radius=2,
            fg_color=WIN10["item_select"],
            hover_color=WIN10["tab_hover"],
            text_color=WIN10["text"],
            font=ctk.CTkFont(size=13),
            command=lambda: self._set_view_mode("tiles"),
        )
        self.btn_mode_tiles.pack(side="right", padx=(2, 8), pady=2)

        self.btn_mode_details = ctk.CTkButton(
            status,
            text="☰",
            width=26,
            height=22,
            corner_radius=2,
            fg_color="transparent",
            hover_color=WIN10["tab_hover"],
            text_color=WIN10["text"],
            font=ctk.CTkFont(size=12),
            command=lambda: self._set_view_mode("details"),
        )
        self.btn_mode_details.pack(side="right", padx=2, pady=2)

        self.btn_cancel_transfer = ctk.CTkButton(
            status,
            text="✕ Cancel",
            width=66,
            height=20,
            corner_radius=3,
            fg_color=WIN10["danger"],
            hover_color=WIN10["danger_hover"],
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Segoe UI", size=10, weight="bold"),
            command=lambda: self._cancel_transfer_cb() if self._cancel_transfer_cb else None,
        )

        self.lbl_item_count = ctk.CTkLabel(
            status,
            text="0 items",
            text_color=WIN10["text"],
            font=ctk.CTkFont(family="Segoe UI", size=11),
        )
        self.lbl_item_count.pack(side="left", padx=(10, 12))

        self.lbl_flush_badge = ctk.CTkLabel(
            status,
            text="✔ Safe to Unplug",
            text_color=WIN10["safe_green"],
            font=ctk.CTkFont(family="Segoe UI", size=10, weight="bold"),
        )
        self.lbl_flush_badge.pack(side="left", padx=6)

        self.lbl_transfer_status = ctk.CTkLabel(
            status,
            text="",
            text_color=WIN10["accent"],
            font=ctk.CTkFont(family="Segoe UI", size=10, weight="bold"),
            anchor="w",
        )
        self.lbl_transfer_status.pack(side="left", padx=10, fill="x", expand=True)

    def _build_context_menu(self) -> None:
        self.ctx_menu = tk.Menu(
            self,
            tearoff=0,
            bg="#FFFFFF",
            fg=WIN10["text"],
            activebackground=WIN10["item_hover"],
            activeforeground=WIN10["text"],
            relief="solid",
            bd=1,
        )
        self.ctx_menu.add_command(label="Open", command=self._open_selected)
        self.ctx_menu.add_command(label="Preview in RAM (Zero Disk)", command=self._preview_selected)
        self.ctx_menu.add_command(label="Export / Save to PC...", command=self._export_selected)
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="New Folder", command=self._prompt_new_folder)
        self.ctx_menu.add_command(label="Copy (Ctrl+C)", command=self._copy_selected)
        self.ctx_menu.add_command(label="Cut (Ctrl+X)", command=self._cut_selected)
        self.ctx_menu.add_command(label="Paste Here (Ctrl+V)", command=self._paste_here)
        self.ctx_menu.add_command(label="Move to Folder...", command=self._move_selected_dialog)
        self.ctx_menu.add_command(label="Rename (F2)", command=self._rename_selected)
        self.ctx_menu.add_command(label="Delete (Del)", command=self._delete_selected)
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="Properties", command=self._show_properties)

    # ================= NAVIGATION & DATA LOADING =================
    def navigate_to(self, rel_path: str, record_history: bool = True) -> None:
        rel_path = rel_path.strip("/")
        if record_history and rel_path != self.current_path:
            self.history_back.append(self.current_path)
            self.history_forward.clear()
        self.current_path = rel_path
        self._selected_paths.clear()
        self.var_search.set("")
        self.refresh_view()

    def go_back(self) -> None:
        if not self.history_back:
            return
        self.history_forward.append(self.current_path)
        prev = self.history_back.pop()
        self.navigate_to(prev, record_history=False)

    def go_forward(self) -> None:
        if not self.history_forward:
            return
        self.history_back.append(self.current_path)
        nxt = self.history_forward.pop()
        self.navigate_to(nxt, record_history=False)

    def go_up(self) -> None:
        if not self.current_path:
            return
        parent = os.path.dirname(self.current_path.rstrip("/")).replace("\\", "/")
        self.navigate_to(parent)

    def refresh_view(self) -> None:
        if self.get_change_token_cb:
            try:
                self._last_change_token = self.get_change_token_cb()
            except Exception:
                pass
        try:
            self._entries = list(self.list_entries_cb(self.current_path))
        except Exception as e:
            print(f"[Explorer Refresh Error] {e}", file=sys.stderr)
            self._entries = []

        # If current folder was deleted/renamed externally, fall back to nearest ancestor
        if self.current_path and not self._entries:
            try:
                known_dirs = {d.strip("/") for d in self.list_folders_tree_cb() if d.strip("/")}
                if self.current_path not in known_dirs:
                    parent = self.current_path
                    while parent and parent not in known_dirs:
                        parent = os.path.dirname(parent).replace("\\", "/").strip("/")
                    self.current_path = parent
                    self._entries = list(self.list_entries_cb(self.current_path))
            except Exception:
                pass

        self._update_nav_buttons()
        self._render_breadcrumbs()
        self._render_sidebar()
        self._apply_search_filter()

    def _update_nav_buttons(self) -> None:
        self.btn_back.configure(
            state="normal" if self.history_back else "disabled",
            text_color=WIN10["text"] if self.history_back else "#B0B0B0",
        )
        self.btn_forward.configure(
            state="normal" if self.history_forward else "disabled",
            text_color=WIN10["text"] if self.history_forward else "#B0B0B0",
        )
        self.btn_up.configure(
            state="normal" if self.current_path else "disabled",
            text_color=WIN10["text"] if self.current_path else "#B0B0B0",
        )

    def _render_breadcrumbs(self) -> None:
        for w in self.breadcrumb_container.winfo_children():
            w.destroy()

        # Leading star/drive icon
        lead_icon = self.icons.get_ctk("quick_star" if not self.current_path else "folder", size=16)
        ctk.CTkLabel(self.breadcrumb_container, image=lead_icon, text="").pack(side="left", padx=(2, 4))

        segments: List[Tuple[str, str]] = [(self.vault_label, "")]
        if self.current_path:
            acc = []
            for part in self.current_path.split("/"):
                if not part:
                    continue
                acc.append(part)
                segments.append((part, "/".join(acc)))

        for idx, (label, path_target) in enumerate(segments):
            if idx > 0:
                ctk.CTkLabel(
                    self.breadcrumb_container,
                    text="›",
                    text_color=WIN10["text_muted"],
                    font=ctk.CTkFont(size=13),
                ).pack(side="left", padx=2)

            btn = ctk.CTkButton(
                self.breadcrumb_container,
                text=label,
                height=22,
                width=max(24, len(label) * 7 + 12),
                corner_radius=2,
                fg_color="transparent",
                hover_color=WIN10["tab_hover"],
                text_color=WIN10["text"],
                font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold" if idx == len(segments) - 1 else "normal"),
                command=lambda p=path_target: self.navigate_to(p),
            )
            btn.pack(side="left")

    def _render_sidebar(self) -> None:
        for w in self.sidebar.winfo_children():
            w.destroy()

        # Quick access section header
        qa_hdr = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        qa_hdr.pack(fill="x", padx=8, pady=(10, 4))
        ctk.CTkLabel(qa_hdr, image=self.icons.get_ctk("quick_star", size=16), text="").pack(side="left", padx=(2, 6))
        ctk.CTkLabel(
            qa_hdr,
            text="Quick access",
            text_color=WIN10["text"],
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
        ).pack(side="left")

        # Root shortcut
        self._add_sidebar_item("Vault Root", "", icon_kind="vault_drive", pinned=True)

        # Dynamically include top-level vault folders under Quick access
        try:
            all_dirs = sorted(set(d.strip("/") for d in self.list_folders_tree_cb() if d.strip("/")))
        except Exception:
            all_dirs = []

        top_dirs = [d for d in all_dirs if "/" not in d]
        for folder in top_dirs[:6]:
            self._add_sidebar_item(folder, folder, icon_kind="folder", pinned=True)

        # Divider + Crypton Tree
        ctk.CTkFrame(self.sidebar, fg_color=WIN10["divider"], height=1).pack(fill="x", padx=10, pady=8)

        drive_hdr = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        drive_hdr.pack(fill="x", padx=8, pady=(2, 4))
        ctk.CTkLabel(drive_hdr, image=self.icons.get_ctk("vault_drive", size=16), text="").pack(side="left", padx=(2, 6))
        ctk.CTkLabel(
            drive_hdr,
            text=self.vault_label,
            text_color=WIN10["text"],
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
        ).pack(side="left")

        for folder_path in all_dirs:
            depth = folder_path.count("/")
            name = folder_path.split("/")[-1]
            self._add_sidebar_item(name, folder_path, icon_kind="folder", indent=10 + depth * 12)

    def _add_sidebar_item(
        self,
        label: str,
        target_path: str,
        icon_kind: str = "folder",
        indent: int = 12,
        pinned: bool = False,
    ) -> None:
        is_active = self.current_path == target_path
        row = ctk.CTkFrame(
            self.sidebar,
            fg_color=WIN10["item_select"] if is_active else "transparent",
            corner_radius=2,
            height=26,
            cursor="hand2",
        )
        row.pack(fill="x", padx=4, pady=1)
        row.pack_propagate(False)

        icon_lbl = ctk.CTkLabel(row, image=self.icons.get_ctk(icon_kind, size=16), text="")
        icon_lbl.pack(side="left", padx=(indent, 6))

        txt_lbl = ctk.CTkLabel(
            row,
            text=label,
            text_color=WIN10["text"],
            font=ctk.CTkFont(family="Segoe UI", size=11),
            anchor="w",
        )
        txt_lbl.pack(side="left", fill="x", expand=True)

        if pinned:
            pin_lbl = ctk.CTkLabel(row, image=self.icons.get_ctk("pin", size=12), text="")
            pin_lbl.pack(side="right", padx=6)

        for widget in (row, icon_lbl, txt_lbl):
            widget.bind("<Button-1>", lambda _e, p=target_path: self.navigate_to(p))
            widget.bind(
                "<Enter>",
                lambda _e, r=row, a=is_active: r.configure(fg_color=WIN10["item_select"] if a else WIN10["item_hover"]),
            )
            widget.bind(
                "<Leave>",
                lambda _e, r=row, a=is_active: r.configure(fg_color=WIN10["item_select"] if a else "transparent"),
            )

    def _apply_search_filter(self) -> None:
        valid_paths = {e.rel_path for e in self._entries}
        self._selected_paths &= valid_paths

        q = self.var_search.get().strip().lower()
        self.btn_clear_search.configure(text="×" if q else "🔍")

        entries = list(self._entries)
        if q:
            entries = [e for e in entries if q in e.name.lower()]

        # Sort folders first, then files using current sort key
        dirs = [e for e in entries if e.is_dir]
        files = [e for e in entries if not e.is_dir]

        def sort_fn(e: VaultEntry):
            if self.sort_key == "size":
                return (e.size, e.name.lower())
            if self.sort_key == "mtime":
                return (e.mtime, e.name.lower())
            if self.sort_key == "type":
                return (e.item_type.lower(), e.name.lower())
            return e.name.lower()

        dirs.sort(key=sort_fn, reverse=self.sort_reverse)
        files.sort(key=sort_fn, reverse=self.sort_reverse)
        self._filtered_entries = dirs + files

        self._render_main_pane()
        self._update_status_counts()

    def _clear_or_focus_search(self) -> None:
        if self.var_search.get():
            self.var_search.set("")
        else:
            self.entry_search.focus_set()

    def _set_view_mode(self, mode: str) -> None:
        self.view_mode = mode
        self.btn_mode_tiles.configure(fg_color=WIN10["item_select"] if mode == "tiles" else "transparent")
        self.btn_mode_details.configure(fg_color=WIN10["item_select"] if mode == "details" else "transparent")
        if self.active_ribbon_tab == "View":
            self._render_ribbon_contents()
        self._render_main_pane()

    def _set_sort(self, key: str) -> None:
        if self.sort_key == key:
            self.sort_reverse = not self.sort_reverse
        else:
            self.sort_key = key
            self.sort_reverse = False
        self._apply_search_filter()

    # ================= CONTENT RENDERING (TILES & DETAILS) =================
    def _render_main_pane(self) -> None:
        if self.view_mode == "details":
            self.tiles_scroll.grid_forget()
            self.details_frame.grid(row=0, column=0, sticky="nsew")
            self._render_details_rows()
        else:
            self.details_frame.grid_forget()
            self.tiles_scroll.grid(row=0, column=0, sticky="nsew")
            self._render_tiles_grid()

    def _compute_tile_columns(self) -> int:
        w = max(self.content_host.winfo_width(), 520)
        return max(1, (w - 36) // 230)

    def _on_content_resize(self, _event=None) -> None:
        if self.view_mode != "tiles":
            return
        cols = self._compute_tile_columns()
        if cols != self._last_grid_cols:
            if self._resize_after_id:
                try:
                    self.after_cancel(self._resize_after_id)
                except Exception:
                    pass
            self._resize_after_id = self.after(60, self._render_tiles_grid)

    def _render_tiles_grid(self) -> None:
        self._resize_after_id = None
        if not self.winfo_exists():
            return
        for w in self.tiles_scroll.winfo_children():
            w.destroy()
        self._tile_widgets.clear()

        cols = self._compute_tile_columns()
        self._last_grid_cols = cols

        if not self._filtered_entries:
            empty_msg = "No files match your search." if self.var_search.get().strip() else "This folder is empty."
            lbl_empty = ctk.CTkLabel(
                self.tiles_scroll,
                text=empty_msg,
                text_color=WIN10["text_muted"],
                font=ctk.CTkFont(family="Segoe UI", size=12),
            )
            lbl_empty.pack(pady=40)
            lbl_empty.bind("<Button-1>", lambda _e: self._clear_selection())
            lbl_empty.bind("<Button-3>", self._on_empty_right_click)
            return

        dirs = [e for e in self._filtered_entries if e.is_dir]
        files = [e for e in self._filtered_entries if not e.is_dir]

        if dirs:
            self._render_tile_group(f"Folders ({len(dirs)})", dirs, cols)
        if files:
            self._render_tile_group(f"Files ({len(files)})", files, cols)

    def _render_tile_group(self, heading: str, items: List[VaultEntry], cols: int) -> None:
        hdr_row = ctk.CTkFrame(self.tiles_scroll, fg_color="transparent")
        hdr_row.pack(fill="x", padx=12, pady=(10, 4))
        hdr_row.bind("<Button-1>", lambda _e: self._clear_selection())
        hdr_row.bind("<Button-3>", self._on_empty_right_click)

        hdr_lbl = ctk.CTkLabel(
            hdr_row,
            text=f"⌄  {heading}",
            text_color="#1D4E89",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
        )
        hdr_lbl.pack(side="left", padx=(0, 10))
        hdr_lbl.bind("<Button-1>", lambda _e: self._clear_selection())
        hdr_lbl.bind("<Button-3>", self._on_empty_right_click)

        hdr_div = ctk.CTkFrame(hdr_row, fg_color=WIN10["divider"], height=1)
        hdr_div.pack(side="left", fill="x", expand=True, pady=2)
        hdr_div.bind("<Button-1>", lambda _e: self._clear_selection())
        hdr_div.bind("<Button-3>", self._on_empty_right_click)

        grid_box = ctk.CTkFrame(self.tiles_scroll, fg_color="transparent")
        grid_box.pack(fill="x", padx=16, pady=(2, 8))
        grid_box.bind("<Button-1>", lambda _e: self._clear_selection())
        grid_box.bind("<Button-3>", self._on_empty_right_click)
        for c in range(cols):
            grid_box.grid_columnconfigure(c, weight=1, uniform="tilecol")

        for idx, entry in enumerate(items):
            r, c = divmod(idx, cols)
            card = self._build_tile_card(grid_box, entry)
            card.grid(row=r, column=c, sticky="ew", padx=5, pady=4)

    def _build_tile_card(self, parent, entry: VaultEntry) -> ctk.CTkFrame:
        selected = entry.rel_path in self._selected_paths
        card = ctk.CTkFrame(
            parent,
            fg_color=WIN10["item_select"] if selected else WIN10["bg"],
            border_width=1,
            border_color=WIN10["item_select_border"] if selected else WIN10["bg"],
            corner_radius=3,
            height=64,
            cursor="hand2",
        )
        card.pack_propagate(False)
        self._tile_widgets[entry.rel_path] = card

        icon_lbl = ctk.CTkLabel(card, image=self.icons.get_ctk(entry.icon_kind, size=40), text="")
        icon_lbl.pack(side="left", padx=(8, 10), pady=8)

        text_box = ctk.CTkFrame(card, fg_color="transparent")
        text_box.pack(side="left", fill="both", expand=True, pady=8, padx=(0, 6))

        disp_name = entry.name if len(entry.name) <= 22 else entry.name[:19] + "..."
        lbl_name = ctk.CTkLabel(
            text_box,
            text=disp_name,
            text_color=WIN10["text"],
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold" if entry.is_dir else "normal"),
            anchor="w",
        )
        lbl_name.pack(fill="x")

        is_webdav_oversized = (
            not entry.is_dir
            and self.webdav_limit_bytes is not None
            and entry.size > self.webdav_limit_bytes
        )
        if entry.is_dir:
            sub_line = f"{entry.item_count} items"
        elif is_webdav_oversized:
            sub_line = f"{format_size(entry.size)}  •  Open in Crypton GUI"
        else:
            sub_line = f"{entry.item_type}  •  {format_size(entry.size)}"
        lbl_sub = ctk.CTkLabel(
            text_box,
            text=sub_line,
            text_color=WIN10["warn_amber"] if is_webdav_oversized else WIN10["text_muted"],
            font=ctk.CTkFont(family="Segoe UI", size=10),
            anchor="w",
        )
        lbl_sub.pack(fill="x")

        # Mouse interactions across card + child labels
        for w in (card, icon_lbl, text_box, lbl_name, lbl_sub):
            w.bind("<Button-1>", lambda e, ent=entry: self._on_tile_click(e, ent))
            w.bind("<Double-Button-1>", lambda _e, ent=entry: self._activate_entry(ent))
            w.bind("<Button-3>", lambda e, ent=entry: self._on_tile_right_click(e, ent))
            w.bind("<Enter>", lambda _e, ent=entry: self._hover_tile(ent, True))
            w.bind("<Leave>", lambda _e, ent=entry: self._hover_tile(ent, False))

        return card

    def _hover_tile(self, entry: VaultEntry, entering: bool) -> None:
        card = self._tile_widgets.get(entry.rel_path)
        if not card:
            return
        selected = entry.rel_path in self._selected_paths
        if selected:
            card.configure(fg_color=WIN10["item_select"], border_color=WIN10["item_select_border"])
        elif entering:
            card.configure(fg_color=WIN10["item_hover"], border_color=WIN10["item_hover_border"])
        else:
            card.configure(fg_color=WIN10["bg"], border_color=WIN10["bg"])

    def _sync_tile_styles(self) -> None:
        for rel, card in self._tile_widgets.items():
            sel = rel in self._selected_paths
            card.configure(
                fg_color=WIN10["item_select"] if sel else WIN10["bg"],
                border_color=WIN10["item_select_border"] if sel else WIN10["bg"],
            )

    def _focus_pane(self) -> None:
        try:
            if self.view_mode == "details" and hasattr(self, "tree"):
                self.tree.focus_set()
            elif hasattr(self, "tiles_scroll"):
                self.tiles_scroll._parent_canvas.focus_set()
        except Exception:
            pass

    def _on_tile_click(self, event, entry: VaultEntry) -> str:
        self._focus_pane()
        ctrl = bool(event.state & 0x4)
        if ctrl:
            if entry.rel_path in self._selected_paths:
                self._selected_paths.discard(entry.rel_path)
            else:
                self._selected_paths.add(entry.rel_path)
        else:
            self._selected_paths = {entry.rel_path}
        self._sync_tile_styles()
        self._update_status_counts()
        return "break"

    def _on_tile_right_click(self, event, entry: VaultEntry) -> str:
        self._focus_pane()
        if entry.rel_path not in self._selected_paths:
            self._selected_paths = {entry.rel_path}
            self._sync_tile_styles()
            self._update_status_counts()
        self._popup_context_menu(event)
        return "break"

    def _clear_selection(self) -> None:
        self._focus_pane()
        if not self._selected_paths:
            return
        self._selected_paths.clear()
        if self.view_mode == "tiles":
            self._sync_tile_styles()
        else:
            self.tree.selection_remove(self.tree.selection())
        self._update_status_counts()

    def _select_all(self) -> None:
        self._selected_paths = {e.rel_path for e in self._filtered_entries}
        if self.view_mode == "tiles":
            self._sync_tile_styles()
        else:
            self.tree.selection_set(list(self._tree_id_to_entry.keys()))
        self._update_status_counts()

    # ================= DETAILS TREEVIEW HANDLERS =================
    def _render_details_rows(self) -> None:
        for row_id in self.tree.get_children():
            self.tree.delete(row_id)
        self._tree_id_to_entry.clear()

        for entry in self._filtered_entries:
            icon = self.icons.get_tk(entry.icon_kind, size=18)
            size_str = "" if entry.is_dir else format_size(entry.size)
            item_id = self.tree.insert(
                "",
                "end",
                text=f" {entry.name}",
                image=icon,
                values=(format_mtime(entry.mtime), entry.item_type, size_str),
            )
            self._tree_id_to_entry[item_id] = entry
            if entry.rel_path in self._selected_paths:
                self.tree.selection_add(item_id)

    def _on_tree_select(self, _event=None) -> None:
        self._selected_paths = {
            self._tree_id_to_entry[iid].rel_path
            for iid in self.tree.selection()
            if iid in self._tree_id_to_entry
        }
        self._update_status_counts()

    def _on_tree_double_click(self, _event=None) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        entry = self._tree_id_to_entry.get(sel[0])
        if entry:
            self._activate_entry(entry)

    def _on_tree_right_click(self, event) -> None:
        row_id = self.tree.identify_row(event.y)
        if row_id:
            if row_id not in self.tree.selection():
                self.tree.selection_set(row_id)
                self._on_tree_select()
        self._popup_context_menu(event)

    # ================= ACTIONS & TELEMETRY =================
    def _get_selected_entries(self) -> List[VaultEntry]:
        return [e for e in self._filtered_entries if e.rel_path in self._selected_paths]

    def _activate_entry(self, entry: VaultEntry) -> None:
        if entry.is_dir:
            self.navigate_to(entry.rel_path)
        elif self.on_open_file:
            self.on_open_file(entry)

    def _open_selected(self) -> None:
        sel = self._get_selected_entries()
        if not sel:
            return
        if len(sel) == 1:
            self._activate_entry(sel[0])
        elif self.on_open_file:
            for item in sel:
                if not item.is_dir:
                    self.on_open_file(item)

    def _export_selected(self) -> None:
        sel = self._get_selected_entries()
        if not sel:
            messagebox.showinfo("Export", "Select at least one file or folder first.")
            return
        if self.on_export_entries:
            self.on_export_entries(sel)

    def _prompt_new_folder(self) -> None:
        if self.read_only:
            return
        name = simpledialog.askstring("New Folder", "Enter new folder name:", parent=self)
        if not name or not name.strip():
            return
        clean = name.strip()
        if not is_valid_entry_name(clean):
            messagebox.showwarning("Invalid Name", 'Folder name cannot be empty, "."/"..", or contain <>:"/\\|?*.')
            return
        if self.on_new_folder:
            self.on_new_folder(self.current_path, clean)

    def _rename_selected(self) -> None:
        if self.read_only:
            return
        sel = self._get_selected_entries()
        if len(sel) != 1:
            messagebox.showinfo("Rename", "Please select a single file or folder to rename.")
            return
        entry = sel[0]
        new_name = simpledialog.askstring("Rename", f"Rename '{entry.name}' to:", initialvalue=entry.name, parent=self)
        if new_name and new_name.strip() and new_name.strip() != entry.name:
            clean = new_name.strip()
            if not is_valid_entry_name(clean):
                messagebox.showwarning("Invalid Name", 'Name cannot be "."/".." or contain <>:"/\\|?*.')
                return
            if self.on_rename_entry:
                self.on_rename_entry(entry, clean)

    def _preview_selected(self) -> None:
        sel = self._get_selected_entries()
        if len(sel) != 1 or sel[0].is_dir:
            messagebox.showinfo("Preview in RAM", "Please select a single file to preview.")
            return
        if self.on_preview_file:
            self.on_preview_file(sel[0])

    def _copy_selected(self) -> None:
        if self.read_only or not self.on_copy_entries:
            return
        sel = self._get_selected_entries()
        if not sel:
            return
        self._copy_entries = list(sel)
        self._cut_entries.clear()
        if self.active_ribbon_tab == "Home":
            self._render_ribbon_contents()
        self.set_transfer_status(f"Copied {len(sel)} item(s) — navigate to destination and press Ctrl+V to paste a copy")

    def _cut_selected(self) -> None:
        if self.read_only:
            return
        sel = self._get_selected_entries()
        if not sel:
            return
        self._cut_entries = list(sel)
        self._copy_entries.clear()
        if self.active_ribbon_tab == "Home":
            self._render_ribbon_contents()
        self.set_transfer_status(f"Cut {len(sel)} item(s) — navigate to destination and press Ctrl+V to move")

    def _paste_here(self) -> None:
        if self.read_only:
            return
        if self._copy_entries and self.on_copy_entries:
            items = list(self._copy_entries)
            self.on_copy_entries(items, self.current_path)
            return
        if not self._cut_entries or not self.on_move_entries:
            return
        items = list(self._cut_entries)
        self._cut_entries.clear()
        if self.active_ribbon_tab == "Home":
            self._render_ribbon_contents()
        self.set_transfer_status(None)
        self.on_move_entries(items, self.current_path)

    def _move_selected_dialog(self) -> None:
        if self.read_only or not self.on_move_entries:
            return
        sel = self._get_selected_entries()
        if not sel:
            messagebox.showinfo("Move", "Select one or more files or folders to move.")
            return

        selected_dirs = {e.rel_path for e in sel if e.is_dir}
        all_dirs = []
        try:
            for d in sorted(set(self.list_folders_tree_cb())):
                clean = d.strip("/")
                if not clean:
                    continue
                if any(clean == sd or clean.startswith(sd + "/") for sd in selected_dirs):
                    continue
                all_dirs.append(clean)
        except Exception:
            pass

        dlg = ctk.CTkToplevel(self)
        dlg.title("Move Items to Folder")
        dlg.geometry("380x190")
        dlg.resizable(False, False)
        dlg.transient(self.winfo_toplevel())
        dlg.grab_set()

        ctk.CTkLabel(
            dlg,
            text=f"Move {len(sel)} selected item(s) into:",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
        ).pack(padx=16, pady=(16, 8), anchor="w")

        choices = ["Vault Root (/)"] + [f"/{d}" for d in all_dirs]
        var_choice = tk.StringVar(value=f"/{self.current_path}" if self.current_path else "Vault Root (/)")
        opt = ctk.CTkOptionMenu(dlg, values=choices, variable=var_choice, width=340, height=32)
        opt.pack(padx=16, pady=6)

        btn_row = ctk.CTkFrame(dlg, fg_color="transparent")
        btn_row.pack(fill="x", padx=16, pady=(14, 12))

        def _confirm():
            picked = var_choice.get()
            target_dir = "" if picked == "Vault Root (/)" else picked.strip("/")
            dlg.destroy()
            self.on_move_entries(sel, target_dir)

        ctk.CTkButton(btn_row, text="Move Here", width=110, height=32, command=_confirm).pack(side="right", padx=(8, 0))
        ctk.CTkButton(
            btn_row,
            text="Cancel",
            width=90,
            height=32,
            fg_color="transparent",
            border_width=1,
            text_color=WIN10["text"],
            command=dlg.destroy,
        ).pack(side="right")

    def _delete_selected(self) -> None:
        if self.read_only:
            return
        sel = self._get_selected_entries()
        if not sel:
            return
        if self.on_delete_entries:
            self.on_delete_entries(sel)

    def _show_properties(self) -> None:
        sel = self._get_selected_entries()
        if not sel:
            total = sum(e.size for e in self._filtered_entries if not e.is_dir)
            messagebox.showinfo(
                "Folder Properties",
                f"Location: /{self.current_path}\nItems shown: {len(self._filtered_entries)}\nFiles total size: {format_size(total)}",
            )
            return
        e = sel[0]
        details = (
            f"Name: {e.name}\n"
            f"Vault Path: /{e.rel_path}\n"
            f"Type: {e.item_type}\n"
            f"Size: {format_size(e.size)} ({e.size:,} bytes)\n"
            f"Modified: {format_mtime(e.mtime) or 'N/A'}"
        )
        messagebox.showinfo(f"{e.name} Properties", details)

    def _on_empty_right_click(self, event) -> str:
        self._clear_selection()
        self._popup_context_menu(event)
        return "break"

    def _bind_shortcuts(self) -> None:
        top = self.winfo_toplevel()

        def _is_typing() -> bool:
            w = top.focus_get()
            if w is None:
                return False
            try:
                if w.winfo_toplevel() != top:
                    return True
            except Exception:
                pass
            return isinstance(w, (tk.Entry, ttk.Entry, tk.Text))

        def _guard(fn, allow_native_button: bool = True):
            def _handler(_event):
                if not self.winfo_exists() or _is_typing():
                    return None
                if not allow_native_button and isinstance(top.focus_get(), (tk.Button, ttk.Button)):
                    return None
                fn()
                return "break"
            return _handler

        bindings = [
            ("<F5>", _guard(self.refresh_view)),
            ("<F2>", _guard(self._rename_selected)),
            ("<Delete>", _guard(self._delete_selected)),
            ("<BackSpace>", _guard(self.go_up)),
            ("<Control-a>", _guard(self._select_all)),
            ("<Control-A>", _guard(self._select_all)),
            ("<Control-c>", _guard(self._copy_selected)),
            ("<Control-C>", _guard(self._copy_selected)),
            ("<Control-x>", _guard(self._cut_selected)),
            ("<Control-X>", _guard(self._cut_selected)),
            ("<Control-v>", _guard(self._paste_here)),
            ("<Control-V>", _guard(self._paste_here)),
            ("<Return>", _guard(self._open_selected, allow_native_button=False)),
        ]
        for seq, cb in bindings:
            func_id = top.bind(seq, cb, add="+")
            if func_id:
                self._top_shortcut_bindings.append((seq, func_id))
            self.tree.bind(seq, cb)

    def _popup_context_menu(self, event) -> None:
        sel = self._get_selected_entries()
        has_sel = len(sel) > 0
        single_sel = len(sel) == 1
        can_preview = (
            single_sel
            and (not sel[0].is_dir)
            and bool(self.on_preview_file)
            and is_previewable_filename(sel[0].name)
        )
        can_paste = (bool(self._copy_entries) and bool(self.on_copy_entries)) or (
            bool(self._cut_entries) and bool(self.on_move_entries)
        )
        self.ctx_menu.entryconfigure("Open", state="normal" if has_sel else "disabled")
        self.ctx_menu.entryconfigure("Preview in RAM (Zero Disk)", state="normal" if can_preview else "disabled")
        self.ctx_menu.entryconfigure("Export / Save to PC...", state="normal" if has_sel else "disabled")
        self.ctx_menu.entryconfigure("New Folder", state="disabled" if self.read_only else "normal")
        self.ctx_menu.entryconfigure("Copy (Ctrl+C)", state="normal" if (has_sel and self.on_copy_entries and not self.read_only) else "disabled")
        self.ctx_menu.entryconfigure("Cut (Ctrl+X)", state="normal" if (has_sel and not self.read_only) else "disabled")
        self.ctx_menu.entryconfigure(
            "Paste Here (Ctrl+V)",
            state="normal" if (can_paste and not self.read_only) else "disabled",
        )
        self.ctx_menu.entryconfigure(
            "Move to Folder...",
            state="normal" if (has_sel and self.on_move_entries and not self.read_only) else "disabled",
        )
        self.ctx_menu.entryconfigure("Rename (F2)", state="normal" if (single_sel and not self.read_only) else "disabled")
        self.ctx_menu.entryconfigure("Delete (Del)", state="normal" if (has_sel and not self.read_only) else "disabled")
        self.ctx_menu.tk_popup(event.x_root, event.y_root)

    def select_and_focus(self, rel_path: str) -> None:
        """Navigate to the item's folder and highlight the target file."""
        clean = rel_path.strip("/").replace("\\", "/")
        parent = os.path.dirname(clean).replace("\\", "/").strip("/")
        if parent != self.current_path:
            self.navigate_to(parent)
        self._selected_paths = {clean}
        if self.view_mode == "tiles":
            self._sync_tile_styles()
        else:
            for iid, ent in self._tree_id_to_entry.items():
                if ent.rel_path == clean:
                    self.tree.selection_set(iid)
                    self.tree.see(iid)
                    break
        self._update_status_counts()

    def set_transfer_status(
        self,
        message: Optional[str],
        cancel_cb: Optional[Callable[[], None]] = None,
    ) -> None:
        """Update bottom-bar live import/export/open status text and optional Cancel CTA."""
        self._cancel_transfer_cb = cancel_cb if (message and cancel_cb) else None
        if hasattr(self, "btn_cancel_transfer") and self.btn_cancel_transfer.winfo_exists():
            if self._cancel_transfer_cb is not None:
                if not self.btn_cancel_transfer.winfo_manager():
                    self.btn_cancel_transfer.pack(side="right", padx=(4, 6), pady=3)
            elif self.btn_cancel_transfer.winfo_manager():
                self.btn_cancel_transfer.pack_forget()
        if hasattr(self, "lbl_transfer_status") and self.lbl_transfer_status.winfo_exists():
            self.lbl_transfer_status.configure(text=message or "")

    def _update_status_counts(self) -> None:
        total = len(self._filtered_entries)
        sel = self._get_selected_entries()
        text = f"{total} item{'s' if total != 1 else ''}"
        if sel:
            sel_bytes = sum(e.size for e in sel if not e.is_dir)
            size_part = f" ({format_size(sel_bytes)})" if sel_bytes > 0 else ""
            text += f"   |   {len(sel)} item{'s' if len(sel) != 1 else ''} selected{size_part}"
        self.lbl_item_count.configure(text=text)

    def _start_flush_polling(self) -> None:
        if self._poll_job:
            try:
                self.after_cancel(self._poll_job)
            except Exception:
                pass
        self._poll_flush_status()

    def _poll_flush_status(self) -> None:
        if not self.winfo_exists() or (not self.get_flush_status_cb and not self.get_change_token_cb):
            return
        try:
            if self.get_change_token_cb:
                tok = self.get_change_token_cb()
                if tok != self._last_change_token:
                    self.refresh_view()
            if self.get_flush_status_cb:
                st = self.get_flush_status_cb()
                if st.get("is_flushing", False):
                    pct = st.get("progress_pct", 0.0)
                    rem = st.get("pending_chunks", 0)
                    state_tok = ("flushing", int(pct), rem)
                    if state_tok != self._last_flush_badge_state:
                        self._last_flush_badge_state = state_tok
                        self.lbl_flush_badge.configure(
                            text=f"⚡ Flushing to USB: {pct:.0f}% ({rem} chunks) — DO NOT UNPLUG",
                            text_color=WIN10["danger"],
                        )
                else:
                    if self._last_flush_badge_state != ("idle",):
                        self._last_flush_badge_state = ("idle",)
                        self.lbl_flush_badge.configure(
                            text="✔ All Data Flushed — Safe to Lock / Unplug",
                            text_color=WIN10["safe_green"],
                        )
        except Exception:
            pass
        self._poll_job = self.after(400, self._poll_flush_status)

    def destroy(self) -> None:
        try:
            top = self.winfo_toplevel()
            for seq, func_id in getattr(self, "_top_shortcut_bindings", []):
                try:
                    top.unbind(seq, func_id)
                except Exception:
                    pass
            self._top_shortcut_bindings.clear()
        except Exception:
            pass
        for attr in ("_poll_job", "_resize_after_id"):
            job = getattr(self, attr, None)
            if job:
                try:
                    self.after_cancel(job)
                except Exception:
                    pass
                setattr(self, attr, None)
        super().destroy()


# ================= STANDALONE VISUAL PREVIEW HARNESS =================
def _create_demo_data() -> Tuple[Dict[str, dict], set[str]]:
    """Build realistic mock manifest entries for standalone UI testing."""
    now = time.time()
    files = {
        "Documents/Semester_Report.pdf": {"size": 4_250_000, "mtime": now - 3600},
        "Documents/Notes.txt": {"size": 14_820, "mtime": now - 7200},
        "Documents/Budget.xlsx": {"size": 248_900, "mtime": now - 86400},
        "Downloads/Lecture_Recording_4K.mp4": {"size": 2_480_000_000, "mtime": now - 1200},
        "Downloads/Crypton_Source_Backup.zip": {"size": 92_400_000, "mtime": now - 5400},
        "Pictures/Architecture_Diagram.png": {"size": 2_840_000, "mtime": now - 14400},
        "Pictures/Lab_Setup.jpg": {"size": 5_120_000, "mtime": now - 40000},
        "Desktop/main.rs": {"size": 8_420, "mtime": now - 600},
        "Project Files/Crypton/Design_Spec.pdf": {"size": 1_850_000, "mtime": now - 3000},
        "Vault_Keys_Backup.txt": {"size": 2_048, "mtime": now - 500},
        "Presentation_Video.mkv": {"size": 780_500_000, "mtime": now - 9000},
    }
    folders = {"Documents", "Downloads", "Pictures", "Desktop", "Project Files", "Project Files/Crypton"}
    return files, folders


def launch_demo_explorer() -> None:
    """Launch standalone Windows 10 File Explorer preview without touching vault data."""
    ctk.set_appearance_mode("Light")
    root = ctk.CTk()
    root.title("Crypton Vault — File Explorer Preview")
    root.geometry("960x600")
    root.minsize(720, 460)

    demo_files, demo_folders = _create_demo_data()

    def list_entries(rel_dir: str) -> List[VaultEntry]:
        prefix = (rel_dir.strip("/") + "/") if rel_dir.strip("/") else ""
        subdirs: Dict[str, int] = {}
        entries: List[VaultEntry] = []

        for f_path, meta in demo_files.items():
            if not f_path.startswith(prefix):
                continue
            rem = f_path[len(prefix):]
            if "/" in rem:
                top = rem.split("/")[0]
                subdirs[top] = subdirs.get(top, 0) + 1
            else:
                ftype, ikind = infer_file_meta(rem)
                entries.append(
                    VaultEntry(
                        name=rem,
                        rel_path=f_path,
                        is_dir=False,
                        size=meta["size"],
                        mtime=meta["mtime"],
                        item_type=ftype,
                        icon_kind=ikind,
                    )
                )

        for folder in demo_folders:
            if not folder.startswith(prefix):
                continue
            rem = folder[len(prefix):]
            if rem and "/" not in rem and rem not in subdirs:
                subdirs[rem] = 0

        for dname, count in subdirs.items():
            dpath = f"{prefix}{dname}"
            entries.append(
                VaultEntry(
                    name=dname,
                    rel_path=dpath,
                    is_dir=True,
                    item_count=count,
                    item_type="File folder",
                    icon_kind="folder",
                )
            )
        return entries

    def handle_new_folder(parent: str, name: str) -> None:
        full = f"{parent}/{name}".strip("/")
        demo_folders.add(full)
        explorer.refresh_view()

    def handle_delete(items: List[VaultEntry]) -> None:
        if not messagebox.askyesno("Confirm Delete", f"Delete {len(items)} selected item(s) in preview?"):
            return
        for item in items:
            if item.is_dir:
                demo_folders.discard(item.rel_path)
                for fp in [k for k in demo_files if k.startswith(item.rel_path + "/")]:
                    demo_files.pop(fp, None)
            else:
                demo_files.pop(item.rel_path, None)
        explorer.refresh_view()

    def handle_rename(entry: VaultEntry, new_name: str) -> None:
        parent = os.path.dirname(entry.rel_path).replace("\\", "/")
        new_rel = f"{parent}/{new_name}".strip("/")
        if entry.is_dir:
            if entry.rel_path in demo_folders:
                demo_folders.discard(entry.rel_path)
            demo_folders.add(new_rel)
            for fp in [k for k in list(demo_files.keys()) if k.startswith(entry.rel_path + "/")]:
                demo_files[new_rel + fp[len(entry.rel_path):]] = demo_files.pop(fp)
        else:
            if entry.rel_path in demo_files:
                demo_files[new_rel] = demo_files.pop(entry.rel_path)
        explorer.refresh_view()

    explorer = WindowsExplorerFrame(
        root,
        vault_label="Crypton Vault (Preview)",
        list_entries_cb=list_entries,
        list_folders_tree_cb=lambda: sorted(demo_folders),
        on_open_file=lambda ent: messagebox.showinfo("Preview Open", f"Would stream-decrypt '{ent.name}' ({format_size(ent.size)}) directly in memory—zero 50 MB limit!"),
        on_new_folder=handle_new_folder,
        on_rename_entry=handle_rename,
        on_delete_entries=handle_delete,
        on_lock_vault=root.destroy,
    )
    explorer.pack(fill="both", expand=True)
    root.mainloop()


if __name__ == "__main__":
    launch_demo_explorer()
