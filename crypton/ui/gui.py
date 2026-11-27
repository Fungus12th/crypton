from __future__ import annotations

import io
import os
import sys
import time
import uuid
import shutil
import tempfile
import threading
import subprocess
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog
from typing import Optional
import customtkinter as ctk

from crypton import __version__
from crypton.core.vault import VaultManager, InvalidPasswordError, VaultError, format_size
from crypton.core.header import VaultHeader
from crypton.sync.gdrive import GDriveSync, GDriveAuth, GDriveAuthError, GDriveSyncError

KDF_PRESETS = {
    "Standard (64 MB • Balanced)": (65536, 3),
    "High Security (128 MB • Stronger)": (131072, 4),
    "Paranoia KDF (256 MB • Maximum)": (262144, 5),
}

AUTO_LOCK_CHOICES = [
    "Off",
    "5 minutes",
    "10 minutes",
    "15 minutes",
    "30 minutes",
]

if sys.platform == "win32":
    from crypton.core.windows_mount import (
        WindowsVaultMountService as VaultMountService,
        get_webclient_size_limit_bytes,
    )
    FUSE = None
else:
    from crypton.core.fuse_vault import VaultMountService, FUSE
    get_webclient_size_limit_bytes = lambda: None

ctk.set_appearance_mode("Light")
ctk.set_default_color_theme("blue")

# Bright Grass Green Theme Palette with Translucent Glassmorphism
THEME = {
    "bg": "#B8EBB8",             # Bright, fresh, luminous grass green
    "card_bg": "#D0F5D2",        # Light fresh grass container tint (no harsh white!)
    "card_border": "#7BC883",    # Clean grass border
    "text_dark": "#0B3314",      # Deep forest charcoal for high-contrast legible titles
    "text_muted": "#1B5226",     # Rich meadow grass for readable subtitles & labels
    "entry_bg": "#E2F9E4",       # Soft translucent light-mint grass input
    "entry_border": "#56BE63",   # Vibrant green input border
    "entry_placeholder": "#4C8E58",
    "primary": "#198754",        # Vibrant grass emerald (Unlock, Initialize, Save)
    "primary_hover": "#146c43",
    "secondary": "#246835",      # Deep meadow green (Dev, Change Drive, Refresh)
    "secondary_hover": "#1A4D27",
    "danger": "#D9534F",         # Coral / crimson (Lock & Close)
    "danger_hover": "#C9302C",
    "cloud": "#147A65",          # Deep sea-green (Sync)
    "cloud_hover": "#0E5848",
    "status_green": "#198754",
    "status_amber": "#D97706",
}


def apply_dark_title_bar(window):
    """Enable native dark mode title bar on Windows 10/11."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        window.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(window.winfo_id())
        if hwnd == 0:
            hwnd = window.winfo_id()
        value = ctypes.c_int(2)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(value), ctypes.sizeof(value))
        ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 19, ctypes.byref(value), ctypes.sizeof(value))
    except Exception:
        pass


def _init_windows_dpi():
    """Enable high-DPI scaling on Windows."""
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass


_init_windows_dpi()


def get_asset_path(filename: str) -> str:
    """Get absolute path to an asset, handling both development and PyInstaller bundles."""
    if hasattr(sys, "_MEIPASS"):
        p = os.path.join(sys._MEIPASS, "crypton", "assets", filename)
        if os.path.isfile(p):
            return p
        p_root = os.path.join(sys._MEIPASS, filename)
        if os.path.isfile(p_root):
            return p_root

    dev_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "assets", filename)
    if os.path.isfile(dev_path):
        return dev_path

    root_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", filename)
    if os.path.isfile(root_path):
        return root_path

    return filename


def set_window_icon(window):
    """Set the application window icon across Windows and Linux with persistent reference."""
    try:
        if sys.platform == "win32":
            ico = get_asset_path("crypton.ico")
            if os.path.isfile(ico):
                window.iconbitmap(ico)
        png = get_asset_path("crypton.png")
        if os.path.isfile(png):
            from PIL import Image, ImageTk
            img = ImageTk.PhotoImage(Image.open(png))
            window._icon_photo = img
            window.iconphoto(True, img)
    except Exception:
        pass


def get_vault_logo_image(size=(58, 58)):
    """Return a CTkImage of the copper bank vault door logo with resilient fallback."""
    png = get_asset_path("crypton.png")
    if os.path.isfile(png):
        try:
            from PIL import Image
            pil_img = Image.open(png)
            return ctk.CTkImage(light_image=pil_img, dark_image=pil_img, size=size)
        except Exception:
            try:
                import tkinter as tk
                scale = max(1, int(round(512 / max(size[0], 1))))
                return tk.PhotoImage(file=png).subsample(scale, scale)
            except Exception:
                pass
    return None


class CryptonApp(ctk.CTk):
    def __init__(self, initial_dir: str = "."):
        super().__init__()
        self.title(f"Crypton v{__version__} - Secure USB Vault")
        self.geometry("560x510")
        self.minsize(520, 470)
        self.configure(fg_color=THEME["bg"])
        try:
            self.attributes("-alpha", 0.94)
        except Exception:
            pass
        apply_dark_title_bar(self)
        set_window_icon(self)

        self.drive_path = os.path.abspath(initial_dir)
        self.mvk = None
        self.mountpoint = None
        self.read_only = False
        self._poll_job = None
        self._idle_check_job: Optional[str] = None
        self._last_activity_ts: float = time.monotonic()
        self._auto_lock_minutes: int = 0
        self._active_transfers: int = 0
        self._preview_dir: Optional[str] = None
        self._use_explorer_ui: bool = (sys.platform == "win32")
        self.explorer = None
        self._explorer_busy = False
        self._closing = False
        self._opening_paths: set = set()
        self._last_flush_badge_state = None
        self.gdrive_auth = GDriveAuth(drive_path=self.drive_path)
        self._refresh_auto_lock_setting()

        for seq in ("<Any-KeyPress>", "<Any-ButtonPress>", "<Motion>"):
            self.bind_all(seq, self._record_activity, add="+")

        if sys.platform == "win32" and hasattr(VaultMountService, "set_limit_callback"):
            VaultMountService.set_limit_callback(self._on_webdav_limit_exceeded)

        # Clean exit hook: ensure virtual filesystem is unmounted when closing
        self.protocol("WM_DELETE_WINDOW", self.on_window_close)

        # Top Bar: Drive Selector
        self.top_frame = ctk.CTkFrame(
            self,
            corner_radius=10,
            fg_color=THEME["card_bg"],
            border_width=1,
            border_color=THEME["card_border"],
        )
        self.top_frame.pack(fill="x", padx=15, pady=10)

        self.lbl_path = ctk.CTkLabel(
            self.top_frame,
            text=f"Drive: {self.drive_path}",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=THEME["text_dark"],
            anchor="w",
        )
        self.lbl_path.pack(side="left", padx=15, pady=10, expand=True, fill="x")

        self.btn_select_drive = ctk.CTkButton(
            self.top_frame,
            text="Change Drive",
            width=110,
            height=30,
            fg_color=THEME["secondary"],
            hover_color=THEME["secondary_hover"],
            text_color="#FFFFFF",
            command=self.change_drive,
        )
        self.btn_select_drive.pack(side="right", padx=10, pady=10)

        # Dynamic Content Container
        self.content_container = ctk.CTkFrame(
            self,
            corner_radius=10,
            fg_color=THEME["card_bg"],
            border_width=1,
            border_color=THEME["card_border"],
        )
        self.content_container.pack(fill="both", expand=True, padx=15, pady=(0, 15))

        self.refresh_state()

    def _apply_window_geometry(self, width: int, height: int) -> None:
        """Size and center the window within the active display work area."""
        try:
            sw = max(640, self.winfo_screenwidth())
            sh = max(480, self.winfo_screenheight())
            w = min(width, sw - 40)
            h = min(height, sh - 80)
            x = max(0, (sw - w) // 2)
            y = max(0, (sh - h) // 2)
            self.geometry(f"{w}x{h}+{x}+{y}")
        except Exception:
            self.geometry(f"{width}x{height}")

    def _record_activity(self, _event=None) -> None:
        self._last_activity_ts = time.monotonic()

    def _refresh_auto_lock_setting(self) -> None:
        try:
            settings = VaultManager.get_settings(self.drive_path)
            self._auto_lock_minutes = max(0, int(settings.get("auto_lock_minutes", 0)))
        except Exception:
            self._auto_lock_minutes = 0

    def update_auto_lock(self, minutes: int) -> None:
        self._auto_lock_minutes = max(0, int(minutes))
        self._last_activity_ts = time.monotonic()
        if self.mvk is not None:
            self._schedule_idle_check()

    def _schedule_idle_check(self) -> None:
        if self._idle_check_job:
            try:
                self.after_cancel(self._idle_check_job)
            except Exception:
                pass
            self._idle_check_job = None
        if self.mvk is not None and self._auto_lock_minutes > 0:
            self._idle_check_job = self.after(5000, self._check_idle_timeout)

    def _check_idle_timeout(self) -> None:
        self._idle_check_job = None
        if self.mvk is None or self._auto_lock_minutes <= 0:
            return
        idle_secs = time.monotonic() - self._last_activity_ts
        flushing = bool(VaultMountService.get_flush_status().get("is_flushing", False))
        if idle_secs >= self._auto_lock_minutes * 60 and self._active_transfers == 0 and not flushing:
            self.handle_lock(auto_locked=True)
            return
        self._schedule_idle_check()

    def change_drive(self):
        new_path = filedialog.askdirectory(
            title="Select USB Drive or Directory",
            initialdir=self.drive_path,
        )
        if new_path:
            if self.mvk:
                messagebox.showinfo("Vault Active", "Please lock the current vault before switching drives.")
                return
            self.drive_path = os.path.abspath(new_path)
            self.gdrive_auth = GDriveAuth(drive_path=self.drive_path)
            self._refresh_auto_lock_setting()
            self.lbl_path.configure(text=f"Drive: {self.drive_path}")
            self.refresh_state()

    def refresh_state(self):
        if self._poll_job:
            try:
                self.after_cancel(self._poll_job)
            except Exception:
                pass
            self._poll_job = None

        # Tear down active explorer frame if returning to locked/init views
        if self.explorer is not None:
            try:
                self.explorer.pack_forget()
                self.explorer.destroy()
            except Exception:
                pass
            self.explorer = None

        for widget in self.content_container.winfo_children():
            widget.destroy()

        if self.mvk is not None:
            self.render_unlocked_view()
        else:
            self.configure(fg_color=THEME["bg"])
            try:
                self.attributes("-alpha", 0.94)
            except Exception:
                pass
            self.minsize(520, 470)
            self._apply_window_geometry(560, 510)
            if not self.top_frame.winfo_manager():
                self.top_frame.pack(fill="x", padx=15, pady=10)
            if not self.content_container.winfo_manager():
                self.content_container.pack(fill="both", expand=True, padx=15, pady=(0, 15))

            if VaultManager.is_vault(self.drive_path):
                self.render_locked_view()
            else:
                self.render_init_view()

    # ================= VIEW 1: INITIALIZE DRIVE =================
    def render_init_view(self):
        logo = get_vault_logo_image((54, 54))
        if logo:
            logo_lbl = ctk.CTkLabel(self.content_container, image=logo, text="")
            logo_lbl.pack(pady=(18, 4))

        title = ctk.CTkLabel(
            self.content_container,
            text="Set Up Crypton Vault",
            font=ctk.CTkFont(size=20, weight="bold"),
            text_color=THEME["text_dark"],
        )
        title.pack(pady=(0 if logo else 25, 4))

        desc = ctk.CTkLabel(
            self.content_container,
            text="Set a master password to encrypt and password-protect this drive.",
            font=ctk.CTkFont(size=12),
            text_color=THEME["text_muted"],
        )
        desc.pack(pady=(0, 15))

        self.init_pwd = ctk.CTkEntry(
            self.content_container,
            placeholder_text="Enter Master Password",
            show="*",
            width=320,
            height=38,
            fg_color=THEME["entry_bg"],
            border_color=THEME["entry_border"],
            text_color=THEME["text_dark"],
            placeholder_text_color=THEME["entry_placeholder"],
        )
        self.init_pwd.pack(pady=6)

        self.init_confirm = ctk.CTkEntry(
            self.content_container,
            placeholder_text="Confirm Master Password",
            show="*",
            width=320,
            height=38,
            fg_color=THEME["entry_bg"],
            border_color=THEME["entry_border"],
            text_color=THEME["text_dark"],
            placeholder_text_color=THEME["entry_placeholder"],
        )
        self.init_confirm.pack(pady=6)

        preset_row = ctk.CTkFrame(self.content_container, fg_color="transparent")
        preset_row.pack(pady=(4, 2))
        ctk.CTkLabel(
            preset_row,
            text="KDF Strength:",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=THEME["text_dark"],
        ).pack(side="left", padx=(0, 8))
        self.combo_kdf_preset = ctk.CTkOptionMenu(
            preset_row,
            values=list(KDF_PRESETS.keys()),
            width=225,
            height=30,
            fg_color=THEME["entry_bg"],
            button_color=THEME["secondary"],
            button_hover_color=THEME["secondary_hover"],
            text_color=THEME["text_dark"],
            dropdown_fg_color=THEME["card_bg"],
            dropdown_text_color=THEME["text_dark"],
        )
        self.combo_kdf_preset.set("Standard (64 MB • Balanced)")
        self.combo_kdf_preset.pack(side="left")

        self.lbl_init_status = ctk.CTkLabel(
            self.content_container, text="", font=ctk.CTkFont(size=12)
        )
        self.lbl_init_status.pack(pady=3)

        self.btn_init = ctk.CTkButton(
            self.content_container,
            text="Initialize & Protect Drive",
            font=ctk.CTkFont(size=14, weight="bold"),
            height=42,
            width=260,
            fg_color=THEME["primary"],
            hover_color=THEME["primary_hover"],
            text_color="#FFFFFF",
            command=self.handle_init,
        )
        self.btn_init.pack(pady=8)

        btn_cloud_restore = ctk.CTkButton(
            self.content_container,
            text="Restore from Google Drive",
            font=ctk.CTkFont(size=12),
            fg_color=THEME["cloud"],
            hover_color=THEME["cloud_hover"],
            text_color="#FFFFFF",
            height=34,
            width=260,
            command=self.handle_gdrive_sync,
        )
        btn_cloud_restore.pack(pady=3)

    def handle_init(self):
        pwd = self.init_pwd.get()
        confirm = self.init_confirm.get()

        if not pwd or len(pwd) < 6:
            messagebox.showerror("Error", "Password must be at least 6 characters long.")
            return

        if pwd != confirm:
            messagebox.showerror("Error", "Passwords do not match.")
            return

        preset_label = self.combo_kdf_preset.get() if hasattr(self, "combo_kdf_preset") else "Standard (64 MB • Balanced)"
        mem_kb, time_cost = KDF_PRESETS.get(preset_label, (65536, 3))

        self.btn_init.configure(state="disabled")
        self.lbl_init_status.configure(text=f"Deriving Argon2id keys ({mem_kb // 1024} MB)...", text_color=THEME["text_muted"])

        def worker():
            try:
                VaultManager.init_vault(self.drive_path, pwd, time_cost=time_cost, memory_cost=mem_kb)
                settings = VaultManager.get_settings(self.drive_path)
                settings["argon2_memory_kb"] = mem_kb
                settings["argon2_time_cost"] = time_cost
                VaultManager.save_settings(self.drive_path, settings)
                def _ok():
                    if not self.winfo_exists():
                        return
                    messagebox.showinfo("Success", "Crypton Vault successfully initialized!")
                    self.refresh_state()

                self.after(0, _ok)
            except Exception as e:
                def _err(err=e):
                    if not self.winfo_exists():
                        return
                    if hasattr(self, "btn_init") and self.btn_init.winfo_exists():
                        self.btn_init.configure(state="normal")
                    if hasattr(self, "lbl_init_status") and self.lbl_init_status.winfo_exists():
                        self.lbl_init_status.configure(text=f"Error: {err}", text_color=THEME["danger"])
                    messagebox.showerror("Initialization Failed", str(err))

                self.after(0, _err)

        threading.Thread(target=worker, daemon=True).start()

    # ================= VIEW 2: VAULT LOCKED =================
    def render_locked_view(self):
        logo = get_vault_logo_image((58, 58))
        if logo:
            logo_lbl = ctk.CTkLabel(self.content_container, image=logo, text="")
            logo_lbl.pack(pady=(22, 6))

        title = ctk.CTkLabel(
            self.content_container,
            text="Crypton Vault Locked",
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color=THEME["text_dark"],
        )
        title.pack(pady=(0 if logo else 30, 4))

        sub = ctk.CTkLabel(
            self.content_container,
            text="Enter master password to access encrypted files.",
            font=ctk.CTkFont(size=13),
            text_color=THEME["text_muted"],
        )
        sub.pack(pady=(0, 16))

        self.entry_unlock_pwd = ctk.CTkEntry(
            self.content_container,
            placeholder_text="Enter Master Password",
            show="*",
            width=320,
            height=40,
            fg_color=THEME["entry_bg"],
            border_color=THEME["entry_border"],
            text_color=THEME["text_dark"],
            placeholder_text_color=THEME["entry_placeholder"],
        )
        self.entry_unlock_pwd.pack(pady=8)
        self.entry_unlock_pwd.bind("<Return>", lambda e: self.handle_unlock())

        self.var_read_only = ctk.BooleanVar(value=False)
        self.chk_read_only = ctk.CTkCheckBox(
            self.content_container,
            text="Mount as Read-Only (Paranoia Mode)",
            variable=self.var_read_only,
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=THEME["text_dark"],
            fg_color=THEME["primary"],
            hover_color=THEME["primary_hover"],
            border_color=THEME["entry_border"],
        )
        self.chk_read_only.pack(pady=(2, 6))

        self.lbl_unlock_status = ctk.CTkLabel(
            self.content_container, text="", font=ctk.CTkFont(size=12)
        )
        self.lbl_unlock_status.pack(pady=4)

        self.btn_unlock = ctk.CTkButton(
            self.content_container,
            text="Unlock & Open Drive",
            font=ctk.CTkFont(size=14, weight="bold"),
            height=42,
            width=260,
            fg_color=THEME["primary"],
            hover_color=THEME["primary_hover"],
            text_color="#FFFFFF",
            command=self.handle_unlock,
        )
        self.btn_unlock.pack(pady=8)

        btn_cloud = ctk.CTkButton(
            self.content_container,
            text="Cloud Backup & Restore",
            font=ctk.CTkFont(size=12),
            fg_color=THEME["cloud"],
            hover_color=THEME["cloud_hover"],
            text_color="#FFFFFF",
            height=34,
            width=260,
            command=self.handle_gdrive_sync,
        )
        btn_cloud.pack(pady=3)

    def handle_unlock(self):
        pwd = self.entry_unlock_pwd.get()
        if not pwd:
            return

        read_only = bool(self.var_read_only.get()) if hasattr(self, "var_read_only") else False
        self.btn_unlock.configure(state="disabled")
        self.lbl_unlock_status.configure(
            text="Unlocking & verifying vault...", text_color=THEME["text_muted"]
        )

        def worker():
            try:
                # 1. Unlock MVK
                mvk = VaultManager.unlock_vault(self.drive_path, pwd)

                # 2. Automatic Self-Healing: clean any broken records silently
                VaultManager.verify_and_repair_vault(self.drive_path, mvk)

                # 3. Mount transparent filesystem (with optional read-only paranoia mode)
                mountpoint, _ = VaultMountService.mount(self.drive_path, mvk, read_only=read_only)

                self.after(0, lambda: self.on_unlock_success(mvk, mountpoint, read_only=read_only))
            except InvalidPasswordError:
                self.after(0, self.on_unlock_bad_password)
            except Exception as e:
                self.after(0, lambda err=e: self.on_unlock_error(str(err)))

        threading.Thread(target=worker, daemon=True).start()

    def on_unlock_success(self, mvk: bytes, mountpoint: str, read_only: bool = False):
        self.mvk = mvk
        self.mountpoint = mountpoint
        self.read_only = bool(read_only)
        self.refresh_state()
        # Note: Do not auto-open file manager on unlock per user preference

    def on_unlock_bad_password(self):
        if not self.winfo_exists():
            return
        if hasattr(self, "btn_unlock") and self.btn_unlock.winfo_exists():
            self.btn_unlock.configure(state="normal")
        if hasattr(self, "lbl_unlock_status") and self.lbl_unlock_status.winfo_exists():
            self.lbl_unlock_status.configure(text="Incorrect password. Access denied.", text_color=THEME["danger"])
        messagebox.showerror("Access Denied", "Incorrect master password.")

    def on_unlock_error(self, err_msg):
        if not self.winfo_exists():
            return
        if hasattr(self, "btn_unlock") and self.btn_unlock.winfo_exists():
            self.btn_unlock.configure(state="normal")
        if hasattr(self, "lbl_unlock_status") and self.lbl_unlock_status.winfo_exists():
            self.lbl_unlock_status.configure(text=f"Error: {err_msg}", text_color=THEME["danger"])
        messagebox.showerror("Unlock Failed", err_msg)

    # ================= VIEW 3: VAULT UNLOCKED =================
    def render_unlocked_view(self):
        if self._use_explorer_ui:
            self._render_windows_explorer_view()
        else:
            self._render_dashboard_unlocked_view()
        self._last_activity_ts = time.monotonic()
        self._schedule_idle_check()

    def _render_dashboard_unlocked_view(self):
        """Native v1.1.0 Grass-Green Dashboard for Linux (no artificial file manager needed over FUSE)."""
        self.configure(fg_color=THEME["bg"])
        try:
            self.attributes("-alpha", 0.94)
        except Exception:
            pass
        self.minsize(520, 500)
        self._apply_window_geometry(560, 545)
        if not self.top_frame.winfo_manager():
            self.top_frame.pack(fill="x", padx=15, pady=10)
        if not self.content_container.winfo_manager():
            self.content_container.pack(fill="both", expand=True, padx=15, pady=(0, 15))

        logo = get_vault_logo_image((52, 52))
        if logo:
            ctk.CTkLabel(self.content_container, image=logo, text="").pack(pady=(12, 2))

        ctk.CTkLabel(
            self.content_container,
            text="● Vault Unlocked & Active",
            font=ctk.CTkFont(size=20, weight="bold"),
            text_color=THEME["status_green"],
        ).pack(pady=(0 if logo else 18, 2))

        if getattr(self, "read_only", False):
            ctk.CTkLabel(
                self.content_container,
                text="🛡️ READ-ONLY MODE ACTIVE (PARANOIA PROTECTION)",
                font=ctk.CTkFont(size=11, weight="bold"),
                fg_color="#D97706",
                text_color="#FFFFFF",
                corner_radius=6,
                height=24,
                width=320,
            ).pack(pady=(2, 4))

        ctk.CTkLabel(
            self.content_container,
            text=f"Mounted: {self.mountpoint}",
            font=ctk.CTkFont(size=12),
            text_color=THEME["text_muted"],
        ).pack(pady=(0, 4))

        # Real-time Write-Back Flush Progress & Safe-to-Unplug Telemetry
        self.flush_frame = ctk.CTkFrame(self.content_container, fg_color="transparent")
        self.flush_frame.pack(fill="x", padx=40, pady=(2, 6))

        self.lbl_flush_status = ctk.CTkLabel(
            self.flush_frame,
            text="✔ All Data Flushed to USB — Safe to Lock / Unplug",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=THEME["status_green"],
        )
        self.lbl_flush_status.pack(pady=(0, 2))

        self.progress_flush = ctk.CTkProgressBar(
            self.flush_frame,
            width=260,
            height=8,
            fg_color=THEME["entry_bg"],
            progress_color=THEME["status_green"],
        )
        self.progress_flush.set(1.0)
        self.progress_flush.pack(pady=(0, 2))

        self._start_flush_polling()

        ctk.CTkLabel(
            self.content_container,
            text="Use your file manager to drag & drop, view, or edit files.\nEverything is encrypted transparently on the fly.",
            font=ctk.CTkFont(size=11),
            text_color=THEME["text_muted"],
            justify="center",
        ).pack(pady=(0, 8))

        ctk.CTkButton(
            self.content_container,
            text="Open in File Manager",
            font=ctk.CTkFont(size=14, weight="bold"),
            fg_color=THEME["primary"],
            hover_color=THEME["primary_hover"],
            text_color="#FFFFFF",
            height=38,
            width=260,
            command=self.open_file_manager,
        ).pack(pady=3)

        self.btn_lock = ctk.CTkButton(
            self.content_container,
            text="Lock & Safely Close",
            font=ctk.CTkFont(size=14, weight="bold"),
            fg_color=THEME["danger"],
            hover_color=THEME["danger_hover"],
            text_color="#FFFFFF",
            height=38,
            width=260,
            command=self.handle_lock,
        )
        self.btn_lock.pack(pady=3)

        ctk.CTkButton(
            self.content_container,
            text="Sync with Google Drive (Optional)",
            font=ctk.CTkFont(size=12),
            fg_color=THEME["cloud"],
            hover_color=THEME["cloud_hover"],
            text_color="#FFFFFF",
            height=32,
            width=260,
            command=self.handle_gdrive_sync,
        ).pack(pady=(6, 4))

        tools_row = ctk.CTkFrame(self.content_container, fg_color="transparent")
        tools_row.pack(pady=(2, 6))
        for label, cb, disabled in (
            ("Dev Settings", self.open_dev_settings, False),
            ("Verify Vault", self._explorer_verify_vault, False),
            ("Change Password", self._open_change_password_dialog, bool(getattr(self, "read_only", False))),
        ):
            ctk.CTkButton(
                tools_row,
                text=label,
                font=ctk.CTkFont(size=11),
                fg_color=THEME["secondary"],
                hover_color=THEME["secondary_hover"],
                text_color="#FFFFFF",
                height=26,
                width=112 if "Password" in label else 92,
                state="disabled" if disabled else "normal",
                command=cb,
            ).pack(side="left", padx=4)

    def _start_flush_polling(self):
        if self._poll_job:
            try:
                self.after_cancel(self._poll_job)
            except Exception:
                pass
            self._poll_job = None
        self._poll_flush_status()

    def _poll_flush_status(self):
        if self.mvk is None or self._use_explorer_ui or self._closing:
            return
        try:
            status = VaultMountService.get_flush_status()
            if status.get("is_flushing", False):
                pct = status.get("progress_pct", 0.0)
                pending = status.get("pending_chunks", 0)
                badge_state = ("flushing", int(pct), pending)
                if badge_state != self._last_flush_badge_state:
                    self._last_flush_badge_state = badge_state
                    if hasattr(self, "progress_flush") and self.progress_flush.winfo_exists():
                        self.progress_flush.configure(progress_color=THEME["danger"])
                        self.progress_flush.set(pct / 100.0)
                    if hasattr(self, "lbl_flush_status") and self.lbl_flush_status.winfo_exists():
                        self.lbl_flush_status.configure(
                            text=f"⚡ Syncing to USB: {pct:.0f}% ({pending} chunks left) — DO NOT UNPLUG",
                            text_color=THEME["danger"],
                        )
            else:
                if self._last_flush_badge_state != ("idle",):
                    self._last_flush_badge_state = ("idle",)
                    if hasattr(self, "progress_flush") and self.progress_flush.winfo_exists():
                        self.progress_flush.configure(progress_color=THEME["status_green"])
                        self.progress_flush.set(1.0)
                    if hasattr(self, "lbl_flush_status") and self.lbl_flush_status.winfo_exists():
                        self.lbl_flush_status.configure(
                            text="✔ All Data Flushed to USB — Safe to Lock / Unplug",
                            text_color=THEME["status_green"],
                        )
        except Exception:
            pass
        self._poll_job = self.after(350, self._poll_flush_status)

    def _render_windows_explorer_view(self):
        from crypton.ui.explorer import WindowsExplorerFrame

        # Switch out of green login card into full Windows File Explorer layout
        self.top_frame.pack_forget()
        self.content_container.pack_forget()
        self.configure(fg_color="#FFFFFF")
        try:
            self.attributes("-alpha", 1.0)
        except Exception:
            pass
        self.minsize(800, 500)
        self._apply_window_geometry(980, 620)

        webdav_limit = None
        if sys.platform == "win32" and getattr(VaultMountService, "is_webdav_active", lambda: False)():
            webdav_limit = get_webclient_size_limit_bytes()

        drive_name = os.path.basename(self.drive_path.rstrip("\\/")) or self.drive_path
        self.explorer = WindowsExplorerFrame(
            self,
            vault_label=f"Crypton Vault ({drive_name})",
            mountpoint_label=self.mountpoint,
            webdav_limit_bytes=webdav_limit,
            read_only=bool(getattr(self, "read_only", False)),
            list_entries_cb=self._explorer_list_entries,
            list_folders_tree_cb=self._explorer_list_folders,
            get_flush_status_cb=VaultMountService.get_flush_status,
            get_change_token_cb=self._explorer_change_token,
            on_open_file=self._explorer_open_file,
            on_preview_file=self._explorer_preview_file,
            on_import_files=self._explorer_import_files,
            on_import_folder=self._explorer_import_folder,
            on_export_entries=self._explorer_export_entries,
            on_new_folder=self._explorer_new_folder,
            on_copy_entries=self._explorer_copy_entries,
            on_move_entries=self._explorer_move_entries,
            on_rename_entry=self._explorer_rename,
            on_delete_entries=self._explorer_delete,
            on_lock_vault=self.handle_lock,
            on_sync_cloud=self.handle_gdrive_sync,
            on_verify_vault=self._explorer_verify_vault,
            on_open_os_explorer=self.open_file_manager if self.mountpoint else None,
            on_change_password=self._open_change_password_dialog,
            on_dev_settings=self.open_dev_settings,
            app_version=__version__,
        )
        self.explorer.pack(fill="both", expand=True)

    # ================= EXPLORER DATA & ACTION HANDLERS =================
    def _explorer_change_token(self):
        mount_tok = (
            VaultMountService.get_change_token()
            if hasattr(VaultMountService, "get_change_token")
            else None
        )
        m_ns = 0
        d_ns = 0
        try:
            mp = VaultManager.get_manifest_path(self.drive_path)
            if os.path.isfile(mp):
                m_ns = os.stat(mp).st_mtime_ns
            dp = VaultManager.get_dirs_path(self.drive_path)
            if os.path.isfile(dp):
                d_ns = os.stat(dp).st_mtime_ns
        except OSError:
            pass
        return (mount_tok, m_ns, d_ns)

    def _get_live_manifest_and_dirs(self):
        snap = None
        if hasattr(VaultMountService, "get_manifest_snapshot"):
            snap = VaultMountService.get_manifest_snapshot()
        if snap is not None:
            manifest, vdirs = snap
            all_dirs = set(vdirs) | VaultManager.get_all_dirs(self.drive_path, self.mvk, manifest=manifest)
            return manifest, all_dirs
        manifest = VaultManager._load_manifest(self.drive_path, self.mvk)
        all_dirs = VaultManager.get_all_dirs(self.drive_path, self.mvk, manifest=manifest)
        return manifest, all_dirs

    def _explorer_list_entries(self, rel_dir: str):
        if self.mvk is None:
            return []
        from crypton.ui.explorer import VaultEntry, infer_file_meta

        manifest, all_dirs = self._get_live_manifest_and_dirs()
        prefix = (rel_dir.strip("/") + "/") if rel_dir.strip("/") else ""
        subdirs = {}
        entries = []

        for fp, rec in manifest.items():
            clean_fp = fp.replace("\\", "/").strip("/")
            if not clean_fp.startswith(prefix):
                continue
            rem = clean_fp[len(prefix):]
            if "/" in rem:
                top = rem.split("/")[0]
                subdirs[top] = subdirs.get(top, 0) + 1
            elif rem:
                ftype, ikind = infer_file_meta(rem)
                entries.append(
                    VaultEntry(
                        name=rem,
                        rel_path=clean_fp,
                        is_dir=False,
                        size=int(rec.get("size", 0)),
                        mtime=float(rec.get("mtime", 0.0)),
                        item_type=ftype,
                        icon_kind=ikind,
                    )
                )

        for d in all_dirs:
            clean_d = d.replace("\\", "/").strip("/")
            if not clean_d.startswith(prefix):
                continue
            rem = clean_d[len(prefix):]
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

    def _explorer_list_folders(self):
        if self.mvk is None:
            return []
        _, all_dirs = self._get_live_manifest_and_dirs()
        return sorted(all_dirs)

    def _ensure_preview_dir(self) -> str:
        if not self._preview_dir or not os.path.isdir(self._preview_dir):
            base = "/dev/shm" if (sys.platform != "win32" and os.path.isdir("/dev/shm")) else tempfile.gettempdir()
            self._preview_dir = tempfile.mkdtemp(prefix=f"crypton_preview_{uuid.uuid4().hex[:6]}_", dir=base)
            try:
                os.chmod(self._preview_dir, 0o700)
            except OSError:
                pass
        return self._preview_dir

    def _cleanup_preview_dir(self) -> None:
        if self._preview_dir and os.path.isdir(self._preview_dir):
            try:
                shutil.rmtree(self._preview_dir, ignore_errors=True)
            except OSError:
                pass
        self._preview_dir = None

    def _launch_local_file(self, path: str) -> None:
        if sys.platform == "win32":
            os.startfile(path)
        elif sys.platform == "darwin":
            subprocess.Popen(["open", path])
        else:
            subprocess.Popen(["xdg-open", path])

    def _explorer_open_file(self, entry: VaultEntry) -> None:
        if self.mvk is None or entry.is_dir:
            return
        if entry.rel_path in self._opening_paths:
            return
        from crypton.ui.explorer import PREVIEW_IMAGE_EXTS, is_previewable_filename

        # In Read-Only Paranoia Mode, preview supported text/image files strictly in volatile RAM
        _, ext = os.path.splitext(entry.name.lower())
        ram_cap = (32 * 1024 * 1024) if ext in PREVIEW_IMAGE_EXTS else (2 * 1024 * 1024)
        if self.read_only and is_previewable_filename(entry.name) and entry.size <= ram_cap:
            self._explorer_preview_file(entry)
            return

        # Linux FUSE streams natively without temp files
        if sys.platform != "win32" and self.mountpoint:
            fuse_file = os.path.join(self.mountpoint, *entry.rel_path.split("/"))
            if os.path.isfile(fuse_file):
                try:
                    self._launch_local_file(fuse_file)
                    return
                except Exception as e:
                    messagebox.showerror("Open Failed", f"Could not open '{entry.name}': {e}")
                    return

        # On Windows, open files via Z:\ directly unless WebDAV 50 MB read cap applies.
        if sys.platform == "win32" and self.mountpoint:
            is_dav = getattr(VaultMountService, "is_webdav_active", lambda: False)()
            limit = get_webclient_size_limit_bytes() or 50_000_000
            if (not is_dav) or (entry.size < max(0, limit - 1024 * 1024)):
                mounted_file = os.path.join(self.mountpoint, *entry.rel_path.split("/"))
                if os.path.exists(mounted_file):
                    try:
                        self._launch_local_file(mounted_file)
                        return
                    except Exception:
                        pass

        # In Read-Only Paranoia Mode on Windows, never extract plaintext silently to %TEMP% disk
        if self.read_only:
            messagebox.showinfo(
                "Paranoia Mode (Zero Disk Footprint)",
                f"Opening '{entry.name}' ({format_size(entry.size)}) outside Explorer would require a temporary file on host disk.\n\n"
                "To keep zero host footprint in Paranoia Mode, use RAM Preview (supported images/text) or Export to a trusted path.",
            )
            return

        # Bypass Windows WebDAV limit via direct chunk decryption in a worker thread
        self._opening_paths.add(entry.rel_path)
        if self.explorer:
            self.explorer.set_transfer_status(f"Decrypting '{entry.name}' ({format_size(entry.size)})...")

        mvk_local = self.mvk
        drive_local = self.drive_path

        def _worker():
            try:
                pdir = self._ensure_preview_dir()
                out_path = os.path.join(pdir, f"{uuid.uuid4().hex[:6]}_{entry.name}")
                VaultManager.extract_file(drive_local, mvk_local, entry.rel_path, out_path)
                self.after(0, lambda p=out_path: (
                    self.explorer.set_transfer_status(None) if self.explorer else None,
                    self._launch_local_file(p),
                ))
            except Exception as e:
                self.after(0, lambda err=e: (
                    self.explorer.set_transfer_status(None) if self.explorer else None,
                    messagebox.showerror("Open Failed", f"Failed to decrypt '{entry.name}': {err}"),
                ))
            finally:
                self.after(0, lambda rp=entry.rel_path: self._opening_paths.discard(rp))

        threading.Thread(target=_worker, daemon=True).start()

    def _explorer_preview_file(self, entry: VaultEntry) -> None:
        """Decrypt a supported image or text file directly in volatile RAM with zero disk footprint."""
        if self.mvk is None or entry.is_dir:
            return
        from crypton.ui.explorer import PREVIEW_IMAGE_EXTS, is_previewable_filename

        if not is_previewable_filename(entry.name):
            messagebox.showinfo(
                "In-RAM Preview",
                f"In-RAM preview supports images and text/code files.\nUse Open or Export for '{entry.name}'.",
            )
            return

        _, ext = os.path.splitext(entry.name.lower())
        is_image = ext in PREVIEW_IMAGE_EXTS
        max_bytes = (32 * 1024 * 1024) if is_image else (2 * 1024 * 1024)
        if entry.size > max_bytes:
            messagebox.showwarning(
                "Preview Limit",
                f"'{entry.name}' ({format_size(entry.size)}) exceeds the {max_bytes // (1024 * 1024)} MB in-RAM preview limit.\n"
                "Please use Open or Export instead.",
            )
            return

        if self.explorer:
            self.explorer.set_transfer_status(f"Decrypting '{entry.name}' in RAM...")
        mvk_local = self.mvk

        def _worker():
            try:
                payload = VaultManager.read_file_bytes(self.drive_path, mvk_local, entry.rel_path, max_bytes=max_bytes)
                self.after(0, lambda data=payload: (
                    self.explorer.set_transfer_status(None) if self.explorer else None,
                    InRamPreviewDialog(
                        self,
                        entry=entry,
                        payload=data,
                        is_image=is_image,
                        on_open_external=(None if self.read_only else lambda e=entry: self._explorer_open_external_fallback(e)),
                    ),
                ))
            except Exception as e:
                self.after(0, lambda err=e: (
                    self.explorer.set_transfer_status(None) if self.explorer else None,
                    messagebox.showerror("Preview Failed", f"Could not preview '{entry.name}': {err}"),
                ))

        threading.Thread(target=_worker, daemon=True).start()

    def _explorer_open_external_fallback(self, entry: VaultEntry) -> None:
        if self.mvk is None or self.read_only:
            return
        if sys.platform != "win32" and self.mountpoint:
            fuse_file = os.path.join(self.mountpoint, *entry.rel_path.split("/"))
            if os.path.isfile(fuse_file):
                self._launch_local_file(fuse_file)
                return

        if self.explorer:
            self.explorer.set_transfer_status(f"Preparing '{entry.name}'...")
        mvk_local = self.mvk
        drive_local = self.drive_path

        def _worker():
            try:
                pdir = self._ensure_preview_dir()
                out_path = os.path.join(pdir, f"{uuid.uuid4().hex[:6]}_{entry.name}")
                VaultManager.extract_file(drive_local, mvk_local, entry.rel_path, out_path)
                self.after(0, lambda p=out_path: (
                    self.explorer.set_transfer_status(None) if self.explorer else None,
                    self._launch_local_file(p),
                ))
            except Exception as e:
                self.after(0, lambda err=e: (
                    self.explorer.set_transfer_status(None) if self.explorer else None,
                    messagebox.showerror("Open Failed", f"Failed to open '{entry.name}': {err}"),
                ))

        threading.Thread(target=_worker, daemon=True).start()

    def _explorer_import_files(self, target_dir: str) -> None:
        if self.read_only or self.mvk is None:
            return
        files = filedialog.askopenfilenames(title="Select Files to Encrypt & Import into Vault")
        if not files:
            return

        total = len(files)
        cancel_ev = threading.Event()
        self._active_transfers += 1
        mvk_local = self.mvk
        if self.explorer:
            self.explorer.set_transfer_status(f"Importing 0/{total} file(s)...", cancel_cb=cancel_ev.set)

        def _worker():
            errors = []
            try:
                for idx, src in enumerate(files, start=1):
                    if cancel_ev.is_set() or self.mvk is None:
                        break
                    fname = os.path.basename(src)
                    rel = f"{target_dir.strip('/')}/{fname}".strip("/") if target_dir.strip("/") else fname
                    last_ui = [0.0]

                    def _on_prog(done_b: int, total_b: int, i=idx, n=fname, ref=last_ui):
                        now = time.monotonic()
                        if total_b > 0 and done_b < total_b and (now - ref[0]) < 0.12:
                            return
                        ref[0] = now
                        pct = int((done_b / total_b) * 100) if total_b > 0 else 100
                        self.after(0, lambda p=pct, ii=i, nn=n: (
                            self.explorer.set_transfer_status(
                                f"Encrypting {ii}/{total}: {nn} ({p}%)",
                                cancel_cb=cancel_ev.set,
                            ) if self.explorer else None
                        ))

                    self.after(0, lambda i=idx, n=fname: (
                        self.explorer.set_transfer_status(
                            f"Encrypting {i}/{total}: {n} (0%)",
                            cancel_cb=cancel_ev.set,
                        ) if self.explorer else None
                    ))
                    try:
                        VaultManager.add_file(
                            self.drive_path,
                            mvk_local,
                            src,
                            vault_rel_path=rel,
                            progress_callback=_on_prog,
                            cancel_event=cancel_ev,
                        )
                        if hasattr(VaultMountService, "reload_manifest"):
                            VaultMountService.reload_manifest()
                        self.after(0, lambda: self.explorer.refresh_view() if self.explorer else None)
                    except Exception as e:
                        if cancel_ev.is_set():
                            break
                        errors.append(f"{fname}: {e}")
            finally:
                def _done():
                    self._active_transfers = max(0, self._active_transfers - 1)
                    if self.explorer:
                        self.explorer.set_transfer_status(None)
                        self.explorer.refresh_view()
                    if errors:
                        messagebox.showwarning("Import Warnings", "\n".join(errors[:5]))
                    elif cancel_ev.is_set():
                        messagebox.showinfo("Import Cancelled", "File import stopped cleanly.")
                self.after(0, _done)

        threading.Thread(target=_worker, daemon=True).start()

    def _explorer_import_folder(self, target_dir: str) -> None:
        if self.read_only or self.mvk is None:
            return
        folder = filedialog.askdirectory(title="Select Folder to Encrypt & Import")
        if not folder:
            return

        cancel_ev = threading.Event()
        self._active_transfers += 1
        mvk_local = self.mvk
        if self.explorer:
            self.explorer.set_transfer_status(f"Scanning '{os.path.basename(folder)}'...", cancel_cb=cancel_ev.set)

        def _prog(idx, total, rel, _bp, _tb):
            self.after(0, lambda i=idx, t=total, r=rel: (
                self.explorer.set_transfer_status(
                    f"Encrypting {i}/{t}: {os.path.basename(r)}",
                    cancel_cb=cancel_ev.set,
                ) if self.explorer else None
            ))

        def _worker():
            err_msg = None
            try:
                VaultManager.add_folder(
                    self.drive_path,
                    mvk_local,
                    folder,
                    vault_base_rel=target_dir.strip("/") or None,
                    progress_callback=_prog,
                    cancel_event=cancel_ev,
                )
                if hasattr(VaultMountService, "reload_manifest"):
                    VaultMountService.reload_manifest()
            except Exception as e:
                err_msg = str(e)
            finally:
                def _done():
                    self._active_transfers = max(0, self._active_transfers - 1)
                    if self.explorer:
                        self.explorer.set_transfer_status(None)
                        self.explorer.refresh_view()
                    if err_msg:
                        messagebox.showerror("Import Failed", err_msg)
                    elif cancel_ev.is_set():
                        messagebox.showinfo("Import Cancelled", "Folder import stopped cleanly; completed files were saved.")
                self.after(0, _done)

        threading.Thread(target=_worker, daemon=True).start()

    def _explorer_export_entries(self, entries) -> None:
        if self.mvk is None or not entries:
            return
        dest = filedialog.askdirectory(title="Choose Destination Folder on Your Computer")
        if not dest:
            return

        cancel_ev = threading.Event()
        self._active_transfers += 1
        mvk_local = self.mvk
        if self.explorer:
            self.explorer.set_transfer_status(f"Exporting {len(entries)} item(s)...", cancel_cb=cancel_ev.set)

        def _worker():
            exported_total = 0
            errors = []
            try:
                for item in entries:
                    if cancel_ev.is_set():
                        break
                    try:
                        if item.is_dir:
                            cnt, _missing = VaultManager.extract_path(
                                self.drive_path,
                                mvk_local,
                                item.rel_path,
                                dest,
                                progress_callback=lambda idx, tot, rel: self.after(
                                    0,
                                    lambda i=idx, t=tot, r=rel: (
                                        self.explorer.set_transfer_status(
                                            f"Exporting {i}/{t}: {os.path.basename(r)}",
                                            cancel_cb=cancel_ev.set,
                                        ) if self.explorer else None
                                    ),
                                ),
                                cancel_event=cancel_ev,
                            )
                            exported_total += cnt
                        else:
                            out_file = os.path.join(dest, item.name)
                            VaultManager.extract_file(self.drive_path, mvk_local, item.rel_path, out_file)
                            exported_total += 1
                    except Exception as e:
                        errors.append(f"{item.name}: {e}")
            finally:
                def _done():
                    self._active_transfers = max(0, self._active_transfers - 1)
                    if self.explorer:
                        self.explorer.set_transfer_status(None)
                    if errors:
                        messagebox.showerror("Export Partial Failure", "\n".join(errors[:5]))
                    elif cancel_ev.is_set():
                        messagebox.showinfo("Export Cancelled", f"Stopped after exporting {exported_total} file(s).")
                    else:
                        messagebox.showinfo("Export Complete", f"Safely exported {exported_total} file(s) to:\n{dest}")
                self.after(0, _done)

        threading.Thread(target=_worker, daemon=True).start()

    @staticmethod
    def _unique_copy_rel_path(dest_dir: str, name: str, existing_names: set, is_dir: bool) -> str:
        """Generate Explorer-style non-colliding copy target path (e.g. 'file - Copy.txt')."""
        base_name = name
        if base_name not in existing_names:
            existing_names.add(base_name)
            return f"{dest_dir}/{base_name}".strip("/") if dest_dir else base_name
        stem, ext = ("", "") if is_dir else os.path.splitext(name)
        root_name = name if is_dir else stem
        candidate = f"{root_name} - Copy{ext}"
        n = 2
        while candidate in existing_names:
            candidate = f"{root_name} - Copy ({n}){ext}"
            n += 1
        existing_names.add(candidate)
        return f"{dest_dir}/{candidate}".strip("/") if dest_dir else candidate

    def _explorer_copy_entries(self, entries, target_dir: str) -> None:
        if self.read_only or self.mvk is None or not entries:
            return
        dest_dir = target_dir.strip("/")
        mvk_local = self.mvk
        drive_local = self.drive_path
        self._active_transfers += 1
        if self.explorer:
            self.explorer.set_transfer_status(f"Copying {len(entries)} item(s)...")

        def _worker():
            copied_any = False
            errors = []
            try:
                manifest, all_dirs = self._get_live_manifest_and_dirs()
                dest_prefix = f"{dest_dir}/" if dest_dir else ""
                occupied = set()
                for k in manifest.keys():
                    if k.startswith(dest_prefix):
                        occupied.add(k[len(dest_prefix):].split("/")[0])
                for d in all_dirs:
                    if d.startswith(dest_prefix):
                        rem = d[len(dest_prefix):]
                        if rem:
                            occupied.add(rem.split("/")[0])

                for entry in entries:
                    src_rel = entry.rel_path.strip("/")
                    name = os.path.basename(src_rel)
                    new_rel = self._unique_copy_rel_path(dest_dir, name, occupied, is_dir=entry.is_dir)
                    try:
                        if VaultManager.copy_path(drive_local, mvk_local, src_rel, new_rel) > 0:
                            copied_any = True
                    except Exception as e:
                        errors.append(f"{entry.name}: {e}")

                if copied_any and hasattr(VaultMountService, "reload_manifest"):
                    VaultMountService.reload_manifest()
            except Exception as e:
                errors.append(str(e))
            finally:
                def _done():
                    self._active_transfers = max(0, self._active_transfers - 1)
                    if self.explorer:
                        self.explorer.set_transfer_status(None)
                        self.explorer.refresh_view()
                    if errors:
                        messagebox.showwarning("Copy Warnings", "\n".join(errors[:5]))
                self.after(0, _done)

        threading.Thread(target=_worker, daemon=True).start()

    def _explorer_move_entries(self, entries, target_dir: str) -> None:
        if self.read_only or self.mvk is None or not entries:
            return
        dest_dir = target_dir.strip("/")
        mvk_local = self.mvk
        drive_local = self.drive_path
        self._active_transfers += 1
        if self.explorer:
            self.explorer.set_transfer_status(f"Moving {len(entries)} item(s)...")

        def _worker():
            moved_any = False
            errors = []
            try:
                for entry in entries:
                    src_rel = entry.rel_path.strip("/")
                    name = os.path.basename(src_rel)
                    new_rel = f"{dest_dir}/{name}".strip("/") if dest_dir else name
                    if new_rel == src_rel:
                        continue
                    try:
                        if VaultManager.rename_path(drive_local, mvk_local, src_rel, new_rel) > 0:
                            moved_any = True
                    except Exception as e:
                        errors.append(f"{entry.name}: {e}")
                if moved_any and hasattr(VaultMountService, "reload_manifest"):
                    VaultMountService.reload_manifest()
            finally:
                def _done():
                    self._active_transfers = max(0, self._active_transfers - 1)
                    if self.explorer:
                        self.explorer.set_transfer_status(None)
                        self.explorer.refresh_view()
                    if errors:
                        messagebox.showwarning("Move Warnings", "\n".join(errors[:5]))
                self.after(0, _done)

        threading.Thread(target=_worker, daemon=True).start()

    def _explorer_new_folder(self, parent_rel: str, folder_name: str) -> None:
        if self.read_only or self.mvk is None:
            return
        from crypton.ui.explorer import is_valid_entry_name

        clean_name = folder_name.strip()
        if not is_valid_entry_name(clean_name):
            messagebox.showwarning("Invalid Name", 'Folder name cannot be empty, "."/"..", or contain <>:"/\\|?*.')
            return
        full_rel = f"{parent_rel.strip('/')}/{clean_name}".strip("/") if parent_rel.strip("/") else clean_name
        try:
            VaultManager.create_folder(self.drive_path, self.mvk, full_rel)
            if hasattr(VaultMountService, "reload_manifest"):
                VaultMountService.reload_manifest()
            if self.explorer:
                self.explorer.refresh_view()
        except Exception as e:
            messagebox.showerror("Error", f"Could not create folder: {e}")

    def _explorer_rename(self, entry: VaultEntry, new_name: str) -> None:
        if self.read_only or self.mvk is None:
            return
        from crypton.ui.explorer import is_valid_entry_name

        clean_new = new_name.strip()
        if not is_valid_entry_name(clean_new):
            messagebox.showwarning("Invalid Name", 'Name cannot be empty, "."/"..", or contain <>:"/\\|?*.')
            return
        parent = os.path.dirname(entry.rel_path).replace("\\", "/").strip("/")
        new_rel = f"{parent}/{clean_new}".strip("/") if parent else clean_new
        try:
            VaultManager.rename_path(self.drive_path, self.mvk, entry.rel_path, new_rel)
            if hasattr(VaultMountService, "reload_manifest"):
                VaultMountService.reload_manifest()
            if self.explorer:
                self.explorer.refresh_view()
        except Exception as e:
            messagebox.showerror("Rename Failed", str(e))

    def _explorer_delete(self, entries) -> None:
        if self.read_only or self.mvk is None or not entries:
            return
        names = ", ".join(e.name for e in entries[:3])
        if len(entries) > 3:
            names += f" (+{len(entries) - 3} more)"
        if not messagebox.askyesno("Delete from Vault", f"Permanently delete {names} from the encrypted vault?"):
            return
        try:
            for item in entries:
                VaultManager.delete_path(self.drive_path, self.mvk, item.rel_path)
            if hasattr(VaultMountService, "reload_manifest"):
                VaultMountService.reload_manifest()
            if self.explorer:
                self.explorer.refresh_view()
        except Exception as e:
            messagebox.showerror("Delete Failed", str(e))

    def _explorer_verify_vault(self) -> None:
        if self.mvk is None:
            return
        try:
            report = VaultManager.verify_and_repair_vault(self.drive_path, self.mvk, prune_orphans=False)
            if hasattr(VaultMountService, "reload_manifest"):
                VaultMountService.reload_manifest()
            if self.explorer:
                self.explorer.refresh_view()
            orphan_cnt = report.get("orphan_count", 0)
            orphan_bytes = report.get("orphan_bytes", 0)
            msg = (
                f"Active encrypted files: {report['remaining_files']}\n"
                f"Dead manifest entries cleaned: {report['cleaned_count']}\n"
                f"Unreferenced ciphertext blocks on USB: {orphan_cnt} ({format_size(orphan_bytes)})"
            )
            if orphan_cnt > 0 and not self.read_only:
                if messagebox.askyesno(
                    "Vault Integrity & Orphan Blocks",
                    msg + "\n\nDelete unreferenced ciphertext blocks to reclaim USB space?",
                ):
                    pruned = VaultManager.verify_and_repair_vault(self.drive_path, self.mvk, prune_orphans=True)
                    messagebox.showinfo(
                        "Garbage Collection Complete",
                        f"Removed {pruned['pruned_orphans_count']} orphaned block(s), reclaiming {format_size(pruned['reclaimed_bytes'])}.",
                    )
                    return
            messagebox.showinfo("Vault Integrity Verified", msg)
        except Exception as e:
            messagebox.showerror("Verification Failed", str(e))

    def _open_change_password_dialog(self) -> None:
        if self.read_only or self.mvk is None:
            return
        old_pwd = simpledialog.askstring("Change Master Password", "Enter CURRENT master password:", show="*", parent=self)
        if not old_pwd:
            return
        new_pwd = simpledialog.askstring("Change Master Password", "Enter NEW master password (min 6 chars):", show="*", parent=self)
        if not new_pwd or len(new_pwd) < 6:
            messagebox.showwarning("Invalid Password", "New password must be at least 6 characters.")
            return
        confirm = simpledialog.askstring("Change Master Password", "Confirm NEW master password:", show="*", parent=self)
        if new_pwd != confirm:
            messagebox.showerror("Mismatch", "New passwords do not match.")
            return
        try:
            VaultManager.change_password(self.drive_path, old_pwd, new_pwd)
            messagebox.showinfo("Success", "Master vault password changed cleanly without re-encrypting files.")
        except InvalidPasswordError:
            messagebox.showerror("Access Denied", "Current master password is incorrect.")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def _on_webdav_limit_exceeded(self, rel_path: str, size_bytes: int, action: str) -> None:
        """Called when WebDAV detects a transfer above Windows WebClient's 50 MB limit."""
        def _alert():
            try:
                self.deiconify()
                self.lift()
                self.focus_force()
            except Exception:
                pass
            if self.explorer and self.explorer.winfo_exists():
                self.explorer.select_and_focus(rel_path)
            messagebox.showwarning(
                "Use Crypton Explorer GUI (> 50 MB Read Limit)",
                f"'{os.path.basename(rel_path)}' ({format_size(size_bytes)}) exceeds Windows WebDAV's default 50 MB read limit.\n\n"
                f"Please Double-click to Open or Export this file directly inside this Crypton Explorer window—no size limit applies.",
            )
        try:
            self.after(0, _alert)
        except Exception:
            pass

    def open_file_manager(self):
        if self.mountpoint and os.path.exists(self.mountpoint):
            try:
                if sys.platform == "win32":
                    os.startfile(self.mountpoint)
                elif sys.platform == "darwin":
                    subprocess.Popen(["open", self.mountpoint])
                else:
                    subprocess.Popen(["xdg-open", self.mountpoint])
            except Exception as e:
                messagebox.showerror("Error", f"Failed to open file manager: {e}")

    def _close_child_dialogs(self):
        """Immediately tear down any preview, sync, or settings child dialogs before lock/close."""
        for child in list(self.winfo_children()):
            if isinstance(child, (ctk.CTkToplevel, tk.Toplevel)):
                try:
                    child.destroy()
                except Exception:
                    pass

    def _has_active_mount_service(self) -> bool:
        return bool(
            getattr(VaultMountService, "_active_fs", None) is not None
            or getattr(VaultMountService, "_active_service", None) is not None
            or VaultMountService.get_flush_status().get("is_flushing", False)
        )

    def handle_lock(self, auto_locked: bool = False):
        try:
            self._close_child_dialogs()
            if self._idle_check_job:
                try:
                    self.after_cancel(self._idle_check_job)
                except Exception:
                    pass
                self._idle_check_job = None
            if self.explorer and hasattr(self.explorer, "btn_lock_top") and self.explorer.btn_lock_top.winfo_exists():
                self.explorer.btn_lock_top.configure(state="disabled", text="Locking...")
            if self.explorer:
                self.explorer.set_transfer_status("Flushing pending writes & securing vault...")

            if hasattr(self, "btn_lock") and self.btn_lock.winfo_exists():
                self.btn_lock.configure(state="disabled", text="Locking & Securing...")

            if self._poll_job:
                try:
                    self.after_cancel(self._poll_job)
                except Exception:
                    pass
                self._poll_job = None

            if hasattr(self, "lbl_flush_status") and self.lbl_flush_status.winfo_exists():
                self.lbl_flush_status.configure(
                    text="Safely unmounting filesystem and purging keys...",
                    text_color=THEME.get("status_amber", "#D97706"),
                )

            def _worker():
                try:
                    # Drain any active background flushes up to 15s
                    for _ in range(100):
                        st = VaultMountService.get_flush_status()
                        if not st.get("is_flushing", False):
                            break
                        time.sleep(0.15)

                    # Clean volatile temporary decrypted previews
                    self._cleanup_preview_dir()

                    # Unmount transparent filesystem
                    if self.mountpoint:
                        VaultMountService.unmount(self.mountpoint)
                        self.mountpoint = None

                    if hasattr(self, "gdrive_auth") and self.gdrive_auth:
                        self.gdrive_auth.wipe_credentials()

                    self.mvk = None
                    self.read_only = False
                except Exception as e:
                    print(f"[Crypton Lock Error] {e}", file=sys.stderr)
                finally:
                    self.after(0, lambda al=auto_locked: self._on_lock_complete(auto_locked=al))

            threading.Thread(target=_worker, daemon=True).start()
        except Exception as e:
            print(f"[Crypton Handle Lock Error] {e}", file=sys.stderr)
            self._on_lock_complete(auto_locked=auto_locked)

    def _on_lock_complete(self, auto_locked: bool = False):
        if self._closing or not self.winfo_exists():
            return
        self._close_child_dialogs()
        self.refresh_state()
        msg = (
            "Your vault was automatically locked due to inactivity."
            if auto_locked
            else "Your files have been safely encrypted and unmounted."
        )
        messagebox.showinfo("Vault Locked", msg)

    def handle_gdrive_sync(self):
        GDriveSyncDialog(self, self.drive_path, self.gdrive_auth, mvk=self.mvk)

    def open_dev_settings(self):
        DeveloperSettingsDialog(self, self.drive_path)

    def _finalize_close_cleanup(self):
        self._cleanup_preview_dir()
        if self.mountpoint:
            try:
                VaultMountService.unmount(self.mountpoint)
            except Exception as e:
                print(f"[Crypton Close Unmount Error] {e}", file=sys.stderr)
            self.mountpoint = None
        if hasattr(self, "gdrive_auth") and self.gdrive_auth:
            self.gdrive_auth.wipe_credentials()
        self.mvk = None
        self.read_only = False

    def on_window_close(self):
        if self._closing:
            return
        self._closing = True
        self._close_child_dialogs()
        for job_attr in ("_idle_check_job", "_poll_job"):
            job = getattr(self, job_attr, None)
            if job:
                try:
                    self.after_cancel(job)
                except Exception:
                    pass
                setattr(self, job_attr, None)

        if not self._has_active_mount_service():
            self._finalize_close_cleanup()
            self.destroy()
            return

        if self.explorer:
            self.explorer.set_transfer_status("Flushing writes & safely unmounting vault...")
        if hasattr(self, "lbl_flush_status") and self.lbl_flush_status.winfo_exists():
            self.lbl_flush_status.configure(
                text="Flushing writes & safely unmounting vault...",
                text_color=THEME.get("status_amber", "#D97706"),
            )

        def _worker():
            try:
                for _ in range(100):
                    if not VaultMountService.get_flush_status().get("is_flushing", False):
                        break
                    time.sleep(0.15)
                self._finalize_close_cleanup()
            finally:
                self.after(0, self.destroy)

        threading.Thread(target=_worker, daemon=True).start()


class InRamPreviewDialog(ctk.CTkToplevel):
    """Zero-footprint preview modal rendering images or text straight from decrypted RAM."""

    def __init__(
        self,
        master,
        entry: VaultEntry,
        payload: bytes,
        is_image: bool,
        on_open_external=None,
    ):
        super().__init__(master)
        self.title(f"RAM Preview — {entry.name}")
        self.geometry("760x560")
        self.minsize(500, 380)
        self.transient(master)
        apply_dark_title_bar(self)
        set_window_icon(self)

        self._payload = payload
        self._ctk_img = None

        hdr = ctk.CTkFrame(self, fg_color="#EEF7EF", height=38, corner_radius=0)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)
        ctk.CTkLabel(
            hdr,
            text=f"🔒 RAM-Only Zero-Footprint Preview  •  {entry.name} ({format_size(len(payload))})",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#14532D",
        ).pack(side="left", padx=12)

        ctk.CTkButton(hdr, text="Close", width=70, height=26, command=self.destroy).pack(side="right", padx=(4, 10), pady=6)
        if on_open_external:
            def _open_ext():
                self.destroy()
                on_open_external()
            ctk.CTkButton(
                hdr,
                text="Open in OS App",
                width=120,
                height=26,
                fg_color=THEME["secondary"],
                hover_color=THEME["secondary_hover"],
                command=_open_ext,
            ).pack(side="right", padx=4, pady=6)

        body = ctk.CTkFrame(self, fg_color="#FFFFFF", corner_radius=0)
        body.pack(fill="both", expand=True)

        if is_image:
            try:
                from PIL import Image
                pil_img = Image.open(io.BytesIO(payload))
                pil_img.load()
                max_w, max_h = 700, 470
                w, h = pil_img.size
                scale = min(max_w / max(w, 1), max_h / max(h, 1), 1.0)
                disp_w, disp_h = max(1, int(w * scale)), max(1, int(h * scale))
                self._ctk_img = ctk.CTkImage(light_image=pil_img, dark_image=pil_img, size=(disp_w, disp_h))
                scroll = ctk.CTkScrollableFrame(body, fg_color="#1F1F1F", corner_radius=0)
                scroll.pack(fill="both", expand=True)
                ctk.CTkLabel(scroll, image=self._ctk_img, text="").pack(expand=True, pady=12)
                return
            except Exception as e:
                ctk.CTkLabel(body, text=f"Unable to decode image in RAM: {e}", text_color=THEME["danger"]).pack(pady=30)
                return

        try:
            text_str = payload.decode("utf-8")
        except UnicodeDecodeError:
            text_str = payload.decode("latin-1", errors="replace")

        box = ctk.CTkTextbox(
            body,
            font=ctk.CTkFont(family="Courier New", size=12),
            fg_color="#FFFFFF",
            text_color="#1E1E1E",
            wrap="word",
        )
        box.pack(fill="both", expand=True, padx=8, pady=8)
        box.insert("1.0", text_str)
        box.configure(state="disabled")

    def destroy(self) -> None:
        self._payload = b""
        self._ctk_img = None
        super().destroy()


class DeveloperSettingsDialog(ctk.CTkToplevel):
    """Developer & Performance Tuning Modal for RAM buffer and Auto-Lock settings."""

    def __init__(self, master, drive_path: str):
        super().__init__(master)
        self.title("Developer & Performance Settings")
        self.geometry("490x525")
        self.resizable(False, False)
        self.configure(fg_color=THEME["bg"])
        try:
            self.attributes("-alpha", 0.95)
        except Exception:
            pass
        self.transient(master)
        self.grab_set()
        apply_dark_title_bar(self)
        set_window_icon(self)

        self.master_app = master
        self.drive_path = drive_path
        self.settings = VaultManager.get_settings(drive_path)
        current_limit = self.settings.get("ram_limit_mb", 32)
        current_autolock = int(self.settings.get("auto_lock_minutes", 0))

        # Header
        title = ctk.CTkLabel(
            self,
            text="RAM Staging & Performance",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=THEME["text_dark"],
        )
        title.pack(pady=(20, 5))

        desc = ctk.CTkLabel(
            self,
            text=(
                "Crypton stages incoming files in lightning-fast RAM before writing to USB.\n"
                "This bypasses the slow 2x USB flash write penalty and doubles transfer speed.\n"
                "Files larger than your limit will safely stage directly on disk."
            ),
            font=ctk.CTkFont(size=11),
            text_color=THEME["text_muted"],
            justify="center",
        )
        desc.pack(padx=20, pady=(0, 15))

        # System RAM info frame
        info_frame = ctk.CTkFrame(
            self,
            corner_radius=8,
            fg_color=THEME["card_bg"],
            border_width=1,
            border_color=THEME["card_border"],
        )
        info_frame.pack(fill="x", padx=25, pady=5)

        shm_main = "PC Fast RAM Cache: Not available"
        shm_sub = ""
        if sys.platform == "win32":
            try:
                import ctypes

                class MEMORYSTATUSEX(ctypes.Structure):
                    _fields_ = [
                        ("dwLength", ctypes.c_ulong),
                        ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong),
                        ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong),
                        ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong),
                        ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
                    ]

                stat = MEMORYSTATUSEX()
                stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
                ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))
                free_mb = stat.ullAvailPhys / (1024 * 1024)
                total_mb = stat.ullTotalPhys / (1024 * 1024)
                shm_main = f"System RAM: {free_mb:,.0f} MB available"
                shm_sub = f"Allocated from your PC's ~{round(total_mb/1024)} GB memory (NOT pendrive space)"
            except Exception:
                shm_main = "System RAM: Available"
        elif os.path.isdir("/dev/shm"):
            try:
                st = os.statvfs("/dev/shm")
                free_mb = (st.f_bavail * st.f_frsize) / (1024 * 1024)
                total_ram_gb = None
                if os.path.isfile("/proc/meminfo"):
                    with open("/proc/meminfo", "r", encoding="utf-8") as mf:
                        for line in mf:
                            if line.startswith("MemTotal:"):
                                kb = int(line.split()[1])
                                total_ram_gb = max(1, round(kb / (1024 * 1024)))
                                break
                shm_main = f"PC Fast RAM Cache (/dev/shm): {free_mb:,.0f} MB free"
                if total_ram_gb:
                    shm_sub = f"Allocated from your PC's ~{total_ram_gb} GB memory (NOT pendrive space)"
                else:
                    shm_sub = "Volatile tmpfs memory cache (NOT pendrive space)"
            except Exception:
                shm_main = "PC Fast RAM Cache: Available"

        lbl_shm = ctk.CTkLabel(
            info_frame,
            text=shm_main,
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=THEME["text_dark"],
        )
        lbl_shm.pack(padx=15, pady=(8, 2 if shm_sub else 8))

        if shm_sub:
            lbl_sub = ctk.CTkLabel(
                info_frame,
                text=shm_sub,
                font=ctk.CTkFont(size=10),
                text_color=THEME["text_muted"],
            )
            lbl_sub.pack(padx=15, pady=(0, 8))

        # Setting options frame
        setting_frame = ctk.CTkFrame(
            self,
            corner_radius=8,
            fg_color=THEME["card_bg"],
            border_width=1,
            border_color=THEME["card_border"],
        )
        setting_frame.pack(fill="x", padx=25, pady=12)

        # Active Setting Badge
        cur_row = ctk.CTkFrame(setting_frame, fg_color="transparent")
        cur_row.pack(fill="x", padx=15, pady=(12, 6))

        lbl_cur_title = ctk.CTkLabel(
            cur_row,
            text="Currently Active Limit:",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=THEME["text_dark"],
        )
        lbl_cur_title.pack(side="left")

        self.lbl_active_val = ctk.CTkLabel(
            cur_row,
            text=f"{current_limit} MB",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=THEME["status_green"],
        )
        self.lbl_active_val.pack(side="left", padx=8)

        # Dropdown selection
        lbl_limit = ctk.CTkLabel(
            setting_frame,
            text="Change Limit to:",
            font=ctk.CTkFont(size=12),
            text_color=THEME["text_muted"],
        )
        lbl_limit.pack(anchor="w", padx=15, pady=(4, 4))

        self.options = [
            "16 MB",
            "32 MB (Recommended)",
            "64 MB",
            "128 MB",
            "256 MB",
            "512 MB",
            "1024 MB",
        ]

        default_val = "32 MB (Recommended)"
        for opt in self.options:
            val_mb = int(opt.split()[0])
            if val_mb == current_limit:
                default_val = opt
                break

        self.combo_limit = ctk.CTkOptionMenu(
            setting_frame,
            values=self.options,
            width=240,
            height=34,
            fg_color=THEME["card_bg"],
            button_color=THEME["secondary"],
            button_hover_color=THEME["secondary_hover"],
            text_color=THEME["text_dark"],
            dropdown_fg_color=THEME["card_bg"],
            dropdown_text_color=THEME["text_dark"],
        )
        self.combo_limit.set(default_val)
        self.combo_limit.pack(padx=15, pady=(0, 10), anchor="w")

        ctk.CTkLabel(
            setting_frame,
            text="Auto-Lock Idle Timeout:",
            font=ctk.CTkFont(size=12),
            text_color=THEME["text_muted"],
        ).pack(anchor="w", padx=15, pady=(2, 4))

        default_al = f"{current_autolock} minutes" if current_autolock > 0 else "Off"
        if default_al not in AUTO_LOCK_CHOICES:
            default_al = "Off"
        self.combo_autolock = ctk.CTkOptionMenu(
            setting_frame,
            values=AUTO_LOCK_CHOICES,
            width=240,
            height=34,
            fg_color=THEME["card_bg"],
            button_color=THEME["secondary"],
            button_hover_color=THEME["secondary_hover"],
            text_color=THEME["text_dark"],
            dropdown_fg_color=THEME["card_bg"],
            dropdown_text_color=THEME["text_dark"],
        )
        self.combo_autolock.set(default_al)
        self.combo_autolock.pack(padx=15, pady=(0, 10), anchor="w")

        kdf_info = ""
        header_path = VaultManager.get_header_path(drive_path)
        if os.path.isfile(header_path):
            try:
                with open(header_path, "rb") as hf:
                    hdr = VaultHeader.deserialize(hf.read())
                kdf_info = f"Vault Argon2id KDF: {hdr.memory_cost // 1024} MB RAM • {hdr.time_cost} iterations • {hdr.parallelism} lanes"
            except Exception:
                pass
        if kdf_info:
            ctk.CTkLabel(
                setting_frame,
                text=kdf_info,
                font=ctk.CTkFont(size=10, weight="bold"),
                text_color=THEME["text_muted"],
            ).pack(anchor="w", padx=15, pady=(0, 10))

        # Feedback label
        self.lbl_status = ctk.CTkLabel(
            self,
            text="",
            font=ctk.CTkFont(size=12),
        )
        self.lbl_status.pack(pady=4)

        # Action buttons
        btn_frame = ctk.CTkFrame(self, fg_color="transparent")
        btn_frame.pack(fill="x", padx=25, pady=8)

        btn_save = ctk.CTkButton(
            btn_frame,
            text="Save & Apply",
            font=ctk.CTkFont(size=13, weight="bold"),
            width=140,
            height=36,
            fg_color=THEME["primary"],
            hover_color=THEME["primary_hover"],
            text_color="#FFFFFF",
            command=self.save_settings,
        )
        btn_save.pack(side="left", padx=(0, 10))

        btn_close = ctk.CTkButton(
            btn_frame,
            text="Close",
            fg_color=THEME["secondary"],
            hover_color=THEME["secondary_hover"],
            text_color="#FFFFFF",
            width=100,
            height=36,
            command=self.destroy,
        )
        btn_close.pack(side="right")

    def save_settings(self):
        val_str = self.combo_limit.get()
        limit_mb = int(val_str.split()[0])
        al_str = self.combo_autolock.get() if hasattr(self, "combo_autolock") else "Off"
        auto_lock_mins = 0 if al_str == "Off" else int(al_str.split()[0])
        self.settings["ram_limit_mb"] = limit_mb
        self.settings["auto_lock_minutes"] = auto_lock_mins
        VaultManager.save_settings(self.drive_path, self.settings)
        if hasattr(VaultMountService, "update_ram_limit"):
            VaultMountService.update_ram_limit(limit_mb)
        if hasattr(self.master_app, "update_auto_lock"):
            self.master_app.update_auto_lock(auto_lock_mins)
        self.lbl_active_val.configure(text=f"{limit_mb} MB")
        al_txt = f"{auto_lock_mins} min" if auto_lock_mins > 0 else "Off"
        self.lbl_status.configure(
            text=f"Saved! RAM Limit: {limit_mb} MB • Auto-Lock: {al_txt}",
            text_color=THEME["status_green"],
        )


class GDriveSyncDialog(ctk.CTkToplevel):
    """Zero-Knowledge Google Drive Cloud Backup, Restore, and Two-Way Sync Modal."""

    def __init__(self, master, drive_path: str, auth: GDriveAuth, mvk: Optional[bytes] = None):
        super().__init__(master)
        self.title("Google Drive Cloud Backup & Sync")
        self.geometry("560x530")
        self.resizable(False, False)
        self.configure(fg_color=THEME["bg"])
        try:
            self.attributes("-alpha", 0.95)
        except Exception:
            pass
        self.transient(master)
        self.grab_set()
        apply_dark_title_bar(self)
        set_window_icon(self)

        self.master_app = master
        self.drive_path = drive_path
        self.auth = auth
        self.mvk = mvk
        self.sync_engine = GDriveSync(auth=auth)
        self._is_busy = False

        # Header
        title = ctk.CTkLabel(
            self,
            text="End-to-End Encrypted Cloud Sync",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=THEME["text_dark"],
        )
        title.pack(pady=(14, 2))

        desc = ctk.CTkLabel(
            self,
            text=(
                "• Zero-Knowledge: Google only sees AES-256-GCM ciphertext chunks.\n"
                "• Zero-Footprint: OAuth tokens remain strictly in RAM and are wiped on exit."
            ),
            font=ctk.CTkFont(size=11),
            text_color=THEME["text_muted"],
            justify="center",
        )
        desc.pack(padx=20, pady=(0, 8))

        # Credentials / OAuth Config Card
        self.creds_frame = ctk.CTkFrame(
            self,
            corner_radius=8,
            fg_color=THEME["card_bg"],
            border_width=1,
            border_color=THEME["card_border"],
        )
        self.creds_frame.pack(fill="x", padx=20, pady=(0, 8))

        self.lbl_creds = ctk.CTkLabel(
            self.creds_frame,
            text="",
            font=ctk.CTkFont(size=11, weight="bold"),
        )
        self.lbl_creds.pack(side="left", padx=12, pady=6)

        self.btn_load_creds = ctk.CTkButton(
            self.creds_frame,
            text="Load client_secrets.json",
            width=160,
            height=28,
            font=ctk.CTkFont(size=11),
            fg_color=THEME["secondary"],
            hover_color=THEME["secondary_hover"],
            text_color="#FFFFFF",
            command=self.load_credentials_file,
        )
        self.btn_load_creds.pack(side="right", padx=10, pady=6)

        # Storage Status Card
        status_card = ctk.CTkFrame(
            self,
            corner_radius=8,
            fg_color=THEME["card_bg"],
            border_width=1,
            border_color=THEME["card_border"],
        )
        status_card.pack(fill="x", padx=20, pady=(0, 8))

        row1 = ctk.CTkFrame(status_card, fg_color="transparent")
        row1.pack(fill="x", padx=12, pady=(8, 2))

        self.lbl_local_info = ctk.CTkLabel(
            row1,
            text="USB Pendrive: Scanning...",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=THEME["text_dark"],
        )
        self.lbl_local_info.pack(side="left")

        self.lbl_cloud_info = ctk.CTkLabel(
            row1,
            text="Google Drive: Checking...",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=THEME["text_dark"],
        )
        self.lbl_cloud_info.pack(side="right")

        row2 = ctk.CTkFrame(status_card, fg_color="transparent")
        row2.pack(fill="x", padx=12, pady=(2, 8))

        self.lbl_delta_info = ctk.CTkLabel(
            row2,
            text="Pending: 0 to upload | 0 to download",
            font=ctk.CTkFont(size=11),
            text_color=THEME["text_muted"],
        )
        self.lbl_delta_info.pack(side="left")

        self.btn_refresh = ctk.CTkButton(
            row2,
            text="Scan",
            width=65,
            height=24,
            font=ctk.CTkFont(size=10),
            fg_color=THEME["secondary"],
            hover_color=THEME["secondary_hover"],
            text_color="#FFFFFF",
            command=self.refresh_cloud_status,
        )
        self.btn_refresh.pack(side="right")

        # Progress / Activity Frame
        activity_frame = ctk.CTkFrame(
            self,
            corner_radius=8,
            fg_color=THEME["card_bg"],
            border_width=1,
            border_color=THEME["card_border"],
        )
        activity_frame.pack(fill="x", padx=20, pady=4)

        self.lbl_step = ctk.CTkLabel(
            activity_frame,
            text="Ready to synchronize with Google Drive.",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=THEME["primary"],
            wraplength=500,
        )
        self.lbl_step.pack(padx=15, pady=(8, 4))

        self.progress_bar = ctk.CTkProgressBar(activity_frame, width=480, height=12)
        self.progress_bar.set(0)
        self.progress_bar.pack(padx=15, pady=(0, 6))

        self.lbl_details = ctk.CTkLabel(
            activity_frame,
            text="",
            font=ctk.CTkFont(size=11),
            text_color=THEME["text_muted"],
        )
        self.lbl_details.pack(padx=15, pady=(0, 6))

        # Action Buttons Frame: Exactly Two Directional Sync Buttons
        btn_action_frame = ctk.CTkFrame(self, fg_color="transparent")
        btn_action_frame.pack(fill="x", padx=20, pady=(6, 2))

        self.btn_sync_local = ctk.CTkButton(
            btn_action_frame,
            text="Sync with Local Data",
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color=THEME["secondary"],
            hover_color=THEME["secondary_hover"],
            text_color="#FFFFFF",
            height=40,
            command=self.start_sync_with_local,
        )
        self.btn_sync_local.pack(side="left", padx=(0, 6), expand=True, fill="x")

        self.btn_sync_cloud = ctk.CTkButton(
            btn_action_frame,
            text="Sync with Cloud Data",
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color=THEME["primary"],
            hover_color=THEME["primary_hover"],
            text_color="#FFFFFF",
            height=40,
            command=self.start_sync_with_cloud,
        )
        self.btn_sync_cloud.pack(side="left", padx=(6, 0), expand=True, fill="x")

        # Explanatory helper row beneath the buttons
        hints_frame = ctk.CTkFrame(self, fg_color="transparent")
        hints_frame.pack(fill="x", padx=20, pady=(0, 6))

        lbl_hint_local = ctk.CTkLabel(
            hints_frame,
            text="USB is Master (Push to Cloud)",
            font=ctk.CTkFont(size=10),
            text_color=THEME["text_muted"],
        )
        lbl_hint_local.pack(side="left", padx=10)

        lbl_hint_cloud = ctk.CTkLabel(
            hints_frame,
            text="Cloud is Master (Pull to USB)",
            font=ctk.CTkFont(size=10),
            text_color=THEME["text_muted"],
        )
        lbl_hint_cloud.pack(side="right", padx=10)

        # Footer Frame
        footer_frame = ctk.CTkFrame(self, fg_color="transparent")
        footer_frame.pack(fill="x", padx=20, pady=(4, 12))

        self.btn_close = ctk.CTkButton(
            footer_frame,
            text="Close",
            fg_color=THEME["secondary"],
            hover_color=THEME["secondary_hover"],
            text_color="#FFFFFF",
            width=100,
            height=32,
            command=self.destroy,
        )
        self.btn_close.pack(side="right")

        self.update_creds_display()
        self.after(200, self.refresh_cloud_status)

    def update_creds_display(self):
        if self.auth.has_valid_client_config():
            self.lbl_creds.configure(
                text="Google OAuth App Configured",
                text_color=THEME["status_green"],
            )
            self.btn_load_creds.configure(text="Change JSON", width=100)
            if not self._is_busy:
                self.btn_sync_local.configure(state="normal")
                self.btn_sync_cloud.configure(state="normal")
        else:
            self.lbl_creds.configure(
                text="client_secrets.json needed",
                text_color="#D97706",
            )
            self.btn_load_creds.configure(text="Load client_secrets.json", width=170)
            self.btn_sync_local.configure(state="disabled")
            self.btn_sync_cloud.configure(state="disabled")

    def _set_busy(self, is_busy: bool, active_btn=None, active_text=""):
        self._is_busy = is_busy
        state = "disabled" if is_busy else "normal"
        self.btn_sync_local.configure(state=state)
        self.btn_sync_cloud.configure(state=state)
        self.btn_refresh.configure(state=state)
        self.btn_close.configure(state=state)
        self.btn_load_creds.configure(state=state)

        if is_busy and active_btn:
            active_btn.configure(text=active_text)
        elif not is_busy:
            self.btn_sync_local.configure(text="Sync with Local Data")
            self.btn_sync_cloud.configure(text="Sync with Cloud Data")

    def load_credentials_file(self):
        chosen = filedialog.askopenfilename(
            title="Select Google OAuth client_secrets.json",
            filetypes=[("JSON Files", "*.json"), ("All Files", "*.*")],
        )
        if chosen:
            if self.auth.set_client_config_from_file(chosen):
                try:
                    crypton_dir = VaultManager.get_crypton_dir(self.drive_path)
                    os.makedirs(crypton_dir, exist_ok=True)
                    dest = os.path.join(crypton_dir, "client_secrets.json")
                    shutil.copy2(chosen, dest)
                except Exception:
                    pass
                self.update_creds_display()
                self.lbl_step.configure(
                    text="✔ Credentials loaded! Ready to connect to Google Drive.",
                    text_color="#2ecc71",
                )
                self.refresh_cloud_status()
            else:
                messagebox.showerror(
                    "Invalid Credentials File",
                    "The selected JSON file does not appear to be a valid Google OAuth client secrets file.\n"
                    "Make sure it is downloaded from Google Cloud Console with 'installed' or 'web' keys.",
                )

    def refresh_cloud_status(self):
        if self._is_busy:
            return

        def worker():
            try:
                local_dir = VaultManager.get_data_dir(self.drive_path)
                local_chunks = GDriveSync.get_all_local_chunks(local_dir)
                local_count = len(local_chunks)
                self.after(0, lambda: self.lbl_local_info.configure(text=f"💾 USB Pendrive: {local_count} chunks"))

                if self.auth.is_authenticated():
                    status = self.sync_engine.get_sync_status(self.drive_path)
                    delta_txt = (
                        f"Pending: {status['pending_upload']} to upload | {status['pending_download']} to download ({status['in_sync']} synced)"
                    )
                    if self.mvk is not None:
                        try:
                            diff = self.sync_engine.get_manifest_diff_summary(self.drive_path, self.mvk)
                            if diff.get("key_mismatch"):
                                delta_txt = "Cloud backup uses a different vault password/key"
                            elif not diff.get("cloud_exists"):
                                delta_txt = f"Local: {diff['local_files']} files ({format_size(diff['local_bytes'])}) | Cloud: empty"
                            else:
                                delta_txt = (
                                    f"Files: {diff['local_files']} local vs {diff['cloud_files']} cloud | "
                                    f"+{len(diff['local_only'])} local, +{len(diff['cloud_only'])} cloud, {len(diff['modified'])} modified"
                                )
                        except Exception:
                            pass
                    self.after(0, lambda s=status, dt=delta_txt: (
                        self.lbl_cloud_info.configure(text=f"☁️ Google Drive: {s['cloud_chunks']} chunks"),
                        self.lbl_delta_info.configure(text=dt),
                    ))
                elif self.auth.has_valid_client_config():
                    self.after(0, lambda: (
                        self.lbl_cloud_info.configure(text="☁️ Google Drive: Ready to connect"),
                        self.lbl_delta_info.configure(text="Click an action button to sync with Google Drive."),
                    ))
                else:
                    self.after(0, lambda: (
                        self.lbl_cloud_info.configure(text="☁️ Google Drive: Not configured"),
                        self.lbl_delta_info.configure(text="Load client_secrets.json above to enable cloud sync."),
                    ))
            except Exception as e:
                self.after(0, lambda err=e: self.lbl_delta_info.configure(text=f"Status: {err}"))

        threading.Thread(target=worker, daemon=True).start()

    def _update_progress(self, message: str, current: int, total: int):
        pct = current / max(1, total)
        self.after(0, lambda msg=message, p=pct: (
            self.lbl_step.configure(text=msg),
            self.progress_bar.set(p),
        ))

    def start_sync_with_local(self):
        self._set_busy(True, self.btn_sync_local, "⏳ Syncing to Cloud...")
        self.lbl_step.configure(
            text="Syncing with Local Data (mirroring USB to Google Drive)...",
            text_color="#f39c12",
        )
        self.progress_bar.set(0.05)

        def worker():
            try:
                stats = self.sync_engine.sync_with_local(
                    self.drive_path,
                    progress_callback=self._update_progress,
                )
                self.after(0, lambda s=stats: (
                    self.lbl_step.configure(text="✔ Local sync complete! Google Drive matches USB.", text_color="#2ecc71"),
                    self.lbl_details.configure(
                        text=f"Uploaded: {s['uploaded_chunks']} chunks | Removed from cloud: {s['deleted_remote_chunks']} chunks"
                    ),
                    self.progress_bar.set(1.0),
                    self._set_busy(False),
                    self.refresh_cloud_status(),
                ))
            except Exception as e:
                self.after(0, lambda err=e: (
                    self.lbl_step.configure(text=f"✖ Sync failed: {err}", text_color="#e74c3c"),
                    self._set_busy(False),
                ))

        threading.Thread(target=worker, daemon=True).start()

    def start_sync_with_cloud(self):
        self._set_busy(True, self.btn_sync_cloud, "⏳ Syncing to USB...")
        self.lbl_step.configure(
            text="Syncing with Cloud Data (mirroring Google Drive to USB)...",
            text_color="#f39c12",
        )
        self.progress_bar.set(0.05)

        def worker():
            try:
                stats = self.sync_engine.sync_with_cloud(
                    self.drive_path,
                    progress_callback=self._update_progress,
                )
                def _on_cloud_synced(s=stats):
                    self.lbl_step.configure(text="✔ Cloud sync complete! USB matches Google Drive.", text_color="#2ecc71")
                    self.lbl_details.configure(
                        text=f"Downloaded: {s['downloaded_chunks']} chunks | Removed from USB: {s['deleted_local_chunks']} chunks"
                    )
                    self.progress_bar.set(1.0)
                    self._set_busy(False)
                    self.refresh_cloud_status()
                    if getattr(self.master_app, "mvk", None) is not None:
                        try:
                            if hasattr(VaultMountService, "reload_manifest"):
                                VaultMountService.reload_manifest()
                            self.master_app.refresh_state()
                        except Exception:
                            # Restored cloud vault uses a different key/manifest; lock cleanly so user re-unlocks
                            if hasattr(self.master_app, "handle_lock"):
                                self.master_app.handle_lock()
                    else:
                        getattr(self.master_app, "refresh_state", lambda: None)()

                self.after(0, _on_cloud_synced)
            except Exception as e:
                self.after(0, lambda err=e: (
                    self.lbl_step.configure(text=f"✖ Sync failed: {err}", text_color="#e74c3c"),
                    self._set_busy(False),
                ))

        threading.Thread(target=worker, daemon=True).start()



def launch_gui(initial_dir: str = "."):
    app = CryptonApp(initial_dir)
    app.mainloop()
