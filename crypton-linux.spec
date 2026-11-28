# -*- mode: python ; coding: utf-8 -*-
import os
from PyInstaller.utils.hooks import collect_all


def _keep_pkg_data(pkg, src, dst):
    if pkg == 'googleapiclient':
        norm_src = src.replace('\\', '/')
        norm_dst = dst.replace('\\', '/')
        if 'discovery_cache' in norm_src or 'discovery_cache' in norm_dst:
            return os.path.basename(norm_src) == 'drive.v3.json'
    return True


def _keep_bundle_entry(dest_name):
    norm = dest_name.replace('\\', '/')
    if 'googleapiclient/discovery_cache/documents/' in norm:
        return norm.endswith('/drive.v3.json')
    if norm.startswith('cheroot/test'):
        return False
    return True


datas = []
binaries = []
hiddenimports = [
    'fuse',
    'argon2',
    '_argon2_cffi_bindings',
    'cryptography',
    'googleapiclient',
    'google_auth_oauthlib',
    'google.auth',
    'typer',
    'rich',
]

for pkg in ['customtkinter', '_argon2_cffi_bindings', 'cryptography', 'google_auth_oauthlib', 'googleapiclient', 'PIL', 'typer', 'rich']:
    try:
        ret = collect_all(pkg)
        datas += [(s, d) for s, d in ret[0] if _keep_pkg_data(pkg, s, d)]
        binaries += ret[1]
        hiddenimports += ret[2]
    except Exception:
        pass

datas += [('crypton/assets', 'crypton/assets'), ('crypton.png', '.'), ('crypton.ico', '.')]

a = Analysis(
    ['crypton/main.py'],
    pathex=['.'],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['lxml', 'pytest', '_pytest', 'pluggy', 'wsgidav', 'cheroot', 'jinja2', 'markupsafe', 'crypton.ui.explorer', 'crypton.core.windows_mount'],
    noarchive=False,
    optimize=0,
)
a.datas[:] = [x for x in a.datas if _keep_bundle_entry(x[0])]
a.pure[:] = [x for x in a.pure if not x[0].startswith(('crypton.ui.explorer', 'crypton.core.windows_mount', 'wsgidav', 'cheroot', 'jinja2'))]
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='crypton-linux.exe',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
