# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller build spec for ModBoxVPN.exe (Windows 64-bit native desktop app)."""

from pathlib import Path
from PyInstaller.utils.hooks import collect_all, collect_submodules

ROOT = Path(SPECPATH).resolve().parent

datas = []
binaries = []
hiddenimports = [
    # Dynamically loaded feature modules from features.json
    "modules.base",
    "modules.configs",
    "modules.split_tunnel",
    "modules.traffic_stats",
    "modules.bandwidth_limiter",
    "modules.lan_proxy",
    "modules.kill_switch",
    "modules.live_logs",
    "modules.windows_integration",
    "modules.updater",
    "modules.ai_assistant",
    "modules.ip_quality",
    "modules.presets_client",
    "modules.backup_restore",
    "core._build_ingest",
    "core.helper_service",
    "core.config_builder",
    "core.registry",
    "core.masque_relay",
    "core.singbox_runner",
    "core.ssh_payload_relay",
    "core.storage",
    "core.warp_generator",
    "core.win_job",
    "pystray._win32",
    "PIL._tkinter_finder",
]

for pkg in ("webview", "pythonnet", "clr_loader"):
    p_datas, p_bins, p_hidden = collect_all(pkg)
    datas += p_datas
    binaries += p_bins
    hiddenimports += p_hidden

hiddenimports += collect_submodules("pystray")

a = Analysis(
    [str(ROOT / "app.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=list(dict.fromkeys(hiddenimports)),
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "_pytest", "tkinter", "unittest"],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="ModBoxVPN",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    uac_admin=False,
    icon=str(ROOT / "assets" / "modbox.ico"),
    version=str(ROOT / "installer" / "version_info.txt"),
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="ModBoxVPN",
)
