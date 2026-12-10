# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_dynamic_libs, collect_submodules

block_cipher = None
ROOT = Path(SPECPATH).parent
BACKEND = ROOT / "backend"
FRONTEND_DIST = ROOT / "frontend" / "dist"
ICON_PATH = ROOT / "installer" / "netguard_ai.ico"

datas = [
    (str(BACKEND / "ml" / "netguard_ai_models"), "ml/netguard_ai_models"),
    *collect_data_files("webview"),
]
if ICON_PATH.exists():
    datas.append((str(ICON_PATH), "."))
if FRONTEND_DIST.exists():
    datas.append((str(FRONTEND_DIST), "frontend_dist"))

a = Analysis(
    [str(BACKEND / "launcher.py")],
    pathex=[str(BACKEND)],
    binaries=collect_dynamic_libs("webview"),
    datas=datas,
    hiddenimports=[
        "uvicorn.logging",
        "uvicorn.loops.auto",
        "uvicorn.protocols.http.auto",
        "uvicorn.lifespan.on",
        "win32evtlog",
        "sklearn.ensemble._iforest",
        "sklearn.ensemble._forest",
        "tkinter",
        "webview",
        "webview.platforms.winforms",
        "webview.platforms.edgechromium",
        "pythonnet",
        "clr_loader",
        "bottle",
        "proxy_tools",
        *collect_submodules("numpy._core"),
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "IPython", "notebook", "jupyter"],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="NetGuardAI",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    icon=str(ICON_PATH) if ICON_PATH.exists() else None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name="NetGuardAI",
)
