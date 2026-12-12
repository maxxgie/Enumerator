# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for Enumerator (onedir) + isolated Updater helper.

Build via ``scripts/build_release.ps1`` (which stages the dist output
into ``release/app`` with a ``config/config.yaml`` template) or directly::

    python -m PyInstaller packaging/Enumerator.spec --noconfirm

The main ``Enumerator`` executable preserves the historical
``python -m scanner.main`` dispatch (bare target = full scan, no args =
interactive guide).  ``Updater.exe`` is a tiny separate binary so the
running app can exit while the installer replaces its files.
"""

from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

ROOT = Path(SPECPATH).parent  # packaging/ -> repo root

datas = [
    (str(ROOT / "scanner" / "config.yaml"), "scanner"),
    (str(ROOT / "scanner" / "wordlist.txt"), "scanner"),
]
gui_dist = ROOT / "gui" / "dist"
if gui_dist.is_dir():
    datas.append((str(gui_dist), "gui/dist"))
trusted_key = ROOT / "update_public_key.pem"
if trusted_key.is_file():
    datas.append((str(trusted_key), "."))

# PyInstaller's static analysis follows the local/function-level imports
# used throughout scanner/, so only runtime-selected modules (uvicorn
# protocols/loops) need to be named explicitly.  (collect_submodules
# would import every optional integration and can drag in unrelated
# heavy deps such as Qt bindings or torch.)
hiddenimports = collect_submodules("passlib") + [
    "uvicorn.logging",
    "uvicorn.loops.auto",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan.on",
]

# Heavyweight optional packages present in developer environments but
# never imported by scanner/ (verified by import tracing): excluding
# them keeps the frozen build fast and avoids PyInstaller's
# multiple-Qt-bindings abort.
excludes = [
    "PyQt5", "PyQt6", "PySide6", "qtpy",
    "torch", "tensorflow", "pandas", "numpy", "scipy", "matplotlib",
    "sklearn", "statsmodels", "seaborn", "IPython", "jedi",
]

version_file = ROOT / "packaging" / "version_info.txt"
icon_file = ROOT / "packaging" / "enumerator.ico"

main_analysis = Analysis(
    [str(ROOT / "packaging" / "launcher.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
)
main_pyz = PYZ(main_analysis.pure)

main_exe = EXE(
    main_pyz,
    main_analysis.scripts,
    [],
    exclude_binaries=True,
    name="Enumerator",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    version=str(version_file) if version_file.is_file() else None,
    icon=str(icon_file) if icon_file.is_file() else None,
)

updater_analysis = Analysis(
    [str(ROOT / "scanner" / "platform" / "updater" / "helper.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[],
    hiddenimports=["scanner.platform.updater.installer"],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
)
updater_pyz = PYZ(updater_analysis.pure)
updater_exe = EXE(
    updater_pyz,
    updater_analysis.scripts,
    [],
    exclude_binaries=True,
    name="Updater",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    version=str(version_file) if version_file.is_file() else None,
)

coll = COLLECT(
    main_exe,
    updater_exe,
    main_analysis.binaries,
    main_analysis.datas,
    updater_analysis.binaries,
    updater_analysis.datas,
    strip=False,
    upx=False,
    name="Enumerator",
)
