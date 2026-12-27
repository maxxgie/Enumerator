"""Tests for EngineInstaller and official engine management."""

from __future__ import annotations

import os
from pathlib import Path
import pytest

os.environ["ENUMERATOR_TEST_MODE"] = "1"

from scanner.engine_ecosystem.installer import EngineInstaller


def test_installer_metadata(tmp_path) -> None:
    installer = EngineInstaller(project_root=tmp_path)
    meta = installer.load_metadata("subfinder")
    assert meta["name"] == "subfinder"
    assert meta["installed"] is False

    meta["version"] = "2.6.5"
    installer.save_metadata("subfinder", meta)

    loaded = installer.load_metadata("subfinder")
    assert loaded["version"] == "2.6.5"


def test_install_subfinder_stub(tmp_path) -> None:
    print("STARTING test_install_subfinder_stub")
    installer = EngineInstaller(project_root=tmp_path)
    print("INSTALLER CREATED")
    success = installer.install_subfinder()
    print("INSTALL FINISHED:", success)
    assert success is True

    st = installer.status("subfinder")
    print("STATUS:", st)
    assert st["installed"] is True


def test_installer_resolves_stale_path(tmp_path) -> None:
    """A metadata path pointing at a stale (cross-project) location must be
    resolved to the binary that actually lives under engines/<id>/.
    """
    edir = tmp_path / "engines" / "subfinder"
    edir.mkdir(parents=True)
    binary = edir / "subfinder.exe"
    binary.write_bytes(b"dummy")
    meta_path = edir / "metadata.json"
    meta_path.write_text(
        '{"name":"subfinder","version":"1.0.0","path":"C:/does/not/exist/subfinder.exe",'
        '"installed":true,"validated":true}',
        encoding="utf-8",
    )
    installer = EngineInstaller(project_root=tmp_path)
    loaded = installer.load_metadata("subfinder")
    assert Path(loaded["path"]).name == "subfinder.exe"
    assert Path(loaded["path"]).is_file()
    assert str(tmp_path) in loaded["path"] or "engines" in loaded["path"]
