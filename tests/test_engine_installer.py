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
