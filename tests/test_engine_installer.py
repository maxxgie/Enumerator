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


def test_install_lock_blocks_second_install(tmp_path) -> None:
    first = EngineInstaller(project_root=tmp_path)
    ok, _ = first._acquire_lock("subfinder")
    assert ok is True
    second = EngineInstaller(project_root=tmp_path)
    assert second.install_engine("subfinder") is False
    assert "already running" in second.last_error
    first._release_lock("subfinder")
    assert second.install_engine("subfinder") is True
    assert second._lock_path("subfinder").exists() is False


def test_abort_flag_cancels_running_install(tmp_path, monkeypatch) -> None:
    installer = EngineInstaller(project_root=tmp_path)

    def fake_stub(engine_id: str) -> bool:
        installer.request_cancel(engine_id)
        installer._check_abort(engine_id)
        return True

    monkeypatch.setattr(installer, "_install_test_stub", fake_stub)
    assert installer.install_engine("subfinder") is False
    assert "cancelled" in installer.last_error
    assert installer._lock_path("subfinder").exists() is False


def test_verify_checksum_accepts_rejects_and_skips(tmp_path) -> None:
    import hashlib

    installer = EngineInstaller(project_root=tmp_path)
    archive = tmp_path / "tool.zip"
    archive.write_bytes(b"hello")
    digest = hashlib.sha256(b"hello").hexdigest()
    asset = {"name": "tool.zip", "browser_download_url": "https://x/tool.zip"}
    good = [{**asset, "digest": "sha256:" + digest}]
    installer._verify_checksum("https://x/tool.zip", archive, good)
    bad = [{**asset, "digest": "sha256:" + "0" * 64}]
    with pytest.raises(RuntimeError):
        installer._verify_checksum("https://x/tool.zip", archive, bad)
    installer.last_steps = []
    installer._verify_checksum("https://x/tool.zip", archive, [])
    assert any("skipping checksum" in s for s in installer.last_steps)


def test_install_diagnostics_persist(tmp_path) -> None:
    installer = EngineInstaller(project_root=tmp_path)
    installer._fail("boom")
    installer.last_output = "pip output tail"
    installer._persist_diagnostics("subfinder")
    meta = installer.load_metadata("subfinder")
    assert meta["last_error"] == "boom"
    assert meta["last_steps"][-1] == "boom"
    assert meta["last_output_tail"] == "pip output tail"
    inspected = installer.inspect("subfinder")
    assert inspected["last_error"] == "boom"
    assert inspected["last_steps"]


def test_apt_validation_rejects_bad_binary(tmp_path) -> None:
    installer = EngineInstaller(project_root=tmp_path)
    bad = tmp_path / "dig.py"
    bad.write_text("import sys\nsys.exit(127)\n", encoding="utf-8")
    res = installer._validate_apt_binary("dig", str(bad))
    assert res["valid"] is False

    good = tmp_path / "dig_good.py"
    good.write_text("print('DiG 9.18.24-1-Ubuntu')\n", encoding="utf-8")
    res = installer._validate_apt_binary("dig", str(good))
    assert res["valid"] is True
    assert res["version"] == "9.18.24"
