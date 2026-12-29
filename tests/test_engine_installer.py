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


def test_pip_lookup_ignores_unrelated_prefix_modules(tmp_path, monkeypatch) -> None:
    import json

    from scanner.engine_ecosystem import installer as installer_mod

    installer = EngineInstaller(project_root=tmp_path)
    venv = tmp_path / "engines" / "dig" / "venv"
    scripts = venv / ("Scripts" if os.name == "nt" else "bin")
    scripts.mkdir(parents=True)
    site = venv / "lib" / "site-packages"
    site.mkdir(parents=True)
    unrelated = site / "digest.py"
    unrelated.write_text("# unrelated module\n", encoding="utf-8")
    owned = site / "dig_helper.py"
    owned.write_text("# owned module\n", encoding="utf-8")
    script = scripts / ("dig.exe" if os.name == "nt" else "dig")
    script.write_text("# script\n", encoding="utf-8")

    fake_python = tmp_path / "venv-python"
    fake_python.write_text("#", encoding="utf-8")
    monkeypatch.setattr(installer, "_venv_python", lambda engine_id: fake_python)

    def make_run(payload):
        class _Res:
            stdout = json.dumps(payload)
            returncode = 0
            stderr = ""
        return lambda *a, **k: _Res()

    # Only an unrelated module with a matching prefix is installed: reject it.
    monkeypatch.setattr(installer_mod.subprocess, "run", make_run([
        {"name": "digest", "entry_points": [], "files": [str(unrelated)]},
    ]))
    assert installer._discover_pip_binary("dig") is None

    # Same module listed under the engine's own distribution can be used.
    monkeypatch.setattr(installer_mod.subprocess, "run", make_run([
        {"name": "digest", "entry_points": [], "files": [str(unrelated)]},
        {"name": "dig", "entry_points": [], "files": [str(owned)]},
    ]))
    assert installer._discover_pip_binary("dig") == str(owned)

    # An exact console script name is accepted.
    monkeypatch.setattr(installer_mod.subprocess, "run", make_run([
        {"name": "digest", "entry_points": [], "files": [str(unrelated)]},
        {"name": "dig", "entry_points": ["dig"], "files": []},
    ]))
    assert installer._discover_pip_binary("dig") == str(script)


def test_catalog_binary_names_are_never_strings() -> None:
    from scanner.engine_ecosystem.catalog import ENGINE_CATALOG

    for entry in ENGINE_CATALOG:
        assert not isinstance(entry.binary_names, str), entry.engine_id
        for name in entry.binary_names:
            # A plain string was split into single characters.
            assert len(str(name)) > 1, (entry.engine_id, name)


def test_search_dirs_cover_cargo_and_user_bins(tmp_path, monkeypatch) -> None:
    from scanner.engine_ecosystem import installer as installer_mod

    dirs = list(installer_mod._LINUX_SEARCH_DIRS)
    assert any(d.replace("\\", "/").endswith(".cargo/bin") for d in dirs)
    assert any(d.replace("\\", "/").endswith("/go/bin") for d in dirs)
    assert any(d.replace("\\", "/").endswith(".local/bin") for d in dirs)


def test_pip_catalog_entries_have_pip_spec() -> None:
    from scanner.engine_ecosystem.catalog import ENGINE_CATALOG

    pip_entries = [e for e in ENGINE_CATALOG if e.install_method == "pip"]
    assert pip_entries
    for entry in pip_entries:
        # The pip installer needs a package name or VCS URL, not a repo slug.
        assert entry.pip_spec, entry.engine_id
    assert next(e for e in pip_entries if e.engine_id == "dnsgen").pip_spec == "dnsgen"
    harvester = next(e for e in pip_entries if e.engine_id == "theharvester")
    assert "github.com/laramies/theHarvester" in harvester.pip_spec


def test_go_install_targets_use_module_paths(tmp_path) -> None:
    installer = EngineInstaller(project_root=tmp_path)
    # Major-version and cmd/ paths must be exact; derived paths fail on go.dev.
    assert installer._go_install_target("waybackurls") == "github.com/tomnomnom/waybackurls"
    assert installer._go_install_target("assetfinder") == "github.com/tomnomnom/assetfinder"
    assert installer._go_install_target("gau") == "github.com/lc/gau/v2/cmd/gau"
    assert installer._go_install_target("gobuster") == "github.com/OJ/gobuster/v3"
    assert installer._go_install_target("ffuf") == "github.com/ffuf/ffuf/v2"
    assert installer._go_install_target("naabu") == "github.com/projectdiscovery/naabu/v2/cmd/naabu"
    # Non-Go tools must not be sent to go install.
    assert installer._go_install_target("masscan") is None
    assert installer._go_install_target("massdns") is None


def test_go_install_runs_correct_module_and_uses_gobin(tmp_path, monkeypatch) -> None:
    from scanner.engine_ecosystem import installer as installer_mod

    installer = EngineInstaller(project_root=tmp_path)
    edir = installer.get_engine_dir("waybackurls")
    fake_go = tmp_path / "go"
    fake_go.write_text("# fake go\n", encoding="utf-8")
    seen: dict[str, object] = {}

    def fake_run(cmd, *args, **kwargs):
        seen["cmd"] = cmd
        seen["env"] = kwargs.get("env") or {}
        # Simulate go install writing the binary into GOBIN.
        gobin = Path(seen["env"]["GOBIN"])
        target = gobin / ("waybackurls.exe" if os.name == "nt" else "waybackurls")
        target.write_text("# built\n", encoding="utf-8")

        class _Res:
            returncode = 0
            stdout = ""
            stderr = ""

        return _Res()

    monkeypatch.setattr(installer, "_ensure_go", lambda engine_id: str(fake_go))
    monkeypatch.setattr(installer_mod.subprocess, "run", fake_run)
    monkeypatch.setattr(
        installer, "validate_installation",
        lambda engine_id, path: {"valid": True, "version": "1.0.0", "error": ""},
    )
    names = installer._binary_names_for("waybackurls", "windows" if os.name == "nt" else "linux")
    assert installer._install_via_go("waybackurls", "windows" if os.name == "nt" else "linux", names) is True
    assert seen["cmd"][1:3] == ["install", "github.com/tomnomnom/waybackurls@latest"]
    assert seen["env"]["GOBIN"] == str(edir)
    assert (edir / names[0]).exists()
