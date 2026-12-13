"""Tests for versioning, runtime paths, update config, and the manual
updater (manifest validation, providers, checksum/signature handling,
downloads, backup/rollback, and CLI commands).

All network access is faked with injected transports/providers; nothing
here touches the real GitHub API or a real installer.
"""

from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.parse
from pathlib import Path

import pytest
from click.testing import CliRunner

from scanner.cli.update_cli import maybe_notify_update, version_cmd
from scanner.core.config import Config, UpdateConfig, validate_config
from scanner.core.paths import (
    cache_dir,
    default_config_path,
    default_db_path,
    seed_user_config,
    update_dir,
    user_config_dir,
    user_data_dir,
    user_log_dir,
)
from scanner.main import cli as root_cli
from scanner.platform.updater import installer as installer_mod
from scanner.platform.updater import service as service_mod
from scanner.platform.updater.models import (
    Artifact,
    DownloadError,
    ManifestError,
    ReleaseFetch,
    UpdateError,
    VerificationError,
    parse_manifest,
)
from scanner.platform.updater.providers import (
    GitHubReleaseProvider,
    HttpReleaseProvider,
    _RetryingTransport,
    _validate_url,
    build_provider,
)
from scanner.platform.updater.security import (
    resolve_trusted_public_key,
    sha256_bytes,
    sign_manifest,
    verify_checksum,
    verify_manifest_signature,
)
from scanner.platform.updater.service import UpdateService
from scanner.version import (
    USER_AGENT,
    VERSION,
    compare_versions,
    is_newer,
    is_valid_version,
    parse_version,
    version_tuple,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
PAYLOAD = b"FAKE-INSTALLER-BYTES"
PAYLOAD_SHA = hashlib.sha256(PAYLOAD).hexdigest()
ARTIFACT_NAME = "Enumerator-Setup-9.9.9.exe"


def _manifest_bytes(version="9.9.9", channel="stable", payload=PAYLOAD,
                    name=ARTIFACT_NAME, kind="installer", product="Enumerator",
                    sha=None, size=None, extra_artifacts=()):
    artifacts = [{
        "name": name,
        "kind": kind,
        "sha256": sha if sha is not None else hashlib.sha256(payload).hexdigest(),
        "size": size if size is not None else len(payload),
    }]
    artifacts.extend(extra_artifacts)
    return json.dumps({
        "product": product,
        "version": version,
        "channel": channel,
        "released_at": "2026-01-01T00:00:00+00:00",
        "artifacts": artifacts,
    }).encode("utf-8")


def _keypair():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )

    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
    public_pem = private.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    return private_pem, public_pem


# --------------------------------------------------------------------------
# Version
# --------------------------------------------------------------------------

class TestVersion:
    def test_parse_and_compare(self):
        assert parse_version("1.2.3") == (1, 2, 3)
        assert parse_version("v1.2.3") == (1, 2, 3)
        assert parse_version("1.2.3-beta.1") == (1, 2, 3)
        assert compare_versions("1.10.0", "1.9.9") == 1
        assert compare_versions("1.0.0", "1.0.0") == 0
        assert compare_versions("0.9.9", "1.0.0") == -1
        assert is_newer("2.0.0", "1.9.9")
        assert not is_newer("1.0.0", "1.0.0")
        assert version_tuple("1.2.3") == (1, 2, 3, 0)

    @pytest.mark.parametrize("bad", ["", "1.2", "1.2.3.4", "abc", "1.x.0", None])
    def test_invalid_versions(self, bad):
        assert not is_valid_version(bad)
        with pytest.raises(ValueError):
            parse_version(bad)  # type: ignore[arg-type]

    def test_central_version_consistency(self):
        assert is_valid_version(VERSION)
        assert f"enumerator/{VERSION}" == USER_AGENT
        import tomllib
        pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        assert pyproject["project"]["version"] == VERSION
        gui_pkg = json.loads((REPO_ROOT / "gui" / "package.json").read_text(encoding="utf-8"))
        assert gui_pkg["version"] == VERSION


# --------------------------------------------------------------------------
# Manifest validation
# --------------------------------------------------------------------------

class TestManifest:
    def test_parse_valid_and_select_installer(self):
        manifest = parse_manifest(_manifest_bytes())
        assert manifest.version == "9.9.9"
        assert manifest.artifact_named(ARTIFACT_NAME) is not None
        assert manifest.select_artifact().name == ARTIFACT_NAME
        assert manifest.select_artifact(ARTIFACT_NAME).name == ARTIFACT_NAME
        with pytest.raises(ManifestError):
            manifest.select_artifact("missing.exe")

    def test_select_installer_by_name_when_no_kind(self):
        extra = {"name": "readme.txt", "kind": "file",
                 "sha256": "a" * 64, "size": 3}
        manifest = parse_manifest(_manifest_bytes(
            name="Enumerator-Setup.exe", kind="file", extra_artifacts=[extra]))
        assert manifest.select_artifact().name == "Enumerator-Setup.exe"

    def test_no_installer_artifact_rejected_on_select(self):
        manifest = parse_manifest(_manifest_bytes(name="data.zip", kind="file"))
        with pytest.raises(ManifestError):
            manifest.select_artifact()

    @pytest.mark.parametrize("kwargs", [
        {"product": "OtherProduct"},
        {"version": "not-a-version"},
        {"sha": "xyz"},
        {"size": 0},
        {"name": "../evil.exe"},
        {"name": "sub/dir.exe"},
    ])
    def test_invalid_manifests_rejected(self, kwargs):
        with pytest.raises(ManifestError):
            parse_manifest(_manifest_bytes(**kwargs))

    def test_duplicate_artifacts_rejected(self):
        dup = {"name": ARTIFACT_NAME, "kind": "installer",
               "sha256": "b" * 64, "size": 5}
        with pytest.raises(ManifestError):
            parse_manifest(_manifest_bytes(extra_artifacts=[dup]))

    def test_artifact_rejects_windows_paths(self):
        with pytest.raises(ManifestError):
            Artifact(name="C:\\evil.exe", sha256="a" * 64, size=1)


# --------------------------------------------------------------------------
# Security: checksums and signatures
# --------------------------------------------------------------------------

class TestSecurity:
    def test_sha256_and_verify_checksum(self, tmp_path):
        target = tmp_path / "a.bin"
        target.write_bytes(PAYLOAD)
        assert sha256_bytes(PAYLOAD) == PAYLOAD_SHA
        verify_checksum(target, PAYLOAD_SHA, len(PAYLOAD))
        with pytest.raises(VerificationError):
            verify_checksum(target, "0" * 64, len(PAYLOAD))
        with pytest.raises(VerificationError):
            verify_checksum(target, PAYLOAD_SHA, len(PAYLOAD) + 1)

    def test_signature_roundtrip_and_tamper(self):
        private_pem, public_pem = _keypair()
        public_key = resolve_trusted_public_key(public_pem)
        assert public_key is not None
        manifest = _manifest_bytes()
        signature = sign_manifest(manifest, private_pem)
        verify_manifest_signature(manifest, signature, public_key)
        with pytest.raises(VerificationError):
            verify_manifest_signature(manifest + b" ", signature, public_key)

    def test_unsigned_manifest_rejected_when_key_configured(self):
        _, public_pem = _keypair()
        public_key = resolve_trusted_public_key(public_pem)
        with pytest.raises(VerificationError):
            verify_manifest_signature(_manifest_bytes(), None, public_key, require=True)
        # Explicitly relaxed: no key -> no requirement; require=False -> ok.
        verify_manifest_signature(_manifest_bytes(), None, public_key, require=False)
        verify_manifest_signature(_manifest_bytes(), None, None, require=True)

    def test_bad_base64_signature_rejected(self):
        _, public_pem = _keypair()
        public_key = resolve_trusted_public_key(public_pem)
        with pytest.raises(VerificationError):
            verify_manifest_signature(_manifest_bytes(), "!!!not-base64!!!", public_key)

    def test_resolve_key_from_env_and_path(self, tmp_path, monkeypatch):
        _, public_pem = _keypair()
        monkeypatch.setenv("ENUMERATOR_UPDATE_PUBLIC_KEY", public_pem)
        assert resolve_trusted_public_key() is not None
        monkeypatch.delenv("ENUMERATOR_UPDATE_PUBLIC_KEY")
        key_path = tmp_path / "key.pem"
        key_path.write_text(public_pem, encoding="utf-8")
        assert resolve_trusted_public_key(str(key_path)) is not None
        assert resolve_trusted_public_key() is None
        with pytest.raises(VerificationError):
            resolve_trusted_public_key("-----BEGIN PUBLIC KEY-----\ngarbage\n-----END PUBLIC KEY-----")


# --------------------------------------------------------------------------
# Providers and transport
# --------------------------------------------------------------------------

def _transport(routes, attempts=None):
    def fetch_bytes(url, headers, timeout):
        if attempts is not None:
            attempts.append(url)
        for suffix, payload in routes.items():
            if url.endswith(suffix):
                if isinstance(payload, Exception):
                    raise payload
                return payload
        raise urllib.error.URLError("not found (test fake)")

    def fetch_to_file(url, dest, headers, timeout):
        data = fetch_bytes(url, headers, timeout)
        Path(dest).write_bytes(data)
        return len(data)

    return _RetryingTransport(retries=0, fetch_bytes=fetch_bytes,
                              fetch_to_file=fetch_to_file, sleep=lambda s: None)


def _github_release(manifest, sig=None, tag="v9.9.9"):
    assets = [
        {"name": "manifest.json", "browser_download_url": "https://example.test/manifest.json"},
        {"name": ARTIFACT_NAME, "browser_download_url": f"https://example.test/{ARTIFACT_NAME}"},
    ]
    if sig is not None:
        assets.append({"name": "manifest.json.sig",
                       "browser_download_url": "https://example.test/manifest.json.sig"})
    return json.dumps({"tag_name": tag, "assets": assets}).encode()


class TestProviders:
    def test_validate_url(self):
        _validate_url("https://example.test/x")
        _validate_url("http://127.0.0.1:8765/x")
        with pytest.raises(DownloadError):
            _validate_url("http://example.test/x")
        with pytest.raises(DownloadError):
            _validate_url("ftp://example.test/x")

    def test_github_stable_fetch(self):
        manifest = _manifest_bytes()
        routes = {
            "/releases/latest": _github_release(manifest, sig="sig=="),
            "/manifest.json.sig": b"sig==",
            "/manifest.json": manifest,
        }
        provider = GitHubReleaseProvider("maxxgie/Enumerator", transport=_transport(routes))
        fetch = provider.fetch_release()
        assert fetch.manifest_bytes == manifest
        assert fetch.signature_b64 == "sig=="
        assert fetch.artifact_urls[ARTIFACT_NAME].endswith(ARTIFACT_NAME)

    def test_github_missing_manifest_asset(self):
        release = json.dumps({"tag_name": "v1", "assets": []}).encode()
        provider = GitHubReleaseProvider(
            "maxxgie/Enumerator", transport=_transport({"/releases/latest": release}))
        with pytest.raises(DownloadError):
            provider.fetch_release()

    def test_github_beta_skips_drafts(self):
        manifest = _manifest_bytes(channel="beta")
        listing = json.dumps([
            {"tag_name": "v9", "draft": True, "assets": []},
            {"tag_name": "v8", "draft": False, "prerelease": True, "assets": [
                {"name": "manifest.json", "browser_download_url": "https://example.test/manifest.json"},
                {"name": ARTIFACT_NAME, "browser_download_url": f"https://example.test/{ARTIFACT_NAME}"},
            ]},
        ]).encode()
        routes = {"/releases?per_page=20": listing, "/manifest.json": manifest}
        provider = GitHubReleaseProvider("maxxgie/Enumerator", channel="beta",
                                         transport=_transport(routes))
        assert provider.fetch_release().manifest_bytes == manifest

    def test_http_provider_with_and_without_signature(self):
        manifest = _manifest_bytes()
        base = "https://example.test/releases/"
        with_sig = HttpReleaseProvider(base + "manifest.json", _transport({
            "manifest.json.sig": b"abc123", "manifest.json": manifest}))
        fetch = with_sig.fetch_release()
        assert fetch.manifest_bytes == manifest
        assert fetch.signature_b64 == "abc123"

        without_sig = HttpReleaseProvider(base + "manifest.json", _transport({
            "manifest.json": manifest}))
        assert without_sig.fetch_release().signature_b64 is None

    def test_build_provider_selection(self):
        assert isinstance(build_provider(UpdateConfig()), GitHubReleaseProvider)
        assert isinstance(build_provider(UpdateConfig(manifest_url="https://x.test/m.json")),
                          HttpReleaseProvider)
        with pytest.raises(DownloadError):
            build_provider(UpdateConfig(repo="bad", provider="carrier-pigeon")) \
                if hasattr(UpdateConfig(), "repo") else build_provider(
                    UpdateConfig(provider="carrier-pigeon"))
        with pytest.raises(DownloadError):
            GitHubReleaseProvider("no-slash")

    def test_retry_on_transient_then_success(self):
        calls = {"n": 0}

        def flaky(url, headers, timeout):
            calls["n"] += 1
            if calls["n"] < 3:
                raise urllib.error.URLError("flaky")
            return b"ok"

        transport = _RetryingTransport(retries=2, fetch_bytes=flaky, sleep=lambda s: None)
        assert transport.fetch_bytes("https://example.test/x") == b"ok"
        assert calls["n"] == 3

    def test_no_retry_on_permanent_http_error(self):
        calls = {"n": 0}

        def missing(url, headers, timeout):
            calls["n"] += 1
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)

        transport = _RetryingTransport(retries=2, fetch_bytes=missing, sleep=lambda s: None)
        with pytest.raises(DownloadError):
            transport.fetch_bytes("https://example.test/x")
        assert calls["n"] == 1


# --------------------------------------------------------------------------
# Update service (fake provider)
# --------------------------------------------------------------------------

class FakeProvider:
    def __init__(self, manifest=None, payload=PAYLOAD, download_payload=None):
        self._manifest = manifest if manifest is not None else _manifest_bytes()
        self._payload = payload
        self._download_payload = payload if download_payload is None else download_payload
        self.downloaded_urls = []

    def fetch_release(self):
        return ReleaseFetch(
            manifest_bytes=self._manifest,
            signature_b64=None,
            artifact_urls={ARTIFACT_NAME: f"https://example.test/{ARTIFACT_NAME}"},
            source="fake:test",
        )

    def download(self, url, dest):
        self.downloaded_urls.append(url)
        Path(dest).write_bytes(self._download_payload)
        return len(self._download_payload)


@pytest.fixture()
def service_env(tmp_path, monkeypatch):
    """Isolate update_dir()/logging to tmp and neutralize key discovery."""
    monkeypatch.setattr(service_mod, "update_dir", lambda: tmp_path / "updates")
    monkeypatch.setattr(service_mod, "resolve_trusted_public_key", lambda v=None: None)
    monkeypatch.delenv("ENUMERATOR_UPDATE_PUBLIC_KEY", raising=False)
    return tmp_path


def _service(provider=None, current="1.0.0", **cfg_kwargs):
    cfg_kwargs.setdefault("require_signature", False)
    cfg = UpdateConfig(**cfg_kwargs)
    return UpdateService(cfg, current_version=current,
                         provider=provider or FakeProvider())


class TestService:
    def test_check_newer_available(self, service_env):
        info = _service().check()
        assert info.update_available
        assert info.latest_version == "9.9.9"
        assert info.to_dict()["artifact"]["sha256"] == PAYLOAD_SHA

    def test_check_up_to_date_and_downgrade_rules(self, service_env):
        assert not _service(current="9.9.9").check().update_available
        assert not _service(current="10.0.0").check().update_available
        assert _service(current="10.0.0", allow_downgrade=True).check().update_available

    def test_check_channel_mismatch_and_disabled(self, service_env):
        provider = FakeProvider(manifest=_manifest_bytes(channel="beta"))
        with pytest.raises(ManifestError):
            _service(provider=provider).check()
        with pytest.raises(UpdateError):
            _service(enabled=False).check()

    def test_signed_manifest_enforced_when_key_present(self, service_env, monkeypatch):
        private_pem, public_pem = _keypair()
        public_key = resolve_trusted_public_key(public_pem)
        monkeypatch.setattr(service_mod, "resolve_trusted_public_key",
                            lambda v=None: public_key)
        # Unsigned manifest + configured key + require_signature -> reject.
        with pytest.raises(VerificationError):
            _service(require_signature=True).check()
        # Properly signed manifest -> accepted.
        manifest = _manifest_bytes()
        provider = FakeProvider(manifest=manifest)
        original_fetch = provider.fetch_release

        def signed_fetch():
            fetch = original_fetch()
            fetch.signature_b64 = sign_manifest(manifest, private_pem)
            return fetch

        provider.fetch_release = signed_fetch
        assert _service(provider=provider, require_signature=True).check().update_available

    def test_download_verified_and_atomic(self, service_env, tmp_path):
        service = _service()
        info = service.check()
        dest = service.download(info, dest_dir=tmp_path / "dl")
        assert dest.read_bytes() == PAYLOAD
        assert not dest.with_suffix(dest.suffix + ".part").exists()

    def test_download_checksum_and_size_failures_remove_part(self, service_env, tmp_path):
        corrupt = FakeProvider(download_payload=b"X" * len(PAYLOAD))
        service = _service(provider=corrupt)
        info = service.check()
        with pytest.raises(VerificationError):
            service.download(info, dest_dir=tmp_path / "dl")
        assert not list((tmp_path / "dl").glob("*.part"))

        short = FakeProvider(download_payload=b"short")
        service = _service(provider=short)
        info = service.check()
        with pytest.raises(DownloadError):
            service.download(info, dest_dir=tmp_path / "dl")

    def test_apply_backs_up_writes_state_and_launches_helper(self, service_env, tmp_path, monkeypatch):
        captured = {}

        class Proc:
            pid = 4242

        def fake_launch(args, *, log_file):
            captured["args"] = args
            return Proc()

        backup_dir = tmp_path / "backup1"
        monkeypatch.setattr(service_mod.installer_mod, "launch_helper", fake_launch)
        monkeypatch.setattr(service_mod.installer_mod, "backup_install",
                            lambda install_dir=None: backup_dir)
        service = _service()
        info = service.check()
        installer_path = tmp_path / ARTIFACT_NAME
        installer_path.write_bytes(PAYLOAD)
        state = service.apply(info, installer_path, pid=111)
        assert state["helper_pid"] == 4242
        assert state["to_version"] == "9.9.9"
        pending = json.loads((tmp_path / "updates" / "pending.json").read_text(encoding="utf-8"))
        assert pending["installer"] == str(installer_path)
        assert "--installer" in captured["args"]

    def test_apply_rejects_missing_or_corrupt_installer(self, service_env, tmp_path, monkeypatch):
        monkeypatch.setattr(service_mod.installer_mod, "launch_helper",
                            lambda args, *, log_file: (_ for _ in ()).throw(AssertionError("launched")))
        service = _service()
        info = service.check()
        with pytest.raises(UpdateError):
            service.apply(info, tmp_path / "nope.exe")
        bad = tmp_path / ARTIFACT_NAME
        bad.write_bytes(b"tampered-bytes-pad!!")  # wrong digest/size
        with pytest.raises(VerificationError):
            service.apply(info, bad)

    def test_rollback_without_backup_and_with_backup(self, service_env, tmp_path, monkeypatch):
        service = _service()
        updates = tmp_path / "updates"
        monkeypatch.setattr(service_mod.installer_mod, "backups_dir", lambda: updates / "backups")
        with pytest.raises(UpdateError):
            service.rollback()

        backup = updates / "backups" / "install_20260101_000000"
        backup.mkdir(parents=True)

        class Proc:
            pid = 777

        captured = {}
        monkeypatch.setattr(service_mod.installer_mod, "launch_helper",
                            lambda args, *, log_file: captured.update(args=args) or Proc())
        result = service.rollback(pid=222)
        assert result["backup"] == str(backup)
        assert "--rollback" in captured["args"]


# --------------------------------------------------------------------------
# Installer helpers: commands, backup, restore
# --------------------------------------------------------------------------

class TestInstallerHelpers:
    def test_installer_command(self):
        assert installer_mod.installer_command("setup.exe")[:2] == ["setup.exe", "/VERYSILENT"]
        msi = installer_mod.installer_command("app.msi", log_file="install.log")
        assert msi[:2] == ["msiexec", "/i"]
        assert "/l*v" in msi
        with pytest.raises(UpdateError):
            installer_mod.installer_command("payload.zip")

    def test_helper_installer_command_targets_install_dir(self):
        from pathlib import Path as _P

        from scanner.platform.updater.helper import _installer_command

        cmd = _installer_command(_P("setup.exe"), _P("u.log"), _P("some/dir"))
        assert cmd[1:4] == ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"]
        assert f"/DIR={_P('some/dir')}" in cmd
        assert "/LOG=u.log" in cmd
        plain = _installer_command(_P("setup.exe"), None)
        assert not any(a.startswith("/DIR=") for a in plain)

    def test_helper_relocates_frozen_self_to_temp(self, tmp_path, monkeypatch):
        import sys as _sys

        import scanner.platform.updater.helper as helper_mod

        src = tmp_path / "Updater.exe"
        src.write_bytes(b"fake-helper")
        internal = tmp_path / "_internal"
        internal.mkdir()
        (internal / "payload.txt").write_text("payload", encoding="utf-8")
        temproot = tmp_path / "temproot"
        temproot.mkdir()
        launched = {}

        class _Proc:
            pid = 4242

        monkeypatch.setattr(_sys, "executable", str(src))
        monkeypatch.setattr(_sys, "frozen", True, raising=False)
        monkeypatch.setattr(_sys, "argv", ["Updater.exe", "--installer", "x.exe"])
        monkeypatch.setattr(helper_mod.tempfile, "gettempdir", lambda: str(temproot))
        monkeypatch.setattr(helper_mod.subprocess, "Popen",
                            lambda cmd, **kw: launched.update(cmd=cmd, env=kw["env"]) or _Proc())
        monkeypatch.delenv("ENUMERATOR_UPDATER_RELOCATED", raising=False)
        assert helper_mod._maybe_relocate() is True
        assert launched["cmd"][1:] == ["--installer", "x.exe"]
        assert launched["env"]["ENUMERATOR_UPDATER_RELOCATED"] == "1"
        copy_path = Path(launched["cmd"][0])
        assert copy_path.is_file()  # the temp copy exists
        assert copy_path.parent.parent == temproot  # outside the install tree
        assert copy_path.parent.name.startswith("EnumeratorUpdater-")
        # Onedir payload is copied beside the relocated exe (a link
        # back into the install tree would keep its files locked).
        payload = copy_path.parent / "_internal" / "payload.txt"
        assert payload.is_file()
        assert payload.read_text(encoding="utf-8") == "payload"
        monkeypatch.setenv("ENUMERATOR_UPDATER_RELOCATED", "1")
        assert helper_mod._maybe_relocate() is False  # no relocation loop

    def test_backup_excludes_user_state_and_restore(self, tmp_path):
        install = tmp_path / "install"
        (install / "bin").mkdir(parents=True)
        (install / "bin" / "app.exe").write_bytes(b"v1")
        (install / "data").mkdir()
        (install / "data" / "secret.db").write_bytes(b"state")
        (install / "scanner.db").write_bytes(b"db")
        backups_root = tmp_path / "backups"
        backup = installer_mod.backup_install(install, dest_root=backups_root)
        assert (backup / "bin" / "app.exe").read_bytes() == b"v1"
        assert not (backup / "data").exists()
        assert not (backup / "scanner.db").exists()
        assert installer_mod.latest_backup(dest_root=backups_root) == backup

        (install / "bin" / "app.exe").write_bytes(b"v2")
        installer_mod.restore_backup(backup, install_dir=install)
        assert (install / "bin" / "app.exe").read_bytes() == b"v1"
        assert (install / "data" / "secret.db").read_bytes() == b"state"
        with pytest.raises(UpdateError):
            installer_mod.restore_backup(tmp_path / "missing-backup")


# --------------------------------------------------------------------------
# Paths and config
# --------------------------------------------------------------------------

class TestPaths:
    def test_env_overrides(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ENUMERATOR_HOME", str(tmp_path / "home"))
        assert user_config_dir() == tmp_path / "home" / "config"
        assert user_data_dir() == tmp_path / "home" / "data"
        assert user_log_dir() == tmp_path / "home" / "data" / "logs"
        assert cache_dir() == tmp_path / "home" / "data" / "cache"
        assert update_dir() == tmp_path / "home" / "data" / "updates"

        monkeypatch.setenv("ENUMERATOR_CONFIG_DIR", str(tmp_path / "cfg"))
        monkeypatch.setenv("ENUMERATOR_DATA_DIR", str(tmp_path / "data"))
        monkeypatch.setenv("ENUMERATOR_UPDATE_DIR", str(tmp_path / "upd"))
        assert user_config_dir() == tmp_path / "cfg"
        assert user_data_dir() == tmp_path / "data"
        assert update_dir() == tmp_path / "upd"

    def test_db_and_config_env_win(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SCANNER_DB", str(tmp_path / "x.db"))
        monkeypatch.setenv("SCANNER_CONFIG", str(tmp_path / "c.yaml"))
        assert default_db_path() == tmp_path / "x.db"
        assert default_config_path() == tmp_path / "c.yaml"

    def test_seed_user_config_never_overwrites(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ENUMERATOR_CONFIG_DIR", str(tmp_path / "cfg"))
        seeded = seed_user_config()
        assert seeded.is_file()
        seeded.write_text("user edits", encoding="utf-8")
        assert seed_user_config().read_text(encoding="utf-8") == "user edits"


class TestUpdateConfig:
    def test_defaults(self):
        cfg = UpdateConfig()
        assert cfg.enabled and not cfg.auto_check
        assert cfg.provider == "github" and cfg.channel == "stable"
        assert cfg.repository == "maxxgie/Enumerator"
        assert cfg.require_signature and not cfg.allow_downgrade
        assert Config().update == cfg

    def test_validation_via_config(self):
        cfg = validate_config({"update": {"channel": "beta", "auto_check": True}})
        assert cfg.update.channel == "beta" and cfg.update.auto_check
        with pytest.raises(ValueError, match="update\\.retries"):
            validate_config({"update": {"retries": 99}})


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

class TestUpdateCli:
    def test_root_version_flag(self):
        result = CliRunner().invoke(root_cli, ["--version"])
        assert result.exit_code == 0
        assert VERSION in result.output

    def test_version_command_json_and_text(self):
        runner = CliRunner()
        result = runner.invoke(version_cmd, ["--json"])
        assert result.exit_code == 0, result.output
        payload = json.loads(result.output)
        assert payload["product"] == "Enumerator"
        assert payload["version"] == VERSION
        assert payload["paths"]["db_path"]
        text = runner.invoke(version_cmd, [])
        assert text.exit_code == 0
        assert f"Enumerator {VERSION}" in text.output

    def test_help_for_update_commands(self):
        runner = CliRunner()
        for args in (["check-update", "--help"], ["update", "--help"], ["rollback", "--help"]):
            result = runner.invoke(root_cli, args)
            assert result.exit_code == 0, result.output

    def test_check_update_failure_exit_code(self, monkeypatch):
        import scanner.cli.update_cli as update_cli

        class FailingService:
            def check(self, artifact_name=None):
                raise UpdateError("provider unavailable (test)")

        monkeypatch.setattr(update_cli, "_service", lambda *a, **kw: FailingService())
        result = CliRunner().invoke(root_cli, ["check-update", "--json"])
        assert result.exit_code == 2
        assert "provider unavailable" in result.output

    def test_maybe_notify_noop_when_auto_check_off(self, monkeypatch):
        # Default config has auto_check=False, so this must never touch
        # the network or raise.
        monkeypatch.setenv("SCANNER_CONFIG", "")
        assert maybe_notify_update() is None
