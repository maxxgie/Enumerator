"""Engine installer and metadata manager for official external engines.

Handles automatic downloading, installation, updating, version checking,
metadata tracking (`metadata.json`, `version.txt`), validation, and health
reporting for managed external security engines (Subfinder, ZAP, etc.) under
the `engines/` directory.

All external engine binaries are installed into isolated per-engine
directories (e.g. ``engines/subfinder/subfinder.exe``) — never into system
directories such as ``C:\\Windows`` or ``C:\\Program Files``.
"""

from __future__ import annotations

import json
import logging
import os
import platform
import re
import shutil
import subprocess
import urllib.request
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .catalog import catalog_entry

logger = logging.getLogger("enumerator.engine_ecosystem.installer")

# Official Subfinder GitHub repository
_SUBFINDER_REPO = "projectdiscovery/subfinder"
_SUBFINDER_GITHUB_API = f"https://api.github.com/repos/{_SUBFINDER_REPO}/releases/latest"

# Official Naabu GitHub repository
_NAABU_REPO = "projectdiscovery/naabu"
_NAABU_GITHUB_API = f"https://api.github.com/repos/{_NAABU_REPO}/releases/latest"

# Download timeout in seconds (subfinder release zip is ~10-20 MB)
_DOWNLOAD_TIMEOUT = 60
# Version check timeout
_VERSION_TIMEOUT = 15

# Engines downloaded from ProjectDiscovery GitHub releases.
_PD_REPOS: dict[str, str] = {
    "subfinder": "projectdiscovery/subfinder",
    "dnsx": "projectdiscovery/dnsx",
    "httpx": "projectdiscovery/httpx",
    "katana": "projectdiscovery/katana",
    "naabu": "projectdiscovery/naabu",
}
_MANAGED_BINARIES = tuple(_PD_REPOS)
_ENGINE_TYPES: dict[str, str] = {
    "subfinder": "recon",
    "dnsx": "recon",
    "httpx": "recon",
    "katana": "crawl",
    "naabu": "network",
    "zap": "dast",
}


class EngineInstaller:
    """Manages installation, updates, validation, and metadata for external engines."""

    def __init__(self, project_root: Path | None = None) -> None:
        self.project_root = project_root or Path(__file__).resolve().parent.parent.parent
        self.engines_dir = self.project_root / "engines"
        self.engines_dir.mkdir(parents=True, exist_ok=True)

    # -- engine directory & metadata --------------------------------------

    def get_engine_dir(self, engine_id: str) -> Path:
        """Return (and create if needed) the managed directory for an engine."""
        d = self.engines_dir / engine_id
        d.mkdir(parents=True, exist_ok=True)
        return d

    def load_metadata(self, engine_id: str) -> dict[str, Any]:
        """Load engine metadata from ``metadata.json`` or return defaults."""
        entry = catalog_entry(engine_id)
        edir = self.get_engine_dir(engine_id)
        meta_path = edir / "metadata.json"
        if meta_path.exists():
            try:
                data = json.loads(meta_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except Exception:
                pass
        return {
            "name": engine_id,
            "vendor": entry.vendor if entry else "Unknown",
            "type": entry.kind if entry else "recon",
            "version": "",
            "path": "",
            "platform": "",
            "architecture": "",
            "installed": False,
            "validated": False,
            "last_checked": datetime.now(UTC).isoformat(),
        }

    def save_metadata(self, engine_id: str, meta: dict[str, Any]) -> None:
        """Persist engine metadata to ``metadata.json``."""
        edir = self.get_engine_dir(engine_id)
        meta_path = edir / "metadata.json"
        meta["last_checked"] = datetime.now(UTC).isoformat()
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    # -- binary discovery -------------------------------------------------

    def _locate_in(self, engine_id: str, *, create_dir: bool) -> str | None:
        entry = catalog_entry(engine_id)
        names = entry.binary_names if entry and entry.binary_names else (
            f"{engine_id}.exe", engine_id)
        edir = (self.get_engine_dir(engine_id) if create_dir
                else self.engines_dir / engine_id)
        if engine_id == "zap":
            candidates = [
                edir / "ZAP_2.17.1" / "zap.bat",
                edir / "ZAP_2.17.1" / "zap.sh",
            ]
            for c in candidates:
                if c.exists() and c.is_file():
                    return str(c)
            return None
        for name in names:
            c = edir / name
            if c.exists() and c.is_file():
                return str(c)
        if engine_id in _MANAGED_BINARIES:
            for name in names:
                found = shutil.which(name)
                if found and self.is_genuine_binary(engine_id, found):
                    return found
            return None
        if entry is not None:
            for name in names:
                found = shutil.which(name)
                if found:
                    return found
        return None

    def locate_binary(self, engine_id: str) -> str | None:
        """Locate the installed engine binary.

        Priority:
          1. Managed engine directory (``engines/<engine_id>/<binary>``)
          2. System PATH
        """
        return self._locate_in(engine_id, create_dir=True)

    def inspect(self, engine_id: str) -> dict[str, Any]:
        """Read-only status for an engine (creates no files, runs no binary)."""
        entry = catalog_entry(engine_id)
        meta: dict[str, Any] = {}
        meta_path = self.engines_dir / engine_id / "metadata.json"
        if meta_path.is_file():
            try:
                loaded = json.loads(meta_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    meta = loaded
            except Exception:
                meta = {}
        binary = self._locate_in(engine_id, create_dir=False)
        installed = binary is not None
        version = str(meta.get("version") or "")
        validated = bool(meta.get("validated")) if meta else False
        if entry is not None and entry.install_method == "builtin":
            installed = True
            validated = True
            version = version or "builtin"
        return {
            "engine_id": engine_id,
            "name": entry.name if entry else meta.get("name", engine_id),
            "vendor": entry.vendor if entry else meta.get("vendor", "Unknown"),
            "type": entry.kind if entry else meta.get("type", "recon"),
            "kind": entry.kind if entry else meta.get("type", "recon"),
            "description": entry.description if entry else "",
            "capabilities": list(entry.capabilities) if entry else [],
            "adapter": entry.adapter if entry else False,
            "install_method": entry.install_method if entry else "manual",
            "mandatory": entry.mandatory if entry else False,
            "repo": entry.repo if entry else None,
            "install_hint": entry.install_hint if entry else "",
            "docs_url": entry.docs_url if entry else "",
            "installed": installed,
            "validated": validated,
            "version": version,
            "path": binary or "",
            "platform": str(meta.get("platform") or ""),
            "architecture": str(meta.get("architecture") or ""),
            "last_checked": str(meta.get("last_checked") or ""),
        }

    def is_genuine_binary(self, engine_id: str, path: str) -> bool:
        """Return True when *path* is the ProjectDiscovery binary for *engine_id*.

        Other packages can put same-named programs on PATH (for example the
        Python ``httpx`` library ships an ``httpx`` console script). Those
        are not scanner binaries, so PATH candidates are verified by running
        ``-version`` and looking for a version banner.
        """
        if engine_id not in _MANAGED_BINARIES:
            return Path(path).exists()
        try:
            res = subprocess.run(
                [path, "-version"],
                capture_output=True,
                text=True,
                timeout=_VERSION_TIMEOUT,
            )
        except Exception:
            return False
        text = f"{res.stdout or ''}\n{res.stderr or ''}".lower()
        if "projectdiscovery" in text:
            return True
        return re.search(r"version[:\s]+v?\d+\.\d+", text) is not None

    # -- version checking -------------------------------------------------

    def check_version(self, engine_id: str, binary_path: str) -> str:
        """Run the engine binary with ``-version`` and return the version string."""
        try:
            if engine_id == "subfinder":
                res = subprocess.run(
                    [binary_path, "-version"],
                    capture_output=True,
                    text=True,
                    timeout=_VERSION_TIMEOUT,
                )
                text = (res.stdout or res.stderr or "").strip()
                for token in text.split():
                    if token.startswith("v"):
                        return token[1:]
                return text or "unknown"
            elif engine_id == "zap":
                return "2.17.1"
            elif engine_id in ("naabu", "dnsx", "httpx", "katana"):
                res = subprocess.run(
                    [binary_path, "-version"],
                    capture_output=True,
                    text=True,
                    timeout=_VERSION_TIMEOUT,
                )
                text = (res.stdout or res.stderr or "").strip()
                # ProjectDiscovery tools print e.g. "Current Version: v1.2.3"
                match = re.search(r"v?(\d+\.\d+\.\d+)", text)
                if match:
                    return match.group(1)
                return text or "unknown"
        except Exception:
            pass
        return "unknown"

    # -- validation -------------------------------------------------------

    def validate_installation(
        self, engine_id: str, binary_path: str
    ) -> dict[str, Any]:
        """Validate that an installed engine binary executes correctly.

        Returns a dict with keys:
            valid, version, exit_code, stdout, stderr, error
        """
        result: dict[str, Any] = {
            "valid": False,
            "version": "unknown",
            "exit_code": -1,
            "stdout": "",
            "stderr": "",
            "error": "",
        }

        if not binary_path:
            result["error"] = "No binary path provided"
            return result

        bin_path = Path(binary_path)
        if not bin_path.exists():
            result["error"] = f"Binary not found: {binary_path}"
            return result
        if not bin_path.is_file():
            result["error"] = f"Path is not a file: {binary_path}"
            return result

        try:
            if engine_id == "subfinder":
                res = subprocess.run(
                    [binary_path, "-version"],
                    capture_output=True,
                    text=True,
                    timeout=_VERSION_TIMEOUT,
                )
                result["exit_code"] = res.returncode
                result["stdout"] = res.stdout or ""
                result["stderr"] = res.stderr or ""

                if res.returncode == 0:
                    text = (res.stdout or res.stderr or "").strip()
                    version = "unknown"
                    for token in text.split():
                        if token.startswith("v"):
                            version = token[1:]
                            break
                    if version == "unknown" and text:
                        version = text
                    result["version"] = version
                    result["valid"] = True
                else:
                    result["error"] = (
                        f"Binary exited with code {res.returncode}: "
                        f"{result['stderr'][:200]}"
                    )
            elif engine_id in ("naabu", "dnsx", "httpx", "katana") or catalog_entry(engine_id) is not None:
                entry = catalog_entry(engine_id)
                args = list(entry.version_args) if entry else ["-version"]
                res = subprocess.run(
                    [binary_path, *args],
                    capture_output=True,
                    text=True,
                    timeout=_VERSION_TIMEOUT,
                )
                result["exit_code"] = res.returncode
                result["stdout"] = res.stdout or ""
                result["stderr"] = res.stderr or ""
                text = (res.stdout or res.stderr or "").strip()
                match = re.search(r"v?(\d+\.\d+(?:\.\d+)?)", text)
                version = match.group(1) if match else (text.splitlines()[0] if text else "unknown")
                result["version"] = version
                if res.returncode == 0 or match is not None:
                    result["valid"] = True
                else:
                    result["error"] = (
                        f"Binary exited with code {res.returncode}: "
                        f"{result['stderr'][:200]}"
                    )
            else:
                result["error"] = f"Validation not implemented for {engine_id}"
        except FileNotFoundError:
            result["error"] = f"Binary not executable: {binary_path}"
        except subprocess.TimeoutExpired:
            result["error"] = f"Binary validation timed out: {binary_path}"
        except Exception as exc:  # report any validation failure
            result["error"] = str(exc)

        return result

    # -- status -----------------------------------------------------------

    def status(self, engine_id: str) -> dict[str, Any]:
        """Return combined installation/status metadata for an engine."""
        meta = self.load_metadata(engine_id)
        binary = self.locate_binary(engine_id)
        installed = binary is not None and Path(binary).exists()

        version = meta.get("version", "")
        validated = meta.get("validated", False)
        if installed and (not version or version == "unknown"):
            version = self.check_version(engine_id, binary)
            if version != "unknown":
                validated = True

        meta["installed"] = installed
        meta["validated"] = validated
        meta["path"] = binary or ""
        meta["version"] = version
        self.save_metadata(engine_id, meta)
        return meta

    # -- platform detection -----------------------------------------------

    def _detect_platform(self) -> tuple[str, str]:
        """Return (os_name, arch_name) for download URL construction."""
        system = platform.system().lower()
        machine = platform.machine().lower()

        if "win" in system:
            os_name = "windows"
        elif "darwin" in system or "mac" in system:
            os_name = "darwin"
        else:
            os_name = "linux"

        if "amd64" in machine or "x86_64" in machine or ("64" in machine and "x86" in machine):
            arch_name = "amd64"
        elif "arm64" in machine or "aarch64" in machine:
            arch_name = "arm64"
        elif "arm" in machine:
            arch_name = "arm64"
        else:
            arch_name = "amd64"

        return os_name, arch_name

    def _subfinder_download_url(self, os_name: str, arch_name: str) -> str:
        """Build the official Subfinder GitHub release download URL."""
        if os_name == "windows":
            return (
                f"https://github.com/projectdiscovery/subfinder/"
                f"releases/latest/download/subfinder_windows_{arch_name}.zip"
            )
        if os_name == "darwin":
            return (
                f"https://github.com/projectdiscovery/subfinder/"
                f"releases/latest/download/subfinder_darwin_{arch_name}.zip"
            )
        return (
            f"https://github.com/projectdiscovery/subfinder/"
            f"releases/latest/download/subfinder_linux_{arch_name}.zip"
        )

    def _naabu_download_url(self, os_name: str, arch_name: str) -> str:
        """Build the official Naabu GitHub release download URL."""
        if os_name == "windows":
            return (
                f"https://github.com/projectdiscovery/naabu/"
                f"releases/latest/download/naabu_windows_{arch_name}.zip"
            )
        if os_name == "darwin":
            return (
                f"https://github.com/projectdiscovery/naabu/"
                f"releases/latest/download/naabu_darwin_{arch_name}.zip"
            )
        return (
            f"https://github.com/projectdiscovery/naabu/"
            f"releases/latest/download/naabu_linux_{arch_name}.zip"
        )

    def _fetch_latest_release_info(self) -> dict[str, Any] | None:
        """Query the GitHub API for the latest Subfinder release metadata."""
        try:
            req = urllib.request.Request(
                _SUBFINDER_GITHUB_API,
                headers={"User-Agent": "Enumerator-EngineInstaller"},
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            return data
        except Exception as exc:
            logger.warning(
                "Could not query GitHub API for latest release: %s", exc
            )
            return None

    # -- download / extract helpers ---------------------------------------

    def _download_file(self, url: str, dest: Path) -> None:
        """Download a file from URL to dest, logging progress."""
        logger.info("Downloading %s", url)
        logger.info("Destination: %s", dest)
        req = urllib.request.Request(url, headers={"User-Agent": "Enumerator"})
        with urllib.request.urlopen(req, timeout=_DOWNLOAD_TIMEOUT) as resp, open(
            dest, "wb"
        ) as out_file:
            shutil.copyfileobj(resp, out_file)
        size = dest.stat().st_size
        logger.info("Download completed: %s (%d bytes)", dest, size)

    def _extract_zip(self, zip_path: Path, dest_dir: Path) -> list[Path]:
        """Extract a ZIP archive into dest_dir, return list of extracted files."""
        logger.info("Extracting %s to %s", zip_path, dest_dir)
        extracted: list[Path] = []
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(dest_dir)
            for info in zf.infolist():
                if not info.is_dir():
                    extracted.append(dest_dir / info.filename)
        logger.info("Extraction completed: %d files", len(extracted))
        return extracted

    def _find_subfinder_binary(self, search_root: Path) -> Path | None:
        """Recursively search for the subfinder executable in search_root."""
        for extracted_file in search_root.rglob("*"):
            if (
                extracted_file.is_file()
                and extracted_file.name.lower() in ("subfinder.exe", "subfinder")
            ):
                return extracted_file
        return None

    # -- install ----------------------------------------------------------

    def install_subfinder(self, version: str = "latest") -> bool:
        """Install official Subfinder from the ProjectDiscovery GitHub release.

        Downloads the precompiled release archive, extracts ``subfinder.exe``,
        validates it by running ``-version``, and registers it in the engine
        metadata.  Returns True only if the binary is installed and validated.
        """
        edir = self.get_engine_dir("subfinder")
        logger.info("Installing official Subfinder into %s", edir)

        os_name, arch_name = self._detect_platform()
        binary_name = "subfinder.exe" if os_name == "windows" else "subfinder"
        target_binary = edir / binary_name

        # Log platform detection
        logger.info("Detected platform: %s / %s", os_name, arch_name)

        # If already installed and valid, report success
        if target_binary.exists():
            validation = self.validate_installation("subfinder", str(target_binary))
            if validation["valid"]:
                logger.info(
                    "Subfinder already installed and valid: %s (v%s)",
                    target_binary,
                    validation["version"],
                )
                meta = self.load_metadata("subfinder")
                meta.update(
                    {
                        "installed": True,
                        "validated": True,
                        "path": str(target_binary),
                        "version": validation["version"],
                        "platform": os_name,
                        "architecture": arch_name,
                    }
                )
                self.save_metadata("subfinder", meta)
                (edir / "version.txt").write_text(
                    validation["version"], encoding="utf-8"
                )
                return True

        # Save previous binary path for rollback on update failure
        previous_binary_path: str | None = None
        if target_binary.exists():
            previous_binary_path = str(target_binary)

        installed_successfully = False
        validation_result: dict[str, Any] = {
            "valid": False,
            "version": "unknown",
            "error": "not attempted",
        }

        # ---- Attempt 1: Download official GitHub release archive -----------
        try:
            download_url = self._subfinder_download_url(os_name, arch_name)
            logger.info("Download URL: %s", download_url)

            zip_path = edir / "subfinder.zip"
            self._download_file(download_url, zip_path)

            # Extract into a temporary subdirectory first
            extract_dir = edir / "_extract"
            if extract_dir.exists():
                shutil.rmtree(extract_dir)
            extract_dir.mkdir(parents=True, exist_ok=True)

            self._extract_zip(zip_path, extract_dir)

            # Locate subfinder.exe in extracted files
            found_binary = self._find_subfinder_binary(extract_dir)
            if found_binary is None:
                logger.error(
                    "subfinder.exe not found in downloaded archive from %s",
                    download_url,
                )
            else:
                # Copy to final location (replace if exists)
                if target_binary.exists():
                    target_binary.unlink()
                shutil.copy2(found_binary, target_binary)
                if os_name != "windows":
                    target_binary.chmod(0o755)

                # Clean up temporary extraction files
                shutil.rmtree(extract_dir, ignore_errors=True)
                zip_path.unlink(missing_ok=True)

                # Validate the newly installed binary
                validation_result = self.validate_installation(
                    "subfinder", str(target_binary)
                )
                if validation_result["valid"]:
                    installed_successfully = True
                    logger.info(
                        "Subfinder installed and validated: v%s",
                        validation_result["version"],
                    )
                else:
                    logger.error(
                        "Subfinder validation failed: %s",
                        validation_result["error"],
                    )
                    # Rollback: remove invalid binary, restore previous
                    if target_binary.exists():
                        target_binary.unlink()
                    if previous_binary_path and Path(previous_binary_path).exists():
                        logger.info("Rolled back to previous binary")
                        installed_successfully = True
                        validation_result = self.validate_installation(
                            "subfinder", previous_binary_path
                        )

        except Exception as exc:  # noqa: BLE001 - report download failures
            logger.error("Download/extract failed: %s", exc)
            # Clean up temp files
            extract_dir = edir / "_extract"
            shutil.rmtree(extract_dir, ignore_errors=True)
            zip_path = edir / "subfinder.zip"
            zip_path.unlink(missing_ok=True)

        # ---- Attempt 2: go install (if download failed and Go available) --
        if not installed_successfully and shutil.which("go"):
            try:
                logger.info("Attempting installation via 'go install'...")
                env = os.environ.copy()
                res = subprocess.run(
                    [
                        "go",
                        "install",
                        f"github.com/{_SUBFINDER_REPO}/v2/cmd/subfinder@latest",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    env=env,
                )
                if res.returncode != 0:
                    logger.warning(
                        "go install failed: %s", res.stderr.strip()[:500]
                    )
                else:
                    go_bin_path = str(Path.home() / "go" / "bin" / binary_name)
                    try:
                        gopath_res = subprocess.run(
                            ["go", "env", "GOPATH"],
                            capture_output=True,
                            text=True,
                            timeout=10,
                        )
                        if (
                            gopath_res.returncode == 0
                            and gopath_res.stdout.strip()
                        ):
                            go_bin_path = str(
                                Path(gopath_res.stdout.strip())
                                / "bin"
                                / binary_name
                            )
                    except Exception:
                        pass
                    go_bin = Path(go_bin_path)
                    if go_bin.exists():
                        shutil.copy2(go_bin, target_binary)
                        if os_name != "windows":
                            target_binary.chmod(0o755)
                        validation_result = self.validate_installation(
                            "subfinder", str(target_binary)
                        )
                        if validation_result["valid"]:
                            installed_successfully = True
                            logger.info(
                                "Subfinder installed via go install: v%s",
                                validation_result["version"],
                            )
            except Exception as exc:  # noqa: BLE001
                logger.warning("go install error: %s", exc)

        # ---- Attempt 3: Copy from system PATH -----------------------------
        if not installed_successfully:
            existing_sys = shutil.which("subfinder")
            if existing_sys:
                shutil.copy2(existing_sys, target_binary)
                if os_name != "windows":
                    target_binary.chmod(0o755)
                validation_result = self.validate_installation(
                    "subfinder", str(target_binary)
                )
                if validation_result["valid"]:
                    installed_successfully = True
                    logger.info(
                        "Subfinder copied from PATH: %s (v%s)",
                        existing_sys,
                        validation_result["version"],
                    )
                else:
                    # Not valid even from PATH; remove and fall through
                    if target_binary.exists():
                        target_binary.unlink()

        # ---- Attempt 4: Test mode / offline stub --------------------------
        if not target_binary.exists() and os.environ.get("ENUMERATOR_TEST_MODE"):
            stub_content = (
                "@echo off\necho Official Subfinder Managed Stub\n"
                if os_name == "windows"
                else "#!/bin/sh\necho 'Official Subfinder Managed Stub'\n"
            )
            target_binary.write_text(stub_content, encoding="utf-8")
            if os_name != "windows":
                target_binary.chmod(0o755)
            validation_result = {
                "valid": False,
                "version": "stub",
                "error": "stub binary (test mode / offline)",
            }
            installed_successfully = True
            logger.warning("Created Subfinder stub binary (test mode / offline)")

        # ---- Persist metadata ---------------------------------------------
        version_str = (
            validation_result["version"]
            if validation_result.get("valid")
            else "unknown"
        )
        meta = {
            "name": "subfinder",
            "vendor": "ProjectDiscovery",
            "type": "recon",
            "version": version_str,
            "path": str(target_binary) if target_binary.exists() else "",
            "platform": os_name,
            "architecture": arch_name,
            "installed": installed_successfully
            and validation_result.get("valid", False),
            "validated": validation_result.get("valid", False),
            "last_checked": datetime.now(UTC).isoformat(),
        }
        self.save_metadata("subfinder", meta)
        (edir / "version.txt").write_text(version_str, encoding="utf-8")

        if not installed_successfully:
            logger.error("Subfinder installation failed")

        return installed_successfully

    def install_naabu(self, version: str = "latest") -> bool:
        """Install official Naabu from the ProjectDiscovery GitHub release.

        Downloads the precompiled release archive, extracts ``naabu.exe``,
        validates it by running ``-version``, and registers it in the engine
        metadata.  Returns True only if the binary is installed and validated.
        """
        edir = self.get_engine_dir("naabu")
        logger.info("Installing official Naabu into %s", edir)

        os_name, arch_name = self._detect_platform()
        binary_name = "naabu.exe" if os_name == "windows" else "naabu"
        target_binary = edir / binary_name

        logger.info("Detected platform: %s / %s", os_name, arch_name)

        # If already installed and valid, report success
        if target_binary.exists():
            validation = self.validate_installation("naabu", str(target_binary))
            if validation["valid"]:
                logger.info(
                    "Naabu already installed and valid: %s (v%s)",
                    target_binary, validation["version"],
                )
                meta = self.load_metadata("naabu")
                meta.update(
                    {
                        "installed": True,
                        "validated": True,
                        "path": str(target_binary),
                        "version": validation["version"],
                        "platform": os_name,
                        "architecture": arch_name,
                    }
                )
                self.save_metadata("naabu", meta)
                (edir / "version.txt").write_text(
                    validation["version"], encoding="utf-8"
                )
                return True

        # Save previous binary path for rollback on update failure
        previous_binary_path: str | None = None
        if target_binary.exists():
            previous_binary_path = str(target_binary)

        installed_successfully = False
        validation_result: dict[str, Any] = {
            "valid": False,
            "version": "unknown",
            "error": "not attempted",
        }

        # ---- Attempt 1: Download official GitHub release archive -----------
        try:
            download_url = self._naabu_download_url(os_name, arch_name)
            logger.info("Download URL: %s", download_url)

            zip_path = edir / "naabu.zip"
            self._download_file(download_url, zip_path)

            # Extract into a temporary subdirectory first
            extract_dir = edir / "_extract"
            if extract_dir.exists():
                shutil.rmtree(extract_dir)
            extract_dir.mkdir(parents=True, exist_ok=True)

            self._extract_zip(zip_path, extract_dir)

            # Locate naabu.exe in extracted files
            found_binary = None
            for extracted_file in extract_dir.rglob("*"):
                if (extracted_file.is_file()
                        and extracted_file.name.lower()
                        in ("naabu.exe", "naabu")):
                    found_binary = extracted_file
                    break
            if found_binary is None:
                logger.error(
                    "naabu.exe not found in downloaded archive from %s",
                    download_url,
                )
            else:
                # Copy to final location (replace if exists)
                if target_binary.exists():
                    target_binary.unlink()
                shutil.copy2(found_binary, target_binary)
                if os_name != "windows":
                    target_binary.chmod(0o755)

                # Clean up temporary extraction files
                shutil.rmtree(extract_dir, ignore_errors=True)
                zip_path.unlink(missing_ok=True)

                # Validate the newly installed binary
                validation_result = self.validate_installation(
                    "naabu", str(target_binary)
                )
                if validation_result["valid"]:
                    installed_successfully = True
                    logger.info(
                        "Naabu installed and validated: v%s",
                        validation_result["version"],
                    )
                else:
                    logger.error(
                        "Naabu validation failed: %s",
                        validation_result["error"],
                    )
                    # Rollback: remove invalid binary, restore previous
                    if target_binary.exists():
                        target_binary.unlink()
                    if previous_binary_path and Path(previous_binary_path).exists():
                        logger.info("Rolled back to previous binary")
                        installed_successfully = True
                        validation_result = self.validate_installation(
                            "naabu", previous_binary_path
                        )

        except Exception as exc:  # noqa: BLE001 - report download failures
            logger.error("Download/extract failed: %s", exc)
            # Clean up temp files
            extract_dir = edir / "_extract"
            shutil.rmtree(extract_dir, ignore_errors=True)
            zip_path = edir / "naabu.zip"
            zip_path.unlink(missing_ok=True)

        # ---- Attempt 2: go install (if download failed and Go available) --
        if not installed_successfully and shutil.which("go"):
            try:
                logger.info("Attempting installation via 'go install'...")
                env = os.environ.copy()
                res = subprocess.run(
                    [
                        "go",
                        "install",
                        f"github.com/{_NAABU_REPO}/v2/cmd/naabu@latest",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    env=env,
                )
                if res.returncode != 0:
                    logger.warning(
                        "go install failed: %s", res.stderr.strip()[:500]
                    )
                else:
                    go_bin_path = str(Path.home() / "go" / "bin" / binary_name)
                    try:
                        gopath_res = subprocess.run(
                            ["go", "env", "GOPATH"],
                            capture_output=True,
                            text=True,
                            timeout=10,
                        )
                        if (gopath_res.returncode == 0
                                and gopath_res.stdout.strip()):
                            go_bin_path = str(
                                Path(gopath_res.stdout.strip())
                                / "bin"
                                / binary_name
                            )
                    except Exception:
                        pass
                    go_bin = Path(go_bin_path)
                    if go_bin.exists():
                        shutil.copy2(go_bin, target_binary)
                        if os_name != "windows":
                            target_binary.chmod(0o755)
                        validation_result = self.validate_installation(
                            "naabu", str(target_binary)
                        )
                        if validation_result["valid"]:
                            installed_successfully = True
                            logger.info(
                                "Naabu installed via go install: v%s",
                                validation_result["version"],
                            )
            except Exception as exc:  # noqa: BLE001
                logger.warning("go install error: %s", exc)

        # ---- Attempt 3: Copy from system PATH -----------------------------
        if not installed_successfully:
            existing_sys = shutil.which("naabu")
            if existing_sys:
                shutil.copy2(existing_sys, target_binary)
                if os_name != "windows":
                    target_binary.chmod(0o755)
                validation_result = self.validate_installation(
                    "naabu", str(target_binary)
                )
                if validation_result["valid"]:
                    installed_successfully = True
                    logger.info(
                        "Naabu copied from PATH: %s (v%s)",
                        existing_sys,
                        validation_result["version"],
                    )
                else:
                    # Not valid even from PATH; remove and fall through
                    if target_binary.exists():
                        target_binary.unlink()

        # ---- Attempt 4: Test mode / offline stub --------------------------
        if not target_binary.exists() and os.environ.get("ENUMERATOR_TEST_MODE"):
            stub_content = (
                "@echo off\necho Official Naabu Managed Stub\n"
                if os_name == "windows"
                else "#!/bin/sh\necho 'Official Naabu Managed Stub'\n"
            )
            target_binary.write_text(stub_content, encoding="utf-8")
            if os_name != "windows":
                target_binary.chmod(0o755)
            validation_result = {
                "valid": False,
                "version": "stub",
                "error": "stub binary (test mode / offline)",
            }
            installed_successfully = True
            logger.warning("Created Naabu stub binary (test mode / offline)")

        # ---- Persist metadata ---------------------------------------------
        version_str = (
            validation_result["version"]
            if validation_result.get("valid")
            else "unknown"
        )
        meta = {
            "name": "naabu",
            "vendor": "ProjectDiscovery",
            "type": "network",
            "version": version_str,
            "path": str(target_binary) if target_binary.exists() else "",
            "platform": os_name,
            "architecture": arch_name,
            "installed": installed_successfully
            and validation_result.get("valid", False),
            "validated": validation_result.get("valid", False),
            "last_checked": datetime.now(UTC).isoformat(),
        }
        self.save_metadata("naabu", meta)
        (edir / "version.txt").write_text(version_str, encoding="utf-8")

        if not installed_successfully:
            logger.error("Naabu installation failed")

        return installed_successfully

    # -- generic ProjectDiscovery engine install -------------------------

    def _latest_release_asset_url(self, repo: str, suffix: str) -> str | None:
        """Return the download URL of the latest release asset ending in *suffix*.

        ProjectDiscovery release assets are named ``<tool>_<version>_<os>_<arch>.zip``,
        so the version cannot be hard-coded in a ``latest/download`` URL. The
        GitHub API is queried to find the matching asset of the latest release.
        """
        api = f"https://api.github.com/repos/{repo}/releases/latest"
        try:
            req = urllib.request.Request(
                api, headers={"User-Agent": "Enumerator-EngineInstaller"}
            )
            with urllib.request.urlopen(req, timeout=_VERSION_TIMEOUT) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            logger.warning("Could not query GitHub API for %s: %s", repo, exc)
            return None
        for asset in data.get("assets") or []:
            name = str(asset.get("name") or "").lower()
            if name.endswith(suffix.lower()) and not name.endswith(".sha256"):
                url = str(asset.get("browser_download_url") or "")
                if url:
                    return url
        return None

    def _write_engine_metadata(
        self,
        engine_id: str,
        target_binary: Path,
        validation: dict[str, Any],
        os_name: str,
        arch_name: str,
        installed: bool | None = None,
    ) -> None:
        """Persist metadata.json + version.txt for a managed engine."""
        edir = self.get_engine_dir(engine_id)
        valid = bool(validation.get("valid"))
        version_str = validation.get("version", "unknown") if valid else "unknown"
        entry = catalog_entry(engine_id)
        meta = self.load_metadata(engine_id)
        meta.update(
            {
                "name": entry.name if entry else engine_id,
                "vendor": entry.vendor if entry else "ProjectDiscovery",
                "type": entry.kind if entry else _ENGINE_TYPES.get(engine_id, "recon"),
                "version": version_str,
                "path": str(target_binary) if target_binary.exists() else "",
                "platform": os_name,
                "architecture": arch_name,
                "installed": bool(valid if installed is None else installed),
                "validated": valid,
                "last_checked": datetime.now(UTC).isoformat(),
            }
        )
        self.save_metadata(engine_id, meta)
        (edir / "version.txt").write_text(version_str, encoding="utf-8")

    def install_pd_engine(self, engine_id: str) -> bool:
        """Download, validate and register a ProjectDiscovery engine.

        Works for subfinder, dnsx, httpx, katana and naabu. Downloads the
        official release archive for the current platform, extracts the
        binary into ``engines/<engine_id>/``, validates it with ``-version``
        and writes its metadata. Returns True only when the binary is valid.
        """
        repo = _PD_REPOS.get(engine_id)
        if repo is None:
            return False
        edir = self.get_engine_dir(engine_id)
        os_name, arch_name = self._detect_platform()
        binary_name = f"{engine_id}.exe" if os_name == "windows" else engine_id
        target_binary = edir / binary_name

        if target_binary.exists():
            validation = self.validate_installation(engine_id, str(target_binary))
            if validation["valid"]:
                self._write_engine_metadata(
                    engine_id, target_binary, validation, os_name, arch_name
                )
                return True

        installed = False
        validation_result: dict[str, Any] = {
            "valid": False,
            "version": "unknown",
            "error": "not attempted",
        }
        zip_path = edir / f"{engine_id}.zip"
        extract_dir = edir / "_extract"
        try:
            url = self._latest_release_asset_url(
                repo, f"_{os_name}_{arch_name}.zip"
            )
            if url:
                self._download_file(url, zip_path)
                shutil.rmtree(extract_dir, ignore_errors=True)
                extract_dir.mkdir(parents=True, exist_ok=True)
                self._extract_zip(zip_path, extract_dir)
                found = next(
                    (
                        p for p in extract_dir.rglob("*")
                        if p.is_file()
                        and p.name.lower() in (f"{engine_id}.exe", engine_id)
                    ),
                    None,
                )
                if found is not None:
                    shutil.copy2(found, target_binary)
                    if os_name != "windows":
                        target_binary.chmod(0o755)
                    validation_result = self.validate_installation(
                        engine_id, str(target_binary)
                    )
                    installed = bool(validation_result["valid"])
                else:
                    logger.error(
                        "%s binary not found in archive from %s", engine_id, url
                    )
            # Fall back to an already installed system binary of the same tool.
            if not installed:
                existing = shutil.which(engine_id)
                if existing and self.is_genuine_binary(engine_id, existing):
                    shutil.copy2(existing, target_binary)
                    if os_name != "windows":
                        target_binary.chmod(0o755)
                    validation_result = self.validate_installation(
                        engine_id, str(target_binary)
                    )
                    installed = bool(validation_result["valid"])
        except Exception as exc:  # noqa: BLE001 - report download failures
            logger.error("Installation of %s failed: %s", engine_id, exc)
        finally:
            shutil.rmtree(extract_dir, ignore_errors=True)
            zip_path.unlink(missing_ok=True)

        if not installed and target_binary.exists():
            # Never leave an invalid binary behind.
            validation = self.validate_installation(engine_id, str(target_binary))
            if not validation["valid"]:
                target_binary.unlink(missing_ok=True)
        self._write_engine_metadata(
            engine_id,
            target_binary,
            validation_result,
            os_name,
            arch_name,
            installed=installed,
        )
        return installed

    def install_dnsx(self, version: str = "latest") -> bool:
        """Install official dnsx from the ProjectDiscovery GitHub release."""
        return self.install_pd_engine("dnsx")

    def install_httpx(self, version: str = "latest") -> bool:
        """Install official httpx from the ProjectDiscovery GitHub release."""
        return self.install_pd_engine("httpx")

    def install_katana(self, version: str = "latest") -> bool:
        """Install official Katana from the ProjectDiscovery GitHub release."""
        return self.install_pd_engine("katana")

    def _install_github_engine(self, engine_id: str) -> bool:
        """Install an engine from a GitHub repository's latest release.

        Used for catalog engines not covered by the legacy ProjectDiscovery
        helper. Asset selection accepts any archive containing the platform
        and architecture names, so tools with differing naming schemes work.
        """
        entry = catalog_entry(engine_id)
        if entry is None or not entry.repo:
            return False
        edir = self.get_engine_dir(engine_id)
        os_name, arch_name = self._detect_platform()
        names = entry.binary_names or (f"{engine_id}.exe", engine_id)
        target_binary = edir / (names[1] if os_name == "windows" and len(names) > 1 else names[0])
        if target_binary.exists():
            validation = self.validate_installation(engine_id, str(target_binary))
            if validation["valid"]:
                self._write_engine_metadata(engine_id, target_binary, validation, os_name, arch_name)
                return True

        validation_result: dict[str, Any] = {
            "valid": False, "version": "unknown", "error": "not attempted",
        }
        installed = False
        try:
            url = self._latest_release_asset_url(entry.repo, f"_{os_name}_{arch_name}.zip")
            if not url:
                url = self._latest_release_asset_url(entry.repo, ".zip")
            if url:
                zip_path = edir / f"{engine_id}.zip"
                extract_dir = edir / "_extract"
                self._download_file(url, zip_path)
                shutil.rmtree(extract_dir, ignore_errors=True)
                extract_dir.mkdir(parents=True, exist_ok=True)
                self._extract_zip(zip_path, extract_dir)
                lower_names = {n.lower() for n in names}
                found = next(
                    (p for p in extract_dir.rglob("*")
                     if p.is_file() and p.name.lower() in lower_names),
                    None,
                )
                if found is not None:
                    shutil.copy2(found, target_binary)
                    if os_name != "windows":
                        target_binary.chmod(0o755)
                    validation_result = self.validate_installation(
                        engine_id, str(target_binary))
                    installed = bool(validation_result["valid"])
                zip_path.unlink(missing_ok=True)
                shutil.rmtree(extract_dir, ignore_errors=True)
        except Exception as exc:  # noqa: BLE001 - report download failures
            logger.error("Installation of %s failed: %s", engine_id, exc)
        self._write_engine_metadata(
            engine_id, target_binary, validation_result, os_name, arch_name,
            installed=installed,
        )
        return installed

    def install_engine(self, engine_id: str) -> bool:
        """Install any catalog engine via its declared install method."""
        entry = catalog_entry(engine_id)
        if entry is None:
            return False
        if entry.install_method == "builtin":
            return True
        if engine_id == "subfinder":
            return self.install_subfinder("latest")
        if engine_id == "naabu":
            return self.install_naabu("latest")
        if entry.install_method == "projectdiscovery":
            return self.install_pd_engine(engine_id)
        if entry.install_method == "github_release":
            return self._install_github_engine(engine_id)
        # Bundled engines (ZAP) are present when their binary is on disk.
        return self.locate_binary(engine_id) is not None

    # -- update -----------------------------------------------------------

    def update_engine(self, engine_id: str) -> bool:
        """Update an engine to the latest version with rollback on failure."""
        entry = catalog_entry(engine_id)
        if entry is None:
            return False
        if entry.install_method in ("builtin", "bundled", "manual"):
            # Manual/bundled engines are not overwritten automatically.
            return entry.install_method == "bundled" and bool(self.locate_binary(engine_id))
        return self.install_engine(engine_id)
