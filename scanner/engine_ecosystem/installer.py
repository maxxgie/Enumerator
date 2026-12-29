"""Engine installer and metadata manager for official external engines.

Handles automatic downloading, installation, updating, version checking,
metadata tracking (`metadata.json`, `version.txt`), validation, and health
reporting for managed external security engines (Subfinder, ZAP, etc.) under
the `engines/` directory.

All external engine binaries are installed into isolated per-engine
directories (e.g. ``engines/subfinder/subfinder.exe``) — never into system
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import logging
import os
import functools
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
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

# Download timeout in seconds: overridable because release archives can be
# tens of megabytes and a slow link must not abort the install.
_DOWNLOAD_TIMEOUT = int(os.environ.get("ENUMERATOR_DOWNLOAD_TIMEOUT", "300"))
# Version check timeout
_VERSION_TIMEOUT = 30
# GitHub API timeout (the API is slow through some proxies)
_API_TIMEOUT = 30
# Seconds a GitHub release lookup is trusted before it is refreshed again
_RELEASE_CACHE_TTL = 600
# Seconds between attempts inside one install/update run
_RETRY_DELAY = 3.0

# apt package names for engines that are standard Linux utilities.
# Keyed by engine_id; value is the list of apt packages to install.
_APT_PACKAGES: dict[str, list[str]] = {
    "nmap": ["nmap"],
    "masscan": ["masscan"],
    "dig": ["dnsutils"],
    "host": ["dnsutils"],
    "nslookup": ["dnsutils"],
    "openssl": ["openssl"],
    "curl": ["curl"],
    "whois": ["whois"],
    "traceroute": ["traceroute"],
    "mtr": ["mtr"],
    "netcat": ["netcat-openbsd"],
    "fping": ["fping"],
    "arp-scan": ["arp-scan"],
    "smbclient": ["smbclient"],
    "snmpwalk": ["snmp"],
    "ldapsearch": ["ldap-utils"],
    "rpcclient": ["samba-common-bin"],
    "rpcinfo": ["rpcbind"],
    "mysql": ["mysql-client"],
    "psql": ["postgresql-client"],
    "redis-cli": ["redis-tools"],
    "hping3": ["hping3"],
    "p0f": ["p0f"],
    "whatweb": ["whatweb"],
}

# Engines built from source via git clone + make on Linux.
# `deps` lists apt build dependencies installed before the build.
_SOURCE_BUILDS: dict[str, dict[str, Any]] = {
    "massdns": {
        "repo": "https://github.com/blechschmidt/massdns.git",
        "build": "make",
        "binary": "bin/massdns",
        "deps": ["build-essential", "libldns-dev"],
    },
    "rdp-sec-check": {
        "repo": "https://github.com/portcullislabs/rdp-sec-check.git",
        "build": "",
        "binary": "rdp-sec-check.pl",
        "deps": [],
    },
}

# Go tools installed with `go install`. Values are the module path for the
# package (without @latest). Tools with a /vN major-version path or a
# cmd/<name> entry point need the exact path; deriving it from the repo fails.
_GO_INSTALL_SPECS: dict[str, str] = {
    "alterx": "github.com/projectdiscovery/alterx/cmd/alterx",
    "amass": "github.com/owasp-amass/amass/v4/cmd/amass",
    "asnmap": "github.com/projectdiscovery/asnmap/cmd/asnmap",
    "assetfinder": "github.com/tomnomnom/assetfinder",
    "cloudfox": "github.com/BishopFox/cloudfox",
    "dnsx": "github.com/projectdiscovery/dnsx/cmd/dnsx",
    "ffuf": "github.com/ffuf/ffuf/v2",
    "gau": "github.com/lc/gau/v2/cmd/gau",
    "gobuster": "github.com/OJ/gobuster/v3",
    "httpx": "github.com/projectdiscovery/httpx/cmd/httpx",
    "katana": "github.com/projectdiscovery/katana/cmd/katana",
    "naabu": "github.com/projectdiscovery/naabu/v2/cmd/naabu",
    "nuclei": "github.com/projectdiscovery/nuclei/v3/cmd/nuclei",
    "puredns": "github.com/d3mondev/puredns/v2",
    "shuffledns": "github.com/projectdiscovery/shuffledns/cmd/shuffledns",
    "subfinder": "github.com/projectdiscovery/subfinder/v2/cmd/subfinder",
    "tlsx": "github.com/projectdiscovery/tlsx/cmd/tlsx",
    "waybackurls": "github.com/tomnomnom/waybackurls",
}

# Seconds an apt package index refresh is trusted before running apt update again.
# Extra pip packages that specific engines need to run on new Python versions.
_PIP_EXTRA_PACKAGES: dict[str, list[str]] = {
    # VHostScan imports pkg_resources, which setuptools removed in v81.
    "vhostscan": ["setuptools<81"],
}

_APT_UPDATE_TTL = int(os.environ.get("ENUMERATOR_APT_UPDATE_TTL", "3600"))
# A per-engine install lock older than this is treated as stale.
_LOCK_STALE_SECONDS = 900.0
_SHA256_RE = re.compile(r"\b([a-fA-F0-9]{64})\b")

# Engines downloaded from ProjectDiscovery GitHub releases.
_PD_REPOS: dict[str, str] = {
    "subfinder": "projectdiscovery/subfinder",
    "dnsx": "projectdiscovery/dnsx",
    "httpx": "projectdiscovery/httpx",
    "katana": "projectdiscovery/katana",
    "naabu": "projectdiscovery/naabu",
    "shuffledns": "projectdiscovery/shuffledns",
}
_MANAGED_BINARIES = tuple(_PD_REPOS)

def _user_scripts_dir() -> str:
    """User-level pip script directory (``pip install --user``)."""
    try:
        import site

        return str(Path(site.getusersitepackages()).parent / "Scripts")
    except Exception:
        return ""


# Common locations scanned for installed security engines. Covers apt, go,
# cargo and pip (--user) installs on Linux and Windows.
_LINUX_SEARCH_DIRS: tuple[str, ...] = tuple(dict.fromkeys(
    d for d in (
        "/usr/bin",
        "/usr/local/bin",
        "/usr/local/sbin",
        "/usr/sbin",
        "/sbin",
        "/opt/tools",
        "/opt",
        "/snap/bin",
        "/usr/local/cargo/bin",
        os.path.expanduser("~/go/bin"),
        os.path.expanduser("~/.local/bin"),
        os.path.expanduser("~/.cargo/bin"),
        "/root/go/bin",
        "/root/.local/bin",
        "/root/.cargo/bin",
        _user_scripts_dir(),
    ) if d
))


def _version_tuple(value: str) -> tuple[int, ...]:
    """Parse ``v1.2.3`` / ``1.2.3`` / ``v2.17.0`` into a comparable tuple."""
    nums = re.findall(r"\d+", str(value or ""))
    return tuple(int(n) for n in nums[:4]) if nums else (0,)


def _asset_score(name: str, os_name: str, arch_name: str) -> int:
    """Score a release asset name for the current platform (higher is better).

    Returns -1 when the asset is clearly for another OS/arch or is not an
    installable archive/binary.
    """
    low = name.lower()
    if not low.endswith((".zip", ".tar.gz", ".tgz", ".tar", ".exe")):
        return -1
    if any(bad in low for bad in (".sha256", ".sig", "checksums", ".md5", ".bom", ".spdx", ".pem", ".deb", ".rpm")):
        return -1
    norm = low.replace("x86_64", "x64").replace("x86-64", "x64")
    tokens = [t for t in re.split(r"[^a-z0-9]+", norm) if t]
    os_tokens = {"windows": {"windows", "win", "win32", "win64"},
                 "darwin": {"darwin", "macos", "mac", "osx"},
                 "linux": {"linux"}}
    arch_tokens = {"amd64": {"amd64", "x86_64", "x64", "64bit"},
                   "arm64": {"arm64", "aarch64"},
                   "386": {"386", "i386", "x86", "32bit"},
                   "arm": {"arm", "armv6", "armv7"}}
    other_os = set().union(*[v for k, v in os_tokens.items() if k != os_name])
    other_arch = set().union(*[v for k, v in arch_tokens.items() if k != arch_name])
    tok_set = set(tokens)
    # Any strong token for another OS/arch disqualifies the asset.
    if tok_set & other_os:
        return -1
    if tok_set & other_arch:
        return -1
    if os_name not in ("linux",) or "linux" in tok_set or "linux" in low:
        has_os = bool(tok_set & os_tokens[os_name]) or os_name in low
    else:
        has_os = True  # linux is often the implicit default in asset names
    if not has_os:
        return -1
    score = 0
    if tok_set & os_tokens[os_name] or os_name in low:
        score += 10
    if tok_set & arch_tokens[arch_name] or arch_name in low:
        score += 10
    if low.endswith(".zip"):
        score += 3
    elif low.endswith((".tar.gz", ".tgz")):
        score += 2
    elif low.endswith(".exe"):
        score += 1
    if any(x in low for x in ("installer", "setup", "-msi", ".msi")):
        score -= 20
    return score


_ENGINE_TYPES: dict[str, str] = {
    "subfinder": "recon",
    "dnsx": "recon",
    "httpx": "recon",
    "katana": "crawl",
    "naabu": "network",
    "zap": "dast",
}



@functools.lru_cache(maxsize=1024)
def _cached_which(name: str) -> str | None:
    """Cache shutil.which results to speed up repeated lookups."""
    try:
        return shutil.which(name)
    except Exception:
        return None

# Cache for genuine-binary checks (managed binaries verified by version banner).
_GENUINE_CACHE: dict[tuple[str, str], bool] = {}

# Cached index of executable files found in PATH and common system locations.
# Maps a lower-cased file name to the list of full paths where it exists.
_SYSTEM_BINARY_INDEX_TTL = 60.0
_SYSTEM_BINARY_INDEX: dict[str, Any] = {"ts": 0.0, "paths": None}

class InstallCancelled(Exception):
    """Raised when a running install sees its abort flag."""


def _invalidate_after(func):
    """Run install/update under a lock, persist diagnostics, and clear caches."""
    def wrapper(self, engine_id, *args, **kwargs):
        managed = func.__name__ in ("install_engine", "update_engine")
        if managed:
            ok, message = self._acquire_lock(engine_id)
            if not ok:
                self.last_error = message
                self.last_steps = [message]
                try:
                    self._persist_diagnostics(engine_id)
                except Exception:
                    pass
                return False
            self._clear_abort(engine_id)
            self.last_output = ""
        try:
            try:
                return func(self, engine_id, *args, **kwargs)
            except InstallCancelled as exc:
                self._fail(str(exc))
                return False
        finally:
            try:
                self._invalidate_caches(engine_id)
            except Exception:
                pass
            if managed:
                try:
                    self._persist_diagnostics(engine_id)
                except Exception:
                    pass
                self._release_lock(engine_id)
    return wrapper
def _sha256_file(path: Path) -> str:
    """Return the hex SHA256 digest of *path*."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _genuine_cached(engine_id: str, path: str) -> bool:
    key = (engine_id, str(path))
    cached = _GENUINE_CACHE.get(key)
    if cached is not None:
        return cached
    if engine_id not in _MANAGED_BINARIES:
        ok = Path(path).exists()
        _GENUINE_CACHE[key] = ok
        return ok
    try:
        res = subprocess.run(
            [path, "-version"],
            capture_output=True,
            text=True,
            timeout=_VERSION_TIMEOUT,
        )
    except Exception:
        _GENUINE_CACHE[key] = False
        return False
    text = (res.stdout or "") + "\n" + (res.stderr or "")
    text = text.lower()
    ok = ("projectdiscovery" in text
          or bool(re.search(r"version[:\s]+v?\d+\.\d+", text)))
    _GENUINE_CACHE[key] = ok
    return ok


def _system_binary_index() -> dict[str, list[str]]:
    """Return a cached map of lower-cased executable names to full paths.

    Scans PATH and the common Linux locations once per TTL so repeated
    engine inspections do not walk the filesystem each time.
    """
    global _SYSTEM_BINARY_INDEX
    now = time.monotonic()
    cached = _SYSTEM_BINARY_INDEX
    if (isinstance(cached, dict) and cached.get("paths") is not None
            and (now - float(cached.get("ts", 0.0))) < _SYSTEM_BINARY_INDEX_TTL):
        return cached["paths"]  # type: ignore[return-value]
    paths: dict[str, list[str]] = {}
    dirs: list[str] = []
    dirs.extend(d for d in os.environ.get("PATH", "").split(os.pathsep) if d)
    dirs.extend(_LINUX_SEARCH_DIRS)
    seen_dirs: set[str] = set()
    for d in dirs:
        if d in seen_dirs:
            continue
        seen_dirs.add(d)
        try:
            if not os.path.isdir(d):
                continue
        except Exception:
            continue
        try:
            for entry in os.scandir(d):
                try:
                    if not entry.is_file():
                        continue
                except OSError:
                    continue
                name = entry.name.lower()
                paths.setdefault(name, []).append(entry.path)
        except OSError:
            continue
    _SYSTEM_BINARY_INDEX = {"ts": now, "paths": paths}
    return paths


def _system_binary_for(engine_id: str) -> str | None:
    """Lightly locate a system-installed binary for *engine_id*.

    Uses the cached PATH index and verifies managed binaries by their
    version banner (also cached).
    """
    entry = catalog_entry(engine_id)
    base_names = list(entry.binary_names) if entry and entry.binary_names else [engine_id]
    names = list(base_names)
    if "win" in platform.system().lower():
        for n in base_names:
            if not str(n).lower().endswith(".exe"):
                names.append(f"{n}.exe")
    index = _system_binary_index()
    is_managed = engine_id in _MANAGED_BINARIES
    for name in names:
        for cand in index.get(name.lower(), []):
            if is_managed:
                if _genuine_cached(engine_id, cand):
                    return cand
            else:
                return cand
    return None


class EngineInstaller:
    """Manages installation, updates, validation, and metadata for external engines."""

    def __init__(self, project_root: Path | None = None) -> None:
        if project_root is None:
            env_root = os.environ.get("ENUMERATOR_ROOT") or os.environ.get("ENUMERATOR_HOME")
            if env_root:
                project_root = Path(env_root)
            elif getattr(sys, "frozen", False):
                project_root = Path(sys.executable).resolve().parent
            else:
                project_root = Path(__file__).resolve().parent.parent.parent
        self.project_root = Path(project_root).resolve()
        self.engines_dir = self.project_root / "engines"
        self.engines_dir.mkdir(parents=True, exist_ok=True)
        # Diagnostics from the last install/update attempt (GUI displays this).
        self.last_error: str = ""
        self.last_steps: list[str] = []
        # Tail of the last apt/pip output (persisted to metadata.json).
        self.last_output: str = ""
        # engine_id -> (fetched_at_epoch, release_json)
        self._release_cache: dict[str, tuple[float, dict[str, Any]]] = {}
        # temp dirs created by this installer (cleaned up by finish_cleanup)
        self._temp_dirs: list[Path] = []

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
                    # Resolve a stored (possibly absolute/stale) binary path
                    # relative to the project root when it no longer exists.
                    p = str(data.get("path") or "")
                    if p:
                        pp = Path(p)
                        if not pp.is_file():
                            # Try relative to project root / engines dir.
                            for cand in (self.project_root / p, self.engines_dir / engine_id / pp.name,
                                         self.engines_dir / engine_id / p):
                                try:
                                    if cand.is_file():
                                        data["path"] = str(cand)
                                        break
                                except Exception:
                                    pass
                            # Last resort: search by basename under engines dir.
                            if not Path(str(data.get("path") or "")).is_file():
                                try:
                                    for cand in (self.engines_dir / engine_id).rglob(pp.name):
                                        if cand.is_file():
                                            data["path"] = str(cand)
                                            break
                                except Exception:
                                    pass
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

    def _locate_in(self, engine_id: str, *, create_dir: bool, include_path: bool = True) -> str | None:
        entry = catalog_entry(engine_id)
        base_names = list(entry.binary_names) if entry and entry.binary_names else [engine_id]
        names = list(base_names)
        if "win" in platform.system().lower():
            for n in base_names:
                if not str(n).lower().endswith(".exe"):
                    names.append(f"{n}.exe")
        edir = (self.get_engine_dir(engine_id) if create_dir
                else self.engines_dir / engine_id)
        if engine_id == "zap":
            for sub in sorted(edir.glob("ZAP*")):
                for nm in ("zap.bat", "zap.sh"):
                    c = sub / nm
                    if c.exists() and c.is_file():
                        return str(c)
            return None
        for name in names:
            c = edir / name
            if c.exists() and c.is_file():
                return str(c)
        # Console scripts and modules installed into a per-engine virtualenv.
        venv_bin = self._venv_bin_dir(engine_id)
        if venv_bin is not None and venv_bin.is_dir():
            for name in names:
                for cand in (venv_bin / name, venv_bin / f"{name}.exe"):
                    if cand.is_file():
                        return str(cand)
            venv_root = venv_bin.parent
            site_dirs = sorted(venv_root.glob("lib/python*/site-packages")) + sorted(
                venv_root.glob("Lib/site-packages")
            )
            for sp in site_dirs:
                for name in names:
                    stem = name[:-3] if name.lower().endswith(".py") else name
                    for cand in (sp / name, sp / f"{stem}.py", sp / stem / "__init__.py"):
                        if cand.is_file():
                            return str(cand)
        # Binaries dropped into a nested folder under engines/<id>/ (e.g. an
        # extracted archive the operator copied by hand).
        if edir.is_dir():
            lower = {n.lower() for n in names}
            for sub in sorted(edir.rglob("*")):
                if sub.is_file() and sub.name.lower() in lower:
                    return str(sub)
        # Python console scripts installed by pip live next to the interpreter
        # executable (the same directory on both POSIX and Windows venvs).
        interp_dir = Path(sys.executable).resolve().parent
        script_dirs = [interp_dir]
        if os.name == "nt":
            # Some Windows layouts keep scripts in a sibling Scripts dir.
            script_dirs.append(interp_dir / "Scripts")
        for scripts_dir in script_dirs:
            for name in names:
                for cand in (scripts_dir / name, scripts_dir / f"{name}.exe"):
                    if cand.is_file():
                        return str(cand)
        # Pip-installed engines that ship as an importable module with no
        # console script (e.g. LinkFinder, theHarvester). Probe the engine id
        # and each declared binary name as a top-level importable module.
        try:
            for probe_name in (engine_id,) + tuple(names):
                if probe_name.lower().endswith((".py", ".exe")):
                    continue
                spec = importlib.util.find_spec(probe_name)
                if spec and spec.origin and Path(spec.origin).is_file():
                    return str(spec.origin)
        except Exception:
            pass
        if not include_path:
            return None
        # Search common Linux installation directories (PATH may be incomplete).
        for name in names:
            for d in _LINUX_SEARCH_DIRS:
                try:
                    if not Path(d).is_dir():
                        continue
                except Exception:
                    continue
                cand = Path(d) / name
                if cand.is_file():
                    if engine_id in _MANAGED_BINARIES:
                        if _genuine_cached(engine_id, str(cand)):
                            return str(cand)
                    else:
                        return str(cand)
        if include_path and engine_id in _MANAGED_BINARIES:
            for name in names:
                found = _cached_which(name)
                if found and self.is_genuine_binary(engine_id, found):
                    return found
            return None
        if include_path and entry is not None:
            for name in names:
                found = _cached_which(name)
                if found:
                    return found
        # Pip-installed engines may live in the host interpreter's
        # site-packages / bin without a PATH entry or managed dir copy.
        if entry is not None and entry.install_method == "pip":
            found = self._discover_pip_binary(engine_id)
            if found:
                return found
        return None

    def _locate_system_binary(self, engine_id: str) -> str | None:
        """Lightly locate a system-installed binary (cached PATH index)."""
        try:
            return _system_binary_for(engine_id)
        except Exception:
            return None

    def _venv_dir(self, engine_id: str) -> Path:
        """Return the per-engine virtualenv directory."""
        return self.engines_dir / engine_id / "venv"

    def _venv_bin_dir(self, engine_id: str) -> Path | None:
        """Return the virtualenv binary dir (Scripts on Windows, bin elsewhere)."""
        vdir = self._venv_dir(engine_id)
        if not vdir.is_dir():
            return None
        return vdir / ("Scripts" if os.name == "nt" else "bin")

    def _venv_python(self, engine_id: str) -> Path | None:
        """Return the virtualenv interpreter, or None when it is missing."""
        vdir = self._venv_dir(engine_id)
        if not vdir.is_dir():
            return None
        for rel in (("Scripts", "python.exe"), ("bin", "python"), ("bin", "python3")):
            cand = vdir.joinpath(*rel)
            if cand.is_file():
                return cand
        return None

    def _python_for_script(self, script_path: Path) -> str:
        """Pick the interpreter for a ``.py`` engine.

        A script inside ``engines/<id>/venv`` must run with that venv's
        Python so its dependencies are importable. Everything else uses the
        host interpreter.
        """
        if script_path.suffix.lower() != ".py":
            return sys.executable
        try:
            parents = script_path.resolve().parents
        except Exception:
            parents = script_path.parents
        for parent in parents:
            if parent.name == "venv":
                for rel in (("Scripts", "python.exe"), ("bin", "python"), ("bin", "python3")):
                    cand = parent.joinpath(*rel)
                    if cand.is_file():
                        return str(cand)
                break
        return sys.executable

    def locate_binary(self, engine_id: str) -> str | None:
        """Locate the installed engine binary.

        Priority:
          1. Managed engine directory (``engines/<engine_id>/<binary>``)
          2. System PATH
        """
        return self._locate_in(engine_id, create_dir=True)

    def inspect(self, engine_id: str) -> dict[str, Any]:
        """Read-only status for an engine (creates no files, runs no binary).

        Installed/validated flags are derived from what is actually on disk:
        a binary that exists is installed; ``validated`` is trusted from
        metadata only while the binary still exists at the recorded path, and
        legacy metadata that omits ``validated`` counts as validated when the
        recorded binary is present (older installers never wrote the flag).
        """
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
        # Local managed directory only; system PATH is checked below via a
        # cached index so page loads stay fast.
        binary = self._locate_in(engine_id, create_dir=False, include_path=False)
        if binary is None:
            recorded = str(meta.get("path") or "")
            if recorded:
                pp = Path(recorded)
                cands = [pp]
                if not pp.is_absolute():
                    cands.append(self.project_root / pp)
                cands.append(self.engines_dir / engine_id / pp.name)
                # walk up from project root for the recorded relative tail
                try:
                    for anc in Path(recorded).parts:
                        pass
                except Exception:
                    pass
                for cand in cands:
                    try:
                        if cand.is_file():
                            binary = str(cand)
                            break
                    except Exception:
                        pass
                if binary is None:
                    # basename search under engines dir
                    try:
                        for cand in (self.engines_dir / engine_id).rglob(pp.name):
                            if cand.is_file():
                                binary = str(cand)
                                break
                    except Exception:
                        pass
            if binary is None:
                binary = self._locate_system_binary(engine_id)
            if binary is None and meta.get("installed") and not meta.get("validated"):
                # Stale record from a removed binary: do not claim installed.
                meta = {**meta, "installed": False, "validated": False}
        installed = binary is not None
        version = str(meta.get("version") or "")
        validated = bool(meta.get("validated")) if "validated" in meta else bool(
            meta.get("installed") and binary is not None)
        if installed:
            if not version:
                version = "detected"
        elif not binary:
            # Nothing on disk: never claim a validated/install leftover from
            # the metadata file.
            validated = False
        if entry is not None and entry.install_method == "builtin":
            installed = True
            validated = True
            version = version or "builtin"
        method = entry.install_method if entry else "manual"
        update_available = False
        latest = str(meta.get("latest_version") or "")
        if installed and version and latest \
                and version not in ("unknown", "detected", "builtin") \
                and latest not in ("unknown", "detected"):
            try:
                update_available = _version_tuple(latest) > _version_tuple(version)
            except Exception:
                update_available = False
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
            "latest_version": latest,
            "update_available": update_available,
            "can_install": method not in ("builtin", "bundled") and not (
                method == "manual" and engine_id not in _APT_PACKAGES
                and engine_id not in _SOURCE_BUILDS
            ),
            "can_update": method not in ("builtin", "bundled", "manual"),
            "last_error": str(meta.get("last_error") or ""),
            "last_steps": list(meta.get("last_steps") or []),
            "last_output_tail": str(meta.get("last_output_tail") or ""),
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
                # ZAP is a bundled Java app; there is no version flag to run.
                # Report the bundled release directory name as the version.
                parent_name = Path(binary_path).parent.name or ""
                m = re.search(r"(\d+\.\d+(?:\.\d+)?)", parent_name)
                return m.group(1) if m else "2.17.1"
            elif engine_id in ("naabu", "dnsx", "httpx", "katana") \
                    or catalog_entry(engine_id) is not None:
                entry = catalog_entry(engine_id)
                args = list(entry.version_args) if entry else ["-version"]
                src_path = Path(binary_path)
                cmd = [binary_path, *args]
                suffix = src_path.suffix.lower()
                if suffix == ".py":
                    cmd = [self._python_for_script(src_path), str(src_path), *args]
                elif suffix == ".sh":
                    cmd = [str(src_path), *args]
                res = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=_VERSION_TIMEOUT,
                )
                text = (res.stdout or res.stderr or "").strip()
                if "usage of" in text.lower():
                    # Usage banner, not a version (e.g. waybackurls -h).
                    return "unknown"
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

        if engine_id in _APT_PACKAGES and engine_id not in _MANAGED_BINARIES:
            apt_result = self._validate_apt_binary(engine_id, binary_path)
            return {
                "valid": bool(apt_result.get("valid")),
                "version": str(apt_result.get("version") or "unknown"),
                "exit_code": int(apt_result.get("exit_code", -1)),
                "stdout": str(apt_result.get("stdout") or ""),
                "stderr": str(apt_result.get("stderr") or ""),
                "error": str(apt_result.get("error") or ""),
            }

        try:
            if engine_id == "zap":
                # ZAP is a bundled Java application: ``zap.bat -version`` boots
                # the whole ZAP engine and does not return a version banner.
                # Validate by checking the launcher content + the installation
                # marker (ZAP ships a ZAP_*.jar next to the launcher).
                text = ""
                try:
                    text = bin_path.read_text(encoding="utf-8", errors="ignore")[:4000]
                except Exception:
                    pass
                has_jar = any(bin_path.parent.glob("zap-*.jar")) or any(
                    bin_path.parent.glob("*.jar"))
                launcher_ok = ("zap" in text.lower() and len(text) > 20) or has_jar
                result["exit_code"] = 0 if launcher_ok else -1
                result["version"] = self.check_version(engine_id, binary_path)
                result["valid"] = bool(launcher_ok)
                if not launcher_ok:
                    result["error"] = f"ZAP launcher not recognized: {binary_path}"
            elif engine_id in ("subfinder", "naabu", "dnsx", "httpx", "katana") \
                    or catalog_entry(engine_id) is not None:
                entry = catalog_entry(engine_id)
                args = list(entry.version_args) if entry else ["-version"]
                timeout = _VERSION_TIMEOUT
                # `amass -version` initialises the whole application (can take
                # ~1 minute on first run) and `nuclei -version` may run an
                # update check; both need a longer budget than a simple banner.
                if engine_id == "nuclei":
                    timeout = 60
                elif engine_id == "amass":
                    timeout = 120
                val_path = Path(binary_path)
                val_cmd = [binary_path, *args]
                val_suffix = val_path.suffix.lower()
                if val_suffix == ".py":
                    val_cmd = [self._python_for_script(val_path), str(val_path), *args]
                elif val_suffix == ".sh":
                    val_cmd = [str(val_path), *args]
                res = subprocess.run(
                    val_cmd,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )
                result["exit_code"] = res.returncode
                result["stdout"] = res.stdout or ""
                result["stderr"] = res.stderr or ""
                text = (res.stdout or res.stderr or "").strip()
                # A usage banner (Go flag package prints it for tools without
                # a -version flag, e.g. waybackurls -h) is proof that the
                # binary is the genuine tool: exit code 2 + "Usage of <bin>".
                usage_ok = (
                    "usage of" in text.lower()
                    and bin_path.name.lower() in text.lower()
                )
                # Only trust a version number from real version output, never
                # from a usage banner (those lines mention option defaults).
                match = None if usage_ok else re.search(r"v?(\d+\.\d+(?:\.\d+)?)", text)
                if match is not None:
                    version = match.group(1)
                elif usage_ok:
                    version = "unknown"
                else:
                    version = text.splitlines()[0] if text else "unknown"
                result["version"] = version
                if res.returncode == 0 or match is not None or usage_ok:
                    result["valid"] = True
                    if version in ("unknown", "", "Usage") or not re.match(r"^\d+", version):
                        v2 = self.check_version(engine_id, binary_path)
                        if v2 and v2 != "unknown":
                            result["version"] = v2
                    if usage_ok and not re.match(r"^\d+(\.\d+)*$", str(result.get("version") or "")):
                        # Binaries without a version flag (waybackurls,
                        # assetfinder) print a usage banner: report the
                        # installed release version from metadata instead
                        # of the banner's first line.
                        meta_version = str(self.load_metadata(engine_id).get("version") or "")
                        if meta_version and meta_version != "unknown":
                            result["version"] = meta_version
                        else:
                            result["version"] = "installed"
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
        if installed and binary and (not version or version == "unknown"):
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

    # -- download / extract helpers ---------------------------------------

    def _extract_zip(self, zip_path: Path, dest_dir: Path) -> list[Path]:
        """Extract a ZIP archive into dest_dir, return list of extracted files."""
        logger.info("Extracting %s to %s", zip_path, dest_dir)
        dest_dir.mkdir(parents=True, exist_ok=True)
        extracted: list[Path] = []
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(dest_dir)
            for info in zf.infolist():
                if not info.is_dir():
                    extracted.append(dest_dir / info.filename)
        logger.info("Extraction completed: %d files", len(extracted))
        return extracted

    # -- unified engine management -------------------------------------------

    def _step(self, message: str) -> None:
        """Record a human-readable step for the GUI/CLI result panel."""
        logger.info("%s", message)
        self.last_steps.append(str(message))

    def _fail(self, message: str) -> None:
        self.last_error = message
        self._step(message)

    # -- per-engine lock, abort flag, diagnostics ---------------------------

    def _lock_path(self, engine_id: str) -> Path:
        return self.engines_dir / engine_id / ".install.lock"

    def _abort_path(self, engine_id: str) -> Path:
        return self.engines_dir / engine_id / ".abort"

    def _acquire_lock(self, engine_id: str) -> tuple[bool, str]:
        """Create a per-engine lock file. Fail fast when one is held."""
        if catalog_entry(engine_id) is None:
            return True, ""
        lock = self._lock_path(engine_id)
        lock.parent.mkdir(parents=True, exist_ok=True)
        for _ in range(2):
            try:
                fd = os.open(str(lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(f"{os.getpid()} {int(time.time())}\n")
                return True, ""
            except FileExistsError:
                try:
                    age = time.time() - lock.stat().st_mtime
                except Exception:
                    age = 0.0
                if age > _LOCK_STALE_SECONDS:
                    try:
                        lock.unlink()
                    except Exception:
                        pass
                    continue
                return False, (
                    f"{engine_id}: another install is already running "
                    f"(lock file engines/{engine_id}/.install.lock). "
                    "Wait for it to finish, or remove the lock file when the other install stopped."
                )
            except Exception as exc:  # noqa: BLE001
                return False, f"{engine_id}: could not create install lock: {exc}"
        return False, f"{engine_id}: could not acquire install lock"

    def _release_lock(self, engine_id: str) -> None:
        try:
            path = self._lock_path(engine_id)
            if path.exists():
                path.unlink()
        except Exception:
            pass

    def _clear_abort(self, engine_id: str) -> None:
        try:
            path = self._abort_path(engine_id)
            if path.exists():
                path.unlink()
        except Exception:
            pass

    def request_cancel(self, engine_id: str) -> None:
        """Write the abort flag so a running install stops at its next step."""
        path = self._abort_path(engine_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("cancel requested\n", encoding="utf-8")
        logger.info("Cancel requested for %s", engine_id)

    def _check_abort(self, engine_id: str | None) -> None:
        if not engine_id:
            return
        try:
            if self._abort_path(engine_id).exists():
                raise InstallCancelled(f"{engine_id}: install cancelled")
        except InstallCancelled:
            raise
        except Exception:
            pass

    def _persist_diagnostics(self, engine_id: str) -> None:
        """Save last steps, error and apt/pip output tail to metadata.json."""
        if catalog_entry(engine_id) is None:
            return
        meta_path = self.engines_dir / engine_id / "metadata.json"
        meta: dict[str, Any] = {}
        if meta_path.is_file():
            try:
                loaded = json.loads(meta_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    meta = loaded
            except Exception:
                meta = {}
        if not meta:
            meta = self.load_metadata(engine_id)
        meta["last_steps"] = list(self.last_steps[-60:])
        meta["last_error"] = self.last_error
        if self.last_output:
            meta["last_output_tail"] = self.last_output[-2000:]
        self.save_metadata(engine_id, meta)

    # -- apt helpers --------------------------------------------------------

    def _apt_sudo_prefix(self, engine_id: str) -> tuple[list[str] | None, str]:
        """Return the sudo prefix for apt calls, or (None, error)."""
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            sudo = shutil.which("sudo")
            if not sudo:
                return None, f"{engine_id}: apt requires root (no sudo found)"
            try:
                probe = subprocess.run(
                    [sudo, "-n", "true"], capture_output=True, text=True,
                    timeout=10, stdin=subprocess.DEVNULL,
                )
            except Exception as exc:  # noqa: BLE001
                return None, f"{engine_id}: sudo check failed: {exc}"
            if probe.returncode != 0:
                return None, (
                    f"{engine_id}: apt needs root or passwordless sudo. "
                    "Run this install as root, or configure sudo without a password "
                    "(NOPASSWD), or install the package manually."
                )
            return [sudo, "-n"], ""
        return [], ""

    def _apt_update_if_needed(
        self, engine_id: str, apt: str, prefix: list[str], env: dict[str, str]
    ) -> None:
        """Run apt update only when the cached package index is stale."""
        stamp = Path(tempfile.gettempdir()) / "enumerator-apt-update.stamp"
        try:
            last = stamp.stat().st_mtime
        except Exception:
            last = 0.0
        if last and (time.time() - last) < _APT_UPDATE_TTL:
            self._step("apt package index is recent; skipping apt update")
            return
        self._check_abort(engine_id)
        try:
            res = subprocess.run(
                [*prefix, apt, "update"], capture_output=True, text=True,
                timeout=30, env=env, stdin=subprocess.DEVNULL,
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("apt update failed for %s: %s", engine_id, exc)
            self._step(f"apt update failed; using existing package lists ({exc})")
            return
        if res.returncode == 0:
            try:
                stamp.write_text(str(int(time.time())), encoding="utf-8")
            except Exception:
                pass
            return
        tail = ((res.stderr or res.stdout or "").strip() or "no output")[-200:]
        logger.warning("apt update failed for %s: %s", engine_id, tail)
        self._step(f"apt update failed; using existing package lists ({tail})")

    def _apt_install_packages(self, engine_id: str, packages: list[str]) -> bool:
        """Install *packages* with apt (non-interactive, fail-fast sudo)."""
        apt = shutil.which("apt-get") or shutil.which("apt")
        if not apt:
            self._fail(f"{engine_id}: apt/apt-get not found (not a Debian/Ubuntu system)")
            return False
        prefix, err = self._apt_sudo_prefix(engine_id)
        if prefix is None:
            self._fail(err)
            return False
        self._step(f"Installing via apt: {' '.join(packages)}")
        env = dict(os.environ)
        env["DEBIAN_FRONTEND"] = "noninteractive"
        self._apt_update_if_needed(engine_id, apt, prefix, env)
        self._check_abort(engine_id)
        try:
            res = subprocess.run(
                [*prefix, apt, "install", "-y", *packages],
                capture_output=True, text=True, timeout=600, env=env,
                stdin=subprocess.DEVNULL,
            )
        except Exception as exc:  # noqa: BLE001
            self._fail(f"{engine_id}: apt error: {exc}")
            return False
        self.last_output = ((res.stderr or res.stdout or "").strip())[-1500:]
        if res.returncode != 0:
            self._fail(
                f"{engine_id}: apt install failed: {(res.stderr or res.stdout or '')[-400:]}"
            )
            return False
        return True

    def _apt_package_binary(self, engine_id: str, packages: list[str]) -> str | None:
        """Find the executable owned by the apt package (rejects shadowed names)."""
        dpkg = shutil.which("dpkg-query") or shutil.which("dpkg")
        if not dpkg:
            return None
        entry = catalog_entry(engine_id)
        names = {engine_id.lower()}
        if entry and entry.binary_names:
            names.update(n.lower() for n in entry.binary_names)
        exact: str | None = None
        prefixed: str | None = None
        for pkg in packages:
            try:
                res = subprocess.run(
                    [dpkg, "-L", pkg], capture_output=True, text=True,
                    timeout=20, stdin=subprocess.DEVNULL,
                )
            except Exception:
                continue
            if res.returncode != 0:
                continue
            for line in (res.stdout or "").splitlines():
                cand = Path(line.strip())
                try:
                    if not (cand.is_file() and os.access(cand, os.X_OK)):
                        continue
                except Exception:
                    continue
                parent = str(cand.parent)
                if not any(parent.startswith(d) for d in (
                    "/bin", "/sbin", "/usr/bin", "/usr/sbin",
                    "/usr/local/bin", "/usr/local/sbin",
                )):
                    continue
                base = cand.name.lower()
                if base in names and exact is None:
                    exact = str(cand)
                elif prefixed is None and any(base.startswith(n) for n in names):
                    # e.g. netcat-openbsd installs /usr/bin/nc.openbsd
                    prefixed = str(cand)
            if exact:
                return exact
        return prefixed

    def _validate_apt_binary(self, engine_id: str, binary_path: str) -> dict[str, Any]:
        """Run the tool's own version/usage check and reject bad binaries."""
        entry = catalog_entry(engine_id)
        args = list(entry.version_args) if entry and entry.version_args else ["--version"]
        if not args:
            args = ["--version"]
        result: dict[str, Any] = {
            "valid": False, "version": "unknown", "exit_code": -1,
            "stdout": "", "stderr": "", "error": "",
        }
        path = Path(binary_path)
        cmd = [str(path), *args]
        if path.suffix.lower() == ".py":
            cmd = [self._python_for_script(path), str(path), *args]
        try:
            res = subprocess.run(
                cmd, capture_output=True, text=True, timeout=15,
                stdin=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            result["error"] = f"binary not executable: {binary_path}"
            return result
        except subprocess.TimeoutExpired:
            result["error"] = f"version check timed out: {binary_path}"
            return result
        except Exception as exc:  # noqa: BLE001
            result["error"] = str(exc)
            return result
        result["exit_code"] = res.returncode
        result["stdout"] = res.stdout or ""
        result["stderr"] = res.stderr or ""
        text = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
        low = text.lower()
        if res.returncode in (126, 127):
            result["error"] = f"binary exited with code {res.returncode}: {text[:120]}"
            return result
        if not text:
            result["error"] = f"no version or usage output from {binary_path}"
            return result
        if any(bad in low for bad in ("command not found", "cannot execute", "no such file or directory")) \
                and not re.search(r"\d+\.\d+", low):
            result["error"] = f"unexpected output from {binary_path}: {text[:120]}"
            return result
        names = {path.name.lower(), engine_id.lower()}
        if entry and entry.binary_names:
            names.update(n.lower() for n in entry.binary_names)
        name_ok = any(n in low for n in names)
        usage_ok = any(word in low for word in ("usage", "options:", "help"))
        match = re.search(r"v?(\d+\.\d+(?:\.\d+)?)", text)
        if not (match or usage_ok or name_ok):
            result["error"] = f"output is not a version or usage banner: {text[:120]}"
            return result
        result["valid"] = True
        result["version"] = match.group(1) if match else "installed"
        return result

    # -- checksum verification ----------------------------------------------

    def _verify_checksum(
        self, url: str, archive: Path, assets: list[dict[str, Any]] | None
    ) -> None:
        """Verify *archive* against a published SHA256 digest when available."""
        asset_name = url.rsplit("/", 1)[-1]
        expected = ""
        for asset in assets or []:
            if not isinstance(asset, dict):
                continue
            same = (str(asset.get("browser_download_url") or "") == url
                    or str(asset.get("name") or "") == asset_name)
            if same:
                digest = str(asset.get("digest") or "")
                if digest.lower().startswith("sha256:"):
                    expected = digest.split(":", 1)[1].strip().lower()
                break
        if not expected:
            checksum_assets: list[tuple[str, str]] = []
            for asset in assets or []:
                if not isinstance(asset, dict):
                    continue
                nm = str(asset.get("name") or "")
                low = nm.lower()
                if (low.endswith((".sha256", ".sha256sum", ".sha256sums", ".checksums", ".checksums.txt"))
                        or "checksum" in low or "sha256sum" in low):
                    u = str(asset.get("browser_download_url") or "")
                    if u:
                        checksum_assets.append((nm, u))
            for nm, u in checksum_assets:
                try:
                    req = urllib.request.Request(
                        u, headers={"User-Agent": "Enumerator-EngineInstaller"}
                    )
                    with urllib.request.urlopen(req, timeout=_API_TIMEOUT) as resp:
                        body = resp.read(262144).decode("utf-8", errors="ignore")
                except Exception as exc:  # noqa: BLE001
                    logger.info("Could not fetch checksum file %s: %s", nm, exc)
                    continue
                for line in body.splitlines():
                    if asset_name.lower() in line.lower():
                        match = _SHA256_RE.search(line)
                        if match:
                            expected = match.group(1).lower()
                            break
                if not expected and nm.lower().startswith(asset_name.lower()):
                    match = _SHA256_RE.search(body)
                    if match:
                        expected = match.group(1).lower()
                if expected:
                    break
        if not expected:
            logger.info("No published SHA256 checksum for %s; skipping verification", asset_name)
            self._step(f"No published checksum for {asset_name}; skipping checksum verification")
            return
        actual = _sha256_file(archive)
        if actual != expected:
            raise RuntimeError(
                f"checksum mismatch for {asset_name}: "
                f"expected {expected[:16]}..., got {actual[:16]}..."
            )
        logger.info("Checksum verified for %s (sha256 %s...)", asset_name, actual[:16])
        self._step(f"Verified SHA256 checksum for {asset_name}")

    def _release_info(self, repo: str, refresh: bool = False) -> dict[str, Any] | None:
        """Latest GitHub release JSON for *repo* (cached for a few minutes)."""
        now = time.time()
        cached = self._release_cache.get(repo)
        if cached and not refresh and (now - cached[0]) < _RELEASE_CACHE_TTL:
            return cached[1]
        headers = {
            "User-Agent": "Enumerator-EngineInstaller",
            "Accept": "application/vnd.github+json",
        }

        def _get(url: str) -> Any:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=_API_TIMEOUT) as resp:
                return json.loads(resp.read().decode("utf-8"))

        release: dict[str, Any] | None = None
        last_exc: Exception | None = None
        latest_url = f"https://api.github.com/repos/{repo}/releases/latest"
        for attempt in range(3):
            try:
                data = _get(latest_url)
                if isinstance(data, dict):
                    release = data
                    break
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    # Repos whose only releases are prereleases have no
                    # "latest" release: fall back to the full release list
                    # and pick the newest one that carries assets.
                    try:
                        items = _get(f"https://api.github.com/repos/{repo}/releases?per_page=30")
                        if isinstance(items, list):
                            with_assets = [r for r in items if r.get("assets")]
                            if with_assets:
                                release = with_assets[0]
                                break
                    except Exception as list_exc:  # noqa: BLE001
                        last_exc = list_exc
                    last_exc = exc
                    break
                last_exc = exc
                if attempt < 2:
                    time.sleep(1.0 + attempt)
            except Exception as exc:  # noqa: BLE001 - network/proxy failures
                last_exc = exc
                if attempt < 2:
                    time.sleep(1.0 + attempt)
        if release is not None:
            self._release_cache[repo] = (now, release)
            return release
        if last_exc is not None:
            logger.warning("GitHub release lookup failed for %s: %s", repo, last_exc)
        return None

    def _release_info_by_tag(self, repo: str, tag: str) -> dict[str, Any] | None:
        """Fetch one specific GitHub release by tag (cached)."""
        key = f"{repo}@{tag}"
        now = time.time()
        cached = self._release_cache.get(key)
        if cached and (now - cached[0]) < _RELEASE_CACHE_TTL:
            return cached[1]
        api = f"https://api.github.com/repos/{repo}/releases/tags/{tag}"
        try:
            req = urllib.request.Request(
                api,
                headers={
                    "User-Agent": "Enumerator-EngineInstaller",
                    "Accept": "application/vnd.github+json",
                },
            )
            with urllib.request.urlopen(req, timeout=_API_TIMEOUT) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            if isinstance(data, dict):
                self._release_cache[key] = (now, data)
                return data
        except Exception as exc:  # noqa: BLE001
            logger.warning("GitHub release %s@%s lookup failed: %s", repo, tag, exc)
        return None

    def _pick_release_asset(
        self, info: dict[str, Any], os_name: str, arch_name: str
    ) -> tuple[str, str] | None:
        """Choose the best release asset for the platform.

        Returns ``(name, browser_download_url)`` for the highest-scoring
        asset, or ``None`` when the release has no compatible asset.
        """
        best: tuple[int, str, str] | None = None
        for asset in info.get("assets") or []:
            name = str(asset.get("name") or "")
            url = str(asset.get("browser_download_url") or "")
            if not name or not url:
                continue
            score = _asset_score(name, os_name, arch_name)
            if score < 0:
                continue
            if best is None or score > best[0]:
                best = (score, name, url)
        return (best[1], best[2]) if best else None

    def _download_file(
        self, url: str, dest: Path, *, retries: int = 2, engine_id: str | None = None
    ) -> None:
        """Download a file from URL to dest with retries and logging."""
        dest.parent.mkdir(parents=True, exist_ok=True)
        last_exc: Exception | None = None
        for attempt in range(retries + 1):
            self._check_abort(engine_id)
            try:
                logger.info("Downloading %s (attempt %d)", url, attempt + 1)
                req = urllib.request.Request(
                    url,
                    headers={
                        "User-Agent": "Enumerator-EngineInstaller",
                        "Accept": "application/octet-stream",
                    },
                )
                with urllib.request.urlopen(req, timeout=_DOWNLOAD_TIMEOUT) as resp, open(
                    dest, "wb"
                ) as out_file:
                    shutil.copyfileobj(resp, out_file)
                size = dest.stat().st_size
                if size <= 0:
                    raise RuntimeError("downloaded file is empty")
                logger.info("Download completed: %s (%d bytes)", dest, size)
                return
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                logger.warning("Download attempt %d failed: %s", attempt + 1, exc)
                if attempt < retries:
                    time.sleep(_RETRY_DELAY)
        raise RuntimeError(f"download failed: {last_exc}")

    def _extract_archive(self, archive: Path, dest_dir: Path) -> list[Path]:
        """Extract a .zip / .tar.gz / .tgz / .tar archive into dest_dir."""
        dest_dir.mkdir(parents=True, exist_ok=True)
        name = archive.name.lower()
        if name.endswith(".zip"):
            return self._extract_zip(archive, dest_dir)
        if name.endswith((".tar.gz", ".tgz", ".tar")):
            if name.endswith(".tar"):
                mode = "r:"
            else:
                mode = "r:gz"
            extracted: list[Path] = []
            with tarfile.open(archive, mode) as tf:
                members = [m for m in tf.getmembers() if m.isfile() or m.isdir()]
                try:
                    tf.extractall(dest_dir, members=members, filter="data")
                except TypeError:  # Python < 3.12: no filter argument
                    tf.extractall(dest_dir, members=members)
                for m in members:
                    if m.isfile():
                        extracted.append(dest_dir / m.name)
            return extracted
        raise RuntimeError(f"unsupported archive type: {archive.name}")

    def _find_binary_in(self, search_root: Path, names: list[str]) -> Path | None:
        """Find the first extracted file matching one of *names* (case-insensitive)."""
        wanted = [n.lower() for n in names if n]
        if not wanted:
            return None
        # Prefer exact top-level matches, then any nested match.
        found = None
        for p in search_root.rglob("*"):
            if p.is_file() and p.name.lower() in wanted:
                if p.parent == search_root:
                    return p
                if found is None:
                    found = p
        return found

    def _binary_names_for(self, engine_id: str, os_name: str) -> list[str]:
        entry = catalog_entry(engine_id)
        names = list(entry.binary_names) if entry and entry.binary_names else []
        base = f"{engine_id}.exe" if os_name == "windows" else engine_id
        result = [base]
        for name in names:
            result.append(name)
            if os_name == "windows" and not name.lower().endswith(".exe"):
                result.append(f"{name}.exe")
        # The binary shipped inside archives is generally the plain tool name.
        plain = engine_id
        result.append(f"{plain}.exe" if os_name == "windows" else plain)
        seen: list[str] = []
        for name in result:
            if name not in seen:
                seen.append(name)
        return seen

    def _is_managed_dir(self, engine_id: str, path: Path) -> bool:
        try:
            path.resolve().relative_to(self.engines_dir.resolve())
            return True
        except Exception:
            return False

    def _write_meta(
        self,
        engine_id: str,
        *,
        target: Path,
        validation: dict[str, Any],
        installed: bool,
        os_name: str,
        arch_name: str,
        download_url: str = "",
        latest_version: str = "",
        error: str = "",
    ) -> None:
        entry = catalog_entry(engine_id)
        edir = self.get_engine_dir(engine_id)
        valid = bool(validation.get("valid"))
        version = str(validation.get("version") or "unknown") if valid else "unknown"
        meta = self.load_metadata(engine_id)
        meta.update(
            {
                "name": entry.name if entry else engine_id,
                "vendor": entry.vendor if entry else meta.get("vendor", "Unknown"),
                "type": entry.kind if entry else _ENGINE_TYPES.get(engine_id, "recon"),
                "version": version,
                "path": str(target) if target.exists() else "",
                "platform": os_name,
                "architecture": arch_name,
                "installed": bool(installed and valid),
                "validated": valid,
                "last_checked": datetime.now(UTC).isoformat(),
                "last_error": error,
            }
        )
        if download_url:
            meta["download_url"] = download_url
        if latest_version:
            meta["latest_version"] = latest_version
        self.save_metadata(engine_id, meta)
        (edir / "version.txt").write_text(version, encoding="utf-8")

    def _install_from_archive(
        self, engine_id: str, url: str, os_name: str, arch_name: str, names: list[str],
        assets: list[dict[str, Any]] | None = None,
    ) -> tuple[bool, dict[str, Any], Path, str]:
        """Download+extract an archive and place the binary in engines/<id>/."""
        edir = self.get_engine_dir(engine_id)
        target = edir / names[0]
        tmp_root = Path(tempfile.mkdtemp(prefix=f"enumerator-{engine_id}-"))
        self._temp_dirs.append(tmp_root)
        archive = tmp_root / (url.rsplit("/", 1)[-1] or f"{engine_id}.zip")
        self._step(f"Downloading {url}")
        self._download_file(url, archive, engine_id=engine_id)
        self._verify_checksum(url, archive, assets)
        if archive.suffix.lower() in (".exe", ".bin") or not archive.name.lower().endswith((".zip", ".tar.gz", ".tgz", ".tar")):
            # Release asset is a direct executable (e.g. gowitness ships a raw .exe).
            extract_dir = tmp_root / "extract"
            extract_dir.mkdir(parents=True, exist_ok=True)
            found = extract_dir / names[0]
            shutil.copy2(archive, found)
        else:
            extract_dir = tmp_root / "extract"
            self._step(f"Extracting {archive.name}")
            self._extract_archive(archive, extract_dir)
            found = self._find_binary_in(extract_dir, names)
        if found is None:
            lower = ", ".join(names[:4])
            raise RuntimeError(
                f"binary not found in archive ({archive.name}); looked for [{lower}]"
            )
        # Validate the candidate inside the staging dir before touching the
        # managed install so a bad download can never replace a working one.
        staging = tmp_root / "staging" / names[0]
        staging.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(found, staging)
        if os_name != "windows":
            staging.chmod(0o755)
        validation = self.validate_installation(engine_id, str(staging))
        if not validation.get("valid"):
            return False, validation, target, str(validation.get("error") or "validation failed")

        backup: Path | None = None
        try:
            if target.exists():
                backup = tmp_root / "previous" / target.name
                backup.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(target, backup)
            shutil.copy2(staging, target)
            if os_name != "windows":
                target.chmod(0o755)
            revalidation = self.validate_installation(engine_id, str(target))
            if not revalidation.get("valid"):
                raise RuntimeError(str(revalidation.get("error") or "installed binary failed validation"))
            return True, revalidation, target, ""
        except Exception as exc:  # noqa: BLE001
            # Roll back to the previous binary when the replace step failed.
            if backup is not None and backup.exists():
                try:
                    shutil.copy2(backup, target)
                except Exception:
                    pass
            elif target.exists() and backup is None:
                try:
                    target.unlink()
                except Exception:
                    pass
            return False, validation, target, str(exc)

    def _pip_install(
        self, python: str, spec: str, *, system_fallback: bool
    ) -> subprocess.CompletedProcess[str]:
        """Run pip install for *spec*.

        A virtualenv never needs the PEP 668 override. Only the system-pip
        fallback retries with ``--break-system-packages``.
        """
        cmd = [python, "-m", "pip", "install", "--upgrade",
               "--disable-pip-version-check", spec]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        if (system_fallback and res.returncode != 0
                and "externally-managed-environment" in (res.stderr or "")):
            res = subprocess.run(
                cmd + ["--break-system-packages"],
                capture_output=True, text=True, timeout=600,
            )
        return res

    def _ensure_pip_venv(self, engine_id: str) -> tuple[Path | None, str]:
        """Create ``engines/<id>/venv`` when needed and return its Python."""
        python = self._venv_python(engine_id)
        if python is not None:
            try:
                probe = subprocess.run(
                    [str(python), "-m", "pip", "--version"],
                    capture_output=True, text=True, timeout=30,
                )
                if probe.returncode == 0:
                    return python, ""
            except Exception:
                pass
            # Broken/incomplete venv (for example python3-venv is missing):
            # remove it so a clean fallback path can run.
            shutil.rmtree(self._venv_dir(engine_id), ignore_errors=True)
        vdir = self._venv_dir(engine_id)
        self._step(f"Creating virtualenv at engines/{engine_id}/venv")
        try:
            res = subprocess.run(
                [sys.executable, "-m", "venv", str(vdir)],
                capture_output=True, text=True, timeout=300,
            )
            if res.returncode != 0:
                shutil.rmtree(vdir, ignore_errors=True)
                return None, (res.stderr or res.stdout or "venv creation failed").strip()[-300:]
        except Exception as exc:  # noqa: BLE001
            shutil.rmtree(vdir, ignore_errors=True)
            return None, str(exc)
        python = self._venv_python(engine_id)
        if python is None:
            shutil.rmtree(vdir, ignore_errors=True)
            return None, "virtualenv interpreter not found"
        try:
            probe = subprocess.run(
                [str(python), "-m", "pip", "--version"],
                capture_output=True, text=True, timeout=30,
            )
            if probe.returncode != 0:
                shutil.rmtree(vdir, ignore_errors=True)
                return None, "pip is not available in the virtualenv (is python3-venv installed?)"
        except Exception as exc:  # noqa: BLE001
            shutil.rmtree(vdir, ignore_errors=True)
            return None, str(exc)
        return python, ""

    def _install_via_pip(self, engine_id: str, entry: Any, *, force: bool = False) -> bool:
        """Install a Python engine into ``engines/<id>/venv``.

        The virtualenv keeps the engine (and its dependencies) away from the
        system Python, so PEP 668 systems (Debian/Ubuntu) need no override.
        If a venv cannot be created, fall back to the host Python pip.
        """
        spec = entry.pip_spec or engine_id
        self._step(f"Installing {entry.name} with pip ({spec})")
        venv_python, venv_error = self._ensure_pip_venv(engine_id)
        use_venv = venv_python is not None
        if use_venv:
            python = str(venv_python)
            self._step(f"Using virtualenv python: {python}")
        else:
            python = sys.executable
            self._step(
                f"Virtualenv unavailable ({venv_error or 'unknown error'}); falling back to system pip"
            )
        self._check_abort(engine_id)
        try:
            res = self._pip_install(python, spec, system_fallback=not use_venv)
            self.last_output = ((res.stderr or res.stdout or "").strip())[-1500:]
            if res.returncode != 0:
                self._fail(f"{engine_id}: pip install failed: {(res.stderr or res.stdout or '')[-400:]}")
                return False
            for extra in _PIP_EXTRA_PACKAGES.get(engine_id, []):
                self._step(f"Installing extra pip package {extra} for {entry.name}")
                eres = self._pip_install(python, extra, system_fallback=not use_venv)
                if eres.returncode != 0:
                    self._fail(
                        f"{engine_id}: pip install failed for {extra}: "
                        f"{(eres.stderr or eres.stdout or '')[-400:]}"
                    )
                    return False
        except Exception as exc:  # noqa: BLE001
            self._fail(f"{engine_id}: pip install error: {exc}")
            return False
        importlib.invalidate_caches()
        binary = self.locate_binary(engine_id)
        if not binary:
            # A package may install a differently named script or only a
            # Python module inside the virtualenv or the host interpreter
            # (e.g. LinkFinder).
            binary = self._discover_pip_binary(engine_id)
        if not binary:
            self._fail(
                f"{engine_id}: pip install finished, but no executable or module "
                f"was found"
            )
            return False
        os_name, arch_name = self._detect_platform()
        validation = self.validate_installation(engine_id, binary)
        if not validation.get("valid"):
            self._fail(f"{engine_id}: validation failed: {validation.get('error')}")
            return False
        self._write_meta(engine_id, target=Path(binary), validation=validation,
                         installed=True, os_name=os_name, arch_name=arch_name,
                         latest_version=validation.get("version", ""))
        self._step(
            f"{engine_id} v{validation.get('version')} installed with pip"
            + (" into virtualenv" if use_venv else " (system Python)")
        )
        return True

    @staticmethod
    def _norm_pkg(name: str) -> str:
        """Normalize a package name the PEP 503 way (lowercase, dashes)."""
        return re.sub(r"[-_.]+", "-", str(name or "")).strip("-").lower()

    def _pip_target_names(self, engine_id: str) -> set[str]:
        """Names of the distribution that this engine's pip install controls."""
        entry = catalog_entry(engine_id)
        names = {self._norm_pkg(engine_id)}
        spec = (entry.pip_spec or entry.repo or "") if entry else ""
        if spec:
            tail = spec.split("#", 1)[0].rstrip("/").split("/")[-1]
            if tail.lower().endswith(".git"):
                tail = tail[:-4]
            if "@" in tail:
                tail = tail.split("@", 1)[0]
            if tail:
                names.add(self._norm_pkg(tail))
        return {n for n in names if n}

    def _discover_pip_binary(self, engine_id: str) -> str | None:
        """Find a script or module that pip installed, in the per-engine venv
        or the host interpreter.

        Exact name matches are accepted from any installed distribution.
        Prefix matches are only accepted from the engine's own distribution
        (so an unrelated module such as ``digest`` is not taken for ``dig``).
        """
        entry = catalog_entry(engine_id)
        names = list(entry.binary_names) if entry and entry.binary_names else [engine_id]
        stems = {self._norm_pkg(engine_id)}
        for n in names:
            low = self._norm_pkg(n)
            if low.endswith(".py"):
                low = low[:-3]
            stems.add(low)
        target_dists = self._pip_target_names(engine_id)

        # Candidate interpreters: per-engine venv first, then the host python
        # (pip may have installed outside the venv as a fallback).
        interpreters: list[Path] = []
        venv_python = self._venv_python(engine_id)
        if venv_python is not None:
            interpreters.append(venv_python)
        host = Path(sys.executable).resolve()
        if host not in interpreters:
            interpreters.append(host)

        probe = (
            "import json\n"
            "from importlib import metadata\n"
            "out = []\n"
            "for dist in metadata.distributions():\n"
            "    name = ''\n"
            "    try:\n"
            "        name = dist.metadata.get('Name') or ''\n"
            "    except Exception:\n"
            "        pass\n"
            "    eps = []\n"
            "    try:\n"
            "        for ep in dist.entry_points:\n"
            "            if ep.group in ('console_scripts', 'gui_scripts'):\n"
            "                eps.append(ep.name)\n"
            "    except Exception:\n"
            "        pass\n"
            "    files = []\n"
            "    try:\n"
            "        for f in (dist.files or []):\n"
            "            files.append(str(dist.locate_file(f)))\n"
            "    except Exception:\n"
            "        pass\n"
            "    out.append({'name': name, 'entry_points': eps, 'files': files})\n"
            "print(json.dumps(out))\n"
        )

        for python in interpreters:
            interp_dir = python.parent
            is_windows = os.name == "nt"
            if python == venv_python:
                vbd = self._venv_bin_dir(engine_id)
                scripts_dir = vbd if vbd is not None else (
                    interp_dir / ("Scripts" if is_windows else "bin")
                )
            else:
                scripts_dir = interp_dir / ("Scripts" if is_windows else "bin")
            site_dirs = (
                sorted(interp_dir.glob("lib/python*/site-packages"))
                + sorted(interp_dir.glob("Lib/site-packages"))
            )
            try:
                res = subprocess.run(
                    [str(python), "-c", probe], capture_output=True, text=True,
                    timeout=30,
                )
                lines = [ln for ln in (res.stdout or "").splitlines() if ln.strip()]
                items = json.loads(lines[-1]) if lines else []
            except Exception:
                continue
            exact: list[tuple[int, str]] = []
            prefixed: list[tuple[int, str]] = []
            for dist in items:
                if not isinstance(dist, dict):
                    continue
                owned = self._norm_pkg(dist.get("name") or "") in target_dists
                # Console scripts declared by the distribution.
                for ep_name in dist.get("entry_points") or []:
                    if not ep_name:
                        continue
                    ep_norm = self._norm_pkg(ep_name)
                    if ep_norm.endswith(".py"):
                        ep_norm = ep_norm[:-3]
                    for cand in (
                        scripts_dir / str(ep_name),
                        scripts_dir / f"{ep_name}.exe",
                        scripts_dir / f"{ep_name}.py",
                    ):
                        try:
                            if not cand.is_file():
                                continue
                        except Exception:
                            continue
                        if ep_norm in stems:
                            exact.append((0, str(cand)))
                        elif (
                            owned
                            and len(ep_norm) >= 3
                            and any(ep_norm.startswith(s) for s in stems if len(s) >= 3)
                        ):
                            prefixed.append((2, str(cand)))
                        break
                # Files that belong to the distribution (.py modules / packages).
                for raw in dist.get("files") or []:
                    path = Path(str(raw))
                    try:
                        if not path.is_file():
                            continue
                    except Exception:
                        continue
                    base = path.name.lower()
                    if not (base.endswith(".py") or base == "__init__.py"):
                        continue
                    if base == "__init__.py":
                        stem = self._norm_pkg(path.parent.name)
                    else:
                        stem = self._norm_pkg(base[:-3])
                    in_scripts = scripts_dir is not None and path.parent == scripts_dir
                    score = 0 if in_scripts else 1
                    if stem in stems:
                        exact.append((score, str(path)))
                    elif (
                        owned
                        and len(stem) >= 3
                        and any(stem.startswith(s) for s in stems if len(s) >= 3)
                    ):
                        prefixed.append((score + 2, str(path)))
            for bucket in (exact, prefixed):
                if bucket:
                    bucket.sort()
                    return bucket[0][1]
        return None

    def _install_via_apt(self, engine_id: str) -> bool:
        """Install a standard Linux utility through apt.

        Uses non-interactive apt (fail-fast sudo), then finds the binary owned
        by the package and runs its real version/usage check.
        """
        packages = _APT_PACKAGES.get(engine_id) or []
        if not packages:
            self._fail(f"{engine_id}: no apt package mapping")
            return False
        if not self._apt_install_packages(engine_id, packages):
            return False
        importlib.invalidate_caches()
        binary = self._apt_package_binary(engine_id, packages)
        if binary is None:
            binary = self.locate_binary(engine_id)
        if binary is None:
            for name in packages:
                found = shutil.which(name)
                if found:
                    binary = found
                    break
        if not binary:
            self._fail(f"{engine_id}: installed but no executable found")
            return False
        validation = self._validate_apt_binary(engine_id, binary)
        if not validation.get("valid"):
            self._fail(
                f"{engine_id}: binary at {binary} failed its version check: "
                f"{validation.get('error')}"
            )
            return False
        os_name, arch_name = self._detect_platform()
        self._write_meta(
            engine_id, target=Path(binary), validation=validation,
            installed=True, os_name=os_name, arch_name=arch_name,
            latest_version=validation.get("version", ""),
        )
        self._step(f"{engine_id} installed via apt at {binary}")
        return True

    def _install_build_deps(self, engine_id: str, deps: list[str]) -> bool:
        """Install apt build dependencies for a source build (best effort)."""
        if not deps:
            return True
        apt = shutil.which("apt-get") or shutil.which("apt")
        if not apt:
            self._step(f"apt not available; skipping build deps: {' '.join(deps)}")
            return True
        self._step(f"Installing build deps: {' '.join(deps)}")
        return self._apt_install_packages(engine_id, deps)

    def _install_from_source(self, engine_id: str) -> bool:
        """Clone and build an engine from its upstream source repository.

        Installs apt build dependencies first, builds inside a temporary
        directory (removed afterwards), copies the binary to engines/<id>/,
        and re-points the ~/.local/bin symlink on every run.
        """
        spec = _SOURCE_BUILDS.get(engine_id)
        if not spec:
            self._fail(f"{engine_id}: no source build spec")
            return False
        git = shutil.which("git")
        if not git:
            self._fail(f"{engine_id}: git not found")
            return False
        self._check_abort(engine_id)
        deps = [str(d) for d in (spec.get("deps") or [])]
        if deps and not self._install_build_deps(engine_id, deps):
            return False
        edir = self.get_engine_dir(engine_id)
        # Old installs kept the source tree in engines/<id>/src; remove it.
        legacy_src = edir / "src"
        if legacy_src.exists():
            shutil.rmtree(legacy_src, ignore_errors=True)
        tmp_root = Path(tempfile.mkdtemp(prefix=f"enumerator-build-{engine_id}-"))
        self._temp_dirs.append(tmp_root)
        src_dir = tmp_root / "src"
        try:
            self._step(f"Cloning {spec['repo']} for {engine_id}")
            try:
                self._check_abort(engine_id)
                subprocess.run(
                    [git, "clone", "--depth", "1", spec["repo"], str(src_dir)],
                    capture_output=True, text=True, timeout=300, check=True,
                )
                build = spec.get("build", "")
                if isinstance(build, list):
                    build_cmds = [b for b in build if b]
                else:
                    build_cmds = [build] if build else []
                for cmd in build_cmds:
                    self._check_abort(engine_id)
                    if isinstance(cmd, str):
                        parts = cmd.split()
                    else:
                        parts = list(cmd)
                    if not parts:
                        continue
                    subprocess.run(
                        parts, cwd=str(src_dir), capture_output=True, text=True,
                        timeout=600, check=True,
                    )
            except Exception as exc:  # noqa: BLE001
                self._fail(f"{engine_id}: source build failed: {exc}")
                return False
            built = src_dir / spec["binary"]
            if not built.is_file():
                for cand in src_dir.rglob(engine_id):
                    if cand.is_file() and cand.name == engine_id:
                        built = cand
                        break
            if not built.is_file():
                self._fail(f"{engine_id}: built binary not found")
                return False
            target = edir / Path(spec["binary"]).name
            try:
                shutil.copy2(built, target)
                if os.name != "nt":
                    target.chmod(0o755)
            except Exception as exc:  # noqa: BLE001
                self._fail(f"{engine_id}: copy failed: {exc}")
                return False
        finally:
            shutil.rmtree(tmp_root, ignore_errors=True)
            try:
                self._temp_dirs.remove(tmp_root)
            except ValueError:
                pass
        # Always re-point the PATH symlink (old links may point at stale paths).
        try:
            local_bin = Path.home() / ".local" / "bin"
            local_bin.mkdir(parents=True, exist_ok=True)
            link = local_bin / target.name
            if link.is_symlink() or link.exists():
                link.unlink()
            try:
                link.symlink_to(target)
            except Exception:
                shutil.copy2(target, link)
        except Exception:
            pass
        importlib.invalidate_caches()
        binary = str(target)
        os_name, arch_name = self._detect_platform()
        validation = {"valid": True, "version": "installed"}
        self._write_meta(
            engine_id, target=Path(binary), validation=validation,
            installed=True, os_name=os_name, arch_name=arch_name,
            latest_version="",
        )
        self._step(f"{engine_id} built from source at {binary}")
        return True

    def _find_go(self) -> str | None:
        """Return the path to the Go compiler, if available."""
        found = shutil.which("go")
        if found:
            return found
        candidates = (
            Path("/usr/local/go/bin/go"),
            Path("/usr/lib/go/bin/go"),
            Path("/snap/bin/go"),
            Path.home() / ".enumerator" / "toolchains" / "go" / "bin" / "go",
            Path("C:/Program Files/Go/bin/go.exe"),
            Path.home() / "AppData" / "Local" / "go" / "bin" / "go.exe",
        )
        for cand in candidates:
            try:
                if cand.is_file():
                    return str(cand)
            except Exception:
                continue
        return None

    def _install_go_tarball(self, engine_id: str) -> str | None:
        """Download an official Go toolchain from go.dev into the user home."""
        system = platform.system().lower()
        machine = platform.machine().lower()
        if system == "windows":
            os_part = "windows"
        elif system == "darwin":
            os_part = "darwin"
        else:
            os_part = "linux"
        if "arm" in machine or "aarch64" in machine:
            arch_part = "arm64"
        elif "386" in machine or "i386" in machine:
            arch_part = "386"
        else:
            arch_part = "amd64"
        try:
            req = urllib.request.Request(
                "https://go.dev/dl/?mode=json",
                headers={"User-Agent": "Enumerator"},
            )
            with urllib.request.urlopen(req, timeout=_API_TIMEOUT) as resp:
                releases = json.loads(resp.read().decode("utf-8", errors="ignore"))
        except Exception as exc:  # noqa: BLE001
            self._step(f"Could not query go.dev downloads: {exc}")
            return None
        file_info: dict[str, Any] | None = None
        for rel in releases if isinstance(releases, list) else []:
            for f in rel.get("files") or []:
                if (f.get("os") == os_part and f.get("arch") == arch_part
                        and f.get("kind") == "archive"):
                    file_info = f
                    break
            if file_info:
                break
        if not file_info:
            self._step(f"No Go download found for {os_part}/{arch_part}")
            return None
        filename = str(file_info.get("filename") or "")
        url = f"https://go.dev/dl/{filename}"
        sha = str(file_info.get("sha256") or "")
        base = Path.home() / ".enumerator" / "toolchains"
        base.mkdir(parents=True, exist_ok=True)
        archive = base / filename
        try:
            self._step(f"Downloading Go toolchain {filename}")
            self._download_file(url, archive, engine_id=engine_id)
            if sha and _sha256_file(archive).lower() != sha.lower():
                self._step("Go toolchain checksum mismatch")
                return None
            dest = base / "go"
            if dest.exists():
                shutil.rmtree(dest, ignore_errors=True)
            self._step(f"Extracting {filename}")
            self._extract_archive(archive, base)
            exe = "go.exe" if os_part == "windows" else "go"
            go_bin = dest / "bin" / exe
            if not go_bin.is_file():
                for bindir in base.rglob("bin"):
                    if (bindir / exe).is_file():
                        go_bin = bindir / exe
                        break
            if go_bin.is_file():
                return str(go_bin)
            self._step("Go binary not found after extracting the toolchain")
            return None
        except Exception as exc:  # noqa: BLE001
            self._step(f"Go toolchain install failed: {exc}")
            return None
        finally:
            try:
                archive.unlink()
            except Exception:
                pass

    def _ensure_go(self, engine_id: str) -> str | None:
        """Return a usable ``go`` command; install Go when it is missing."""
        go = self._find_go()
        if go:
            return go
        self._step("Go compiler not found; installing a Go toolchain")
        if platform.system().lower() == "linux" and (
                shutil.which("apt-get") or shutil.which("apt")):
            try:
                prefix, _ = self._apt_sudo_prefix(engine_id)
            except Exception:
                prefix = None
            if prefix is not None and self._apt_install_packages(engine_id, ["golang-go"]):
                go = self._find_go()
                if go:
                    self._step(f"Go installed via apt: {go}")
                    return go
            self._step("apt Go install unavailable; trying the official tarball")
            self.last_error = ""
        go = self._install_go_tarball(engine_id)
        if go:
            self._step(f"Go installed at {go}")
            return go
        self._fail(f"{engine_id}: Go compiler not found and automatic Go install failed")
        return None

    def _go_install_target(self, engine_id: str) -> str | None:
        """Return the Go package path for ``go install``, or None if not Go."""
        if engine_id in _GO_INSTALL_SPECS:
            return _GO_INSTALL_SPECS[engine_id]
        entry = catalog_entry(engine_id)
        if entry is None or not entry.repo:
            return None
        if entry.install_method == "projectdiscovery":
            return f"github.com/{entry.repo}/cmd/{engine_id}"
        if entry.install_method == "go_install":
            return f"github.com/{entry.repo}"
        return None

    def _install_via_go(self, engine_id: str, os_name: str, names: list[str]) -> bool:
        """Build a Go tool with ``go install`` (installs Go when missing)."""
        # massdns is C (not Go) -> cannot go install
        if engine_id == "massdns":
            return False
        target = self._go_install_target(engine_id)
        if not target:
            return False
        go = self._ensure_go(engine_id)
        if not go:
            return False
        edir = self.get_engine_dir(engine_id)
        module = f"{target}@latest"
        self._check_abort(engine_id)
        try:
            env = os.environ.copy()
            env["GOBIN"] = str(edir)
            env["GOTOOLCHAIN"] = env.get("GOTOOLCHAIN", "auto")
            env["PATH"] = str(Path(go).parent) + os.pathsep + env.get("PATH", "")
            self._step(f"Running go install {module}")
            res = subprocess.run(
                [go, "install", module],
                capture_output=True, text=True, timeout=900, env=env,
                stdin=subprocess.DEVNULL,
            )
            self.last_output = ((res.stderr or res.stdout or "").strip())[-1500:]
            if res.returncode != 0:
                self._step(f"go install failed: {(res.stderr or res.stdout or '').strip()[:400]}")
                return False
        except Exception as exc:  # noqa: BLE001
            self._step(f"go install error: {exc}")
            return False
        self._check_abort(engine_id)
        for n in names:
            cand = edir / n
            if cand.exists():
                if os_name != "windows":
                    cand.chmod(0o755)
                v = self.validate_installation(engine_id, str(cand))
                if v.get("valid"):
                    self._write_meta(engine_id, target=cand, validation=v,
                                     installed=True, os_name=os_name, arch_name="",
                                     latest_version=v.get("version", ""))
                    self._step(f"{engine_id} built with go install at {cand}")
                    return True
                self._step(
                    f"{engine_id}: go binary failed validation: {v.get('error')}"
                )
        self._step(f"{engine_id}: go install finished but no binary was found in {edir}")
        return False

    def _install_via_winget(self, engine_id: str) -> bool:
        """Install via Windows Package Manager (winget) when present."""
        winget = shutil.which("winget")
        if not winget or platform.system().lower() != "windows":
            return False
        packages = {"nmap": "Insecure.Nmap"}
        pkg = packages.get(engine_id)
        if not pkg:
            return False
        try:
            self._step(f"Attempting winget install {pkg}")
            res = subprocess.run(
                [winget, "install", "--id", pkg, "--silent",
                 "--accept-package-agreements", "--accept-source-agreements",
                 "--disable-interactivity"],
                capture_output=True, text=True, timeout=600,
            )
            if res.returncode != 0:
                self._step(f"winget failed: {(res.stderr or res.stdout or '').strip()[:300]}")
                return False
        except Exception as exc:  # noqa: BLE001
            self._step(f"winget error: {exc}")
            return False
        self._release_cache.pop(engine_id, None)
        binary = self.locate_binary(engine_id)
        if not binary:
            return False
        v = self.validate_installation(engine_id, binary)
        if not v.get("valid"):
            return False
        # Copy into the managed directory so the engine is self-contained.
        os_name, arch_name = self._detect_platform()
        target = self.get_engine_dir(engine_id) / self._binary_names_for(engine_id, os_name)[0]
        if not self._is_managed_dir(engine_id, Path(binary)):
            shutil.copy2(binary, target)
        self._write_meta(engine_id, target=target, validation=v, installed=True,
                         os_name=os_name, arch_name=arch_name,
                         latest_version=v.get("version", ""))
        return True

    def _install_nmap_windows(self) -> bool:
        """Nmap has no GitHub release: fetch the official portable Windows build."""
        os_name, arch_name = self._detect_platform()
        if os_name != "windows":
            return False
        try:
            url = "https://nmap.org/dist/"
            req = urllib.request.Request(url, headers={"User-Agent": "Enumerator"})
            with urllib.request.urlopen(req, timeout=_API_TIMEOUT) as resp:
                html = resp.read().decode("utf-8", errors="ignore")
            zips = re.findall(r"(nmap-(\d+(?:\.\d+)+)-win(?:32|64)\.zip)", html)
            # Prefer win64, then the newest version.
            win64 = [z for z in zips if z[0].endswith("win64.zip")]
            chosen = sorted(win64 or zips, key=lambda z: _version_tuple(z[1]), reverse=True)
            if not chosen:
                self._fail("no portable Windows Nmap archive found on nmap.org")
                return False
            name = chosen[0][0]
            dl = f"https://nmap.org/dist/{name}"
        except Exception as exc:  # noqa: BLE001
            self._fail(f"could not list nmap.org downloads: {exc}")
            return False
        edir = self.get_engine_dir("nmap")
        target = edir / "nmap.exe"
        tmp_root = Path(tempfile.mkdtemp(prefix="enumerator-nmap-"))
        self._temp_dirs.append(tmp_root)
        archive = tmp_root / name
        try:
            self._step(f"Downloading {dl}")
            self._download_file(dl, archive)
            self._step(f"Extracting {name}")
            self._extract_archive(archive, tmp_root / "extract")
            found = self._find_binary_in(tmp_root / "extract", ["nmap.exe"])
            if found is None:
                raise RuntimeError("nmap.exe not found in portable archive")
            # The portable build needs its data files (nmap-service-probes,
            # nse scripts, ...) next to nmap.exe. Copy the directory content.
            for item in found.parent.iterdir():
                dest = edir / item.name
                if item.is_dir():
                    if dest.exists():
                        shutil.rmtree(dest, ignore_errors=True)
                    shutil.copytree(item, dest)
                else:
                    shutil.copy2(item, dest)
            v = self.validate_installation("nmap", str(target))
            self._write_meta("nmap", target=target, validation=v, installed=bool(v.get("valid")),
                             os_name=os_name, arch_name=arch_name, download_url=dl,
                             latest_version=chosen[0][1])
            return bool(v.get("valid"))
        except Exception as exc:  # noqa: BLE001
            self._fail(f"nmap install failed: {exc}")
            return False


    def _install_mongosh(self, *, refresh: bool = False) -> bool:
        os_name, arch_name = self._detect_platform()
        repo = "mongodb-js/mongosh"
        info = self._release_info(repo, refresh=refresh)
        if info is None:
            self._fail(f"mongosh: could not query GitHub releases for {repo}")
            return False
        tag = str(info.get("tag_name") or "")
        version = tag.lstrip("vV")
        arch_tok = {"amd64": "x64", "arm64": "arm64"}.get(arch_name)
        if os_name == "windows":
            suffix = f"-win32-{arch_tok}.zip"
        elif os_name == "darwin":
            suffix = f"-darwin-{arch_tok}.zip"
        else:
            suffix = f"-linux-{arch_tok}.tgz"
        asset_url = ""
        if arch_tok:
            wanted = f"mongosh-{version}{suffix}"
            for a in info.get("assets") or []:
                if str(a.get("name") or "") == wanted:
                    asset_url = str(a.get("browser_download_url") or "")
                    break
        if not asset_url:
            self._fail(f"mongosh: no release asset for {os_name}/{arch_name} in {tag}")
            return False
        edir = self.get_engine_dir("mongosh")
        target = edir / ("mongosh.exe" if os_name == "windows" else "mongosh")
        tmp_root = Path(tempfile.mkdtemp(prefix="enumerator-mongosh-"))
        self._temp_dirs.append(tmp_root)
        archive = tmp_root / asset_url.rsplit("/", 1)[-1]
        self._step(f"Downloading {asset_url}")
        try:
            self._download_file(asset_url, archive)
            self._step(f"Extracting {archive.name}")
            extract_dir = tmp_root / "extract"
            self._extract_archive(archive, extract_dir)
            names = ["mongosh.exe", "mongosh"] if os_name == "windows" else ["mongosh"]
            found = self._find_binary_in(extract_dir, names)
            if found is None:
                self._fail("mongosh: binary not found in release archive")
                return False
            staging = tmp_root / "staging"
            staging.mkdir(parents=True, exist_ok=True)
            for item in found.parent.iterdir():
                if item.is_file():
                    shutil.copy2(item, staging / item.name)
            staged_bin = staging / found.name
            if os_name != "windows":
                staged_bin.chmod(0o755)
            validation = self.validate_installation("mongosh", str(staged_bin))
            if not validation.get("valid"):
                self._fail(f"mongosh: validation failed: {validation.get('error')}")
                return False
            for item in staging.iterdir():
                dest = edir / item.name
                shutil.copy2(item, dest)
                if os_name != "windows" and item.name == found.name:
                    dest.chmod(0o755)
            self._write_meta("mongosh", target=target, validation=validation,
                             installed=True, os_name=os_name, arch_name=arch_name,
                             download_url=asset_url, latest_version=version)
            self._step(f"mongosh v{version} installed from {archive.name}")
            return True
        except Exception as exc:  # noqa: BLE001
            self._fail(f"mongosh: {exc}")
            return False

    def _install_github(self, engine_id: str, *, force: bool = False) -> bool:
        """Install/update a GitHub-release engine (ProjectDiscovery or other)."""
        entry = catalog_entry(engine_id)
        if entry is None or not entry.repo:
            self._fail(f"{engine_id}: no GitHub repository configured")
            return False
        os_name, arch_name = self._detect_platform()
        names = self._binary_names_for(engine_id, os_name)
        target = self.get_engine_dir(engine_id) / names[0]
        self.last_error = ""

        # Already installed and valid? "Install" is idempotent (keeps the
        # existing binary); "Update" (force=True) always fetches the latest.
        if target.exists() and not force:
            current = self.validate_installation(engine_id, str(target))
            if current.get("valid"):
                self._write_meta(
                    engine_id, target=target, validation=current, installed=True,
                    os_name=os_name, arch_name=arch_name,
                )
                self._step(f"{engine_id} already installed and valid (v{current.get('version')})")
                return True
            self._step(f"existing {engine_id} binary failed validation: {current.get('error')}")

        info = self._release_info(entry.repo, refresh=force)
        if info is None:
            self._fail(f"{engine_id}: could not query GitHub releases for {entry.repo}")
        else:
            tag = str(info.get("tag_name") or "")
            latest_version = tag.lstrip("vV")
            asset = self._pick_release_asset(info, os_name, arch_name)
            if asset is None and entry.fallback_tag:
                # Some projects dropped a platform from their latest release
                # (e.g. Amass v5 no longer ships Windows binaries). Fall back
                # to the last release that did, and report that version.
                pinned = self._release_info_by_tag(entry.repo, entry.fallback_tag)
                pinned_asset = (
                    self._pick_release_asset(pinned, os_name, arch_name)
                    if pinned is not None else None
                )
                if pinned_asset is not None:
                    self._step(
                        f"{engine_id}: {tag} has no {os_name}/{arch_name} asset; "
                        f"using pinned {entry.fallback_tag}"
                    )
                    info = pinned
                    tag = str(info.get("tag_name") or entry.fallback_tag)
                    latest_version = tag.lstrip("vV")
                    asset = pinned_asset
            if asset is None:
                self._step(
                    f"{engine_id}: no release asset for {os_name}/{arch_name} in {tag} "
                    f"(repo {entry.repo})"
                )
            else:
                asset_name, asset_url = asset
                prev_validation = self.validate_installation(engine_id, str(target)) if target.exists() else {}
                try:
                    ok, validation, target, err = self._install_from_archive(
                        engine_id, asset_url, os_name, arch_name, names,
                        assets=info.get("assets") or [],
                    )
                    if ok:
                        self._write_meta(
                            engine_id, target=target, validation=validation,
                            installed=True, os_name=os_name, arch_name=arch_name,
                            download_url=asset_url, latest_version=latest_version,
                        )
                        self._step(
                            f"{engine_id} v{validation.get('version')} installed from {asset_name}"
                        )
                        return True
                    self._fail(f"{engine_id}: {err or 'archive validation failed'}")
                except Exception as exc:  # noqa: BLE001
                    self._fail(f"{engine_id}: {exc}")
                # Keep a previously valid install working even when the update
                # failed; otherwise the operator sees a silent downgrade.
                if prev_validation.get("valid") and target.exists():
                    self._write_meta(
                        engine_id, target=target, validation=prev_validation,
                        installed=True, os_name=os_name, arch_name=arch_name,
                        latest_version=latest_version,
                        error=f"update failed, previous v{prev_validation.get('version')} kept: {self.last_error}",
                    )

        if self.last_error:
            # A release asset was found but failed (download/extract/validate).
            # Surface that specific reason to the operator; don't mask it with
            # the generic "no compatible asset" message below.
            return False

        # Fallbacks: go install, then copy a genuine binary already on PATH.
        if self._install_via_go(engine_id, os_name, names):
            self._step(f"{engine_id} installed via go install")
            return True
        existing = shutil.which(engine_id)
        if existing and self.is_genuine_binary(engine_id, existing):
            try:
                shutil.copy2(existing, target)
                if os_name != "windows":
                    target.chmod(0o755)
                v = self.validate_installation(engine_id, str(target))
                if v.get("valid"):
                    self._write_meta(engine_id, target=target, validation=v,
                                     installed=True, os_name=os_name, arch_name=arch_name)
                    self._step(f"{engine_id} copied from PATH ({existing})")
                    return True
            except Exception as exc:  # noqa: BLE001
                self._step(f"{engine_id}: PATH copy failed: {exc}")
        self._fail(self.last_error or f"{engine_id}: no compatible release asset and no fallback available")
        return False

    def _install_test_stub(self, engine_id: str) -> bool:
        """Offline stub used only when ENUMERATOR_TEST_MODE is set (tests)."""
        os_name, arch_name = self._detect_platform()
        names = self._binary_names_for(engine_id, os_name)
        target = self.get_engine_dir(engine_id) / names[0]
        stub = (
            f"@echo off\necho {engine_id} managed stub v0.0.0\n"
            if os_name == "windows"
            else f"#!/bin/sh\necho '{engine_id} managed stub v0.0.0'\n"
        )
        target.write_text(stub, encoding="utf-8")
        if os_name != "windows":
            target.chmod(0o755)
        meta = self.load_metadata(engine_id)
        meta.update({
            "version": "stub", "path": str(target), "platform": os_name,
            "architecture": arch_name, "installed": True, "validated": False,
            "last_error": "stub binary (test mode / offline)",
        })
        self.save_metadata(engine_id, meta)
        self._step(f"{engine_id} test stub created (ENUMERATOR_TEST_MODE)")
        return True

    def _install_bundled(self, engine_id: str) -> bool:
        binary = self.locate_binary(engine_id)
        if not binary:
            self._fail(f"{engine_id}: bundled files not found under engines/{engine_id}/")
            return False
        os_name, arch_name = self._detect_platform()
        v = self.validate_installation(engine_id, binary)
        self._write_meta(engine_id, target=Path(binary), validation=v,
                         installed=bool(v.get("valid")), os_name=os_name, arch_name=arch_name)
        if v.get("valid"):
            self._step(f"{engine_id} present at {binary}")
            return True
        self._fail(f"{engine_id}: {v.get('error') or 'bundled binary invalid'}")
        return False

    def _invalidate_caches(self, engine_id: str | None = None) -> None:
        """Clear cached binary lookups after a change."""
        try:
            _cached_which.cache_clear()
        except Exception:
            pass
        try:
            _GENUINE_CACHE.clear()
        except Exception:
            pass
        try:
            global _SYSTEM_BINARY_INDEX
            _SYSTEM_BINARY_INDEX = {"ts": 0.0, "paths": None}
        except Exception:
            pass
        try:
            from .manager import invalidate_binary_cache

            invalidate_binary_cache(engine_id)
        except Exception:
            pass

    @_invalidate_after
    def install_engine(self, engine_id: str) -> bool:
        """Install (or reinstall) any catalog engine via its declared method.

        Safe to call on an already-installed engine: an existing valid binary
        is kept and re-validated. Use :meth:`update_engine` to force a refresh
        from the upstream release. On failure ``self.last_error`` explains why.
        """
        entry = catalog_entry(engine_id)
        if entry is None:
            self._fail(f"unknown engine: {engine_id}")
            return False
        self.last_error = ""
        self.last_steps = []
        method = entry.install_method
        if method == "builtin":
            self._step(f"{entry.name} is built in (no download required)")
            return True
        if method == "bundled":
            return self._install_bundled(engine_id)
        if os.environ.get("ENUMERATOR_TEST_MODE"):
            return self._install_test_stub(engine_id)
        if engine_id == "nmap":
            if self._install_nmap_windows():
                return True
            # fall through to generic methods (winget / PATH)
        if engine_id == "mongosh":
            if self._install_mongosh():
                return True
        if (platform.system().lower() != "windows"
                and engine_id in _APT_PACKAGES
                and shutil.which("apt-get")):
            # Standard Linux utility: apt is the reliable source even when the
            # catalog lists a GitHub release (for example masscan, whatweb).
            return self._install_via_apt(engine_id)
        if method == "pip":
            return self._install_via_pip(engine_id, entry, force=False)
        if method in ("projectdiscovery", "github_release"):
            return self._install_github(engine_id, force=False)
        if method == "go_install":
            os_name, arch_name = self._detect_platform()
            names = self._binary_names_for(engine_id, os_name)
            if self._install_via_go(engine_id, os_name, names):
                return True
            # Keep a clear toolchain error instead of retrying a release lookup.
            if self.last_error:
                return False
            # GitHub release fallback for go_install engines that publish assets
            if entry.repo:
                return self._install_github(engine_id, force=False)
            self._fail(f"{engine_id}: go install failed")
            return False
        if method == "winget":
            if self._install_via_winget(engine_id):
                return True
            binary = self.locate_binary(engine_id)
            if binary:
                os_name, arch_name = self._detect_platform()
                v = self.validate_installation(engine_id, binary)
                if v.get("valid"):
                    self._write_meta(engine_id, target=Path(binary), validation=v,
                                     installed=True, os_name=os_name, arch_name=arch_name)
                    return True
            self._fail(self.last_error or f"{engine_id}: no installer available for {method}")
            return False
        if method == "source" or (method == "manual" and engine_id in _SOURCE_BUILDS):
            return self._install_from_source(engine_id)
        if method == "apt" or (method == "manual" and engine_id in _APT_PACKAGES):
            return self._install_via_apt(engine_id)
        if entry.repo:
            return self._install_github(engine_id, force=False)
        self._fail(f"{engine_id}: no automated installer configured ({method})")
        return False

    @_invalidate_after
    def update_engine(self, engine_id: str) -> bool:
        """Update an engine to the latest upstream version.

        Always re-fetches the latest release (bypassing the cached lookup)
        and replaces the existing binary only if the new download validates;
        the previous binary is restored when the replace fails.
        """
        entry = catalog_entry(engine_id)
        if entry is None:
            self._fail(f"unknown engine: {engine_id}")
            return False
        self.last_error = ""
        self.last_steps = []
        if entry.install_method == "builtin":
            self._step(f"{entry.name} is built in; nothing to update")
            return True
        if entry.install_method == "bundled":
            self._step(f"{entry.name} is bundled with Enumerator; nothing to update")
            return self._install_bundled(engine_id)
        if engine_id == "nmap" and platform.system().lower() == "windows":
            if self._install_nmap_windows():
                return True
        if engine_id == "mongosh":
            if self._install_mongosh(refresh=True):
                return True
        if (platform.system().lower() != "windows"
                and engine_id in _APT_PACKAGES
                and shutil.which("apt-get")):
            return self._install_via_apt(engine_id)
        if entry.install_method == "winget":
            if self._install_via_winget(engine_id):
                return True
        if entry.install_method == "pip":
            return self._install_via_pip(engine_id, entry, force=True)
        if entry.install_method == "apt" or (entry.install_method == "manual" and engine_id in _APT_PACKAGES):
            return self._install_via_apt(engine_id)
        if entry.install_method == "source" or (entry.install_method == "manual" and engine_id in _SOURCE_BUILDS):
            return self._install_from_source(engine_id)
        if entry.install_method == "go_install":
            os_name, arch_name = self._detect_platform()
            names = self._binary_names_for(engine_id, os_name)
            if self._install_via_go(engine_id, os_name, names):
                return True
            if not self.last_error:
                self._fail(f"{engine_id}: go install failed")
            return False
        if entry.repo:
            return self._install_github(engine_id, force=True)
        return self.install_engine(engine_id)

    @_invalidate_after
    def validate_engine(self, engine_id: str) -> dict[str, Any]:
        """Validate the installed binary and persist the validation flags."""
        entry = catalog_entry(engine_id)
        if entry is None:
            return {"valid": False, "error": "unknown engine"}
        binary = self.locate_binary(engine_id)
        if entry.install_method == "builtin":
            return {"valid": True, "version": "builtin", "stdout": "",
                    "stderr": "", "exit_code": 0, "error": "", "path": ""}
        if not binary:
            return {"valid": False, "error": "binary not found", "path": ""}
        result = self.validate_installation(engine_id, binary)
        result["path"] = binary
        try:
            meta = self.load_metadata(engine_id)
            ok = bool(result.get("valid"))
            meta["path"] = binary
            meta["installed"] = ok
            meta["validated"] = ok
            meta["version"] = str(result.get("version") or meta.get("version") or "unknown")
            meta["last_error"] = "" if ok else str(result.get("error") or "validation failed")
            self.save_metadata(engine_id, meta)
            (self.get_engine_dir(engine_id) / "version.txt").write_text(
                str(meta["version"]), encoding="utf-8")
        except Exception:  # noqa: BLE001
            pass
        return result

    def latest_version(self, engine_id: str) -> dict[str, Any]:
        """Query the upstream latest version for an engine (no install)."""
        entry = catalog_entry(engine_id)
        if entry is None:
            return {"ok": False, "error": "unknown engine"}
        if not entry.repo:
            return {"ok": True, "latest": "", "source": entry.install_method}
        info = self._release_info(entry.repo, refresh=True)
        if info is None:
            return {"ok": False, "error": f"could not query GitHub releases for {entry.repo}"}
        latest = str(info.get("tag_name") or "").lstrip("vV")
        try:
            meta = self.load_metadata(engine_id)
            meta["latest_version"] = latest
            self.save_metadata(engine_id, meta)
        except Exception:  # noqa: BLE001
            pass
        return {"ok": True, "latest": latest, "source": entry.repo}

    def cleanup(self) -> None:
        """Remove temporary staging directories created by this installer."""
        for tmp in self._temp_dirs:
            shutil.rmtree(tmp, ignore_errors=True)
        self._temp_dirs = []

    # -- backwards-compatible entry points -----------------------------------

    def install_subfinder(self, version: str = "latest") -> bool:
        return self.install_engine("subfinder")

    def install_naabu(self, version: str = "latest") -> bool:
        return self.install_engine("naabu")

    def install_dnsx(self, version: str = "latest") -> bool:
        return self.install_engine("dnsx")

    def install_httpx(self, version: str = "latest") -> bool:
        return self.install_engine("httpx")

    def install_katana(self, version: str = "latest") -> bool:
        return self.install_engine("katana")

    def install_pd_engine(self, engine_id: str) -> bool:
        return self.install_engine(engine_id)
