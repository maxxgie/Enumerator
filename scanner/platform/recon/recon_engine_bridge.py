"""Bridge from reconnaissance capabilities to the external engine ecosystem.

The recon workspace keeps its built-in Python implementations as a fallback.
When a recommended external engine is installed (managed by
:class:`scanner.engine_ecosystem.installer.EngineInstaller`), runners can call
it through the helpers in this module. Every helper returns normalized data
and never raises for a missing or failing binary; callers fall back to the
built-in implementation and report the reason in the live output.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from ...engine_ecosystem.catalog import catalog_entry
from ...engine_ecosystem.installer import EngineInstaller

# Recommended engine order for each recon capability. The first installed
# engine is used in "auto" mode.
CAPABILITY_ENGINES: dict[str, list[str]] = {
    "network-discovery": [
        "nmap", "naabu", "masscan", "rustscan", "zmap", "arp-scan",
        "fping", "hping3", "unicornscan", "p0f", "xprobe2", "traceroute",
        "mtr", "netcat", "curl", "openssl",
    ],
    "passive-subdomain-discovery": ["subfinder", "amass"],
    "active-subdomain-discovery": ["amass", "shuffledns"],
    "dns-resolution": ["dnsx", "puredns", "massdns"],
    "dns-enumeration": ["dnsx", "dig", "host", "nslookup"],
    "certificate-intelligence": ["tlsx", "openssl", "testssl"],
    "service-discovery": [
        "httpx", "nmap", "naabu", "enum4linux-ng", "smbclient", "snmpwalk",
        "ldapsearch", "rpcclient", "rpcinfo", "mysql", "psql", "mongosh",
        "redis-cli", "ssh-audit", "rdp-sec-check", "curl",
    ],
    "technology-detection": ["httpx", "whatweb", "wappalyzer"],
    "application-mapping": ["katana"],
    "javascript-discovery": ["katana", "linkfinder"],
    "api-discovery": ["katana"],
    "parameter-discovery": ["arjun"],
    "content-discovery": ["feroxbuster", "ffuf", "gobuster", "vhostscan"],
    "screenshot-collection": ["gowitness", "eyewitness", "httpx"],
    "tls-analysis": ["tlsx", "testssl", "sslyze", "openssl"],
    "email-intelligence": ["theharvester"],
    "historical-data": [
        "gau", "waybackurls", "shodan", "censys", "securitytrails", "netlas",
        "fofa", "zoomeye", "leakix",
    ],
    "cloud-infrastructure": [
        "asnmap", "ipinfo", "maxmind", "team-cymru", "rdap", "whois",
        "bgpview", "cloudfox", "httpx", "amass",
    ],
    "vhost-discovery": ["httpx", "ffuf", "gobuster", "vhostscan"],
    "reverse-dns": ["dnsx", "dig", "host", "nslookup"],
    "os-detection": ["nmap", "p0f", "xprobe2"],
    "network-fingerprinting": ["nmap", "p0f", "xprobe2", "whatweb", "technology_intel"],
    "service-fingerprinting": ["nmap", "httpx", "tlsx", "whatweb"],
    "version-detection": ["nmap", "httpx", "whatweb"],
    "banner-grabbing": ["nmap", "netcat", "httpx", "openssl", "curl"],
    "protocol-detection": ["nmap", "httpx", "tlsx"],
    "certificate-enumeration": ["tlsx", "openssl", "sslyze"],
    "http-service-enumeration": ["httpx", "nmap", "katana"],
    "udp-port-discovery": ["nmap", "unicornscan", "masscan"],
    "routing-traceroute": ["nmap", "traceroute", "mtr"],
    "latency-analysis": ["fping", "nmap", "hping3"],
    "smb-enumeration": ["enum4linux-ng", "smbclient", "nmap"],
    "snmp-enumeration": ["snmpwalk", "nmap"],
    "ldap-enumeration": ["ldapsearch", "nmap"],
    "rpc-enumeration": ["rpcclient", "rpcinfo", "nmap"],
    "database-enumeration": ["nmap", "mysql", "psql", "mongosh", "redis-cli"],
    "remote-access-enumeration": ["nmap", "ssh-audit", "rdp-sec-check"],
    "passive-network-intelligence": [
        "shodan", "censys", "fofa", "netlas", "zoomeye", "leakix",
    ],
}

_INSTALLER: EngineInstaller | None = None


def _installer() -> EngineInstaller:
    global _INSTALLER
    if _INSTALLER is None:
        _INSTALLER = EngineInstaller()
    return _INSTALLER


def engine_path(engine_id: str) -> str | None:
    """Return the installed binary path for an engine, or None."""
    try:
        info = _installer().inspect(engine_id)
    except Exception:
        return None
    if not info.get("installed"):
        return None
    path = str(info.get("path") or "")
    if path and Path(path).is_file():
        return path
    return None


def capability_engine_info(cap_id: str) -> list[dict[str, Any]]:
    """Return availability metadata for the engines recommended for a capability."""
    rows: list[dict[str, Any]] = []
    for eid in CAPABILITY_ENGINES.get(cap_id, []):
        entry = catalog_entry(eid)
        path = engine_path(eid)
        rows.append({
            "id": eid,
            "name": entry.name if entry else eid,
            "vendor": entry.vendor if entry else "",
            "description": entry.description if entry else "",
            "installed": bool(path),
            "path": path or "",
            "install_method": entry.install_method if entry else "manual",
            "install_hint": entry.install_hint if entry else "",
            "docs_url": entry.docs_url if entry else "",
            "builtin": False,
        })
    # Every capability has a built-in implementation as final fallback.
    rows.append({
        "id": "builtin",
        "name": "Built-in",
        "vendor": "Enumerator",
        "description": "Native Python implementation (always available).",
        "installed": True,
        "path": "",
        "install_method": "builtin",
        "install_hint": "",
        "docs_url": "",
        "builtin": True,
    })
    return rows


def resolve_recon_engine(cap_id: str, settings: dict) -> tuple[str | None, str | None, list[str]]:
    """Choose the external engine for a capability.

    Returns ``(engine_id, binary_path, notes)``. ``engine_id`` is None when the
    built-in implementation must be used.
    """
    choice = str(settings.get("engine") or "auto").strip().lower()
    recommended = CAPABILITY_ENGINES.get(cap_id, [])
    notes: list[str] = []
    if choice in ("builtin", "native", "none"):
        return None, None, notes
    if choice in ("", "auto"):
        candidates = list(recommended)
    else:
        candidates = [choice] + [e for e in recommended if e != choice]
    for eid in candidates:
        if catalog_entry(eid) is None and eid not in recommended:
            continue
        path = engine_path(eid)
        if path:
            if choice not in ("", "auto") and eid != choice:
                notes.append(f"Requested engine '{choice}' is not installed; using '{eid}'.")
            notes.append(f"Selected external engine: {eid}")
            return eid, path, notes
    if not recommended and choice not in ("", "auto"):
        notes.append(f"No external engine is mapped for {cap_id}; using the built-in implementation.")
    elif choice not in ("", "auto"):
        notes.append(f"Requested engine '{choice}' is not installed; using the built-in implementation.")
    else:
        notes.append("No recommended external engine is installed; using the built-in implementation.")
    return None, None, notes


def _command_for(binary: str, args: list[str]) -> list[str] | None:
    p = Path(binary)
    suffix = p.suffix.lower()
    if suffix == ".py":
        return [sys.executable, str(p), *args]
    if suffix == ".sh":
        bash = shutil.which("bash")
        if not bash:
            return None
        return [bash, str(p), *args]
    return [str(p), *args]


async def run_process(cmd: list[str], *, input_text: str | None = None,
                      timeout: float = 60.0,
                      extra_env: dict[str, str] | None = None) -> tuple[int, str, str]:
    """Run a command without blocking the event loop."""
    env = os.environ.copy()
    env.setdefault("PYTHONIOENCODING", "utf-8")
    env.setdefault("NO_COLOR", "1")
    if extra_env:
        env.update(extra_env)

    def _call() -> tuple[int, str, str]:
        try:
            res = subprocess.run(
                cmd, input=input_text, capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=timeout, env=env,
            )
            return res.returncode, res.stdout or "", res.stderr or ""
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout or ""
            if isinstance(out, bytes):
                out = out.decode("utf-8", errors="replace")
            err = exc.stderr or ""
            if isinstance(err, bytes):
                err = err.decode("utf-8", errors="replace")
            return -9, str(out), f"{err} (timed out after {timeout:.0f}s)".strip()
        except FileNotFoundError as exc:
            return -2, "", str(exc)
        except Exception as exc:  # noqa: BLE001
            return -1, "", str(exc)

    return await asyncio.to_thread(_call)


async def run_engine_command(engine_id: str, binary: str, args: list[str], *,
                             input_text: str | None = None,
                             timeout: float = 60.0) -> tuple[int, str, str]:
    cmd = _command_for(binary, args)
    if cmd is None:
        return -3, "", f"{engine_id}: required interpreter is not available"
    return await run_process(cmd, input_text=input_text, timeout=timeout)


def _json_lines(text: str):
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if isinstance(obj, dict):
            yield obj


# ---------------------------------------------------------------------------
# DNS engines


async def run_dnsx(binary: str, hosts: list[str], record_types: list[str],
                   *, resolvers: str = "", timeout: float = 5.0,
                   threads: int = 50) -> tuple[list[dict[str, Any]], str]:
    flags = {
        "A": "-a", "AAAA": "-aaaa", "CNAME": "-cname", "MX": "-mx",
        "TXT": "-txt", "NS": "-ns", "SOA": "-soa", "PTR": "-ptr",
        "SRV": "-srv", "CAA": "-caa",
    }
    types = [t.upper() for t in record_types if t.upper() in flags] or ["A"]
    args = ["-j", "-silent"]
    for rt in types:
        args.append(flags[rt])
    if resolvers:
        args.extend(["-r", resolvers])
    args.extend([
        "-timeout", f"{max(1, int(round(timeout)))}s",
        "-retry", "1", "-t", str(max(1, int(threads))),
    ])
    budget = max(25.0, min(150.0, 20.0 + len(hosts) * timeout * 0.6))
    rc, out, err = await run_engine_command(
        "dnsx", binary, args, input_text="\n".join(hosts) + "\n", timeout=budget,
    )
    rows: list[dict[str, Any]] = []
    for obj in _json_lines(out):
        host = str(obj.get("host") or obj.get("input") or "").strip().lower().rstrip(".")
        for rt in types:
            raw = obj.get(rt.lower())
            if raw in (None, "", []):
                continue
            values = raw if isinstance(raw, list) else [raw]
            for val in values:
                if isinstance(val, dict):
                    value = str(
                        val.get("host") or val.get("name") or val.get("mname")
                        or val.get("ptr") or json.dumps(val, default=str)
                    ).strip()
                else:
                    value = str(val).strip()
                if not value:
                    continue
                rows.append({
                    "host": host, "record_type": rt, "value": value,
                    "ttl": obj.get("ttl") or 0, "raw": obj,
                })
    note = "" if rc in (0, None) else f"dnsx exited with code {rc}: {(err or out).strip()[:300]}"
    return rows, note


async def run_puredns(binary: str, hosts: list[str], resolvers: str,
                      timeout: float = 30.0) -> tuple[list[dict[str, Any]], str]:
    """Resolve hosts with puredns (needs massdns and a resolver list)."""
    massdns = engine_path("massdns")
    if not massdns:
        return [], "puredns requires massdns, which is not installed"
    with tempfile.TemporaryDirectory(prefix="puredns-") as tmp:
        inp = Path(tmp) / "domains.txt"
        inp.write_text("\n".join(hosts) + "\n", encoding="utf-8")
        if resolvers:
            # Comma-separated resolver list from the caller.
            rsv = Path(tmp) / "resolvers.txt"
            rsv.write_text(
                "\n".join(r.strip() for r in resolvers.split(",") if r.strip()) + "\n",
                encoding="utf-8",
            )
            resolver_arg = str(rsv)
        else:
            # Fall back to the resolver bundled with puredns so the UI never
            # fails solely because the user left the resolver field blank.
            bundled = (Path(__file__).resolve().parent.parent.parent.parent
                       / "engines" / "puredns" / "data" / "resolvers.txt")
            if not bundled.is_file():
                return [], "puredns requires a resolver list"
            resolver_arg = str(bundled)
        # Pass massdns explicitly via -b so puredns does not depend on PATH.
        args = ["resolve", str(inp), "-r", resolver_arg, "-b", massdns, "--quiet"]
        rc, out, err = await run_engine_command("puredns", binary, args, timeout=max(30.0, timeout))
    rows: list[dict[str, Any]] = []
    for line in (out or "").splitlines():
        host = line.strip().lower().rstrip(".")
        if host and re.match(r"^[a-z0-9._-]+$", host):
            rows.append({"host": host, "value": host})
    note = "" if rc in (0, None) else f"puredns exited with code {rc}: {(err or out).strip()[:300]}"
    return rows, note


async def run_amass(binary: str, domain: str, *, active: bool = True,
                    timeout_seconds: int = 60) -> tuple[list[str], str]:
    minutes = max(1, int(round(timeout_seconds / 60)))
    args = ["enum", "-d", domain, "-timeout", str(minutes), "-silent", "-nocolor"]
    if active:
        args.append("-active")
    budget = min(float(timeout_seconds) + 15.0, 300.0)
    rc, out, err = await run_engine_command("amass", binary, args, timeout=budget)
    rc2, out2, err2 = await run_engine_command(
        "amass", binary, ["subs", "-d", domain, "-names", "-nocolor"],
        timeout=60.0,
    )
    hosts: list[str] = []
    seen: set[str] = set()
    root = domain.strip().lower().rstrip(".")
    for line in (out2 or "").splitlines():
        token = line.strip().lower().rstrip(".")
        if not token or " " in token or token.startswith("["):
            continue
        if token == root:
            continue
        if not (token == root or token.endswith("." + root)):
            continue
        if token in seen:
            continue
        seen.add(token)
        hosts.append(token)
    note = ""
    if rc not in (0, None):
        note = f"amass exited with code {rc}: {(err or out).strip()[:300]}"
    elif rc2 not in (0, None):
        note = f"amass subs exited with code {rc2}: {(err2 or out2).strip()[:300]}"
    return hosts, note


async def run_shuffledns(binary: str, domain: str, words: list[str],
                         resolvers: str) -> tuple[list[str], str]:
    massdns = engine_path("massdns")
    if not massdns:
        return [], "shuffledns requires massdns, which is not installed"
    if not resolvers:
        return [], "shuffledns requires a resolver list"
    with tempfile.TemporaryDirectory(prefix="shuffledns-") as tmp:
        wl = Path(tmp) / "wordlist.txt"
        rsv = Path(tmp) / "resolvers.txt"
        wl.write_text("\n".join(words) + "\n", encoding="utf-8")
        rsv.write_text("\n".join(r.strip() for r in resolvers.split(",") if r.strip()) + "\n", encoding="utf-8")
        args = ["-d", domain, "-w", str(wl), "-r", str(rsv), "-m", massdns, "-silent"]
        rc, out, err = await run_engine_command("shuffledns", binary, args, timeout=120.0)
    hosts = [
        line.strip().lower().rstrip(".")
        for line in (out or "").splitlines()
        if line.strip() and re.match(r"^[A-Za-z0-9._-]+$", line.strip())
    ]
    note = "" if rc in (0, None) else f"shuffledns exited with code {rc}: {(err or out).strip()[:300]}"
    return hosts, note


async def run_subfinder(binary: str, domain: str, *, sources: str = "",
                        timeout: float = 60.0) -> tuple[list[str], str]:
    args = ["-d", domain, "-silent"]
    if sources:
        args.extend(["-sources", sources])
    rc, out, err = await run_engine_command("subfinder", binary, args, timeout=timeout)
    hosts: list[str] = []
    seen: set[str] = set()
    for line in (out or "").splitlines():
        host = line.strip().lower().rstrip(".")
        if not host or host in seen:
            continue
        if re.match(r"^[a-z0-9.-]+$", host) and "." in host:
            seen.add(host)
            hosts.append(host)
    note = "" if rc in (0, None) else f"subfinder exited with code {rc}: {(err or out).strip()[:300]}"
    return hosts, note


# ---------------------------------------------------------------------------
# HTTP / web engines


async def run_httpx(binary: str, targets: list[str], *, timeout: float = 8.0,
                    follow_redirects: bool = True, tech: bool = True,
                    concurrency: int = 50) -> tuple[list[dict[str, Any]], str]:
    args = [
        "-j", "-silent", "-sc", "-title", "-server", "-cdn", "-irh",
        "-tls-grab", "-include-chain", "-retries", "1",
        "-timeout", str(max(1, int(timeout))),
        "-t", str(max(1, int(concurrency))),
    ]
    if follow_redirects:
        args.append("-fr")
    if tech:
        args.append("-td")
    budget = max(35.0, min(180.0, 20.0 + len(targets) * timeout * 1.2))
    rc, out, err = await run_engine_command(
        "httpx", binary, args, input_text="\n".join(targets) + "\n", timeout=budget,
    )
    rows: list[dict[str, Any]] = []
    for obj in _json_lines(out):
        url = str(obj.get("url") or obj.get("final_url") or "").strip()
        if not url:
            continue
        headers = obj.get("header") or obj.get("headers") or {}
        if isinstance(headers, list):
            headers = {}
        if not isinstance(headers, dict):
            headers = {}
        chain = obj.get("chain") or obj.get("redirects") or []
        if not isinstance(chain, list):
            chain = []
        tech_list = obj.get("tech") or []
        if isinstance(tech_list, str):
            tech_list = [tech_list]
        rows.append({
            "url": url,
            "final_url": str(obj.get("final_url") or url),
            "input": str(obj.get("input") or ""),
            "host": str(obj.get("host") or ""),
            "status": obj.get("status_code"),
            "title": str(obj.get("title") or ""),
            "server": str(obj.get("webserver") or ""),
            "content_type": str(obj.get("content_type") or headers.get("content-type") or ""),
            "content_length": obj.get("content_length"),
            "headers": headers,
            "cookies": headers.get("set-cookie") or headers.get("Set-Cookie") or "",
            "technologies": [str(t) for t in tech_list if str(t).strip()],
            "cdn": str(obj.get("cdn_name") or ""),
            "host_ip": str(obj.get("host_ip") or ""),
            "a": obj.get("a") or [],
            "aaaa": obj.get("aaaa") or [],
            "chain": chain,
            "tls": obj.get("tls") or {},
            "time_ms": obj.get("time") or "",
            "raw": obj,
        })
    note = "" if rc in (0, None) else f"httpx exited with code {rc}: {(err or out).strip()[:300]}"
    return rows, note


async def run_katana(binary: str, urls: list[str], *, depth: int = 2,
                     timeout: float = 8.0, js_crawl: bool = True,
                     forms: bool = True, max_timeout: float = 120.0) -> tuple[list[dict[str, Any]], str]:
    args = [
        "-j", "-silent", "-d", str(max(1, int(depth))), "-c", "10",
        "-timeout", str(max(1, int(timeout))), "-or", "-ob", "-fs", "rdn",
    ]
    if js_crawl:
        args.append("-jc")
    if forms:
        args.extend(["-fx", "-xhr"])
    if depth >= 2:
        args.extend(["-kf", "all"])
    budget = max(35.0, min(max_timeout, 20.0 + len(urls) * 20.0))
    rc, out, err = await run_engine_command(
        "katana", binary, args, input_text="\n".join(urls) + "\n", timeout=budget,
    )
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for obj in _json_lines(out):
        req = obj.get("request") or {}
        resp = obj.get("response") or {}
        if not isinstance(req, dict):
            req = {}
        if not isinstance(resp, dict):
            resp = {}
        endpoint = str(req.get("endpoint") or obj.get("endpoint") or obj.get("url") or "").strip()
        if not endpoint:
            continue
        headers = resp.get("headers") or {}
        if not isinstance(headers, dict):
            headers = {}
        ctype = ""
        for k, v in headers.items():
            if str(k).lower() == "content-type":
                ctype = str(v)
                break
        key = f"{endpoint}|{req.get('method') or 'GET'}"
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            "endpoint": endpoint,
            "method": str(req.get("method") or "GET").upper(),
            "status": resp.get("status_code"),
            "content_type": ctype,
            "content_length": resp.get("content_length"),
            "tag": str(req.get("tag") or ""),
            "attribute": str(req.get("attribute") or ""),
            "source": str(req.get("source") or ""),
            "raw": obj,
        })
    note = "" if rc in (0, None) else f"katana exited with code {rc}: {(err or out).strip()[:300]}"
    return rows, note


async def run_ffuf(binary: str, base_url: str, paths: list[str],
                   status_codes: str = "200,204,301,302,307,401,403,405,500",
                   *, timeout: float = 6.0, threads: int = 32) -> tuple[list[dict[str, Any]], str]:
    with tempfile.TemporaryDirectory(prefix="ffuf-") as tmp:
        wl = Path(tmp) / "wordlist.txt"
        out_file = Path(tmp) / "result.json"
        wl.write_text("\n".join(p.lstrip("/") for p in paths) + "\n", encoding="utf-8")
        args = [
            "-u", base_url.rstrip("/") + "/FUZZ", "-w", str(wl),
            "-mc", status_codes or "all", "-of", "json", "-o", str(out_file),
            "-s", "-t", str(max(1, int(threads))),
            "-timeout", str(max(1, int(timeout))),
        ]
        rc, out, err = await run_engine_command("ffuf", binary, args, timeout=120.0)
        text = out_file.read_text(encoding="utf-8", errors="replace") if out_file.exists() else ""
    rows: list[dict[str, Any]] = []
    if text.strip():
        try:
            data = json.loads(text)
        except Exception:
            data = {}
        for item in data.get("results") or []:
            if not isinstance(item, dict):
                continue
            rows.append({
                "url": str(item.get("url") or ""),
                "status": item.get("status"),
                "length": item.get("length"),
                "content_type": str(item.get("content_type") or ""),
                "redirect": str(item.get("redirectlocation") or ""),
                "input": item.get("input") or {},
            })
    note = "" if rc in (0, None) else f"ffuf exited with code {rc}: {(err or out).strip()[:300]}"
    return rows, note


async def run_feroxbuster(binary: str, base_url: str, paths: list[str],
                          status_codes: str = "200,204,301,302,307,401,403,405,500",
                          *, timeout: float = 6.0, threads: int = 32) -> tuple[list[dict[str, Any]], str]:
    """Run feroxbuster with JSON output; parse both JSONL and JSON array output."""
    with tempfile.TemporaryDirectory(prefix="ferox-") as tmp:
        wl = Path(tmp) / "wordlist.txt"
        out_file = Path(tmp) / "result.json"
        wl.write_text("\n".join(p.lstrip("/") for p in paths) + "\n", encoding="utf-8")
        args = [
            "-u", base_url, "-w", str(wl), "--json", "--silent", "--no-state",
            "-k", "-n", "-t", str(max(1, int(threads))),
            "-T", str(max(1, int(timeout))),
        ]
        rc, out, err = await run_engine_command("feroxbuster", binary, args, timeout=120.0)
        text = out or ""
        if not text.strip() and out_file.exists():
            text = out_file.read_text(encoding="utf-8", errors="replace")
    rows: list[dict[str, Any]] = []
    if text.strip():
        objs: list[Any] = []
        stripped = text.strip()
        if stripped.startswith("["):
            try:
                parsed = json.loads(stripped)
                objs = parsed if isinstance(parsed, list) else []
            except Exception:
                objs = []
        else:
            for line in stripped.splitlines():
                line = line.strip()
                if line.startswith("{"):
                    try:
                        objs.append(json.loads(line))
                    except Exception:
                        continue
        interesting = {int(x) for x in status_codes.split(",") if x.strip().isdigit()}
        for item in objs:
            if not isinstance(item, dict):
                continue
            url = str(item.get("url") or "").strip()
            status_val = item.get("status")
            if not url:
                continue
            if interesting and status_val not in interesting and item.get("wildcard") is not False:
                # feroxbuster JSON reports filtered responses too; keep only matches.
                if status_val not in interesting:
                    continue
            rows.append({
                "url": url,
                "status": status_val,
                "length": item.get("content_length") or item.get("length"),
                "content_type": str(item.get("content_type") or item.get("type") or ""),
                "redirect": str(item.get("redirect") or ""),
            })
    note = "" if rc in (0, None) else f"feroxbuster exited with code {rc}: {(err or out).strip()[:300]}"
    return rows, note


async def run_arjun(binary: str, urls: list[str], *, timeout: float = 300.0,
                    threads: int = 10,
                    words: list[str] | None = None) -> tuple[list[dict[str, Any]], str]:
    """Discover hidden GET/POST parameters with Arjun."""
    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    if not urls:
        return rows, ""
    with tempfile.TemporaryDirectory(prefix="arjun-") as tmp:
        in_file = Path(tmp) / "urls.txt"
        in_file.write_text("\n".join(urls) + "\n", encoding="utf-8")
        wl_args: list[str] = []
        if words:
            wl_file = Path(tmp) / "wordlist.txt"
            wl_file.write_text("\n".join(str(w).strip() for w in words if str(w).strip()) + "\n", encoding="utf-8")
            wl_args = ["-w", str(wl_file)]
        for method in ("GET", "POST"):
            out_file = Path(tmp) / f"result-{method}.json"
            args = [
                "-i", str(in_file), "-oJ", str(out_file), "-m", method,
                "-t", str(max(1, int(threads))), "-q", *wl_args,
            ]
            rc, out, err = await run_engine_command("arjun", binary, args, timeout=max(15.0, timeout / 2.0))
            text = out_file.read_text(encoding="utf-8", errors="replace") if out_file.exists() else ""
            if not text.strip():
                text = out or ""
            data: Any = {}
            if text.strip():
                try:
                    data = json.loads(text)
                except Exception:
                    data = {}
            if isinstance(data, dict):
                for url, info in data.items():
                    if not isinstance(info, dict):
                        continue
                    if "params" in info or "parameters" in info:
                        params = info.get("params") or info.get("parameters") or []
                        if isinstance(params, dict):
                            params = list(params.keys())
                        m = str(info.get("method") or method).upper()
                        for pname in params:
                            if str(pname).strip():
                                rows.append({"url": str(url), "method": m, "name": str(pname).strip()})
                        continue
                    for subm, sinfo in info.items():
                        if not isinstance(sinfo, dict):
                            continue
                        params = sinfo.get("params") or sinfo.get("parameters") or []
                        if isinstance(params, dict):
                            params = list(params.keys())
                        for pname in params:
                            if str(pname).strip():
                                rows.append({"url": str(url), "method": str(subm).upper(), "name": str(pname).strip()})
            if rc not in (0, None):
                errors.append(f"arjun exited with code {rc}: {(err or out).strip()[:300]}")
    return rows, "; ".join(errors)


def _find_chrome() -> str:
    candidates = [os.environ.get("CHROME_PATH", ""),
                  os.environ.get("GOWITNESS_CHROME_PATH", "")]
    if os.name == "nt":
        roots = [os.environ.get("PROGRAMFILES", ""),
                 os.environ.get("PROGRAMFILES(X86)", ""),
                 os.environ.get("LOCALAPPDATA", "")]
        for root in roots:
            if not root:
                continue
            candidates.append(os.path.join(root, "Google", "Chrome", "Application", "chrome.exe"))
            candidates.append(os.path.join(root, "Microsoft", "Edge", "Application", "msedge.exe"))
    elif sys.platform == "darwin":
        candidates += [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ]
    else:
        candidates += ["/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
                       "/usr/bin/chromium", "/usr/bin/chromium-browser"]
    for cand in candidates:
        if cand and os.path.isfile(cand):
            return cand
    return ""


async def run_gowitness(binary: str, urls: list[str], out_dir: Path, *,
                        timeout: float = 60.0, full_page: bool = False) -> tuple[list[dict[str, Any]], str]:
    """Capture screenshots with gowitness and return screenshot records."""
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="gowitness-") as tmp:
        in_file = Path(tmp) / "urls.txt"
        in_file.write_text("\n".join(urls) + "\n", encoding="utf-8")
        jsonl = Path(tmp) / "results.jsonl"
        args = [
            "scan", "file", "-f", str(in_file), "-s", str(out_dir),
            "--write-jsonl", "--write-jsonl-file", str(jsonl), "--write-db=false",
            "-q", "--threads", "2", "--timeout", str(max(5, int(timeout))),
        ]
        chrome = _find_chrome()
        if chrome:
            args += ["--chrome-path", chrome]
        if full_page:
            args.append("--screenshot-fullpage")
        rc, out, err = await run_engine_command("gowitness", binary, args, timeout=max(60.0, timeout * max(1, len(urls)) + 30.0))
        text = jsonl.read_text(encoding="utf-8", errors="replace") if jsonl.exists() else out
    rows: list[dict[str, Any]] = []
    candidates: list[Any] = []
    stripped = (text or "").strip()
    if stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
            candidates = parsed if isinstance(parsed, list) else []
        except Exception:
            candidates = []
    else:
        for line in stripped.splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    candidates.append(json.loads(line))
                except Exception:
                    continue
    def _find_key(obj: dict, *names: str) -> Any:
        for name in names:
            if name in obj and obj[name] not in (None, ""):
                return obj[name]
        return None
    for item in candidates:
        if not isinstance(item, dict):
            continue
        url = str(_find_key(item, "url", "URL", "request_url") or "").strip()
        if not url:
            continue
        filename = str(_find_key(item, "filename", "file_name", "Filename", "screenshot", "screenshot_path", "path") or "")
        title = str(_find_key(item, "title", "Title", "page_title") or "")
        status_val = _find_key(item, "status", "status_code", "response_code", "http_status")
        rows.append({
            "url": url, "filename": filename, "title": title,
            "status": status_val, "raw": item,
        })
    note = "" if rc in (0, None) else f"gowitness exited with code {rc}: {(err or out).strip()[:300]}"
    return rows, note


async def run_theharvester(binary: str, domain: str, *, sources: str = "bing,duckduckgo",
                           limit: int = 100, timeout: float = 150.0) -> tuple[list[str], str]:
    args = ["-d", domain, "-b", sources, "-l", str(max(1, int(limit)))]
    rc, out, err = await run_engine_command("theharvester", binary, args, timeout=timeout)
    emails: list[str] = []
    pat = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
    for m in pat.findall(out or ""):
        low = m.lower().strip(".")
        if low not in emails:
            emails.append(low)
    note = "" if rc in (0, None) else f"theHarvester exited with code {rc}: {(err or out).strip()[:300]}"
    return emails, note


async def run_testssl(binary: str, target: str, out_file: Path, *,
                      timeout: float = 120.0, fast: bool = True) -> tuple[list[dict[str, Any]], str]:
    args = ["--quiet", "--color", "0", "--jsonfile", str(out_file)]
    if fast:
        args.append("--fast")
    args.append(target)
    rc, out, err = await run_engine_command("testssl", binary, args, timeout=timeout)
    data: Any = None
    if out_file.exists():
        try:
            data = json.loads(out_file.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            data = None
    rows: list[dict[str, Any]] = []
    if isinstance(data, dict):
        for item in data.get("scanResult") or []:
            if not isinstance(item, dict):
                continue
            rows.append({
                "id": str(item.get("id") or ""),
                "severity": str(item.get("severity") or "INFO"),
                "finding": str(item.get("finding") or ""),
                "port": item.get("port"),
                "ip": item.get("ip"),
                "cve": item.get("cve") or "",
                "cwe": item.get("cwe") or "",
            })
    note = "" if rc in (0, None) else f"testssl exited with code {rc}: {(err or out).strip()[:300]}"
    return rows, note


async def run_linkfinder(script: str, url: str, *, timeout: float = 30.0) -> tuple[list[str], str]:
    rc, out, err = await run_engine_command(
        "linkfinder", script, ["-i", url, "-o", "cli"], timeout=timeout,
    )
    endpoints: list[str] = []
    for line in (out or "").splitlines():
        line = line.strip()
        if not line or line.startswith(("Running ", "Usage", "python ")):
            continue
        if line.startswith(("http://", "https://", "/")):
            if line not in endpoints:
                endpoints.append(line)
    note = "" if rc in (0, None) else f"linkfinder exited with code {rc}: {(err or out).strip()[:300]}"
    return endpoints, note


async def run_gau(binary: str, domain: str, *, timeout: float = 45.0) -> tuple[list[str], str]:
    args = ["--threads", "5", "--timeout", str(max(1, int(timeout))), domain]
    rc, out, err = await run_engine_command("gau", binary, args, timeout=timeout + 15.0)
    urls: list[str] = []
    seen: set[str] = set()
    for line in (out or "").splitlines():
        line = line.strip()
        if line.startswith(("http://", "https://")) and line not in seen:
            seen.add(line)
            urls.append(line)
    note = "" if rc in (0, None) else f"gau exited with code {rc}: {(err or out).strip()[:300]}"
    return urls, note


async def run_waybackurls(binary: str, domain: str, *, timeout: float = 45.0) -> tuple[list[str], str]:
    rc, out, err = await run_engine_command(
        "waybackurls", binary, [], input_text=domain + "\n", timeout=timeout,
    )
    urls: list[str] = []
    seen: set[str] = set()
    for line in (out or "").splitlines():
        line = line.strip()
        if line.startswith(("http://", "https://")) and line not in seen:
            seen.add(line)
            urls.append(line)
    note = "" if rc in (0, None) else f"waybackurls exited with code {rc}: {(err or out).strip()[:300]}"
    return urls, note


async def run_nmap(binary: str, targets: list[str], *, timeout: float = 300.0,
                    top_ports: int = 1000, service_detection: bool = True,
                    scripts: str = "") -> tuple[list[dict[str, Any]], str]:
    args = ["-T4", "-oX", "-"]
    if top_ports and top_ports > 0:
        args.extend(["--top-ports", str(top_ports)])
    if service_detection:
        args.append("-sV")
    if scripts:
        args.extend(["--script", str(scripts)])
    args.extend(targets)
    rc, out, err = await run_engine_command("nmap", binary, args, timeout=timeout + 30.0)
    from ...engine_ecosystem.engines.nmap_engine import parse_nmap_output
    rows = parse_nmap_output(out or "")
    note = "" if rc in (0, None) else f"nmap exited with code {rc}: {(err or out).strip()[:300]}"
    return rows, note


async def run_naabu(binary: str, targets: list[str], *, top_ports: int = 100,
                    timeout: float = 300.0) -> tuple[list[dict[str, Any]], str]:
    args = ["-json", "-silent"]
    if top_ports and top_ports > 0:
        args.extend(["-top-ports", str(top_ports)])
    args.extend(["-timeout", str(max(1, int(timeout)))])
    rc, out, err = await run_engine_command(
        "naabu", binary, args, input_text="\n".join(targets) + "\n",
        timeout=max(30.0, timeout + 30.0),
    )
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for obj in _json_lines(out):
        host = str(obj.get("host") or obj.get("ip") or "").strip().lower()
        port = obj.get("port")
        try:
            port = int(port)
        except (TypeError, ValueError):
            continue
        if port <= 0:
            continue
        key = f"{host}|{port}"
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            "target": host,
            "ip": str(obj.get("ip") or host),
            "open_ports": [port],
            "services": [],
            "port_details": [{
                "port": port,
                "protocol": "tcp",
                "service": "",
                "product": "",
                "version": "",
                "extrainfo": "",
            }],
        })
    note = "" if rc in (0, None) else f"naabu exited with code {rc}: {(err or out).strip()[:300]}"
    return rows, note


async def run_traceroute(binary: str, target: str, *, timeout: float = 60.0) -> tuple[list[dict[str, Any]], str]:
    args = [target]
    rc, out, err = await run_engine_command("traceroute", binary, args, timeout=timeout + 15.0)
    rows: list[dict[str, Any]] = []
    seen: set[int] = set()
    for line in (out or "").splitlines():
        m = re.match(r"^\s*(\d+)\s+(.*)$", line)
        if not m:
            continue
        hop = int(m.group(1))
        rest = m.group(2)
        # extract first IP-like token
        ip_m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", rest)
        ip = ip_m.group(1) if ip_m else ""
        rtt_m = re.search(r"(\d+)\s*ms", rest)
        rtt = int(rtt_m.group(1)) if rtt_m else 0
        if hop in seen:
            continue
        seen.add(hop)
        rows.append({"hop": hop, "ip": ip, "rtt_ms": rtt, "raw": rest.strip()})
    note = "" if rc in (0, None) else f"traceroute exited with code {rc}: {(err or out).strip()[:300]}"
    return rows, note
