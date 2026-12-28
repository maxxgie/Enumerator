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
import base64
import ipaddress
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
    "dns-resolution": ["dnsx", "puredns", "massdns", "nslookup"],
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
                    concurrency: int = 50,
                    headers: list[str] | None = None) -> tuple[list[dict[str, Any]], str]:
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
    for header in headers or []:
        args.extend(["-H", str(header)])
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
                    scripts: str = "", os_detection: bool = False,
                    ports: str = "", udp: bool = False) -> tuple[list[dict[str, Any]], str]:
    args = ["-T4", "-oX", "-"]
    if ports:
        args.extend(["-p", str(ports)])
    elif top_ports and top_ports > 0:
        args.extend(["--top-ports", str(top_ports)])
    if udp:
        args.append("-sU")
    if service_detection:
        args.append("-sV")
    if os_detection:
        args.append("-O")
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


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def _service_name(port: int) -> str:
    from ...engine_ecosystem.engines.cli_base import service_for_port
    try:
        return service_for_port(port) or ""
    except Exception:
        return ""


async def run_masscan(binary: str, targets: list[str], *, ports: str = "1-1000",
                      rate: int = 1000, timeout: float = 180.0,
                      udp: bool = False) -> tuple[list[dict[str, Any]], str]:
    port_arg = str(ports or "1-1000")
    if udp and not port_arg.upper().startswith("U:"):
        port_arg = f"U:{port_arg}"
    args = [*[str(t).strip() for t in targets if str(t).strip()],
            "-p", port_arg, "--rate", str(max(1, int(rate or 1000))), "-oJ", "-"]
    rc, out, err = await run_engine_command("masscan", binary, args, timeout=max(30.0, timeout))
    from ...engine_ecosystem.engines.masscan_engine import _iter_json_objects
    hosts: dict[str, dict[str, Any]] = {}
    seen: set[tuple[str, int, str]] = set()
    for entry in _iter_json_objects(out or ""):
        ip = str(entry.get("ip") or entry.get("addr") or "").strip()
        if not ip:
            continue
        raw_ports = entry.get("ports") or []
        if isinstance(raw_ports, dict):
            raw_ports = [raw_ports]
        bucket = hosts.setdefault(ip, {"ports": [], "services": [], "details": []})
        for rp in raw_ports:
            if not isinstance(rp, dict):
                continue
            try:
                port = int(rp.get("port") or rp.get("portid") or 0)
            except (TypeError, ValueError):
                continue
            if port <= 0 or port > 65535:
                continue
            if str(rp.get("status") or rp.get("state") or "open").lower() != "open":
                continue
            protocol = str(
                rp.get("proto") or rp.get("protocol") or ("udp" if udp else "tcp")
            ).lower()
            key = (ip, port, protocol)
            if key in seen:
                continue
            seen.add(key)
            service = str(rp.get("service") or "").strip() or _service_name(port)
            bucket["ports"].append(port)
            if service:
                bucket["services"].append(service)
            bucket["details"].append({
                "port": port, "protocol": protocol, "state": "open", "service": service,
                "product": str(rp.get("product") or ""),
                "version": str(rp.get("version") or ""),
                "extrainfo": str(rp.get("reason") or ""),
            })
    rows: list[dict[str, Any]] = []
    for ip, bucket in hosts.items():
        found = sorted(set(bucket["ports"]))
        if not found:
            continue
        target = ip
        if len(targets) == 1:
            single = str(targets[0]).strip().lower()
            if single and not _is_ip_literal(single):
                target = single
        rows.append({
            "target": target, "ip": ip,
            "open_ports": found,
            "services": list(dict.fromkeys(bucket["services"])),
            "port_details": sorted(bucket["details"], key=lambda d: (d["port"], d["protocol"])),
        })
    note = "" if rc in (0, None) else f"masscan exited with code {rc}: {(err or out).strip()[:300]}"
    return rows, note


async def run_rustscan(binary: str, targets: list[str], *, timeout: float = 180.0) -> tuple[list[dict[str, Any]], str]:
    addresses = ",".join(str(t).strip() for t in targets if str(t).strip())
    args = ["-a", addresses, "-g"]
    rc, out, err = await run_engine_command("rustscan", binary, args, timeout=max(30.0, timeout))
    open_re = re.compile(r"\bOpen\s+([^\s:]+):(\d+)", re.IGNORECASE)
    grep_re = re.compile(r"^\s*(\S+)\s*->\s*\[([0-9,\s]+)\]")
    host_re = re.compile(r"Nmap scan report for\s+(\S+?)(?:\s+\(([^)]+)\))?\s*$")
    port_re = re.compile(r"^\s*(\d{1,5})/(tcp|udp)\s+open\s+(\S+)?\s*(.*)$", re.IGNORECASE)
    buckets: dict[str, dict[str, Any]] = {}
    seen: set[tuple[str, int, str]] = set()

    def add(name: str, ip: str, port: int, protocol: str, service: str = "", version: str = "") -> None:
        if port <= 0 or port > 65535:
            return
        key_name = name.strip().lower()
        if not key_name:
            return
        bucket = buckets.setdefault(key_name, {
            "ip": ip, "ports": [], "services": [], "details": [],
        })
        if ip and not bucket["ip"]:
            bucket["ip"] = ip
        key = (key_name, port, protocol)
        if key in seen:
            return
        seen.add(key)
        service = service or _service_name(port)
        bucket["ports"].append(port)
        if service:
            bucket["services"].append(service)
        bucket["details"].append({
            "port": port, "protocol": protocol, "state": "open", "service": service,
            "product": "", "version": version, "extrainfo": "",
        })

    current = ""
    current_ip = ""
    for line in (out or "").splitlines():
        text = line.strip()
        if not text:
            continue
        hm = host_re.search(text)
        if hm:
            token = hm.group(1).strip()
            ip_hint = (hm.group(2) or "").strip()
            current = token
            current_ip = ip_hint or (token if _is_ip_literal(token) else "")
            continue
        pm = port_re.match(line)
        if pm and current:
            add(current, current_ip, int(pm.group(1)), pm.group(2).lower(),
                service=str(pm.group(3) or "").strip(), version=str(pm.group(4) or "").strip())
            continue
        for match in open_re.finditer(text):
            host_token = match.group(1).strip().strip("[]")
            add(host_token, host_token if _is_ip_literal(host_token) else "", int(match.group(2)), "tcp")
        gm = grep_re.match(text)
        if gm:
            host_token = gm.group(1).strip().strip("[]")
            for raw_port in gm.group(2).split(","):
                raw_port = raw_port.strip()
                if raw_port.isdigit():
                    add(host_token, host_token if _is_ip_literal(host_token) else "",
                        int(raw_port), "tcp")
    rows: list[dict[str, Any]] = []
    for name, bucket in buckets.items():
        found = sorted(set(bucket["ports"]))
        if not found:
            continue
        target = name
        if len(targets) == 1 and _is_ip_literal(target):
            single = str(targets[0]).strip().lower()
            if single and not _is_ip_literal(single):
                target = single
        rows.append({
            "target": target, "ip": bucket["ip"] or (name if _is_ip_literal(name) else ""),
            "open_ports": found,
            "services": list(dict.fromkeys(bucket["services"])),
            "port_details": sorted(bucket["details"], key=lambda d: (d["port"], d["protocol"])),
        })
    note = "" if rc in (0, None) else f"rustscan exited with code {rc}: {(err or out).strip()[:300]}"
    return rows, note


async def run_zmap(binary: str, targets: list[str], *, port: int = 80,
                   timeout: float = 180.0) -> tuple[list[dict[str, Any]], str]:
    try:
        port = int(port)
    except (TypeError, ValueError):
        port = 80
    if port <= 0 or port > 65535:
        port = 80
    cleaned = [str(t).strip() for t in targets if str(t).strip()]
    args = ["-p", str(port), "-q", *cleaned]
    rc, out, err = await run_engine_command("zmap", binary, args, timeout=max(30.0, timeout))
    service = _service_name(port)
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in (out or "").splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        candidate = text.split(",")[0].strip().strip('"').strip("'")
        if not candidate:
            continue
        if not _is_ip_literal(candidate):
            parts = candidate.split()
            candidate = parts[0] if parts else ""
        if not _is_ip_literal(candidate):
            continue
        ip = str(ipaddress.ip_address(candidate))
        if ip in seen:
            continue
        seen.add(ip)
        rows.append({
            "target": ip, "ip": ip, "open_ports": [port],
            "services": [service] if service else [],
            "port_details": [{
                "port": port, "protocol": "tcp", "state": "open", "service": service,
                "product": "", "version": "", "extrainfo": "zmap response",
            }],
        })
    note = "" if rc in (0, None) else f"zmap exited with code {rc}: {(err or out).strip()[:300]}"
    return rows, note


_PEM_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.DOTALL)


async def run_openssl(binary: str, host: str, port: int, *, timeout: float = 12.0,
                      starttls: str = "") -> tuple[dict[str, Any], str]:
    args = ["s_client", "-connect", f"{host}:{port}", "-servername", host, "-showcerts"]
    if starttls:
        args.extend(["-starttls", str(starttls)])
    rc, out, err = await run_engine_command(
        "openssl", binary, args, input_text="", timeout=timeout + 15.0,
    )
    text = (out or "") + "\n" + (err or "")
    pem_blocks = _PEM_CERT_RE.findall(text)
    pem = ""
    der = b""
    if pem_blocks:
        pem = ("-----BEGIN CERTIFICATE-----" + pem_blocks[0]
               + "-----END CERTIFICATE-----\n")
        try:
            der = base64.b64decode("".join(pem_blocks[0].split()))
        except Exception:
            der = b""
    protocol = ""
    m = re.search(r"(?im)^\s*Protocol\s*:\s*(\S+)", text)
    if m:
        protocol = m.group(1)
    else:
        m = re.search(r"New,\s*([^,]+),\s*Cipher is", text)
        if m:
            protocol = m.group(1).strip()
    cipher = ""
    m = re.search(r"(?im)^\s*Cipher\s*:\s*(\S+)", text)
    if m:
        cipher = m.group(1)
    else:
        m = re.search(r"Cipher is\s+(\S+)", text)
        if m:
            cipher = m.group(1)
    verify = ""
    m = re.search(r"(?im)^\s*Verify return code:\s*(.+)$", text)
    if m:
        verify = m.group(1).strip()
    info = {
        "host": host, "port": port, "protocol": protocol, "cipher": cipher,
        "verify": verify, "pem": pem, "der": der, "raw": text[:4000],
        "chain_length": len(pem_blocks) or (1 if der else 0), "engine": "openssl",
    }
    note = "" if (der or rc in (0, None)) else f"openssl exited with code {rc}: {(err or out).strip()[:300]}"
    return info, note


_CURL_META = "__ENUMERATOR_CURL_META__"


async def run_curl(binary: str, url: str, *, timeout: float = 10.0,
                   follow_redirects: bool = True,
                   verify_tls: bool = False) -> tuple[dict[str, Any], str]:
    args = [
        "-sS", "-i", "-A", "Mozilla/5.0 (compatible; EnumeratorRecon/1.0)",
        "--max-time", str(max(1, int(timeout))),
        "-w", (f"\n{_CURL_META} %{{http_code}} %{{url_effective}} "
               "%{remote_ip} %{time_total} %{content_type}"),
    ]
    if follow_redirects:
        args.append("-L")
    if not verify_tls:
        args.append("-k")
    args.append(url)
    rc, out, err = await run_engine_command("curl", binary, args, timeout=timeout + 15.0)
    raw = out or ""
    meta = {"status": 0, "final_url": url, "host_ip": "", "time_ms": 0.0, "content_type": ""}
    marker = "\n" + _CURL_META + " "
    if marker in raw:
        body_text, _, meta_text = raw.rpartition(marker)
    else:
        body_text, meta_text = raw, ""
    if meta_text.strip():
        parts = meta_text.strip().split(None, 4)
        try:
            meta["status"] = int(parts[0])
        except (ValueError, IndexError):
            pass
        if len(parts) > 1 and parts[1]:
            meta["final_url"] = parts[1]
        if len(parts) > 2 and parts[2]:
            meta["host_ip"] = parts[2]
        if len(parts) > 3:
            try:
                meta["time_ms"] = round(float(parts[3]) * 1000.0, 2)
            except ValueError:
                pass
        if len(parts) > 4:
            meta["content_type"] = parts[4].strip()
    text = body_text.replace("\r\n", "\n").replace("\r", "\n")
    headers: dict[str, str] = {}
    cookies: list[str] = []
    redirects: list[dict[str, Any]] = []
    body = ""
    status = int(meta["status"] or 0)
    matches = list(re.finditer(r"(?m)^HTTP/\d(?:\.\d)?\s+(\d{3})[^\n]*$", text))
    if matches:
        last = matches[-1]
        status = int(last.group(1))
        header_start = last.end() + 1
        sep = text.find("\n\n", header_start)
        if sep == -1:
            header_text = text[header_start:]
            body = ""
        else:
            header_text = text[header_start:sep]
            body = text[sep + 2:]
        for line in header_text.split("\n"):
            if ":" not in line:
                continue
            k, _, v = line.partition(":")
            lk = k.strip().lower()
            val = v.strip()
            if not lk:
                continue
            if lk == "set-cookie":
                cookies.append(val)
            headers[lk] = val
        for idx_m, m in enumerate(matches[:-1]):
            nxt = matches[idx_m + 1].start()
            block = text[m.end() + 1:nxt]
            location = ""
            for line in block.split("\n"):
                if line.lower().startswith("location:"):
                    location = line.split(":", 1)[1].strip()
                    break
            redirects.append({"from": "", "to": location, "status": int(m.group(1))})
    title = ""
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", body[:200000])
    if m:
        title = re.sub(r"\s+", " ", m.group(1)).strip()[:200]
    server = headers.get("server", "")
    content_type = meta["content_type"] or headers.get("content-type", "")
    info = {
        "url": url, "final_url": meta["final_url"] or url, "status": status,
        "headers": headers, "cookies": "\n".join(cookies), "body": body[:200000],
        "title": title, "server": server, "content_type": content_type,
        "content_length": len(body), "redirects": redirects,
        "host_ip": meta["host_ip"], "time_ms": meta["time_ms"], "engine": "curl",
    }
    note = "" if rc in (0, None) else f"curl exited with code {rc}: {(err or out).strip()[:300]}"
    return info, note


async def run_nslookup(binary: str, host: str, record_types: list[str] | None = None,
                       *, timeout: float = 10.0) -> tuple[list[dict[str, Any]], str]:
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    notes: list[str] = []
    wanted = [str(t).upper() for t in (record_types or ["A"]) if str(t).strip()] or ["A"]
    for rtype in wanted:
        args = [f"-type={rtype}", str(host)]
        rc, out, err = await run_engine_command(
            "nslookup", binary, args, timeout=timeout + 5.0,
        )
        text = (out or "") + "\n" + (err or "")
        if rc not in (0, None) and not (out or "").strip():
            notes.append(f"nslookup exited with code {rc}: {(err or out).strip()[:300]}")
            continue
        lower = text.lower()
        idx = lower.find("answer:")
        if idx != -1:
            section = text[idx + len("answer:"):]
        else:
            m = re.search(r"(?im)^\s*name:\s*", text)
            section = text[m.start():] if m else ""
        if not section.strip():
            continue
        values: list[str] = []
        if rtype in ("A", "AAAA"):
            in_addresses = False
            for line in section.splitlines():
                stripped = line.strip()
                if not stripped:
                    continue
                if re.match(r"(?i)^address(es)?\s*:", stripped):
                    values.extend(stripped.split(":", 1)[1].strip().split())
                    in_addresses = True
                elif in_addresses and line[:1] in (" ", "\t"):
                    values.extend(stripped.split())
                else:
                    in_addresses = False
            parsed: list[str] = []
            for value in values:
                try:
                    addr = ipaddress.ip_address(value)
                except ValueError:
                    continue
                if rtype == "A" and addr.version != 4:
                    continue
                if rtype == "AAAA" and addr.version != 6:
                    continue
                parsed.append(str(addr))
            values = parsed
        else:
            for line in section.splitlines():
                s = line.strip()
                if not s:
                    continue
                m = re.search(r"(?i)\bnameserver\s*=\s*(\S+)", s)
                if m and rtype == "NS":
                    values.append(m.group(1).rstrip("."))
                    continue
                m = re.search(r"(?i)\bmail exchanger\s*=\s*(\S+)", s)
                if m and rtype == "MX":
                    pref = re.search(r"(?i)preference\s*=\s*(\d+)", s)
                    host_value = m.group(1).rstrip(".")
                    values.append(f"{pref.group(1)} {host_value}" if pref else host_value)
                    continue
                m = re.search(r"(?i)\bcanonical name\s*=\s*(\S+)", s)
                if m and rtype == "CNAME":
                    values.append(m.group(1).rstrip("."))
                    continue
                m = re.search(r"(?i)\btext\s*=\s*(.+)$", s)
                if m and rtype == "TXT":
                    values.append(m.group(1).strip().strip('"'))
                    continue
                m = re.search(r"(?i)(?:^|\s)name\s*=\s*(\S+)", s)
                if m and rtype in ("PTR", "CNAME", "SOA"):
                    values.append(m.group(1).rstrip("."))
                    continue
                m = re.match(r"(?i)^name:\s*(\S+)", s)
                if m and rtype == "PTR":
                    values.append(m.group(1).rstrip("."))
                    continue
            if rtype == "TXT" and not values:
                values = re.findall(r'"([^"]+)"', section)
        for value in values:
            value = str(value).strip()
            if not value:
                continue
            key = (rtype, value.lower())
            if key in seen:
                continue
            seen.add(key)
            rows.append({"host": host, "record_type": rtype, "value": value, "ttl": 0})
    return rows, "; ".join(notes)


async def run_netcat(binary: str, host: str, ports: list[int],
                     *, timeout: float = 5.0) -> tuple[list[dict[str, Any]], str]:
    rows: list[dict[str, Any]] = []
    notes: list[str] = []
    for port in ports:
        rc, out, err = await run_engine_command(
            "netcat", binary,
            ["-v", "-w", str(max(1, int(timeout))), str(host), str(int(port))],
            input_text="", timeout=max(5.0, timeout + 5.0),
        )
        text = (out or "") + "\n" + (err or "")
        opened = bool(re.search(r"(?i)open|succeeded|connected", text))
        banner = ""
        for line in (out or "").splitlines():
            line = line.strip()
            if line and not re.search(r"(?i)open|succeeded|connected", line):
                banner = line[:500]
                break
        if opened or banner:
            rows.append({"host": host, "port": int(port), "banner": banner, "open": True})
        elif rc not in (0, None):
            notes.append(f"netcat exited with code {rc}: {text.strip()[:200]}")
    return rows, "; ".join(notes[:3])


async def run_whatweb(binary: str, urls: list[str], *,
                      timeout: float = 20.0) -> tuple[list[dict[str, Any]], str]:
    args = ["--log-json=-", "--quiet", "--no-errors", *urls]
    rc, out, err = await run_engine_command(
        "whatweb", binary, args, timeout=max(15.0, timeout + 15.0),
    )
    rows: list[dict[str, Any]] = []
    for obj in _json_lines(out):
        target = str(obj.get("target") or "").strip()
        plugins = obj.get("plugins") if isinstance(obj.get("plugins"), dict) else {}
        version = ""
        for plugin in plugins.values():
            if isinstance(plugin, dict) and plugin.get("version"):
                version = str(plugin.get("version"))
                break
        rows.append({
            "target": target,
            "plugins": list(plugins),
            "plugin_data": plugins,
            "version": version,
            "raw": obj,
        })
    note = "" if rc in (0, None) else f"whatweb exited with code {rc}: {(err or out).strip()[:300]}"
    return rows, note


async def run_fping(binary: str, hosts: list[str], *, count: int = 3,
                    timeout: float = 10.0) -> tuple[list[dict[str, Any]], str]:
    args = ["-a", "-c", str(max(1, int(count))), *hosts]
    rc, out, err = await run_engine_command(
        "fping", binary, args, timeout=max(10.0, timeout + count * 2.0),
    )
    rows: list[dict[str, Any]] = []
    for line in (out or "").splitlines():
        text = line.strip()
        if not text:
            continue
        m = re.match(r"^(\S+)\s*:\s*(.*)$", text)
        if not m:
            continue
        host = m.group(1).strip().lower()
        rest = m.group(2)
        alive = "unreachable" not in rest.lower() and "unknown" not in rest.lower()
        stats = re.search(r"min/avg/max\s*=\s*([\d.]+)/([\d.]+)/([\d.]+)", rest)
        loss = re.search(r"(\d+(?:\.\d+)?)%", rest)
        rows.append({
            "host": host,
            "alive": alive,
            "min_ms": float(stats.group(1)) if stats else 0.0,
            "avg_ms": float(stats.group(2)) if stats else 0.0,
            "max_ms": float(stats.group(3)) if stats else 0.0,
            "loss": float(loss.group(1)) if loss else (0.0 if alive else 100.0),
        })
    note = "" if rc in (0, None) else f"fping exited with code {rc}: {(err or out).strip()[:300]}"
    return rows, note


async def run_hping3(binary: str, host: str, *, count: int = 3,
                     timeout: float = 10.0) -> tuple[list[dict[str, Any]], str]:
    args = ["-c", str(max(1, int(count))), host]
    rc, out, err = await run_engine_command(
        "hping3", binary, args, timeout=max(10.0, timeout + count * 2.0),
    )
    text = (out or "") + "\n" + (err or "")
    rows: list[dict[str, Any]] = []
    m = re.search(r"min/avg/max[^=]*=\s*([\d.]+)/([\d.]+)/([\d.]+)", text)
    if m:
        rows.append({
            "host": host, "min_ms": float(m.group(1)),
            "avg_ms": float(m.group(2)), "max_ms": float(m.group(3)),
            "alive": True,
        })
    note = "" if rc in (0, None) else f"hping3 exited with code {rc}: {(err or out).strip()[:300]}"
    return rows, note


async def run_nmap_host_times(binary: str, targets: list[str], *,
                              timeout: float = 120.0) -> tuple[list[dict[str, Any]], str]:
    rc, out, err = await run_engine_command(
        "nmap", binary, ["-sn", "-oX", "-", *targets], timeout=timeout + 30.0,
    )
    text = out or ""
    rows: list[dict[str, Any]] = []
    for block in re.findall(r"<host\b.*?</host>", text, re.DOTALL):
        up = '<status state="up"' in block
        ip_m = re.search(r'addr="([^"]+)"\s+addrtype="(?:ipv4|ipv6)"', block)
        ip = ip_m.group(1) if ip_m else ""
        host_m = re.search(r'<hostname name="([^"]+)"', block)
        host = (host_m.group(1).strip().lower() if host_m else ip)
        srtt_m = re.search(r'srtt="(\d+)"', block)
        srtt_ms = round(int(srtt_m.group(1)) / 1000.0, 2) if srtt_m else 0.0
        if host:
            rows.append({"host": host, "ip": ip, "alive": up, "rtt_ms": srtt_ms})
    note = "" if rc in (0, None) else f"nmap exited with code {rc}: {(err or out).strip()[:300]}"
    return rows, note


async def run_ffuf_vhost(binary: str, base_url: str, hostnames: list[str],
                         *, timeout: float = 6.0,
                         threads: int = 32) -> tuple[list[dict[str, Any]], str]:
    with tempfile.TemporaryDirectory(prefix="ffuf-vhost-") as tmp:
        wl = Path(tmp) / "hosts.txt"
        out_file = Path(tmp) / "result.json"
        wl.write_text("\n".join(hostnames) + "\n", encoding="utf-8")
        args = [
            "-u", base_url, "-H", "Host: FUZZ", "-w", str(wl),
            "-mc", "all", "-of", "json", "-o", str(out_file),
            "-s", "-t", str(max(1, int(threads))),
            "-timeout", str(max(1, int(timeout))),
        ]
        rc, out, err = await run_engine_command(
            "ffuf", binary, args, timeout=120.0,
        )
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
            name = str((item.get("input") or {}).get("FUZZ") or "").strip().lower()
            if not name:
                continue
            rows.append({
                "host": name,
                "url": str(item.get("url") or base_url),
                "status": item.get("status"),
                "length": item.get("length"),
                "content_type": str(item.get("content_type") or ""),
            })
    note = "" if rc in (0, None) else f"ffuf exited with code {rc}: {(err or out).strip()[:300]}"
    return rows, note


async def run_enum_tool(engine_id: str, binary: str, target: str, *,
                        timeout: float = 15.0,
                        settings: dict[str, Any] | None = None) -> tuple[list[dict[str, Any]], str]:
    """Run one network enumeration CLI tool and return normalized output rows."""
    cfg = settings or {}
    community = str(cfg.get("community") or "public")
    base_dn = str(cfg.get("base_dn") or "")
    args_map: dict[str, list[str]] = {
        "smbclient": ["-L", f"//{target}", "-N"],
        "enum4linux-ng": ["-A", target],
        "snmpwalk": ["-v2c", "-c", community, "-t", str(max(1, int(timeout))), target],
        "ldapsearch": [
            "-x", "-H", f"ldap://{target}", "-s", "base",
            "-b", base_dn or f"dc={target.replace('.', ',dc=')}",
            "-l", str(max(1, int(timeout))),
        ],
        "rpcclient": ["-U", "", "-N", target, "-c", "enumdomusers"],
        "rpcinfo": ["-p", target],
        "mysql": ["-h", target, "--connect-timeout=5", "-N", "-e", "SELECT VERSION();"],
        "psql": ["-h", target, "-U", "postgres", "-w", "-t", "-c", "SELECT version();"],
        "mongosh": [f"mongodb://{target}:27017", "--quiet", "--eval", "db.version()"],
        "redis-cli": ["-h", target, "-t", "5", "INFO", "server"],
        "ssh-audit": [target],
        "rdp-sec-check": [target],
    }
    args = args_map.get(engine_id)
    if args is None:
        return [], f"{engine_id}: no command mapping"
    rc, out, err = await run_engine_command(
        engine_id, binary, args, timeout=max(15.0, timeout + 10.0),
    )
    text = (out or "") + "\n" + (err or "")
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in text.splitlines():
        raw = line.strip()
        if not raw or raw in seen:
            continue
        seen.add(raw)
        key = ""
        value = raw
        if " = " in raw:
            key, _, value = raw.partition(" = ")
            key = key.strip()
        elif ": " in raw and not raw.startswith(("[+]", "[-]", "[*]")):
            head, _, rest = raw.partition(": ")
            if re.match(r"^[A-Za-z0-9_.\- ]{1,40}$", head):
                key = head.strip()
                value = rest.strip()
        if engine_id == "smbclient" and re.match(r"^Disk\|", raw):
            parts = raw.split("|")
            key = "share"
            value = parts[1] if len(parts) > 1 else raw
        if engine_id == "rpcclient":
            m = re.search(r"user:\[([^\]]+)\]", raw)
            if m:
                key = "user"
                value = m.group(1)
        if engine_id == "redis-cli" and ":" in raw:
            k, _, v = raw.partition(":")
            key, value = k.strip(), v.strip()
        rows.append({
            "target": target, "engine": engine_id,
            "key": key[:120], "value": value[:1000], "line": raw[:2000],
        })
    note = "" if rc in (0, None) else f"{engine_id} exited with code {rc}: {(err or out).strip()[:300]}"
    return rows, note
