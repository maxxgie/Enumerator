"""Subdomain discovery — passive (crt.sh) + active (brute-force) + permutation."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx

DEFAULT_WORDLIST = [
    "www", "api", "dev", "staging", "stage", "test", "qa", "uat",
    "cdn", "static", "assets", "img", "images", "media", "files",
    "shop", "store", "blog", "mail", "smtp", "imap", "webmail",
    "vpn", "admin", "portal", "dashboard", "app", "apps",
    "auth", "login", "sso", "oauth", "pay", "payment", "billing",
    "docs", "doc", "support", "help", "status", "monitor",
    "git", "gitlab", "jenkins", "ci", "build", "repo",
    "m", "mobile", "beta", "demo", "sandbox", "internal",
    "intranet", "extranet", "partner", "partners", "secure",
]


def _load_wordlist(path: str | Path | None) -> list[str]:
    if not path:
        return list(DEFAULT_WORDLIST)
    p = Path(path)
    if not p.exists():
        return list(DEFAULT_WORDLIST)
    words = [w.strip() for w in p.read_text(encoding="utf-8").splitlines() if w.strip()]
    return words or list(DEFAULT_WORDLIST)


async def passive_crtsh(root: str, audit, timeout: float = 20.0) -> set[str]:
    """Query crt.sh Certificate Transparency logs for subdomains."""
    out: set[str] = set()
    url = f"https://crt.sh/?q=%25.{root}&output=json"
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.get(url)
            if resp.status_code == 200:
                for entry in resp.json():
                    name = (entry.get("name_value") or "").strip()
                    for line in name.split("\n"):
                        line = line.strip().lstrip("*.").lower()
                        if line.endswith(root) and line != root:
                            out.add(line)
        audit.write("passive_crtsh", root=root, found=len(out))
    except Exception as exc:  # noqa: BLE001
        audit.write("passive_crtsh_error", root=root, error=str(exc))
    return out


async def active_bruteforce(root: str, wordlist: list[str], resolver, audit) -> set[str]:
    """Resolve candidate prefixes against the root via async DNS."""
    out: set[str] = set()
    sem = asyncio.Semaphore(resolver.concurrency)

    async def check(prefix: str) -> None:
        host = f"{prefix}.{root}"
        async with sem:
            if await resolver.resolves(host):
                out.add(host)

    await asyncio.gather(*(check(w) for w in wordlist))
    audit.write("active_bruteforce", root=root, found=len(out), tried=len(wordlist))
    return out


async def passive_anubis(root: str, audit, timeout: float = 20.0) -> set[str]:
    """jldc.me (Anubis) passive DNS."""
    out: set[str] = set()
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.get(f"https://jldc.me/anubis/subdomains/{root}")
            if resp.status_code == 200:
                for line in resp.text.splitlines():
                    line = line.strip().lower()
                    if line.endswith(root) and line != root:
                        out.add(line)
        audit.write("passive_anubis", root=root, found=len(out))
    except Exception as exc:  # noqa: BLE001
        audit.write("passive_anubis_error", root=root, error=str(exc))
    return out


async def passive_rapiddns(root: str, audit, timeout: float = 20.0) -> set[str]:
    """RapidDNS passive discovery."""
    out: set[str] = set()
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.get(f"https://rapiddns.io/subdomain/{root}?full=1")
            if resp.status_code == 200:
                import re
                for m in re.findall(r"([a-z0-9.\-]+\." + re.escape(root) + r")", resp.text.lower()):
                    out.add(m)
        audit.write("passive_rapiddns", root=root, found=len(out))
    except Exception as exc:  # noqa: BLE001
        audit.write("passive_rapiddns_error", root=root, error=str(exc))
    return out


async def passive_bufferover(root: str, audit, timeout: float = 20.0) -> set[str]:
    """BufferOver passive DNS (keyless endpoint)."""
    out: set[str] = set()
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.get(f"https://dns.bufferover.run/dns?q=*.{root}")
            if resp.status_code == 200:
                for entry in resp.json().get("FDNS_A", []):
                    host = entry.split(",")[-1].strip().lower()
                    if host.endswith(root) and host != root:
                        out.add(host)
        audit.write("passive_bufferover", root=root, found=len(out))
    except Exception as exc:  # noqa: BLE001
        audit.write("passive_bufferover_error", root=root, error=str(exc))
    return out


async def passive_wayback(root: str, audit, timeout: float = 20.0) -> set[str]:
    """Wayback Machine URL discovery."""
    out: set[str] = set()
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.get(
                f"http://web.archive.org/cdx/search/cdx?url=*.{root}&output=text"
                f"&fl=original&collapse=urlkey")
            if resp.status_code == 200:
                import re
                for m in re.findall(r"([a-z0-9.\-]+\." + re.escape(root) + r")", resp.text.lower()):
                    out.add(m)
        audit.write("passive_wayback", root=root, found=len(out))
    except Exception as exc:  # noqa: BLE001
        audit.write("passive_wayback_error", root=root, error=str(exc))
    return out


def permutations(names: set[str]) -> set[str]:
    """Generate common alteration variants from known names."""
    out: set[str] = set()
    prefixes = ["dev", "staging", "test", "qa", "uat", "beta", "demo"]
    suffixes = ["-staging", "-dev", "-test", "-qa", "-prod", "-internal"]
    for name in names:
        out.add(name)
        first = name.split(".")[0]
        rest = name[len(first):]
        for p in prefixes:
            out.add(f"{p}-{name}")
            out.add(f"{p}{rest}")
        for s in suffixes:
            out.add(f"{first}{s}{rest}")
    return out


def mutate(names: set[str]) -> set[str]:
    """Character-replacement and number-variation mutation engine."""
    out: set[str] = set()
    for name in names:
        first = name.split(".")[0]
        rest = name[len(first):]
        out.add(name)
        for i, ch in enumerate(first):
            if ch.isalpha():
                out.add(f"{first[:i]}{ch}0{first[i+1:]}{rest}")
                out.add(f"{first[:i]}{ch}1{first[i+1:]}{rest}")
        out.add(f"{first}01{rest}")
        out.add(f"{first}02{rest}")
    return out


ENV_PREFIXES = ["dev", "staging", "stage", "test", "qa", "uat", "beta",
                "production", "prod", "old", "backup", "bak"]


def environment_discovery(root: str) -> set[str]:
    """Generate environment-class subdomains for a root."""
    return {f"{p}.{root}" for p in ENV_PREFIXES}


async def recursive_discovery(names: set[str], resolver, audit,
                              *, max_depth: int = 2, cap: int = 500) -> set[str]:
    """Discover deeper subdomains under found names, bounded by depth and cap."""
    out: set[str] = set()
    seen: set[str] = set(names)
    frontier: set[str] = set(names)
    sem = asyncio.Semaphore(resolver.concurrency)

    async def check(host: str) -> None:
        async with sem:
            if await resolver.resolves(host):
                out.add(host)

    for _ in range(max(0, max_depth)):
        candidates: set[str] = set()
        for name in frontier:
            first = name.split(".")[0]
            rest = name[len(first):]
            for word in DEFAULT_WORDLIST:
                candidates.add(f"{word}{rest}")
        candidates -= seen
        if not candidates:
            break
        if len(candidates) > cap:
            candidates = set(sorted(candidates)[:cap])
        await asyncio.gather(*(check(h) for h in candidates))
        seen |= candidates
        frontier = out & candidates
        if not frontier:
            break
    audit.write("recursive_discovery", found=len(out))
    return out


async def _gather_passive(root: str, audit) -> set[str]:
    """Run all passive OSINT sources concurrently and merge."""
    results = await asyncio.gather(
        passive_crtsh(root, audit),
        passive_anubis(root, audit),
        passive_rapiddns(root, audit),
        passive_bufferover(root, audit),
        passive_wayback(root, audit),
        return_exceptions=True,
    )
    merged: set[str] = set()
    for r in results:
        if isinstance(r, set):
            merged |= r
    return merged


async def discover(root: str, cfg: dict, resolver, audit) -> set[str]:
    root = root.lower().strip().rstrip(".")
    settings = cfg.get("settings", {})
    passive_only = settings.get("passive_only", False)
    recursive = settings.get("recursive", False)

    passive = await _gather_passive(root, audit)
    degraded = not passive and not passive_only

    wordlist = _load_wordlist(settings.get("wordlist_file"))
    active: set[str] = set()
    if not passive_only:
        active = await active_bruteforce(root, wordlist, resolver, audit)

    merged = passive | active
    if active:
        merged |= permutations(active)
        merged |= mutate(active)
    merged |= environment_discovery(root)

    if recursive and merged:
        merged |= await recursive_discovery(
            merged, resolver, audit,
            max_depth=int(settings.get("recursive_depth", 2)),
            cap=int(settings.get("recursive_cap", 500)))

    merged = {h for h in merged if h.endswith(root)}
    audit.write("discover_done", root=root, total=len(merged),
                passive=len(passive), active=len(active), degraded=degraded)
    return merged