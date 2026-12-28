"""Network subsection capability runners.

Each runner resolves the recommended engine for its capability through
``recon_engine_bridge``, uses it when it is installed, and falls back to a
built-in implementation. Findings and records are persisted through the
Recorder so the Network workspace views show live data.
"""

from __future__ import annotations

import asyncio
import re
import socket
import time
from collections.abc import AsyncIterator
from typing import Any

import httpx

from ...core.hostname import valid_hostname
from ...version import USER_AGENT
from . import recon_engine_bridge as rb
from .recon_capabilities import (
    DEFAULT_PORTS,
    PORT_SERVICES,
    Recorder,
    _detect_technologies,
    _dns_query,
    _host_of,
    _is_ip,
    _parse_der_cert,
    _peer_certificate,
    _probe_port,
    _redact_headers,
    _resolve_ips,
    _scheme_urls,
    _split_list,
)


def _ports_from_settings(settings: dict, default: str = DEFAULT_PORTS) -> list[int]:
    ports: list[int] = []
    for item in _split_list(settings.get("ports"), default):
        try:
            port = int(item)
        except ValueError:
            continue
        if 0 < port < 65536 and port not in ports:
            ports.append(port)
    return ports or [80, 443]


def _prepare_targets(rec: Recorder, targets: list[str]) -> list[str]:
    hosts: list[str] = []
    for tgt in targets:
        host = _host_of(tgt)
        if not host:
            continue
        rec.upsert_target(
            host,
            "ip" if _is_ip(host) else ("subdomain" if host.count(".") > 1 else "domain"),
        )
        if host not in hosts:
            hosts.append(host)
    return hosts


def _service_for(port: int, fallback: str = "unknown") -> str:
    return PORT_SERVICES.get(int(port or 0), fallback)


async def _stream_port_rows(rec: Recorder, rows: list[dict], *, source: str,
                            kind: str = "port") -> AsyncIterator[dict]:
    for row in rows:
        name = str(row.get("target") or "").strip().lower()
        if not name:
            continue
        ip = str(row.get("ip") or "")
        ports = [int(p) for p in (row.get("open_ports") or [])]
        services = [str(s) for s in (row.get("services") or [])]
        rec.upsert_target(
            name,
            "ip" if _is_ip(name) else ("subdomain" if name.count(".") > 1 else "domain"),
        )
        if ip and ip != name:
            rec.upsert_target(ip, "ip")
            rec.relate("domain", name, "ip", ip, "resolves_to")
        details_list = row.get("port_details") or []
        for detail in details_list:
            try:
                port = int(detail.get("port") or 0)
            except (TypeError, ValueError):
                continue
            if port <= 0:
                continue
            protocol = str(detail.get("protocol") or "tcp")
            service = str(detail.get("service") or "") or _service_for(port)
            full_version = " ".join(
                x for x in (
                    str(detail.get("product") or ""),
                    str(detail.get("version") or ""),
                    str(detail.get("extrainfo") or ""),
                ) if x
            ).strip()
            rec.relate("ip", ip or name, "service", f"{ip or name}:{port}", "has_service")
            try:
                rec.db.record_port_scan(
                    rec.program_id, name, ip or name, port, protocol=protocol,
                    state="open", service=service, version=full_version,
                )
                rec.db.record_port_observation(
                    rec.program_id, name, ip or name, port, protocol=protocol,
                    service=service, banner=full_version, version=full_version,
                    source=rec.cap_id, raw_data=detail,
                )
                rec.db.record_network_service(
                    rec.program_id, name, ip or name, port, protocol=protocol,
                    service=service, version=full_version, confidence=90,
                    source=rec.cap_id,
                )
            except Exception:
                pass
            yield {"event": "finding", "data": rec.finding(
                f"{ip or name}:{port}", kind=kind, target=name, source=source,
                confidence=0.9,
                details={
                    "host": name, "ip": ip, "port": port, "protocol": protocol,
                    "service": service, "version": full_version, "status": "open",
                    "engine": source,
                },
                summary=f"{name} {ip or name}:{port} {service} {full_version} ({source})".strip(),
            )}
        try:
            rec.db.record_ip_asset(
                rec.program_id, ip or name, ports=ports, services=services,
                source=rec.cap_id,
            )
        except Exception:
            pass
        if not details_list:
            yield {"event": "finding", "data": rec.finding(
                ip or name, kind=kind, target=name, source=source, confidence=0.7,
                details={
                    "host": name, "ip": ip, "ports": ports, "services": services,
                    "engine": source,
                },
                summary=f"{name} ({ip}) discovered by {source}",
            )}


def _udp_probe(ip: str, port: int, timeout: float) -> bool:
    payloads = {
        53: b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01",
        123: b"\x1b" + b"\x00" * 47,
        161: b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04\x12\x34\x56\x78"
             b"\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00",
    }
    data = payloads.get(port, b"\x00")
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(data, (ip, port))
            reply, _addr = sock.recvfrom(2048)
            return bool(reply)
    except Exception:
        return False


async def _fetch_http(url: str, timeout: float) -> dict[str, Any] | None:
    try:
        async with httpx.AsyncClient(
            timeout=timeout, follow_redirects=True, verify=False,
            headers={"User-Agent": USER_AGENT},
        ) as client:
            resp = await client.get(url)
    except Exception:
        return None
    headers = _redact_headers(dict(resp.headers))
    body = resp.text[:200000] if resp.text else ""
    title = ""
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", body)
    if m:
        title = re.sub(r"\s+", " ", m.group(1)).strip()[:200]
    return {
        "url": str(resp.url), "status": resp.status_code, "headers": headers,
        "body": body, "title": title, "server": headers.get("server", ""),
        "content_type": headers.get("content-type", ""),
        "cookies": "\n".join(resp.headers.get_list("set-cookie")),
    }


def _engine_header_version(server: str) -> str:
    m = re.search(r"(?i)([a-z0-9_\-]+)/([0-9][0-9a-z\.\-_]*)", server or "")
    if m:
        return f"{m.group(1)} {m.group(2)}"
    return (server or "").strip()


# ---------------------------------------------------------------------------
# UDP port discovery


async def _run_udp_port_discovery(rec: Recorder, targets: list[str],
                                  settings: dict) -> AsyncIterator[dict]:
    ports = _ports_from_settings(
        settings, "53,67,68,69,123,137,138,161,162,500,514,1900,4500,5353",
    )
    timeout = float(settings.get("timeout") or 3)
    concurrency = max(1, int(settings.get("concurrency") or 32))
    engine_id, engine_bin, notes = rb.resolve_recon_engine("udp-port-discovery", settings)
    for note in notes:
        yield rec.log_event(note)
    hosts = _prepare_targets(rec, targets)
    port_text = ",".join(str(p) for p in ports)
    if engine_id == "nmap" and engine_bin:
        yield rec.log_event(f"Scanning {len(hosts)} host(s) for UDP ports with nmap")
        rows, note = await rb.run_nmap(
            engine_bin, hosts, timeout=max(30.0, timeout * 10), top_ports=0,
            service_detection=True, ports=port_text, udp=True,
        )
        if note:
            yield rec.log_event(note)
        count = 0
        async for ev in _stream_port_rows(rec, rows, source="nmap", kind="udp_port"):
            if ev.get("event") == "finding":
                count += 1
            yield ev
        if count:
            yield rec.log_event(f"nmap returned {count} UDP port result(s).")
            return
        yield rec.log_event("nmap returned no UDP ports; using built-in UDP probes.")
    if engine_id == "masscan" and engine_bin:
        yield rec.log_event(f"Scanning {len(hosts)} host(s) for UDP ports with masscan")
        rows, note = await rb.run_masscan(
            engine_bin, hosts, ports=port_text, udp=True,
            timeout=max(30.0, timeout * 10),
        )
        if note:
            yield rec.log_event(note)
        count = 0
        async for ev in _stream_port_rows(rec, rows, source="masscan", kind="udp_port"):
            if ev.get("event") == "finding":
                count += 1
            yield ev
        if count:
            yield rec.log_event(f"masscan returned {count} UDP port result(s).")
            return
        yield rec.log_event("masscan returned no UDP ports; using built-in UDP probes.")
    if engine_id == "unicornscan" and engine_bin:
        rows: list[dict[str, Any]] = []
        for host in hosts:
            _rc, out, err = await rb.run_engine_command(
                "unicornscan", engine_bin, ["-mU", f"{host}:{port_text}"],
                timeout=max(30.0, timeout * 10),
            )
            text = (out or "") + "\n" + (err or "")
            found: list[int] = []
            for line in text.splitlines():
                m = re.search(r"UDP\s+open\s+([^\s:]+):(\d+)", line)
                if m and int(m.group(2)) not in found:
                    found.append(int(m.group(2)))
            if found:
                rows.append({
                    "target": host, "ip": host if _is_ip(host) else "",
                    "open_ports": found,
                    "services": [_service_for(p) for p in found],
                    "port_details": [{
                        "port": p, "protocol": "udp", "state": "open",
                        "service": _service_for(p), "product": "", "version": "",
                        "extrainfo": "",
                    } for p in found],
                })
        count = 0
        async for ev in _stream_port_rows(rec, rows, source="unicornscan", kind="udp_port"):
            if ev.get("event") == "finding":
                count += 1
            yield ev
        if count:
            yield rec.log_event(f"unicornscan returned {count} UDP port result(s).")
            return
        yield rec.log_event("unicornscan returned no UDP ports; using built-in UDP probes.")
    sem = asyncio.Semaphore(concurrency)
    found_total = 0
    for host in hosts:
        ips = [host] if _is_ip(host) else await _resolve_ips(host, timeout=timeout)
        for ip in ips[:5]:
            rec.upsert_target(ip, "ip")
            open_ports: list[int] = []

            async def probe(port: int, ip: str = ip) -> tuple[int, bool]:
                async with sem:
                    ok = await asyncio.to_thread(_udp_probe, ip, port, timeout)
                return port, ok

            tasks = [asyncio.create_task(probe(p)) for p in ports]
            for fut in asyncio.as_completed(tasks):
                port, ok = await fut
                if not ok:
                    continue
                service = _service_for(port)
                open_ports.append(port)
                found_total += 1
                rec.relate("ip", ip, "service", f"{ip}:{port}/udp", "has_service")
                try:
                    rec.db.record_port_observation(
                        rec.program_id, host, ip, port, protocol="udp",
                        service=service, banner="", version="",
                        source=rec.cap_id, raw_data={"engine": "builtin"},
                    )
                    rec.db.record_network_service(
                        rec.program_id, host, ip, port, protocol="udp",
                        service=service, version="", confidence=60,
                        source=rec.cap_id,
                    )
                except Exception:
                    pass
                yield {"event": "finding", "data": rec.finding(
                    f"{ip}:{port}/udp", kind="udp_port", target=host,
                    source=rec.cap_id, confidence=0.7,
                    details={
                        "host": host, "ip": ip, "port": port, "protocol": "udp",
                        "service": service, "status": "open", "engine": "builtin",
                    },
                    summary=f"UDP {host} {ip}:{port} responded ({service})",
                )}
            if open_ports:
                try:
                    rec.db.record_ip_asset(
                        rec.program_id, ip, ports=open_ports,
                        services=[_service_for(p) for p in open_ports],
                        source=rec.cap_id,
                    )
                except Exception:
                    pass
    if not found_total:
        yield rec.log_event("No open UDP ports responded.")


# ---------------------------------------------------------------------------
# Service / version detection


async def _run_version_detection(rec: Recorder, targets: list[str],
                                 settings: dict) -> AsyncIterator[dict]:
    schemes = _split_list(settings.get("schemes"), "https,http") or ["https"]
    timeout = float(settings.get("timeout") or 8)
    ports = _ports_from_settings(settings, "21,22,25,80,110,143,443,445,3306,3389,5432,8080")
    engine_id, engine_bin, notes = rb.resolve_recon_engine("version-detection", settings)
    for note in notes:
        yield rec.log_event(note)
    hosts = _prepare_targets(rec, targets)
    urls: list[str] = []
    for tgt in targets:
        if "://" in tgt:
            urls.append(tgt.strip())
        else:
            urls.extend(_scheme_urls(tgt, schemes))
    if engine_id == "nmap" and engine_bin:
        yield rec.log_event(f"Running nmap -sV version detection on {len(hosts)} host(s)")
        rows, note = await rb.run_nmap(
            engine_bin, hosts, timeout=max(30.0, timeout * 10), top_ports=0,
            service_detection=True, ports=",".join(str(p) for p in ports),
            scripts=str(settings.get("scripts") or ""),
        )
        if note:
            yield rec.log_event(note)
        count = 0
        async for ev in _stream_port_rows(rec, rows, source="nmap", kind="service_version"):
            if ev.get("event") == "finding":
                count += 1
            yield ev
        if count:
            yield rec.log_event(f"nmap returned {count} service version result(s).")
            return
        yield rec.log_event("nmap returned no versions; using built-in header analysis.")
    if engine_id == "httpx" and engine_bin:
        yield rec.log_event(f"Detecting service versions with httpx on {len(urls)} URL(s)")
        rows, note = await rb.run_httpx(engine_bin, urls, timeout=timeout, tech=True)
        if note:
            yield rec.log_event(note)
        count = 0
        for row in rows:
            url = str(row.get("final_url") or row.get("url") or "")
            host = str(row.get("host") or _host_of(url) or "")
            if not url or not host:
                continue
            headers = _redact_headers(row.get("headers") or {})
            techs = list(row.get("technologies") or [])
            for tech in _detect_technologies(headers, ""):
                if tech["name"] not in techs:
                    techs.append(tech["name"])
            server = str(row.get("server") or headers.get("server", ""))
            version = _engine_header_version(server)
            count += 1
            try:
                rec.db.add_web_url(
                    rec.program_id, url, method="GET",
                    status=int(row.get("status") or 0) if str(row.get("status") or "").isdigit() else 0,
                    content_type=str(row.get("content_type") or headers.get("content-type", "")),
                    depth=0, headers=headers, body="", source=rec.cap_id,
                )
                rec.db.record_tech_hit(
                    rec.program_id, host, techs[0] if techs else (server or "http"),
                    version, source=rec.cap_id, confidence=0.75,
                )
            except Exception:
                pass
            yield {"event": "finding", "data": rec.finding(
                url, kind="service_version", target=host, source="httpx",
                confidence=0.85,
                details={
                    "host": host, "url": url, "status": row.get("status"),
                    "server": server, "version": version,
                    "title": row.get("title") or "",
                    "content_type": row.get("content_type") or "",
                    "technologies": techs, "engine": "httpx",
                },
                summary=f"{url} {version or server or 'HTTP'} (httpx)",
            )}
        if count:
            yield rec.log_event(f"httpx detected {count} service version(s).")
            return
        yield rec.log_event("httpx returned no versions; using built-in header analysis.")
    if engine_id == "whatweb" and engine_bin:
        yield rec.log_event(f"Detecting service versions with whatweb on {len(urls)} URL(s)")
        rows, note = await rb.run_whatweb(engine_bin, urls, timeout=timeout)
        if note:
            yield rec.log_event(note)
        count = 0
        for row in rows:
            url = str(row.get("target") or "")
            host = _host_of(url)
            if not url or not host:
                continue
            count += 1
            plugins = list(row.get("plugins") or [])
            for name in plugins:
                try:
                    rec.db.record_tech_hit(rec.program_id, host, name, "", source="whatweb", confidence=0.8)
                except Exception:
                    pass
            yield {"event": "finding", "data": rec.finding(
                url, kind="service_version", target=host, source="whatweb",
                confidence=0.85,
                details={
                    "host": host, "url": url, "version": row.get("version") or "",
                    "plugins": plugins, "plugin_data": row.get("plugin_data") or {},
                    "engine": "whatweb",
                },
                summary=f"{url} {row.get('version') or ', '.join(plugins[:4])} (whatweb)",
            )}
        if count:
            yield rec.log_event(f"whatweb detected {count} service(s).")
            return
        yield rec.log_event("whatweb returned no versions; using built-in header analysis.")
    count = 0
    for url in urls:
        info = await _fetch_http(url, timeout)
        if not info:
            yield rec.log_event(f"{url} unreachable")
            continue
        host = _host_of(info["url"])
        if not host:
            continue
        headers = info["headers"]
        server = info["server"]
        version = _engine_header_version(server)
        techs = [t["name"] for t in _detect_technologies(headers, info["body"])]
        count += 1
        try:
            rec.db.add_web_url(
                rec.program_id, info["url"], method="GET", status=info["status"],
                content_type=info["content_type"], depth=0, headers=headers,
                body=info["body"][:50000], source=rec.cap_id,
            )
        except Exception:
            pass
        for name in techs:
            try:
                rec.db.record_tech_hit(rec.program_id, host, name, "", source=rec.cap_id, confidence=0.7)
            except Exception:
                pass
        yield {"event": "finding", "data": rec.finding(
            info["url"], kind="service_version", target=host, source=rec.cap_id,
            confidence=0.75,
            details={
                "host": host, "url": info["url"], "status": info["status"],
                "server": server, "version": version, "title": info["title"],
                "content_type": info["content_type"], "technologies": techs,
                "engine": "builtin",
            },
            summary=f"{info['url']} {version or server or 'HTTP'}",
        )}
    if not count:
        yield rec.log_event("No service versions detected.")


# ---------------------------------------------------------------------------
# Banner grabbing


async def _run_banner_grab(rec: Recorder, targets: list[str],
                           settings: dict) -> AsyncIterator[dict]:
    schemes = _split_list(settings.get("schemes"), "https,http") or ["https"]
    timeout = float(settings.get("timeout") or 3)
    ports = _ports_from_settings(settings, DEFAULT_PORTS)
    engine_id, engine_bin, notes = rb.resolve_recon_engine("banner-grabbing", settings)
    for note in notes:
        yield rec.log_event(note)
    hosts = _prepare_targets(rec, targets)
    urls: list[str] = []
    for tgt in targets:
        if "://" in tgt:
            urls.append(tgt.strip())
        else:
            urls.extend(_scheme_urls(tgt, schemes))
    if engine_id == "nmap" and engine_bin:
        yield rec.log_event(f"Collecting banners with nmap on {len(hosts)} host(s)")
        rows, note = await rb.run_nmap(
            engine_bin, hosts, timeout=max(30.0, timeout * 10), top_ports=0,
            service_detection=True, ports=",".join(str(p) for p in ports),
        )
        if note:
            yield rec.log_event(note)
        count = 0
        async for ev in _stream_port_rows(rec, rows, source="nmap", kind="banner"):
            if ev.get("event") == "finding":
                count += 1
            yield ev
        if count:
            yield rec.log_event(f"nmap returned {count} banner result(s).")
            return
        yield rec.log_event("nmap returned no banners; using built-in TCP probes.")
    if engine_id == "netcat" and engine_bin:
        yield rec.log_event(f"Collecting banners with netcat on {len(hosts)} host(s)")
        count = 0
        for host in hosts:
            rows, note = await rb.run_netcat(engine_bin, host, ports, timeout=min(timeout, 5))
            if note:
                yield rec.log_event(note)
            for row in rows:
                port = int(row.get("port") or 0)
                banner = str(row.get("banner") or "")
                if port <= 0:
                    continue
                count += 1
                service = _service_for(port)
                try:
                    rec.db.record_port_observation(
                        rec.program_id, host, host, port, protocol="tcp",
                        service=service, banner=banner, version="",
                        source=rec.cap_id, raw_data=row,
                    )
                    rec.db.record_network_service(
                        rec.program_id, host, host, port, protocol="tcp",
                        service=service, version="", confidence=75,
                        source=rec.cap_id,
                    )
                except Exception:
                    pass
                yield {"event": "finding", "data": rec.finding(
                    f"{host}:{port}", kind="banner", target=host, source="netcat",
                    confidence=0.8,
                    details={"host": host, "port": port, "service": service,
                             "banner": banner, "engine": "netcat"},
                    summary=f"{host}:{port} banner: {banner[:120]}" if banner else f"{host}:{port} open",
                )}
        if count:
            yield rec.log_event(f"netcat returned {count} banner result(s).")
            return
        yield rec.log_event("netcat returned no banners; using built-in TCP probes.")
    if engine_id == "httpx" and engine_bin:
        rows, note = await rb.run_httpx(engine_bin, urls, timeout=max(1, int(timeout)), tech=False)
        if note:
            yield rec.log_event(note)
        count = 0
        for row in rows:
            url = str(row.get("final_url") or row.get("url") or "")
            host = str(row.get("host") or _host_of(url) or "")
            if not url or not host:
                continue
            headers = _redact_headers(row.get("headers") or {})
            banner = " | ".join(
                x for x in (
                    str(row.get("server") or headers.get("server", "")),
                    str(row.get("title") or ""),
                ) if x
            )
            count += 1
            yield {"event": "finding", "data": rec.finding(
                url, kind="banner", target=host, source="httpx", confidence=0.85,
                details={"host": host, "url": url, "banner": banner or url,
                         "headers": headers, "engine": "httpx"},
                summary=f"{url} banner: {banner[:120]}",
            )}
        if count:
            yield rec.log_event(f"httpx returned {count} HTTP banner(s).")
            return
        yield rec.log_event("httpx returned no banners; using built-in TCP probes.")
    if engine_id == "curl" and engine_bin:
        count = 0
        for url in urls:
            info, note = await rb.run_curl(
                engine_bin, url, timeout=max(1, timeout), follow_redirects=False,
            )
            if note:
                yield rec.log_event(note)
            host = _host_of(str(info.get("final_url") or url))
            if not host:
                continue
            headers = _redact_headers(info.get("headers") or {})
            banner = " | ".join(
                x for x in (
                    str(info.get("server") or headers.get("server", "")),
                    str(info.get("title") or ""),
                ) if x
            )
            if not banner and not info.get("status"):
                continue
            count += 1
            yield {"event": "finding", "data": rec.finding(
                str(info.get("final_url") or url), kind="banner", target=host,
                source="curl", confidence=0.85,
                details={"host": host, "url": str(info.get("final_url") or url),
                         "banner": banner or str(info.get("status") or ""),
                         "headers": headers, "engine": "curl"},
                summary=f"{url} banner: {banner[:120]}",
            )}
        if count:
            yield rec.log_event(f"curl returned {count} HTTP banner(s).")
            return
        yield rec.log_event("curl returned no banners; using built-in TCP probes.")
    if engine_id == "openssl" and engine_bin:
        count = 0
        for host in hosts:
            info, note = await rb.run_openssl(engine_bin, host, 443, timeout=max(5.0, timeout))
            if note:
                yield rec.log_event(note)
            if not (info.get("protocol") or info.get("cipher") or info.get("pem")):
                continue
            count += 1
            banner = " | ".join(
                x for x in (str(info.get("protocol") or ""), str(info.get("cipher") or "")) if x
            )
            yield {"event": "finding", "data": rec.finding(
                f"{host}:443", kind="banner", target=host, source="openssl",
                confidence=0.85,
                details={"host": host, "port": 443, "banner": banner,
                         "verify": info.get("verify") or "",
                         "chain_length": info.get("chain_length") or 0,
                         "engine": "openssl"},
                summary=f"{host}:443 TLS banner: {banner}",
            )}
        if count:
            yield rec.log_event(f"openssl returned {count} TLS banner(s).")
            return
        yield rec.log_event("openssl returned no banners; using built-in TCP probes.")
    found = 0
    for host in hosts:
        ips = [host] if _is_ip(host) else await _resolve_ips(host, timeout=timeout)
        for ip in ips[:3]:
            rec.upsert_target(ip, "ip")
            rec.relate("domain", host, "ip", ip, "resolves_to")
            for port in ports:
                banner = await _probe_port(ip, port, timeout, True)
                if banner is None:
                    continue
                found += 1
                service = _service_for(port)
                try:
                    rec.db.record_port_observation(
                        rec.program_id, host, ip, port, protocol="tcp",
                        service=service, banner=banner, version="",
                        source=rec.cap_id, raw_data={"engine": "builtin"},
                    )
                    rec.db.record_network_service(
                        rec.program_id, host, ip, port, protocol="tcp",
                        service=service, version="", confidence=65,
                        source=rec.cap_id,
                    )
                except Exception:
                    pass
                yield {"event": "finding", "data": rec.finding(
                    f"{ip}:{port}", kind="banner", target=host, source=rec.cap_id,
                    confidence=0.75,
                    details={"host": host, "ip": ip, "port": port, "service": service,
                             "banner": banner, "engine": "builtin"},
                    summary=f"{ip}:{port} banner: {banner[:120]}" if banner else f"{ip}:{port} open",
                )}
    if not found:
        yield rec.log_event("No open ports or banners found.")


# ---------------------------------------------------------------------------
# Protocol detection


async def _run_protocol_detection(rec: Recorder, targets: list[str],
                                  settings: dict) -> AsyncIterator[dict]:
    schemes = _split_list(settings.get("schemes"), "https,http") or ["https"]
    timeout = float(settings.get("timeout") or 5)
    ports = _ports_from_settings(
        settings, "21,22,25,53,80,110,143,443,445,993,995,3306,5432,6379,8080",
    )
    engine_id, engine_bin, notes = rb.resolve_recon_engine("protocol-detection", settings)
    for note in notes:
        yield rec.log_event(note)
    hosts = _prepare_targets(rec, targets)
    urls: list[str] = []
    for tgt in targets:
        if "://" in tgt:
            urls.append(tgt.strip())
        else:
            urls.extend(_scheme_urls(tgt, schemes))
    if engine_id == "nmap" and engine_bin:
        rows, note = await rb.run_nmap(
            engine_bin, hosts, timeout=max(30.0, timeout * 10), top_ports=0,
            service_detection=True, ports=",".join(str(p) for p in ports),
        )
        if note:
            yield rec.log_event(note)
        count = 0
        async for ev in _stream_port_rows(rec, rows, source="nmap", kind="protocol"):
            if ev.get("event") == "finding":
                count += 1
            yield ev
        if count:
            yield rec.log_event(f"nmap detected {count} protocol result(s).")
            return
        yield rec.log_event("nmap returned no protocols; using built-in probes.")
    if engine_id == "httpx" and engine_bin:
        rows, note = await rb.run_httpx(engine_bin, urls, timeout=timeout, tech=False)
        if note:
            yield rec.log_event(note)
        count = 0
        for row in rows:
            url = str(row.get("final_url") or row.get("url") or "")
            host = str(row.get("host") or _host_of(url) or "")
            if not url or not host:
                continue
            protocol = "https" if url.lower().startswith("https://") else "http"
            count += 1
            yield {"event": "finding", "data": rec.finding(
                f"{host}:{protocol}", kind="protocol", target=host, source="httpx",
                confidence=0.9,
                details={"host": host, "url": url, "protocol": protocol,
                         "service": protocol, "status": row.get("status"),
                         "tls": row.get("tls") or {}, "engine": "httpx"},
                summary=f"{host} speaks {protocol} ({url})",
            )}
        if count:
            yield rec.log_event(f"httpx detected {count} HTTP protocol result(s).")
            return
        yield rec.log_event("httpx returned no protocols; using built-in probes.")
    if engine_id == "tlsx" and engine_bin:
        count = 0
        for host in hosts:
            _rc, out, _err = await rb.run_engine_command(
                "tlsx", engine_bin, ["-u", f"{host}:443", "-j", "-silent"],
                timeout=timeout + 15.0,
            )
            for obj in rb._json_lines(out):
                count += 1
                yield {"event": "finding", "data": rec.finding(
                    f"{host}:tls", kind="protocol", target=host, source="tlsx",
                    confidence=0.85,
                    details={"host": host, "port": 443, "protocol": "tls",
                             "service": "https", "engine": "tlsx", **obj},
                    summary=f"{host}:443 speaks TLS (tlsx)",
                )}
        if count:
            yield rec.log_event(f"tlsx detected {count} TLS protocol result(s).")
            return
        yield rec.log_event("tlsx returned no protocols; using built-in probes.")
    found = 0
    for host in hosts:
        ips = [host] if _is_ip(host) else await _resolve_ips(host, timeout=timeout)
        for ip in ips[:3]:
            rec.upsert_target(ip, "ip")
            for port in ports:
                banner = await _probe_port(ip, port, timeout, True)
                if banner is None:
                    continue
                found += 1
                protocol = _service_for(port)
                if banner.startswith("SSH-"):
                    protocol = "ssh"
                elif banner.startswith("HTTP/"):
                    protocol = "http"
                elif banner.startswith("220") and port != 21:
                    protocol = "smtp"
                elif banner.upper().startswith("220"):
                    protocol = "ftp"
                elif port in (443, 8443, 993, 995):
                    protocol = "tls"
                try:
                    rec.db.record_port_observation(
                        rec.program_id, host, ip, port, protocol=protocol,
                        service=_service_for(port), banner=banner, version="",
                        source=rec.cap_id, raw_data={"engine": "builtin"},
                    )
                except Exception:
                    pass
                yield {"event": "finding", "data": rec.finding(
                    f"{ip}:{port}/{protocol}", kind="protocol", target=host,
                    source=rec.cap_id, confidence=0.7,
                    details={"host": host, "ip": ip, "port": port,
                             "protocol": protocol, "service": _service_for(port),
                             "banner": banner, "engine": "builtin"},
                    summary=f"{ip}:{port} uses {protocol}",
                )}
    if not found:
        yield rec.log_event("No protocol data found.")


# ---------------------------------------------------------------------------
# OS detection


def _guess_os(server: str, banner: str, ports: list[int]) -> list[str]:
    text = f"{server} {banner}".lower()
    guesses: list[str] = []
    if "windows" in text or "microsoft" in text or 445 in ports or 3389 in ports:
        guesses.append("Windows")
    if any(k in text for k in ("ubuntu", "debian", "linux", "openssh", "centos", "rhel")) or 22 in ports:
        guesses.append("Linux/Unix")
    if "freebsd" in text:
        guesses.append("FreeBSD")
    if "cisco" in text:
        guesses.append("Cisco IOS")
    return guesses


async def _run_os_detection(rec: Recorder, targets: list[str],
                            settings: dict) -> AsyncIterator[dict]:
    timeout = float(settings.get("timeout") or 60)
    try:
        top_ports = int(settings.get("top_ports") or 100)
    except (TypeError, ValueError):
        top_ports = 100
    engine_id, engine_bin, notes = rb.resolve_recon_engine("os-detection", settings)
    for note in notes:
        yield rec.log_event(note)
    hosts = _prepare_targets(rec, targets)
    if engine_id == "nmap" and engine_bin:
        yield rec.log_event(f"Running nmap OS detection on {len(hosts)} host(s)")
        rows, note = await rb.run_nmap(
            engine_bin, hosts, timeout=max(30.0, timeout), top_ports=top_ports,
            service_detection=False, os_detection=True,
        )
        if note:
            yield rec.log_event(note)
        count = 0
        for row in rows:
            name = str(row.get("target") or "").strip().lower()
            if not name:
                continue
            ip = str(row.get("ip") or "")
            os_matches = [str(o) for o in (row.get("os_matches") or []) if o]
            if not os_matches:
                continue
            rec.upsert_target(name, "ip" if _is_ip(name) else ("subdomain" if name.count(".") > 1 else "domain"))
            if ip and ip != name:
                rec.upsert_target(ip, "ip")
                rec.relate("domain", name, "ip", ip, "resolves_to")
            count += 1
            yield {"event": "finding", "data": rec.finding(
                os_matches[0], kind="os", target=name, source="nmap",
                confidence=0.85,
                details={"host": name, "ip": ip, "os": os_matches[0],
                         "os_matches": os_matches, "engine": "nmap"},
                summary=f"{name}: {os_matches[0]} (nmap)",
            )}
        if count:
            yield rec.log_event(f"nmap detected OS matches for {count} host(s).")
            return
        yield rec.log_event("nmap returned no OS matches; using banner heuristics.")
    if engine_id in ("p0f", "xprobe2") and engine_bin:
        yield rec.log_event(
            f"{engine_id} is a passive/signature tool that needs live capture; using banner heuristics instead."
        )
    schemes = _split_list(settings.get("schemes"), "https,http") or ["https"]
    found = 0
    for host in hosts:
        ports: list[int] = []
        banners: list[str] = []
        server = ""
        ips = [host] if _is_ip(host) else await _resolve_ips(host, timeout=5)
        for ip in ips[:2]:
            for port in (22, 80, 443, 445, 3389):
                banner = await _probe_port(ip, port, min(timeout, 1.5), True)
                if banner is not None:
                    ports.append(port)
                    if banner:
                        banners.append(banner)
        urls = _scheme_urls(host, schemes)
        for url in urls[:1]:
            info = await _fetch_http(url, min(timeout, 8))
            if info:
                server = info.get("server", "")
                if info.get("title"):
                    banners.append(info["title"])
                ports.append(443 if url.startswith("https") else 80)
        guesses = _guess_os(server, " ".join(banners), ports)
        if not guesses:
            continue
        found += 1
        primary = guesses[0]
        yield {"event": "finding", "data": rec.finding(
            primary, kind="os", target=host, source=rec.cap_id, confidence=0.5,
            details={"host": host, "os": primary, "os_matches": guesses,
                     "ports": ports, "server": server, "engine": "builtin"},
            summary=f"{host}: likely {primary} (banner heuristic)",
        )}
    if not found:
        yield rec.log_event("No OS evidence found for the targets.")


# ---------------------------------------------------------------------------
# Certificate enumeration


def _sslyze_name(value: Any) -> str:
    if isinstance(value, dict):
        for key in ("rfc4514_string", "value", "name"):
            if value.get(key):
                return str(value[key])
        return ""
    return str(value or "")


async def _run_certificate_enumeration(rec: Recorder, targets: list[str],
                                        settings: dict) -> AsyncIterator[dict]:
    port = int(settings.get("port") or 443)
    timeout = float(settings.get("timeout") or 10)
    follow_san = bool(settings.get("follow_san", True))
    engine_id, engine_bin, notes = rb.resolve_recon_engine("certificate-enumeration", settings)
    for note in notes:
        yield rec.log_event(note)
    hosts = _prepare_targets(rec, targets)

    def persist(host: str, cert: dict, src: str, extra: dict | None = None) -> dict:
        subject = str(cert.get("subject") or "")
        issuer = str(cert.get("issuer") or "")
        sans = [str(s) for s in (cert.get("sans") or []) if s]
        serial = str(cert.get("serial") or "")
        sha256 = str(cert.get("sha256") or "")
        pem = str(cert.get("pem") or "")
        try:
            rec.db.record_cert(
                host, serial, subject, issuer, sans,
                str(cert.get("not_before") or ""), str(cert.get("not_after") or ""),
                sha256, source=rec.cap_id, pem=pem,
            )
        except Exception:
            pass
        rec.relate("domain", host, "certificate", sha256[:16] or host, "has_certificate")
        wildcards = [s for s in sans if s.startswith("*.")]
        details = {
            "host": host, "port": port, "subject": subject, "issuer": issuer,
            "sans": sans, "wildcards": wildcards, "serial": serial,
            "not_before": cert.get("not_before") or "",
            "not_after": cert.get("not_after") or "", "sha256": sha256,
            "engine": src,
        }
        if extra:
            details.update(extra)
        if follow_san:
            for san in sans:
                name = san.strip().lower().rstrip(".")
                if not name or "*" in name or not valid_hostname(name):
                    continue
                rec.upsert_target(name, "subdomain" if name.count(".") > 1 else "domain")
                rec.relate("domain", host, "subdomain", name, "certificate_san")
        return rec.finding(
            host, kind="certificate", target=host, source=src, confidence=0.9,
            details=details,
            summary=f"{issuer or subject or 'certificate'} on {host}:{port} ({src})",
        )

    count = 0
    if engine_id == "tlsx" and engine_bin:
        for host in hosts:
            yield rec.log_event(f"Enumerating certificate on {host}:{port} with tlsx")
            _rc, out, _err = await rb.run_engine_command(
                "tlsx", engine_bin, ["-u", f"{host}:{port}", "-j", "-silent"],
                timeout=timeout + 15.0,
            )
            for obj in rb._json_lines(out):
                hash_val = obj.get("fingerprint_hash") or {}
                cert = {
                    "subject": obj.get("subject_cn") or obj.get("subject") or "",
                    "issuer": obj.get("issuer_cn") or obj.get("issuer") or "",
                    "serial": obj.get("serial") or "",
                    "sans": obj.get("subject_an") or obj.get("sans") or [],
                    "not_before": obj.get("not_before") or "",
                    "not_after": obj.get("not_after") or "",
                    "sha256": (
                        hash_val.get("sha256") if isinstance(hash_val, dict)
                        else obj.get("sha256") or ""
                    ),
                }
                count += 1
                yield {"event": "finding", "data": persist(host, cert, "tlsx", {"raw": obj})}
        if count:
            yield rec.log_event(f"tlsx enumerated {count} certificate result(s).")
            return
        yield rec.log_event("tlsx returned no certificates; using built-in TLS handshake.")
    if engine_id == "openssl" and engine_bin:
        for host in hosts:
            yield rec.log_event(f"Enumerating certificate on {host}:{port} with openssl")
            info, note = await rb.run_openssl(engine_bin, host, port, timeout=timeout)
            if note:
                yield rec.log_event(note)
            der = info.get("der") or b""
            if not der:
                continue
            try:
                cert = _parse_der_cert(der)
            except Exception as exc:
                rec.errors.append(f"openssl certificate {host}:{port}: {exc}")
                continue
            count += 1
            yield {"event": "finding", "data": persist(
                host, cert, "openssl",
                {"protocol": info.get("protocol", ""), "cipher": info.get("cipher", ""),
                 "verify": info.get("verify", "")},
            )}
        if count:
            yield rec.log_event(f"openssl enumerated {count} certificate(s).")
            return
        yield rec.log_event("openssl returned no certificates; using built-in TLS handshake.")
    if engine_id == "sslyze" and engine_bin:
        for host in hosts:
            yield rec.log_event(f"Enumerating certificate on {host}:{port} with sslyze")
            _rc, out, _err = await rb.run_engine_command(
                "sslyze", engine_bin, ["--json_out=-", f"{host}:{port}"],
                timeout=timeout + 40.0,
            )
            text = (out or "").strip()
            start = text.find("{")
            data = {}
            if start != -1:
                try:
                    data = __import__("json").loads(text[start:])
                except Exception:
                    data = {}
            for server in (data.get("server_scan_results") or []):
                if not isinstance(server, dict):
                    continue
                scan = ((server.get("scan_result") or {}).get("certificate_info") or {})
                result = scan.get("result") or {}
                for deployment in (result.get("certificate_deployments") or []):
                    if not isinstance(deployment, dict):
                        continue
                    chain = deployment.get("received_certificate_chain") or []
                    leaf = chain[0] if chain and isinstance(chain[0], dict) else {}
                    if not leaf:
                        continue
                    cert = {
                        "subject": _sslyze_name(leaf.get("subject")),
                        "issuer": _sslyze_name(leaf.get("issuer")),
                        "serial": str(leaf.get("serial_number") or ""),
                        "sans": leaf.get("subject_alternative_name") or [],
                        "not_before": str(leaf.get("not_valid_before") or ""),
                        "not_after": str(leaf.get("not_valid_after") or ""),
                        "sha256": str(
                            leaf.get("sha256_fingerprint")
                            or leaf.get("sha256") or ""
                        ),
                        "pem": str(leaf.get("as_pem") or ""),
                    }
                    count += 1
                    yield {"event": "finding", "data": persist(host, cert, "sslyze")}
        if count:
            yield rec.log_event(f"sslyze enumerated {count} certificate(s).")
            return
        yield rec.log_event("sslyze returned no certificates; using built-in TLS handshake.")
    for host in hosts:
        yield rec.log_event(f"Fetching certificate from {host}:{port}")
        try:
            der, _chain = await _peer_certificate(host, port, timeout)
            if not der:
                raise RuntimeError("no certificate returned")
            cert = _parse_der_cert(der)
        except Exception as exc:
            rec.errors.append(f"{host}: {exc}")
            yield rec.log_event(f"TLS handshake failed for {host}:{port}: {exc}")
            continue
        count += 1
        yield {"event": "finding", "data": persist(host, cert, "builtin")}
    if not count:
        yield rec.log_event("No certificates enumerated.")


# ---------------------------------------------------------------------------
# HTTP service enumeration


async def _run_http_service_enumeration(rec: Recorder, targets: list[str],
                                         settings: dict) -> AsyncIterator[dict]:
    schemes = _split_list(settings.get("schemes"), "https,http") or ["https"]
    timeout = float(settings.get("timeout") or 8)
    follow = bool(settings.get("follow_redirects", True))
    engine_id, engine_bin, notes = rb.resolve_recon_engine("http-service-enumeration", settings)
    for note in notes:
        yield rec.log_event(note)
    hosts = _prepare_targets(rec, targets)
    urls: list[str] = []
    for tgt in targets:
        if "://" in tgt:
            urls.append(tgt.strip())
        else:
            urls.extend(_scheme_urls(tgt, schemes))
    count = 0
    if engine_id == "httpx" and engine_bin:
        yield rec.log_event(f"Enumerating HTTP services with httpx on {len(urls)} URL(s)")
        rows, note = await rb.run_httpx(
            engine_bin, urls, timeout=timeout, follow_redirects=follow, tech=True,
        )
        if note:
            yield rec.log_event(note)
        for row in rows:
            url = str(row.get("final_url") or row.get("url") or "")
            host = str(row.get("host") or _host_of(url) or "")
            if not url or not host:
                continue
            headers = _redact_headers(row.get("headers") or {})
            techs = list(row.get("technologies") or [])
            for tech in _detect_technologies(headers, ""):
                if tech["name"] not in techs:
                    techs.append(tech["name"])
            count += 1
            try:
                status_raw = row.get("status")
                status_code = int(status_raw) if str(status_raw or "").isdigit() else 0
                rec.db.add_web_url(
                    rec.program_id, url, method="GET", status=status_code,
                    content_type=str(row.get("content_type") or headers.get("content-type", "")),
                    depth=0, headers=headers, body="", source=rec.cap_id,
                )
            except Exception:
                pass
            for name in techs:
                try:
                    rec.db.record_tech_hit(rec.program_id, host, name, "", source=rec.cap_id, confidence=0.75)
                except Exception:
                    pass
                rec.relate("url", url, "technology", name, "uses")
            rec.relate("domain", host, "url", url, "has_service")
            yield {"event": "finding", "data": rec.finding(
                url, kind="http_service", target=host, source="httpx",
                confidence=0.9,
                details={
                    "host": host, "url": url, "final_url": url,
                    "status": row.get("status"), "status_code": row.get("status"),
                    "server": row.get("server") or headers.get("server", ""),
                    "title": row.get("title") or "",
                    "content_type": row.get("content_type") or "",
                    "technologies": techs, "headers": headers,
                    "tls": row.get("tls") or {}, "engine": "httpx",
                },
                summary=f"{row.get('status')} {url} | {row.get('title') or row.get('server') or ''} (httpx)",
            )}
        if count:
            yield rec.log_event(f"httpx enumerated {count} HTTP service(s).")
            return
        yield rec.log_event("httpx returned no HTTP services; using built-in HTTP probe.")
    if engine_id == "katana" and engine_bin:
        depth = max(1, int(settings.get("depth") or 2))
        yield rec.log_event(f"Enumerating HTTP endpoints with katana on {len(urls)} URL(s)")
        rows, note = await rb.run_katana(
            engine_bin, urls, depth=depth, timeout=timeout,
            max_timeout=max(60.0, timeout * 10),
        )
        if note:
            yield rec.log_event(note)
        for row in rows:
            url = str(row.get("endpoint") or "")
            host = _host_of(url)
            if not url or not host:
                continue
            count += 1
            try:
                status_raw = row.get("status")
                status_code = int(status_raw) if str(status_raw or "").isdigit() else 0
                rec.db.add_web_url(
                    rec.program_id, url, method=str(row.get("method") or "GET"),
                    status=status_code,
                    content_type=str(row.get("content_type") or ""),
                    depth=0, headers={}, body="", source=rec.cap_id,
                )
            except Exception:
                pass
            rec.relate("domain", host, "url", url, "has_url")
            yield {"event": "finding", "data": rec.finding(
                url, kind="http_service", target=host, source="katana",
                confidence=0.85,
                details={"host": host, "url": url, "method": row.get("method"),
                         "status": row.get("status"),
                         "content_type": row.get("content_type") or "",
                         "engine": "katana"},
                summary=f"{row.get('method')} {url} ({row.get('status')}) (katana)",
            )}
        if count:
            yield rec.log_event(f"katana enumerated {count} HTTP endpoint(s).")
            return
        yield rec.log_event("katana returned no endpoints; using built-in HTTP probe.")
    if engine_id == "nmap" and engine_bin:
        rows, note = await rb.run_nmap(
            engine_bin, hosts, timeout=max(30.0, timeout * 10), top_ports=0,
            service_detection=True, ports="80,443,8000,8080,8443,8888",
            scripts="http-title,http-headers",
        )
        if note:
            yield rec.log_event(note)
        async for ev in _stream_port_rows(rec, rows, source="nmap", kind="http_service"):
            if ev.get("event") == "finding":
                count += 1
            yield ev
        if count:
            yield rec.log_event(f"nmap enumerated {count} HTTP service(s).")
            return
        yield rec.log_event("nmap returned no HTTP services; using built-in HTTP probe.")
    for url in urls:
        info = await _fetch_http(url, timeout)
        if not info:
            yield rec.log_event(f"{url} unreachable")
            continue
        host = _host_of(info["url"])
        if not host:
            continue
        count += 1
        headers = info["headers"]
        techs = [t["name"] for t in _detect_technologies(headers, info["body"])]
        try:
            rec.db.add_web_url(
                rec.program_id, info["url"], method="GET", status=info["status"],
                content_type=info["content_type"], depth=0, headers=headers,
                body=info["body"][:50000], source=rec.cap_id,
            )
        except Exception:
            pass
        for name in techs:
            try:
                rec.db.record_tech_hit(rec.program_id, host, name, "", source=rec.cap_id, confidence=0.7)
            except Exception:
                pass
        rec.relate("domain", host, "url", info["url"], "has_service")
        yield {"event": "finding", "data": rec.finding(
            info["url"], kind="http_service", target=host, source=rec.cap_id,
            confidence=0.8,
            details={"host": host, "url": info["url"], "final_url": info["url"],
                     "status": info["status"], "status_code": info["status"],
                     "server": info["server"], "title": info["title"],
                     "content_type": info["content_type"], "technologies": techs,
                     "headers": headers, "engine": "builtin"},
            summary=f"{info['status']} {info['url']} | {info['title'] or info['server']}",
        )}
    if not count:
        yield rec.log_event("No HTTP services enumerated.")


# ---------------------------------------------------------------------------
# Virtual host discovery


async def _run_vhost_discovery(rec: Recorder, targets: list[str],
                               settings: dict) -> AsyncIterator[dict]:
    schemes = _split_list(settings.get("schemes"), "https,http") or ["https"]
    timeout = float(settings.get("timeout") or 6)
    concurrency = max(1, int(settings.get("concurrency") or 16))
    words = _split_list(
        settings.get("wordlist"),
        "www,api,admin,dev,staging,test,portal,app,mail,cdn,static,mobile,vpn,internal",
    ) or ["www", "api", "admin"]
    engine_id, engine_bin, notes = rb.resolve_recon_engine("vhost-discovery", settings)
    for note in notes:
        yield rec.log_event(note)
    hosts = _prepare_targets(rec, targets)
    candidates: list[str] = []
    for host in hosts:
        base = host
        for word in words:
            word = word.strip().lower()
            if not word:
                continue
            name = word if "." in word else (word if _is_ip(base) else f"{word}.{base}")
            if name not in candidates:
                candidates.append(name)
    if not candidates:
        yield rec.log_event("No vhost candidates to test.")
        return
    count = 0
    if engine_id == "ffuf" and engine_bin:
        for host in hosts:
            base_url = (_scheme_urls(host, schemes) or [f"http://{host}"])[0]
            yield rec.log_event(f"Testing {len(candidates)} virtual host(s) on {base_url} with ffuf")
            rows, note = await rb.run_ffuf_vhost(
                engine_bin, base_url, candidates, timeout=timeout, threads=concurrency,
            )
            if note:
                yield rec.log_event(note)
            for row in rows:
                name = str(row.get("host") or "").strip().lower()
                if not name:
                    continue
                status = row.get("status")
                if status in (0, 400, 404):
                    continue
                count += 1
                rec.upsert_target(name, "subdomain" if name.count(".") > 1 else "domain")
                rec.relate("domain", host, "subdomain", name, "has_vhost")
                yield {"event": "finding", "data": rec.finding(
                    name, kind="vhost", target=host, source="ffuf", confidence=0.8,
                    details={"host": host, "vhost": name, "host_header": name,
                             "url": row.get("url") or base_url, "status": status,
                             "length": row.get("length"),
                             "content_type": row.get("content_type") or "",
                             "engine": "ffuf"},
                    summary=f"Virtual host {name} on {host} ({status}) (ffuf)",
                )}
        if count:
            yield rec.log_event(f"ffuf found {count} virtual host(s).")
            return
        yield rec.log_event("ffuf found no virtual hosts; using built-in host comparison.")
    if engine_id == "httpx" and engine_bin:
        for host in hosts:
            base_url = (_scheme_urls(host, schemes) or [f"http://{host}"])[0]
            base_rows, _note = await rb.run_httpx(
                engine_bin, [base_url], timeout=timeout, tech=False,
                follow_redirects=False,
            )
            base_status = base_rows[0].get("status") if base_rows else None
            base_len = base_rows[0].get("content_length") if base_rows else None
            yield rec.log_event(f"Testing {len(candidates)} virtual host(s) on {base_url} with httpx")
            for name in candidates:
                rows, _note = await rb.run_httpx(
                    engine_bin, [base_url], timeout=timeout, tech=False,
                    follow_redirects=False, headers=[f"Host: {name}"],
                )
                if not rows:
                    continue
                row = rows[0]
                status = row.get("status")
                length = row.get("content_length")
                if not status or (status == base_status and (
                    base_len is None or length is None or length == base_len
                )):
                    continue
                count += 1
                rec.upsert_target(name, "subdomain" if name.count(".") > 1 else "domain")
                rec.relate("domain", host, "subdomain", name, "has_vhost")
                yield {"event": "finding", "data": rec.finding(
                    name, kind="vhost", target=host, source="httpx", confidence=0.75,
                    details={"host": host, "vhost": name, "host_header": name,
                             "url": base_url, "status": status, "length": length,
                             "baseline_status": base_status, "title": row.get("title") or "",
                             "engine": "httpx"},
                    summary=f"Virtual host {name} on {host} ({status}) (httpx)",
                )}
        if count:
            yield rec.log_event(f"httpx found {count} virtual host(s).")
            return
        yield rec.log_event("httpx found no virtual hosts; using built-in host comparison.")
    if engine_id in ("gobuster", "vhostscan") and engine_bin:
        yield rec.log_event(
            f"{engine_id} is not wired for vhost scanning yet; using built-in host comparison."
        )
    sem = asyncio.Semaphore(concurrency)
    for host in hosts:
        base_url = (_scheme_urls(host, schemes) or [f"http://{host}"])[0]
        base_info = await _fetch_http(base_url, timeout)
        base_status = base_info["status"] if base_info else None
        base_len = len(base_info["body"]) if base_info else None

        async def probe(name: str, base_url: str = base_url) -> tuple[str, dict[str, Any] | None]:
            async with sem:
                try:
                    async with httpx.AsyncClient(
                        timeout=timeout, verify=False, follow_redirects=False,
                        headers={"User-Agent": USER_AGENT},
                    ) as client:
                        resp = await client.get(base_url, headers={"Host": name})
                except Exception:
                    return name, None
                return name, {
                    "status": resp.status_code, "length": len(resp.content),
                    "server": resp.headers.get("server", ""),
                }

        tasks = [asyncio.create_task(probe(name)) for name in candidates]
        for fut in asyncio.as_completed(tasks):
            name, info = await fut
            if not info:
                continue
            if info["status"] == base_status and (
                base_len is None or info["length"] == base_len
            ):
                continue
            count += 1
            rec.upsert_target(name, "subdomain" if name.count(".") > 1 else "domain")
            rec.relate("domain", host, "subdomain", name, "has_vhost")
            yield {"event": "finding", "data": rec.finding(
                name, kind="vhost", target=host, source=rec.cap_id, confidence=0.7,
                details={"host": host, "vhost": name, "host_header": name,
                         "url": base_url, "status": info["status"],
                         "length": info["length"], "baseline_status": base_status,
                         "server": info["server"], "engine": "builtin"},
                summary=f"Virtual host {name} on {host} ({info['status']})",
            )}
    if not count:
        yield rec.log_event("No virtual hosts detected.")


# ---------------------------------------------------------------------------
# Reverse DNS


async def _run_reverse_dns(rec: Recorder, targets: list[str],
                           settings: dict) -> AsyncIterator[dict]:
    timeout = float(settings.get("timeout") or 5)
    resolvers = str(settings.get("resolvers") or "")
    engine_id, engine_bin, notes = rb.resolve_recon_engine("reverse-dns", settings)
    for note in notes:
        yield rec.log_event(note)
    _prepare_targets(rec, targets)
    all_ips: list[str] = []
    for tgt in targets:
        host = _host_of(tgt)
        if not host:
            continue
        ips = [host] if _is_ip(host) else await _resolve_ips(host, timeout=timeout)
        for ip in ips:
            rec.upsert_target(ip, "ip")
            rec.relate("domain", host, "ip", ip, "resolves_to")
            if ip not in all_ips:
                all_ips.append(ip)
    if not all_ips:
        yield rec.log_event("No IP addresses to resolve.")
        return
    pairs: list[tuple[str, str, str]] = []
    if engine_id == "dnsx" and engine_bin:
        yield rec.log_event(f"Resolving {len(all_ips)} IP address(es) with dnsx -ptr")
        rows, note = await rb.run_dnsx(
            engine_bin, all_ips, ["PTR"], resolvers=resolvers, timeout=timeout,
        )
        if note:
            yield rec.log_event(note)
        for row in rows:
            ip = str(row.get("host") or "").strip()
            value = str(row.get("value") or "").strip().rstrip(".")
            if ip and value:
                pairs.append((ip, value, "dnsx"))
    elif engine_id == "nslookup" and engine_bin:
        for ip in all_ips:
            rows, note = await rb.run_nslookup(
                engine_bin, ip, ["PTR"], timeout=max(2.0, timeout),
            )
            if note:
                yield rec.log_event(note)
            for row in rows:
                value = str(row.get("value") or "").strip().rstrip(".")
                if value:
                    pairs.append((ip, value, "nslookup"))
    elif engine_id in ("dig", "host") and engine_bin:
        for ip in all_ips:
            args = ["-x", ip, "+short"] if engine_id == "dig" else [ip]
            _rc, out, _err = await rb.run_engine_command(
                engine_id, engine_bin, args, timeout=timeout + 5.0,
            )
            for line in (out or "").splitlines():
                value = line.strip().rstrip(".")
                if value and not value.startswith(";") and valid_hostname(value):
                    pairs.append((ip, value, engine_id))
                    break
    else:
        for ip in all_ips:
            records, err = await asyncio.to_thread(_dns_query, ip, "PTR", settings)
            if err:
                continue
            for value, _ttl in records:
                name = str(value).strip().rstrip(".")
                if name:
                    pairs.append((ip, name, "builtin"))
    count = 0
    for ip, name, src in pairs:
        if not name:
            continue
        count += 1
        try:
            rec.db.record_dns(ip, "PTR", ip, name, 0, source=rec.cap_id)
        except Exception:
            pass
        if valid_hostname(name):
            rec.upsert_target(name, "subdomain" if name.count(".") > 1 else "domain")
            rec.relate("ip", ip, "hostname", name, "reverse_resolves_to")
        yield {"event": "finding", "data": rec.finding(
            name, kind="reverse_dns", target=ip, source=src, confidence=0.85,
            details={"ip": ip, "ptr": name, "hostname": name,
                     "record_type": "PTR", "engine": src},
            summary=f"{ip} -> {name} ({src})",
        )}
    if count:
        yield rec.log_event(f"Reverse DNS returned {count} name(s).")
    else:
        yield rec.log_event("No PTR records found.")


# ---------------------------------------------------------------------------
# Latency analysis


async def _tcp_latency(host: str, port: int, timeout: float) -> float | None:
    started = time.perf_counter()
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout,
        )
    except Exception:
        return None
    elapsed = round((time.perf_counter() - started) * 1000.0, 2)
    try:
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass
    return elapsed


async def _run_latency_analysis(rec: Recorder, targets: list[str],
                                settings: dict) -> AsyncIterator[dict]:
    timeout = float(settings.get("timeout") or 5)
    try:
        count = max(1, int(settings.get("count") or 3))
    except (TypeError, ValueError):
        count = 3
    engine_id, engine_bin, notes = rb.resolve_recon_engine("latency-analysis", settings)
    for note in notes:
        yield rec.log_event(note)
    hosts = _prepare_targets(rec, targets)
    results: list[dict[str, Any]] = []
    if engine_id == "fping" and engine_bin:
        yield rec.log_event(f"Measuring latency with fping on {len(hosts)} host(s)")
        rows, note = await rb.run_fping(engine_bin, hosts, count=count, timeout=timeout)
        if note:
            yield rec.log_event(note)
        for row in rows:
            results.append({
                "host": row.get("host"), "alive": row.get("alive"),
                "min_ms": row.get("min_ms"), "avg_ms": row.get("avg_ms"),
                "max_ms": row.get("max_ms"), "loss": row.get("loss"),
                "engine": "fping",
            })
        if not results:
            yield rec.log_event("fping returned no results; using built-in TCP timing.")
    elif engine_id == "nmap" and engine_bin:
        rows, note = await rb.run_nmap_host_times(engine_bin, hosts, timeout=max(30.0, timeout * 4))
        if note:
            yield rec.log_event(note)
        for row in rows:
            results.append({
                "host": row.get("host"), "ip": row.get("ip"),
                "alive": row.get("alive"), "rtt_ms": row.get("rtt_ms"),
                "avg_ms": row.get("rtt_ms"), "engine": "nmap",
            })
        if not results:
            yield rec.log_event("nmap returned no host times; using built-in TCP timing.")
    elif engine_id == "hping3" and engine_bin:
        for host in hosts:
            rows, note = await rb.run_hping3(engine_bin, host, count=count, timeout=timeout)
            if note:
                yield rec.log_event(note)
            for row in rows:
                results.append({**row, "host": row.get("host") or host, "engine": "hping3"})
        if not results:
            yield rec.log_event("hping3 returned no results; using built-in TCP timing.")
    if not results:
        for host in hosts:
            ips = [host] if _is_ip(host) else await _resolve_ips(host, timeout=timeout)
            best: tuple[float, str, int] | None = None
            samples: list[float] = []
            for ip in ips[:3]:
                rec.upsert_target(ip, "ip")
                for port in (443, 80, 22):
                    values: list[float] = []
                    for _ in range(count):
                        tt = await _tcp_latency(ip, port, timeout)
                        if tt is not None:
                            values.append(tt)
                    if values:
                        samples.extend(values)
                        avg = round(sum(values) / len(values), 2)
                        if best is None or avg < best[0]:
                            best = (avg, ip, port)
            if not samples or best is None:
                yield rec.log_event(f"{host} did not respond to latency probes")
                continue
            results.append({
                "host": host, "ip": best[1], "port": best[2],
                "min_ms": round(min(samples), 2),
                "avg_ms": round(sum(samples) / len(samples), 2),
                "max_ms": round(max(samples), 2),
                "alive": True, "engine": "builtin",
            })
    found = 0
    for row in results:
        host = str(row.get("host") or "").strip().lower()
        if not host:
            continue
        found += 1
        rec.intel(host, "latency", row, 70)
        engine_name = row.get("engine") or "builtin"
        yield {"event": "finding", "data": rec.finding(
            host, kind="latency", target=host, source=str(engine_name),
            confidence=0.85 if row.get("alive") else 0.4,
            details={**row, "host": host, "engine": engine_name},
            summary=(
                f"{host}: {row.get('avg_ms') or row.get('rtt_ms') or 0} ms"
                f" ({engine_name})"
            ),
        )}
    if not found:
        yield rec.log_event("No latency results collected.")


# ---------------------------------------------------------------------------
# Network and service fingerprinting


async def _fingerprint_with_nmap(rec: Recorder, hosts: list[str], settings: dict,
                                 engine_bin: str, *, kind: str,
                                 timeout: float) -> AsyncIterator[dict]:
    try:
        top_ports = int(settings.get("top_ports") or 100)
    except (TypeError, ValueError):
        top_ports = 100
    scripts = str(settings.get("scripts") or "banner")
    rows, note = await rb.run_nmap(
        engine_bin, hosts, timeout=max(30.0, timeout * 10), top_ports=top_ports,
        service_detection=True, scripts=scripts,
    )
    if note:
        yield rec.log_event(note)
    async for ev in _stream_port_rows(rec, rows, source="nmap", kind=kind):
        yield ev


async def _run_network_fingerprinting(rec: Recorder, targets: list[str],
                                      settings: dict) -> AsyncIterator[dict]:
    schemes = _split_list(settings.get("schemes"), "https,http") or ["https"]
    timeout = float(settings.get("timeout") or 8)
    engine_id, engine_bin, notes = rb.resolve_recon_engine("network-fingerprinting", settings)
    for note in notes:
        yield rec.log_event(note)
    hosts = _prepare_targets(rec, targets)
    urls: list[str] = []
    for tgt in targets:
        if "://" in tgt:
            urls.append(tgt.strip())
        else:
            urls.extend(_scheme_urls(tgt, schemes))
    count = 0
    if engine_id == "nmap" and engine_bin:
        yield rec.log_event(f"Fingerprinting {len(hosts)} host(s) with nmap")
        async for ev in _fingerprint_with_nmap(
            rec, hosts, settings, engine_bin, kind="network_fingerprint", timeout=timeout,
        ):
            if ev.get("event") == "finding":
                count += 1
            yield ev
        if count:
            yield rec.log_event(f"nmap returned {count} fingerprint(s).")
            return
        yield rec.log_event("nmap returned no fingerprints; using built-in HTTP probing.")
    if engine_id == "whatweb" and engine_bin:
        rows, note = await rb.run_whatweb(engine_bin, urls, timeout=timeout)
        if note:
            yield rec.log_event(note)
        for row in rows:
            url = str(row.get("target") or "")
            host = _host_of(url)
            if not host:
                continue
            count += 1
            plugins = list(row.get("plugins") or [])
            for name in plugins:
                try:
                    rec.db.record_tech_hit(rec.program_id, host, name, "", source="whatweb", confidence=0.8)
                except Exception:
                    pass
            yield {"event": "finding", "data": rec.finding(
                url or host, kind="network_fingerprint", target=host, source="whatweb",
                confidence=0.85,
                details={"host": host, "url": url, "plugins": plugins,
                         "version": row.get("version") or "", "engine": "whatweb"},
                summary=f"{host} fingerprint: {', '.join(plugins[:5])} (whatweb)",
            )}
        if count:
            yield rec.log_event(f"whatweb returned {count} fingerprint(s).")
            return
        yield rec.log_event("whatweb returned no fingerprints; using built-in HTTP probing.")
    if engine_id in ("p0f", "xprobe2") and engine_bin:
        yield rec.log_event(
            f"{engine_id} needs live packet capture; using built-in HTTP probing instead."
        )
    for url in urls:
        info = await _fetch_http(url, timeout)
        if not info:
            continue
        host = _host_of(info["url"])
        if not host:
            continue
        headers = info["headers"]
        techs = [t["name"] for t in _detect_technologies(headers, info["body"])]
        count += 1
        for name in techs:
            try:
                rec.db.record_tech_hit(rec.program_id, host, name, "", source=rec.cap_id, confidence=0.7)
            except Exception:
                pass
        yield {"event": "finding", "data": rec.finding(
            host, kind="network_fingerprint", target=host, source=rec.cap_id,
            confidence=0.75,
            details={"host": host, "ip": "", "url": info["url"],
                     "status": info["status"], "server": info["server"],
                     "title": info["title"], "technologies": techs,
                     "headers": headers, "engine": "builtin"},
            summary=f"{host} fingerprint: {info['server'] or ', '.join(techs[:4])}",
        )}
    if not count:
        yield rec.log_event("No network fingerprints collected.")


async def _run_service_fingerprinting(rec: Recorder, targets: list[str],
                                      settings: dict) -> AsyncIterator[dict]:
    schemes = _split_list(settings.get("schemes"), "https,http") or ["https"]
    timeout = float(settings.get("timeout") or 8)
    port = int(settings.get("port") or 443)
    engine_id, engine_bin, notes = rb.resolve_recon_engine("service-fingerprinting", settings)
    for note in notes:
        yield rec.log_event(note)
    hosts = _prepare_targets(rec, targets)
    urls: list[str] = []
    for tgt in targets:
        if "://" in tgt:
            urls.append(tgt.strip())
        else:
            urls.extend(_scheme_urls(tgt, schemes))
    count = 0
    if engine_id == "nmap" and engine_bin:
        yield rec.log_event(f"Fingerprinting services on {len(hosts)} host(s) with nmap")
        async for ev in _fingerprint_with_nmap(
            rec, hosts, settings, engine_bin, kind="service_fingerprint", timeout=timeout,
        ):
            if ev.get("event") == "finding":
                count += 1
            yield ev
        if count:
            yield rec.log_event(f"nmap returned {count} service fingerprint(s).")
            return
        yield rec.log_event("nmap returned no fingerprints; using built-in HTTP probing.")
    if engine_id == "httpx" and engine_bin:
        rows, note = await rb.run_httpx(engine_bin, urls, timeout=timeout, tech=True)
        if note:
            yield rec.log_event(note)
        for row in rows:
            url = str(row.get("final_url") or row.get("url") or "")
            host = str(row.get("host") or _host_of(url) or "")
            if not url or not host:
                continue
            headers = _redact_headers(row.get("headers") or {})
            techs = list(row.get("technologies") or [])
            for tech in _detect_technologies(headers, ""):
                if tech["name"] not in techs:
                    techs.append(tech["name"])
            server = str(row.get("server") or headers.get("server", ""))
            service = "https" if url.lower().startswith("https") else "http"
            svc_port = 443 if service == "https" else 80
            fingerprint = "|".join(x for x in (server, *techs) if x) or service
            count += 1
            try:
                for name in techs:
                    rec.db.record_tech_hit(rec.program_id, host, name, "", source="httpx", confidence=0.75)
                rec.db.record_service_fingerprint(
                    rec.program_id, host, svc_port, protocol="tcp", service=service,
                    version=server, fingerprint=fingerprint, source="httpx", confidence=80,
                )
            except Exception:
                pass
            yield {"event": "finding", "data": rec.finding(
                url, kind="service_fingerprint", target=host, source="httpx",
                confidence=0.85,
                details={"host": host, "url": url, "port": svc_port,
                         "service": service, "server": server, "title": row.get("title") or "",
                         "technologies": techs, "fingerprint": fingerprint,
                         "engine": "httpx"},
                summary=f"{host} {service}: {fingerprint} (httpx)",
            )}
        if count:
            yield rec.log_event(f"httpx fingerprinted {count} service(s).")
            return
        yield rec.log_event("httpx returned no fingerprints; using built-in HTTP probing.")
    if engine_id == "tlsx" and engine_bin:
        for host in hosts:
            _rc, out, _err = await rb.run_engine_command(
                "tlsx", engine_bin, ["-u", f"{host}:{port}", "-j", "-silent"],
                timeout=timeout + 15.0,
            )
            for obj in rb._json_lines(out):
                count += 1
                fingerprint = str(obj.get("subject_cn") or obj.get("issuer_cn") or "tls")
                try:
                    rec.db.record_service_fingerprint(
                        rec.program_id, host, port, protocol="tcp", service="https",
                        version=str(obj.get("tls_version") or ""), fingerprint=fingerprint,
                        source="tlsx", confidence=80,
                    )
                except Exception:
                    pass
                yield {"event": "finding", "data": rec.finding(
                    f"{host}:{port}", kind="service_fingerprint", target=host,
                    source="tlsx", confidence=0.85,
                    details={"host": host, "port": port, "service": "https",
                             "fingerprint": fingerprint, "engine": "tlsx", **obj},
                    summary=f"{host}:{port} TLS fingerprint: {fingerprint} (tlsx)",
                )}
        if count:
            yield rec.log_event(f"tlsx fingerprinted {count} service(s).")
            return
        yield rec.log_event("tlsx returned no fingerprints; using built-in HTTP probing.")
    if engine_id == "whatweb" and engine_bin:
        rows, note = await rb.run_whatweb(engine_bin, urls, timeout=timeout)
        if note:
            yield rec.log_event(note)
        for row in rows:
            url = str(row.get("target") or "")
            host = _host_of(url)
            if not host:
                continue
            count += 1
            plugins = list(row.get("plugins") or [])
            fingerprint = "|".join(plugins) or "whatweb"
            try:
                rec.db.record_service_fingerprint(
                    rec.program_id, host, 443, protocol="tcp", service="https",
                    version=str(row.get("version") or ""), fingerprint=fingerprint,
                    source="whatweb", confidence=80,
                )
            except Exception:
                pass
            yield {"event": "finding", "data": rec.finding(
                url or host, kind="service_fingerprint", target=host, source="whatweb",
                confidence=0.85,
                details={"host": host, "url": url, "service": "https",
                         "plugins": plugins, "fingerprint": fingerprint,
                         "engine": "whatweb"},
                summary=f"{host} service fingerprint: {fingerprint} (whatweb)",
            )}
        if count:
            yield rec.log_event(f"whatweb fingerprinted {count} service(s).")
            return
        yield rec.log_event("whatweb returned no fingerprints; using built-in HTTP probing.")
    for url in urls:
        info = await _fetch_http(url, timeout)
        if not info:
            continue
        host = _host_of(info["url"])
        if not host:
            continue
        headers = info["headers"]
        techs = [t["name"] for t in _detect_technologies(headers, info["body"])]
        service = "https" if url.lower().startswith("https") else "http"
        svc_port = 443 if service == "https" else 80
        fingerprint = "|".join(x for x in (info["server"], *techs) if x) or service
        count += 1
        try:
            rec.db.record_service_fingerprint(
                rec.program_id, host, svc_port, protocol="tcp", service=service,
                version=info["server"], fingerprint=fingerprint, source=rec.cap_id,
                confidence=70,
            )
        except Exception:
            pass
        yield {"event": "finding", "data": rec.finding(
            host, kind="service_fingerprint", target=host, source=rec.cap_id,
            confidence=0.75,
            details={"host": host, "url": info["url"], "port": svc_port,
                     "service": service, "server": info["server"],
                     "title": info["title"], "technologies": techs,
                     "fingerprint": fingerprint, "engine": "builtin"},
            summary=f"{host} {service}: {fingerprint}",
        )}
    if not count:
        yield rec.log_event("No service fingerprints collected.")


# ---------------------------------------------------------------------------
# Passive network intelligence


async def _run_passive_network_intelligence(rec: Recorder, targets: list[str],
                                             settings: dict) -> AsyncIterator[dict]:
    timeout = float(settings.get("timeout") or 10)
    engine_id, _engine_bin, notes = rb.resolve_recon_engine("passive-network-intelligence", settings)
    for note in notes:
        yield rec.log_event(note)
    if engine_id:
        yield rec.log_event(
            f"{engine_id} needs API credentials that are not configured; using built-in DNS and PTR data."
        )
    _prepare_targets(rec, targets)
    count = 0
    for tgt in targets:
        host = _host_of(tgt)
        if not host:
            continue
        ips = [host] if _is_ip(host) else await _resolve_ips(host, timeout=timeout)
        ptrs: list[str] = []
        for ip in ips:
            rec.upsert_target(ip, "ip")
            rec.relate("domain", host, "ip", ip, "resolves_to")
            records, _err = await asyncio.to_thread(_dns_query, ip, "PTR", settings)
            for value, _ttl in records:
                name = str(value).strip().rstrip(".")
                if not name:
                    continue
                ptrs.append(name)
                count += 1
                try:
                    rec.db.record_dns(ip, "PTR", ip, name, 0, source=rec.cap_id)
                except Exception:
                    pass
                if valid_hostname(name):
                    rec.upsert_target(name, "subdomain" if name.count(".") > 1 else "domain")
                    rec.relate("ip", ip, "hostname", name, "reverse_resolves_to")
                yield {"event": "finding", "data": rec.finding(
                    name, kind="passive_network", target=host, source="builtin",
                    confidence=0.65,
                    details={"host": host, "ip": ip, "ptr": name,
                             "intel_kind": "passive", "engine": "builtin"},
                    summary=f"{host} ({ip}) passive PTR: {name}",
                )}
        if ips:
            count += 1
            try:
                rec.db.record_network_asset(
                    rec.program_id, host, "host", source=rec.cap_id,
                    confidence=75, metadata={"ips": ips, "ptrs": ptrs},
                )
            except Exception:
                pass
            rec.intel(host, "passive_network", {"ips": ips, "ptrs": ptrs}, 70)
            yield {"event": "finding", "data": rec.finding(
                host, kind="passive_network", target=host, source="builtin",
                confidence=0.7,
                details={"host": host, "ips": ips, "ptrs": ptrs,
                         "intel_kind": "passive", "engine": "builtin"},
                summary=f"{host} passive network data: {', '.join(ips) or 'no IPs'}",
            )}
    if not count:
        yield rec.log_event("No passive network intelligence collected.")


# ---------------------------------------------------------------------------
# Service enumeration capabilities (SMB, SNMP, LDAP, RPC, DB, remote access)


_SERVICE_ENUM_SPECS: dict[str, dict[str, Any]] = {
    "smb-enumeration": {
        "ports": "445,139",
        "scripts": "smb-os-discovery,smb-enum-shares,smb-enum-users",
        "tools": ("enum4linux-ng", "smbclient"),
        "kind": "smb_enum",
    },
    "snmp-enumeration": {
        "ports": "161",
        "scripts": "snmp-info,snmp-sysdescr",
        "udp": True,
        "tools": ("snmpwalk",),
        "kind": "snmp_value",
    },
    "ldap-enumeration": {
        "ports": "389,636",
        "scripts": "ldap-rootdse,ldap-search",
        "tools": ("ldapsearch",),
        "kind": "ldap_entry",
    },
    "rpc-enumeration": {
        "ports": "111",
        "scripts": "rpcinfo",
        "tools": ("rpcclient", "rpcinfo"),
        "kind": "rpc_service",
    },
    "database-enumeration": {
        "ports": "3306,5432,1433,1521,27017,6379,9200,11211",
        "scripts": "mysql-info,mysql-enum,ms-sql-info,ms-sql-config,redis-info,mongodb-info,memcached-info",
        "tools": ("mysql", "psql", "mongosh", "redis-cli"),
        "kind": "database_service",
    },
    "remote-access-enumeration": {
        "ports": "22,23,3389,5900,5985,5986",
        "scripts": "ssh-hostkey,ssh-auth-methods,rdp-enum-encryption",
        "tools": ("ssh-audit", "rdp-sec-check"),
        "kind": "remote_access",
    },
}


async def _run_service_enum(rec: Recorder, targets: list[str], settings: dict,
                            cap_id: str) -> AsyncIterator[dict]:
    spec = _SERVICE_ENUM_SPECS[cap_id]
    timeout = float(settings.get("timeout") or 15)
    ports = _ports_from_settings(settings, str(spec["ports"]))
    engine_id, engine_bin, notes = rb.resolve_recon_engine(cap_id, settings)
    for note in notes:
        yield rec.log_event(note)
    hosts = _prepare_targets(rec, targets)
    kind = str(spec["kind"])
    if engine_id == "nmap" and engine_bin:
        yield rec.log_event(f"Enumerating {cap_id} with nmap on {len(hosts)} host(s)")
        rows, note = await rb.run_nmap(
            engine_bin, hosts, timeout=max(30.0, timeout * 6), top_ports=0,
            service_detection=True, scripts=str(spec["scripts"]),
            ports=",".join(str(p) for p in ports), udp=bool(spec.get("udp")),
        )
        if note:
            yield rec.log_event(note)
        count = 0
        async for ev in _stream_port_rows(rec, rows, source="nmap", kind=kind):
            if ev.get("event") == "finding":
                count += 1
            yield ev
        if count:
            yield rec.log_event(f"nmap returned {count} {cap_id} result(s).")
            return
        yield rec.log_event("nmap returned no results; using built-in probes.")
    tools = tuple(spec.get("tools") or ())
    if engine_id in tools and engine_bin:
        yield rec.log_event(f"Enumerating {cap_id} with {engine_id}")
        count = 0
        for host in hosts:
            rows, note = await rb.run_enum_tool(
                engine_id, engine_bin, host, timeout=timeout, settings=settings,
            )
            if note:
                yield rec.log_event(note)
            for row in rows:
                line = str(row.get("line") or "")
                if not line:
                    continue
                count += 1
                details = {
                    "host": host, "engine": engine_id,
                    "key": row.get("key") or "", "value": row.get("value") or "",
                    "line": line[:2000],
                }
                rec.intel(host, kind, details, 75)
                yield {"event": "finding", "data": rec.finding(
                    str(row.get("value") or line)[:250], kind=kind, target=host,
                    source=engine_id, confidence=0.75, details=details,
                    summary=f"{engine_id} {host}: {line[:160]}",
                )}
        if count:
            yield rec.log_event(f"{engine_id} returned {count} {cap_id} result(s).")
            return
        yield rec.log_event(f"{engine_id} returned no results; using built-in probes.")
    is_udp = bool(spec.get("udp"))
    found = 0
    for host in hosts:
        ips = [host] if _is_ip(host) else await _resolve_ips(host, timeout=min(timeout, 5))
        for ip in ips[:3]:
            rec.upsert_target(ip, "ip")
            rec.relate("domain", host, "ip", ip, "resolves_to")
            for port in ports:
                if is_udp:
                    open_port = await asyncio.to_thread(
                        _udp_probe, ip, port, min(timeout, 2),
                    )
                    banner = ""
                else:
                    banner = await _probe_port(ip, port, min(timeout, 2), True)
                    open_port = banner is not None
                    banner = banner or ""
                if not open_port:
                    continue
                found += 1
                service = _service_for(port)
                try:
                    rec.db.record_port_observation(
                        rec.program_id, host, ip, port,
                        protocol="udp" if is_udp else "tcp", service=service,
                        banner=banner, version="", source=rec.cap_id,
                        raw_data={"engine": "builtin"},
                    )
                    rec.db.record_network_service(
                        rec.program_id, host, ip, port,
                        protocol="udp" if is_udp else "tcp", service=service,
                        version="", confidence=65, source=rec.cap_id,
                    )
                except Exception:
                    pass
                yield {"event": "finding", "data": rec.finding(
                    f"{ip}:{port}", kind=kind, target=host, source=rec.cap_id,
                    confidence=0.7,
                    details={"host": host, "ip": ip, "port": port,
                             "protocol": "udp" if is_udp else "tcp",
                             "service": service, "banner": banner,
                             "engine": "builtin"},
                    summary=f"{host} {ip}:{port} {service} open (built-in)",
                )}
    if not found:
        yield rec.log_event(
            f"No {cap_id} results; the recommended tool may not be installed."
        )


async def _run_smb_enumeration(rec, targets, settings):
    async for ev in _run_service_enum(rec, targets, settings, "smb-enumeration"):
        yield ev


async def _run_snmp_enumeration(rec, targets, settings):
    async for ev in _run_service_enum(rec, targets, settings, "snmp-enumeration"):
        yield ev


async def _run_ldap_enumeration(rec, targets, settings):
    async for ev in _run_service_enum(rec, targets, settings, "ldap-enumeration"):
        yield ev


async def _run_rpc_enumeration(rec, targets, settings):
    async for ev in _run_service_enum(rec, targets, settings, "rpc-enumeration"):
        yield ev


async def _run_database_enumeration(rec, targets, settings):
    async for ev in _run_service_enum(rec, targets, settings, "database-enumeration"):
        yield ev


async def _run_remote_access_enumeration(rec, targets, settings):
    async for ev in _run_service_enum(rec, targets, settings, "remote-access-enumeration"):
        yield ev


NETWORK_RUNNERS = {
    "udp-port-discovery": _run_udp_port_discovery,
    "version-detection": _run_version_detection,
    "banner-grabbing": _run_banner_grab,
    "protocol-detection": _run_protocol_detection,
    "os-detection": _run_os_detection,
    "certificate-enumeration": _run_certificate_enumeration,
    "http-service-enumeration": _run_http_service_enumeration,
    "vhost-discovery": _run_vhost_discovery,
    "reverse-dns": _run_reverse_dns,
    "latency-analysis": _run_latency_analysis,
    "network-fingerprinting": _run_network_fingerprinting,
    "service-fingerprinting": _run_service_fingerprinting,
    "passive-network-intelligence": _run_passive_network_intelligence,
    "smb-enumeration": _run_smb_enumeration,
    "snmp-enumeration": _run_snmp_enumeration,
    "ldap-enumeration": _run_ldap_enumeration,
    "rpc-enumeration": _run_rpc_enumeration,
    "database-enumeration": _run_database_enumeration,
    "remote-access-enumeration": _run_remote_access_enumeration,
}
