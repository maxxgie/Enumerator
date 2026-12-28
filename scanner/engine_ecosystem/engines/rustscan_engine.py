"""RustScan engine adapter — fast port scanning."""

from __future__ import annotations

import logging
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from .cli_base import ExternalCliEngine, host_from, service_for_port

logger = logging.getLogger("enumerator.engine_ecosystem.engines.rustscan")

_OPEN_RE = re.compile(
    r"\bOpen\s+(\[[0-9A-Fa-f:.]+\]|[^\s:]+):(\d+)", re.IGNORECASE
)
_GREP_RE = re.compile(r"^\s*(\S+)\s*->\s*\[([0-9,\s]+)\]")
_NMAP_HOST_RE = re.compile(
    r"Nmap scan report for\s+(\S+?)(?:\s+\(([^)]+)\))?\s*$"
)
_NMAP_PORT_RE = re.compile(
    r"^\s*(\d{1,5})/(tcp|udp)\s+(open|closed|filtered)\s+(\S+)?\s*(.*)$",
    re.IGNORECASE,
)


class RustscanEngine(ExternalCliEngine):
    key = "rustscan"
    binary_names = ("rustscan", "rustscan.exe")
    output_format = "text"
    version_args = ("--version",)
    default_timeout_seconds = 300.0

    def _build_command(self, targets: list[str]) -> list[str]:
        hosts = [host_from(t) or str(t).strip() for t in targets]
        cmd = [str(self._binary_path), "-a", ",".join(hosts), "--", "-sV"]
        return cmd

    def _parse_output(self, output: str, targets: list[str]) -> list[dict[str, Any]]:
        confidence = self._float("confidence", 0.9)
        buckets: dict[str, dict[str, Any]] = {}

        def _bucket(name: str, ip: str = "") -> dict[str, Any]:
            key = name.strip().lower()
            bucket = buckets.get(key)
            if bucket is None:
                bucket = {
                    "name": key,
                    "ip": ip,
                    "details": [],
                    "ports": [],
                    "services": [],
                    "seen": set(),
                }
                buckets[key] = bucket
            elif ip and not bucket["ip"]:
                bucket["ip"] = ip
            return bucket

        def _add(name: str, ip: str, port: int, protocol: str,
                 service: str = "", details: dict[str, Any] | None = None) -> None:
            if port <= 0 or port > 65535:
                return
            bucket = _bucket(name, ip)
            key = (port, protocol)
            incoming = {
                "service": service or service_for_port(port),
                "product": "",
                "version": "",
                "extrainfo": "",
            }
            if details:
                for field, value in details.items():
                    if value not in ("", None):
                        incoming[field] = value
            if key in bucket["seen"]:
                # A later Nmap row can enrich a bare "Open host:port" row
                # (or the other way round). Keep the richer metadata.
                existing = next(
                    (d for d in bucket["details"]
                     if (d["port"], d["protocol"]) == key),
                    None,
                )
                if existing is not None:
                    for field in ("service", "product", "version", "extrainfo"):
                        if incoming.get(field) and not existing.get(field):
                            existing[field] = incoming[field]
                    if existing.get("service"):
                        bucket["services"].append(existing["service"])
                return
            bucket["seen"].add(key)
            bucket["ports"].append(port)
            if incoming["service"]:
                bucket["services"].append(incoming["service"])
            detail = {
                "port": port,
                "protocol": protocol,
                "state": "open",
                **incoming,
            }
            bucket["details"].append(detail)

        current_name = ""
        current_ip = ""
        for line in (output or "").splitlines():
            text = line.strip()
            if not text:
                continue
            host_match = _NMAP_HOST_RE.search(text)
            if host_match:
                token = host_match.group(1).strip()
                ip_hint = (host_match.group(2) or "").strip()
                if ip_hint:
                    current_name = token
                    current_ip = ip_hint
                elif self._is_ip(token):
                    current_name = token
                    current_ip = token
                else:
                    current_name = token
                    current_ip = ""
                continue
            port_match = _NMAP_PORT_RE.match(line)
            if port_match and current_name:
                port = int(port_match.group(1))
                protocol = port_match.group(2).lower()
                state = port_match.group(3).lower()
                if state == "open":
                    service = str(port_match.group(4) or "").strip()
                    version = str(port_match.group(5) or "").strip()
                    _add(
                        current_name, current_ip, port, protocol,
                        service=service,
                        details={"version": version},
                    )
                continue
            for match in _OPEN_RE.finditer(text):
                host = match.group(1).strip().strip("[]")
                try:
                    port = int(match.group(2))
                except ValueError:
                    continue
                ip = host if self._is_ip(host) else ""
                _add(host, ip, port, "tcp")
            grep_match = _GREP_RE.match(text)
            if grep_match:
                host = grep_match.group(1).strip().strip("[]")
                ip = host if self._is_ip(host) else ""
                for raw_port in grep_match.group(2).split(","):
                    raw_port = raw_port.strip()
                    if raw_port.isdigit():
                        _add(host, ip, int(raw_port), "tcp")

        # Merge IP-keyed buckets (from "Open host:port" lines) into the
        # hostname bucket that carries the same IP (from the Nmap section).
        by_ip = {
            bucket["ip"]: name
            for name, bucket in buckets.items()
            if bucket.get("ip") and name != bucket["ip"]
        }
        for name in list(buckets):
            if not self._is_ip(name) or name not in by_ip:
                continue
            source = buckets.pop(name)
            dest = buckets[by_ip[name]]
            for port in source["ports"]:
                if port not in dest["ports"]:
                    dest["ports"].append(port)
            dest["services"].extend(source["services"])
            existing = {
                (d["port"], d["protocol"]): d for d in dest["details"]
            }
            for detail in source["details"]:
                key = (detail["port"], detail["protocol"])
                if key in existing:
                    target = existing[key]
                    for field in ("service", "product", "version", "extrainfo"):
                        if detail.get(field) and not target.get(field):
                            target[field] = detail[field]
                else:
                    dest["details"].append(detail)
                    existing[key] = detail
            dest["seen"].update(source["seen"])

        results: list[dict[str, Any]] = []
        for bucket in buckets.values():
            ports = sorted(set(bucket["ports"]))
            if not ports:
                continue
            target = bucket["name"]
            if (
                len(targets) == 1
                and self._is_ip(target)
                and not self._is_ip(str(targets[0]).strip())
            ):
                target = str(targets[0]).strip().lower()
            ip = bucket["ip"]
            details = sorted(
                bucket["details"], key=lambda d: (d["port"], d["protocol"])
            )
            services = list(dict.fromkeys(
                bucket["services"]
                + [d["service"] for d in details if d.get("service")]
            ))
            results.append({
                "result_id": str(uuid.uuid4()),
                "title": f"RustScan scan: {target}",
                "description": (
                    f"rustscan found {len(ports)} open port(s) on {target}"
                    + (f" ({ip})" if ip else "")
                ),
                "target": target,
                "endpoint": target,
                "scope_host": target,
                "asset": {"asset_type": "host", "value": target},
                "severity": "info",
                "confidence": "high",
                "confidence_score": confidence,
                "source_engine": "rustscan",
                "discovery_method": "port_scan",
                "timestamp": datetime.now(UTC).isoformat(),
                "ip": ip,
                "open_ports": ports,
                "ports": ports,
                "services": services,
                "port_details": details,
                "raw_rustscan_host": {"host": target, "ip": ip, "ports": details},
            })
        return results

    async def _collect(self, targets, context):
        cleaned = [host_from(t) or str(t).strip() for t in targets]
        cleaned = [c for c in cleaned if c]
        if not cleaned:
            return [], ["no valid rustscan targets"], 0
        timeout = self._float("rustscan_timeout_seconds", 300.0)
        cmd = self._build_command(cleaned)
        try:
            rc, out, err = await self._run_command(cmd, timeout=timeout + 30)
        except Exception as exc:
            return [], [str(exc)], len(cleaned)
        results = self._parse_output(out or "", cleaned)
        errors: list[str] = []
        if rc not in (0, None) and not results:
            errors.append(f"rustscan exited with code {rc}: {(err or '')[:300]}")
        return results, errors, len(cleaned)

    def _persist(self, targets, results, program_id):
        return self._persist_port_scan(
            targets, results, program_id, discovery_method="port_scan"
        )

    def __repr__(self) -> str:
        return f"<RustscanEngine {self.engine_id} binary={self._binary_path} status={self.status.value}>"
