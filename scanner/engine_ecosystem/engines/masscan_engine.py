"""Masscan engine adapter — fast port scanning."""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from .cli_base import ExternalCliEngine, host_from, service_for_port

logger = logging.getLogger("enumerator.engine_ecosystem.engines.masscan")


def _strip_trailing_commas(text: str) -> str:
    """Remove commas before } or ] outside JSON strings."""
    out: list[str] = []
    in_string = False
    escaped = False
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if in_string:
            out.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            index += 1
            continue
        if char == '"':
            in_string = True
            out.append(char)
            index += 1
            continue
        if char == ",":
            look = index + 1
            while look < length and text[look].isspace():
                look += 1
            if look < length and text[look] in "}]":
                index += 1
                continue
        out.append(char)
        index += 1
    return "".join(out)


def _iter_json_objects(text: str) -> Iterator[dict[str, Any]]:
    """Yield JSON objects from masscan output, tolerating trailing commas."""
    raw = (text or "").lstrip("\ufeff").strip()
    if not raw:
        return
    cleaned = _strip_trailing_commas(raw)
    try:
        data = json.loads(cleaned)
    except Exception:
        data = None
    if isinstance(data, list):
        for entry in data:
            if isinstance(entry, dict):
                yield entry
        return
    if isinstance(data, dict):
        yield data
        return
    # Fall back to decoding objects one by one. A stray brace in a prefix
    # line must not stop the scan.
    decoder = json.JSONDecoder()
    index = 0
    length = len(cleaned)
    while index < length:
        start = cleaned.find("{", index)
        if start < 0:
            break
        try:
            entry, end = decoder.raw_decode(cleaned, start)
        except Exception:
            index = start + 1
            continue
        if isinstance(entry, dict):
            yield entry
        index = max(end, start + 1)


class MasscanEngine(ExternalCliEngine):
    key = "masscan"
    binary_names = ("masscan", "masscan.exe")
    output_format = "json"
    version_args = ("--version",)
    default_timeout_seconds = 300.0

    def _build_command(self, targets: list[str]) -> list[str]:
        hosts = [host_from(t) or str(t).strip() for t in targets]
        ports = str(self._value("masscan_ports") or "1-1000")
        rate = self._int("masscan_rate", 1000)
        if rate <= 0:
            rate = 1000
        cmd = [
            str(self._binary_path), *hosts,
            "-p", ports, "--rate", str(rate), "-oJ", "-",
        ]
        return cmd

    def _parse_output(self, output: str, targets: list[str]) -> list[dict[str, Any]]:
        confidence = self._float("confidence", 0.9)
        hosts: dict[str, dict[str, Any]] = {}
        for entry in _iter_json_objects(output):
            ip = str(entry.get("ip") or entry.get("addr") or "").strip()
            if not ip:
                continue
            raw_ports = entry.get("ports") or []
            if isinstance(raw_ports, dict):
                raw_ports = [raw_ports]
            bucket = hosts.setdefault(ip, {
                "ports": [], "details": [], "services": [], "seen": set(),
            })
            for raw_port in raw_ports:
                if not isinstance(raw_port, dict):
                    continue
                try:
                    port = int(raw_port.get("port") or raw_port.get("portid") or 0)
                except (TypeError, ValueError):
                    continue
                if port <= 0 or port > 65535:
                    continue
                state = str(
                    raw_port.get("status") or raw_port.get("state") or "open"
                ).lower()
                if state != "open":
                    continue
                protocol = str(
                    raw_port.get("proto") or raw_port.get("protocol") or "tcp"
                ).lower()
                key = (port, protocol)
                if key in bucket["seen"]:
                    continue
                bucket["seen"].add(key)
                service = str(raw_port.get("service") or "").strip() or service_for_port(port)
                bucket["ports"].append(port)
                if service:
                    bucket["services"].append(service)
                bucket["details"].append({
                    "port": port,
                    "protocol": protocol,
                    "state": "open",
                    "service": service,
                    "product": str(raw_port.get("product") or ""),
                    "version": str(raw_port.get("version") or ""),
                    "extrainfo": str(raw_port.get("reason") or raw_port.get("ttl") or ""),
                })

        results: list[dict[str, Any]] = []
        for ip, bucket in hosts.items():
            ports = sorted(set(bucket["ports"]))
            if not ports:
                continue
            target = ip
            if len(targets) == 1:
                single = str(targets[0]).strip().lower()
                if single and not self._is_ip(single):
                    target = single
            details = sorted(bucket["details"], key=lambda d: (d["port"], d["protocol"]))
            services = list(dict.fromkeys(bucket["services"]))
            results.append({
                "result_id": str(uuid.uuid4()),
                "title": f"Masscan scan: {target}",
                "description": (
                    f"masscan found {len(ports)} open port(s) on {target} ({ip})"
                ),
                "target": target,
                "endpoint": target,
                "scope_host": target,
                "asset": {"asset_type": "host", "value": target},
                "severity": "info",
                "confidence": "high",
                "confidence_score": confidence,
                "source_engine": "masscan",
                "discovery_method": "port_scan",
                "timestamp": datetime.now(UTC).isoformat(),
                "ip": ip,
                "open_ports": ports,
                "ports": ports,
                "services": services,
                "port_details": details,
                "raw_masscan_host": {"ip": ip, "ports": details},
            })
        return results

    async def _collect(self, targets, context):
        cleaned = [host_from(t) or str(t).strip() for t in targets]
        cleaned = [c for c in cleaned if c]
        if not cleaned:
            return [], ["no valid masscan targets"], 0
        timeout = self._float("masscan_timeout_seconds", 300.0)
        cmd = self._build_command(cleaned)
        try:
            rc, out, err = await self._run_command(cmd, timeout=timeout + 30)
        except Exception as exc:
            return [], [str(exc)], len(cleaned)
        results = self._parse_output(out or "", cleaned)
        errors: list[str] = []
        if rc not in (0, None) and not results:
            errors.append(f"masscan exited with code {rc}: {(err or '')[:300]}")
        return results, errors, len(cleaned)

    def _persist(self, targets, results, program_id):
        return self._persist_port_scan(
            targets, results, program_id, discovery_method="port_scan"
        )

    def __repr__(self) -> str:
        return f"<MasscanEngine {self.engine_id} binary={self._binary_path} status={self.status.value}>"
