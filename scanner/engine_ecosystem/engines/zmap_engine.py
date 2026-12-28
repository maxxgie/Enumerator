"""ZMap engine adapter — fast internet-wide scanning."""

from __future__ import annotations

import csv
import ipaddress
import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from .cli_base import ExternalCliEngine, service_for_port

logger = logging.getLogger("enumerator.engine_ecosystem.engines.zmap")


class ZmapEngine(ExternalCliEngine):
    key = "zmap"
    binary_names = (("zmap",))
    output_format = "csv"
    version_args = ("--version",)
    default_timeout_seconds = 300.0

    def _build_command(self, targets: list[str]) -> list[str]:
        port = self._int("zmap_port", 80)
        if port <= 0 or port > 65535:
            port = 80
        hosts = [str(t).strip() for t in targets if str(t).strip()]
        cmd = [str(self._resolve_binary()), "-p", str(port), "-q", *hosts]
        return cmd

    def _parse_output(self, output: str, targets: list[str]) -> list[dict[str, Any]]:
        confidence = self._float("confidence", 0.85)
        configured_port = self._int("zmap_port", 80)
        if configured_port <= 0 or configured_port > 65535:
            configured_port = 80
        entries: list[tuple[str, int]] = []
        seen: set[tuple[str, int]] = set()
        for raw_line in (output or "").splitlines():
            line = raw_line.strip().lstrip("\ufeff")
            if not line or line.startswith("#"):
                continue
            fields: list[str] = []
            try:
                row = next(csv.reader([line], skipinitialspace=True))
                for cell in row:
                    fields.extend(part for part in cell.split() if part)
            except Exception:
                fields = [part for part in line.split() if part]
            ip = ""
            port = configured_port
            for field in fields:
                candidate = field.strip("\"'")
                if not candidate:
                    continue
                try:
                    ip = str(ipaddress.ip_address(candidate))
                except ValueError:
                    continue
                break
            if not ip:
                continue
            for field in fields:
                candidate = field.strip("\"'")
                if not candidate.isdigit():
                    continue
                value = int(candidate)
                if 1 <= value <= 65535:
                    port = value
                    break
            key = (ip, port)
            if key in seen:
                continue
            seen.add(key)
            entries.append(key)

        results: list[dict[str, Any]] = []
        for ip, port in entries:
            target = ip
            if len(targets) == 1:
                single = str(targets[0]).strip().lower()
                try:
                    ipaddress.ip_network(single, strict=False)
                    is_block = True
                except ValueError:
                    is_block = False
                if single and not is_block and not self._is_ip(single):
                    target = single
            service = service_for_port(port)
            detail = {
                "port": port,
                "protocol": "tcp",
                "state": "open",
                "service": service,
                "product": "",
                "version": "",
                "extrainfo": "zmap response",
                "tls_enabled": service.lower() in (
                    "https", "https-alt", "ssl", "tls",
                ),
            }
            results.append({
                "result_id": str(uuid.uuid4()),
                "title": f"ZMap scan: {target}",
                "description": f"zmap got a response from {ip}:{port}",
                "target": target,
                "endpoint": target,
                "scope_host": target,
                "asset": {"asset_type": "host", "value": target},
                "severity": "info",
                "confidence": "medium",
                "confidence_score": confidence,
                "source_engine": "zmap",
                "discovery_method": "port_scan",
                "timestamp": datetime.now(UTC).isoformat(),
                "ip": ip,
                "open_ports": [port],
                "ports": [port],
                "services": [service],
                "port_details": [detail],
                "raw_zmap_host": {"ip": ip, "port": port},
            })
        return results

    async def _collect(self, targets, context):
        cleaned = [str(t).strip() for t in targets if str(t).strip()]
        if not cleaned:
            return [], ["no valid zmap targets"], 0
        timeout = self._float("zmap_timeout_seconds", 300.0)
        cmd = self._build_command(cleaned)
        try:
            rc, out, err = await self._run_command(cmd, timeout=timeout + 30)
        except Exception as exc:
            return [], [str(exc)], len(cleaned)
        results = self._parse_output(out or "", cleaned)
        errors: list[str] = []
        if rc not in (0, None) and not results:
            errors.append(f"zmap exited with code {rc}: {(err or '')[:300]}")
        return results, errors, len(cleaned)

    def _persist(self, targets, results, program_id):
        return self._persist_port_scan(
            targets, results, program_id, discovery_method="port_scan"
        )

    def __repr__(self) -> str:
        return f"<ZmapEngine {self.engine_id} binary={self._resolve_binary()} status={self.status.value}>"
