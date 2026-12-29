"""VHostScan engine adapter - vhost discovery."""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime
from typing import Any

from .cli_base import ExternalCliEngine, host_from

logger = logging.getLogger("enumerator.engine_ecosystem.engines.vhostscan")

_FOUND_RE = re.compile(r"^\[#\]\s*Found:\s*(\S+)\s*\(code:\s*(\d+),\s*length:\s*(\S*),\s*hash:\s*([0-9a-fA-F]+)\)")
_LIKELY_RE = re.compile(r"^\t\[>\]\s*(\S+)\s*$")


class VhostscanEngine(ExternalCliEngine):
    key = "vhostscan"
    binary_names = ("VHostScan", "vhostscan")
    output_format = "text"
    version_args = ("--version",)
    default_timeout_seconds = 300.0

    def _build_command(self, targets):
        hosts = [host_from(t) or str(t).strip() for t in targets]
        target = hosts[0] if hosts else ""
        cmd = [str(self._resolve_binary()), "-t", target]
        if self._bool("vhostscan_ssl", False):
            cmd.append("--ssl")
        return cmd

    def _parse_output(self, output, targets):
        confidence = self._float("confidence", 0.75)
        target = targets[0] if isinstance(targets, (list, tuple)) else targets if targets else ""
        base_host = host_from(str(target)) or str(target).strip()
        results = []
        seen = set()
        for line in (output or "").splitlines():
            m = _FOUND_RE.match(line.strip())
            if m:
                host = m.group(1).strip().lower().rstrip(".")
                if host in seen:
                    continue
                seen.add(host)
                try:
                    status = int(m.group(2))
                except ValueError:
                    status = 0
                length = m.group(3)
                vhash = m.group(4)
                item = self._base_result(
                    title="VHostScan: " + host,
                    description="Virtual host discovered: " + host,
                    target=host,
                    endpoint=host,
                    asset_type="subdomain",
                    scope_host=host,
                    confidence_label="medium",
                )
                item.update({
                    "confidence_score": confidence,
                    "source_engine": "vhostscan",
                    "discovery_method": "vhost_discovery",
                    "hostname": host,
                    "status_code": status,
                    "content_length": length,
                    "hash": vhash,
                    "parent": base_host,
                    "timestamp": datetime.now(UTC).isoformat(),
                })
                results.append(item)
                continue
            m2 = _LIKELY_RE.match(line)
            if m2:
                host = m2.group(1).strip().lower().rstrip(".")
                if host in seen:
                    continue
                seen.add(host)
                item = self._base_result(
                    title="VHostScan: " + host,
                    description="Likely virtual host: " + host,
                    target=host,
                    endpoint=host,
                    asset_type="subdomain",
                    scope_host=host,
                    confidence_label="medium",
                )
                item.update({
                    "confidence_score": confidence,
                    "source_engine": "vhostscan",
                    "discovery_method": "vhost_discovery",
                    "hostname": host,
                    "parent": base_host,
                    "timestamp": datetime.now(UTC).isoformat(),
                })
                results.append(item)
        return results

    async def _collect(self, targets, context):
        cleaned = [str(t).strip() for t in targets if str(t).strip()]
        if not cleaned:
            return [], ["no valid vhostscan targets"], 0
        timeout = self._float("vhostscan_timeout_seconds", 300.0)
        cmd = self._build_command(cleaned)
        try:
            rc, out, err = await self._run_command(cmd, timeout=timeout + 30)
        except Exception as exc:
            return [], [str(exc)], len(cleaned)
        results = self._parse_output(out or "", cleaned)
        errors = []
        if rc not in (0, None) and not results:
            errors.append("vhostscan exited with code " + str(rc) + ": " + (err or "")[:300])
        return results, errors, len(cleaned)

    def _persist(self, targets, results, program_id):
        return self._persist_host_discovery(targets, results, program_id, discovery_method="vhost_discovery")

    def __repr__(self):
        return "<VhostscanEngine " + str(self.engine_id) + " binary=" + str(self._resolve_binary()) + " status=" + str(self.status.value) + ">"
