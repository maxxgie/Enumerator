"""theHarvester engine adapter - osint."""

from __future__ import annotations

import json
import logging
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .cli_base import ExternalCliEngine, host_from

logger = logging.getLogger("enumerator.engine_ecosystem.engines.theharvester")


class TheharvesterEngine(ExternalCliEngine):
    key = "theharvester"
    binary_names = ("theHarvester", "theharvester")
    output_format = "json"
    version_args = ("--version",)
    default_timeout_seconds = 300.0

    def _build_command(self, targets, *extra):
        target = targets[0] if isinstance(targets, (list, tuple)) else targets
        domain = host_from(str(target)) or str(target).strip()
        base = None
        if extra:
            for e in extra:
                if isinstance(e, str):
                    base = e
        if base is None:
            base = str(Path(tempfile.gettempdir()) / "theharvester_result")
        return [str(self._resolve_binary()), "-d", domain, "-b", "all", "-f", base]

    def _parse_output(self, output, targets):
        confidence = self._float("confidence", 0.75)
        target = targets[0] if isinstance(targets, (list, tuple)) else targets if targets else ""
        domain = host_from(str(target)) or str(target).strip()
        results = []
        try:
            data = json.loads(output or "{}")
        except Exception:
            data = {}
        if not isinstance(data, dict):
            data = {}
        hosts = data.get("hosts") or []
        emails = data.get("emails") or []
        ips = data.get("ips") or []
        seen = set()
        for h in hosts:
            host = str(h).strip()
            if ":" in host and not host.startswith("http"):
                host = host.split(":")[0]
            host = host.lower().rstrip(".")
            if not host or host in seen:
                continue
            seen.add(host)
            item = self._base_result(
                title="theHarvester: " + host,
                description="Host discovered by theHarvester for " + domain,
                target=host,
                endpoint=host,
                asset_type="subdomain",
                scope_host=host,
                confidence_label="medium",
            )
            item.update({
                "confidence_score": confidence,
                "source_engine": "theharvester",
                "discovery_method": "osint",
                "hostname": host,
                "parent": domain,
                "timestamp": datetime.now(UTC).isoformat(),
            })
            results.append(item)
        for email in emails:
            email = str(email).strip()
            if not email or email in seen:
                continue
            seen.add(email)
            item = self._base_result(
                title="theHarvester email: " + email,
                description="Email discovered by theHarvester",
                target=domain,
                endpoint=email,
                asset_type="email",
                scope_host=domain,
                confidence_label="medium",
            )
            item.update({
                "confidence_score": confidence,
                "source_engine": "theharvester",
                "discovery_method": "osint",
                "email": email,
                "timestamp": datetime.now(UTC).isoformat(),
            })
            results.append(item)
        for ip in ips:
            ip = str(ip).strip()
            if not ip or ip in seen:
                continue
            seen.add(ip)
            item = self._base_result(
                title="theHarvester IP: " + ip,
                description="IP discovered by theHarvester",
                target=ip,
                endpoint=ip,
                asset_type="ip",
                scope_host=domain,
                confidence_label="medium",
            )
            item.update({
                "confidence_score": confidence,
                "source_engine": "theharvester",
                "discovery_method": "osint",
                "ip": ip,
                "timestamp": datetime.now(UTC).isoformat(),
            })
            results.append(item)
        if not results:
            item = self._base_result(
                title="theHarvester: " + domain,
                description="theHarvester completed for " + domain,
                target=domain,
                endpoint=domain,
                asset_type="domain",
                scope_host=domain,
                confidence_label="medium",
            )
            item.update({
                "confidence_score": confidence,
                "source_engine": "theharvester",
                "discovery_method": "osint",
                "timestamp": datetime.now(UTC).isoformat(),
            })
            results.append(item)
        return results

    async def _collect(self, targets, context):
        cleaned = [str(t).strip() for t in targets if str(t).strip()]
        if not cleaned:
            return [], ["no valid theharvester targets"], 0
        timeout = self._float("theharvester_timeout_seconds", 300.0)
        results = []
        errors = []
        scanned = 0
        for target in cleaned:
            scanned += 1
            with tempfile.TemporaryDirectory(prefix="theharvester-") as tmp:
                base = str(Path(tmp) / "result")
                cmd = [str(self._resolve_binary()), "-d", (host_from(str(target)) or str(target).strip()), "-b", "all", "-f", base]
                try:
                    rc, out, err = await self._run_command(cmd, timeout=timeout + 30)
                except Exception as exc:
                    errors.append(str(target) + ": " + str(exc))
                    continue
                text = ""
                json_path = Path(base + ".json")
                if json_path.exists():
                    text = json_path.read_text(encoding="utf-8", errors="replace")
                if not text.strip():
                    text = out or ""
                parsed = self._parse_output(text, [target])
                results.extend(parsed)
                if rc not in (0, None) and not parsed:
                    errors.append("theharvester exited with code " + str(rc) + ": " + (err or "")[:300])
        return results, errors, scanned

    def _persist(self, targets, results, program_id):
        if self._db is None:
            return {}
        confidence = self._float("confidence", 0.75)
        query = "theharvester " + " ".join(targets)
        source_id = self._db.create_recon_source(program_id=program_id, kind="theharvester", query=query, status="running")
        count = 0
        for item in results:
            host = str(item.get("hostname") or item.get("target") or "").strip().lower().rstrip(".")
            if not host:
                continue
            raw = {"kind": "theharvester", "source_engine": "theharvester", "email": item.get("email"), "ip": item.get("ip")}
            try:
                self._db.record_recon_result(source_id=source_id, asset_value=host, confidence=confidence, raw=raw)
            except Exception as exc:
                logger.debug("theharvester record_recon_result failed: %s", exc)
            try:
                self._db.record_intel(program_id=program_id, asset_value=host, kind="recon", source="theharvester", confidence=int(confidence * 100), data=raw)
            except Exception as exc:
                logger.debug("theharvester record_intel failed: %s", exc)
            count += 1
        self._db.finish_recon_source(source_id=source_id, status="completed", result_count=count)
        self._audit().write("osint", kind="theharvester", query=query, found=count, confidence=confidence)
        return {"source_id": source_id, "recorded": count}

    def __repr__(self):
        return "<TheharvesterEngine " + str(self.engine_id) + " binary=" + str(self._resolve_binary()) + " status=" + str(self.status.value) + ">"
