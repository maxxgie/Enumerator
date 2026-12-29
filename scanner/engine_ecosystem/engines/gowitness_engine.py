"""Gowitness engine adapter - screenshot."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .cli_base import ExternalCliEngine, host_from

logger = logging.getLogger("enumerator.engine_ecosystem.engines.gowitness")


class GowitnessEngine(ExternalCliEngine):
    key = "gowitness"
    binary_names = ("gowitness",)
    output_format = "json"
    version_args = ("version",)
    default_timeout_seconds = 300.0

    def _target_url(self, target):
        base = str(target).strip()
        if not base.lower().startswith(("http://", "https://")):
            base = "https://" + base
        return base

    def _build_command(self, targets, *extra):
        target = targets[0] if isinstance(targets, (list, tuple)) else targets
        url = self._target_url(target)
        return [str(self._resolve_binary()), "scan", "single", "-u", url, "--write-jsonl", "--write-stdout"]

    def _parse_output(self, output, targets):
        confidence = self._float("confidence", 0.75)
        target = targets[0] if isinstance(targets, (list, tuple)) else targets if targets else ""
        results = []
        seen = set()
        for line in (output or "").splitlines():
            text = line.strip()
            if not text:
                continue
            try:
                data = json.loads(text)
            except Exception:
                continue
            if not isinstance(data, dict):
                continue
            url = str(data.get("url") or data.get("final_url") or target).strip()
            if url in seen:
                continue
            seen.add(url)
            host = host_from(url) or host_from(str(target))
            try:
                status = int(data.get("response_code") or data.get("status_code") or 0)
            except (TypeError, ValueError):
                status = 0
            title = str(data.get("title") or "")
            screenshot = str(data.get("file_name") or data.get("screenshot") or "")
            item = self._base_result(
                title="Gowitness: " + (title or url),
                description="Screenshot captured for " + url,
                target=host or url,
                endpoint=url,
                asset_type="url",
                scope_host=host,
                confidence_label="medium",
            )
            item.update({
                "confidence_score": confidence,
                "source_engine": "gowitness",
                "discovery_method": "screenshot",
                "url": url,
                "final_url": str(data.get("final_url") or url),
                "status_code": status,
                "title": title,
                "screenshot": screenshot,
                "asset": {"asset_type": "url", "value": url},
                "timestamp": datetime.now(UTC).isoformat(),
            })
            results.append(item)
        if not results and target:
            url = self._target_url(target)
            host = host_from(url)
            item = self._base_result(
                title="Gowitness: " + url,
                description="Gowitness completed for " + url,
                target=host or url,
                endpoint=url,
                asset_type="url",
                scope_host=host,
                confidence_label="medium",
            )
            item.update({
                "confidence_score": confidence,
                "source_engine": "gowitness",
                "discovery_method": "screenshot",
                "url": url,
                "asset": {"asset_type": "url", "value": url},
                "timestamp": datetime.now(UTC).isoformat(),
            })
            results.append(item)
        return results

    async def _collect(self, targets, context):
        cleaned = [str(t).strip() for t in targets if str(t).strip()]
        if not cleaned:
            return [], ["no valid gowitness targets"], 0
        timeout = self._float("gowitness_timeout_seconds", 300.0)
        cmd = self._build_command(cleaned)
        try:
            rc, out, err = await self._run_command(cmd, timeout=timeout + 30)
        except Exception as exc:
            return [], [str(exc)], len(cleaned)
        results = self._parse_output(out or "", cleaned)
        errors = []
        if rc not in (0, None) and not results:
            errors.append("gowitness exited with code " + str(rc) + ": " + (err or "")[:300])
        return results, errors, len(cleaned)

    def _persist(self, targets, results, program_id):
        if self._db is None:
            return {}
        confidence = self._float("confidence", 0.75)
        query = "gowitness " + " ".join(targets)
        source_id = self._db.create_recon_source(program_id=program_id, kind="gowitness", query=query, status="running")
        count = 0
        for item in results:
            url = str(item.get("url") or item.get("endpoint") or "").strip()
            if not url:
                continue
            host = str(item.get("scope_host") or "") or host_from(url)
            try:
                self._db.record_recon_result(source_id=source_id, asset_value=host or url, confidence=confidence, raw=item)
            except Exception as exc:
                logger.debug("gowitness record_recon_result failed: %s", exc)
            count += 1
        self._db.finish_recon_source(source_id=source_id, status="completed", result_count=count)
        self._audit().write("screenshot", kind="gowitness", query=query, found=count, confidence=confidence)
        return {"source_id": source_id, "recorded": count}

    def __repr__(self):
        return "<GowitnessEngine " + str(self.engine_id) + " binary=" + str(self._resolve_binary()) + " status=" + str(self.status.value) + ">"
