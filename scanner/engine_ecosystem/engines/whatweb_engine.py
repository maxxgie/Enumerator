"""WhatWeb engine adapter - tech detect."""

from __future__ import annotations

import json
import logging
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .cli_base import ExternalCliEngine, host_from

logger = logging.getLogger("enumerator.engine_ecosystem.engines.whatweb")


class WhatwebEngine(ExternalCliEngine):
    key = "whatweb"
    binary_names = ("whatweb",)
    output_format = "json"
    version_args = ("--version",)
    default_timeout_seconds = 300.0

    def _target_url(self, target):
        base = str(target).strip()
        if not base.lower().startswith(("http://", "https://")):
            base = "http://" + base
        return base

    def _build_command(self, targets, *extra):
        target = targets[0] if isinstance(targets, (list, tuple)) else targets
        url = self._target_url(target)
        out_file = None
        if extra:
            for e in extra:
                if isinstance(e, str) and e.endswith(".json"):
                    out_file = e
        if out_file is None:
            out_file = str(Path(tempfile.gettempdir()) / "whatweb_result.json")
        return [str(self._resolve_binary()), "-a", "3", "--color=never", "--no-errors", "--quiet", "--log-json=" + out_file, url]

    def _parse_output(self, output, targets):
        confidence = self._float("confidence", 0.75)
        target = targets[0] if isinstance(targets, (list, tuple)) else targets if targets else ""
        results = []
        try:
            data = json.loads(output or "[]")
        except Exception:
            data = []
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            data = []
        for entry in data:
            if not isinstance(entry, dict):
                continue
            url = str(entry.get("target") or target or "").strip()
            if not url:
                continue
            http_status = 0
            try:
                http_status = int(entry.get("http_status") or entry.get("status") or 0)
            except (TypeError, ValueError):
                http_status = 0
            plugins = entry.get("plugins") or {}
            if not isinstance(plugins, dict):
                plugins = {}
            techs = []
            for name, info in plugins.items():
                techs.append(str(name))
            host = host_from(url) or host_from(str(target))
            item = self._base_result(
                title="WhatWeb: " + (host or url),
                description="Technologies detected by WhatWeb for " + url,
                target=host or url,
                endpoint=url,
                asset_type="host",
                scope_host=host,
                confidence_label="medium",
            )
            item.update({
                "confidence_score": confidence,
                "source_engine": "whatweb",
                "discovery_method": "tech_detect",
                "url": url,
                "http_status": http_status,
                "technologies": techs,
                "plugins": plugins,
                "asset": {"asset_type": "host", "value": host or url},
                "timestamp": datetime.now(UTC).isoformat(),
            })
            results.append(item)
        if not results and target:
            url = self._target_url(target)
            host = host_from(url)
            item = self._base_result(
                title="WhatWeb: " + (host or url),
                description="WhatWeb completed for " + url,
                target=host or url,
                endpoint=url,
                asset_type="host",
                scope_host=host,
                confidence_label="medium",
            )
            item.update({
                "confidence_score": confidence,
                "source_engine": "whatweb",
                "discovery_method": "tech_detect",
                "url": url,
                "technologies": [],
                "plugins": {},
                "asset": {"asset_type": "host", "value": host or url},
                "timestamp": datetime.now(UTC).isoformat(),
            })
            results.append(item)
        return results

    async def _collect(self, targets, context):
        cleaned = [str(t).strip() for t in targets if str(t).strip()]
        if not cleaned:
            return [], ["no valid whatweb targets"], 0
        timeout = self._float("whatweb_timeout_seconds", 300.0)
        results = []
        errors = []
        scanned = 0
        for target in cleaned:
            scanned += 1
            with tempfile.TemporaryDirectory(prefix="whatweb-") as tmp:
                out_file = Path(tmp) / "result.json"
                cmd = [str(self._resolve_binary()), "-a", "3", "--color=never", "--no-errors", "--quiet", "--log-json=" + str(out_file), self._target_url(target)]
                try:
                    rc, out, err = await self._run_command(cmd, timeout=timeout + 30)
                except Exception as exc:
                    errors.append(str(target) + ": " + str(exc))
                    continue
                text = ""
                if out_file.exists():
                    text = out_file.read_text(encoding="utf-8", errors="replace")
                if not text.strip():
                    text = out or ""
                parsed = self._parse_output(text, [target])
                results.extend(parsed)
                if rc not in (0, None) and not parsed:
                    errors.append("whatweb exited with code " + str(rc) + ": " + (err or "")[:300])
        return results, errors, scanned

    def _persist(self, targets, results, program_id):
        if self._db is None:
            return {}
        confidence = self._float("confidence", 0.75)
        conf_int = int(confidence * 100)
        query = "whatweb " + " ".join(targets)
        source_id = self._db.create_recon_source(program_id=program_id, kind="whatweb", query=query, status="running")
        count = 0
        for item in results:
            host = str(item.get("target") or "").strip().lower().rstrip(".")
            if not host:
                continue
            raw = {"kind": "whatweb", "url": item.get("url"), "technologies": item.get("technologies", []), "plugins": item.get("plugins", {}), "source_engine": "whatweb"}
            try:
                self._db.record_recon_result(source_id=source_id, asset_value=host, confidence=confidence, raw=raw)
            except Exception as exc:
                logger.debug("whatweb record_recon_result failed: %s", exc)
            try:
                self._db.record_intel(program_id=program_id, asset_value=host, kind="technology", source="whatweb", confidence=conf_int, data=raw)
            except Exception as exc:
                logger.debug("whatweb record_intel failed: %s", exc)
            count += 1
        self._db.finish_recon_source(source_id=source_id, status="completed", result_count=count)
        self._audit().write("tech_detect", kind="whatweb", query=query, found=count, confidence=confidence)
        return {"source_id": source_id, "recorded": count}

    def __repr__(self):
        return "<WhatwebEngine " + str(self.engine_id) + " binary=" + str(self._resolve_binary()) + " status=" + str(self.status.value) + ">"
