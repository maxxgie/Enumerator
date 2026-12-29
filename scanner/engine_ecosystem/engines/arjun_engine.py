"""Arjun engine adapter - parameter discovery."""

from __future__ import annotations

import json
import logging
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .cli_base import ExternalCliEngine, host_from

logger = logging.getLogger("enumerator.engine_ecosystem.engines.arjun")


class ArjunEngine(ExternalCliEngine):
    key = "arjun"
    binary_names = ("arjun",)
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
                if isinstance(e, str) and (e.endswith(".json") or e.endswith(".txt")):
                    out_file = e
        if out_file is None:
            out_file = str(Path(tempfile.gettempdir()) / "arjun_result.json")
        return [str(self._resolve_binary()), "-u", url, "-oJ", out_file]

    def _parse_output(self, output, targets):
        confidence = self._float("confidence", 0.75)
        target = targets[0] if isinstance(targets, (list, tuple)) else targets if targets else ""
        base_url = self._target_url(target) if target else ""
        results = []
        try:
            data = json.loads(output or "{}")
        except Exception:
            data = {}
        if not isinstance(data, dict):
            data = {}
        # data: { url: { params: [...], method: ..., headers: {...} } }
        for url, info in data.items():
            if not isinstance(info, dict):
                continue
            params = info.get("params") or []
            param_names = []
            for p in params:
                if isinstance(p, str):
                    param_names.append(p)
                elif isinstance(p, dict):
                    name = p.get("name") or p.get("param") or p.get("parameter")
                    if name:
                        param_names.append(str(name))
            method = str(info.get("method") or "GET")
            headers = info.get("headers") or {}
            item = self._base_result(
                title="Arjun: " + str(url),
                description="Parameters discovered by Arjun for " + str(url),
                target=host_from(str(url)) or str(url),
                endpoint=str(url),
                asset_type="url",
                scope_host=host_from(str(url)),
                confidence_label="medium",
            )
            item.update({
                "confidence_score": confidence,
                "source_engine": "arjun",
                "discovery_method": "parameter_discovery",
                "url": str(url),
                "method": method,
                "parameters": param_names,
                "headers": headers,
                "asset": {"asset_type": "url", "value": str(url)},
                "timestamp": datetime.now(UTC).isoformat(),
            })
            results.append(item)
        if not results and base_url:
            # fallback: no params found -> still record completion
            pass
        return results

    async def _collect(self, targets, context):
        cleaned = [str(t).strip() for t in targets if str(t).strip()]
        if not cleaned:
            return [], ["no valid arjun targets"], 0
        timeout = self._float("arjun_timeout_seconds", 300.0)
        results = []
        errors = []
        scanned = 0
        for target in cleaned:
            scanned += 1
            with tempfile.TemporaryDirectory(prefix="arjun-") as tmp:
                out_file = Path(tmp) / "result.json"
                cmd = [str(self._resolve_binary()), "-u", self._target_url(target), "-oJ", str(out_file)]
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
                    errors.append("arjun exited with code " + str(rc) + ": " + (err or "")[:300])
        return results, errors, scanned

    def _persist(self, targets, results, program_id):
        if self._db is None:
            return {}
        confidence = self._float("confidence", 0.75)
        conf_int = int(confidence * 100)
        query = "arjun " + " ".join(targets)
        source_id = self._db.create_recon_source(program_id=program_id, kind="arjun", query=query, status="running")
        count = 0
        param_count = 0
        for item in results:
            url = str(item.get("url") or item.get("endpoint") or "").strip()
            if not url:
                continue
            host = str(item.get("scope_host") or "") or host_from(url)
            from urllib.parse import parse_qs, urlparse
            parsed = urlparse(url)
            names = list(item.get("parameters") or [])
            try:
                self._db.add_web_url(program_id, url, method=str(item.get("method") or "GET"), status=0, content_type="", depth=1, params=names, forms=[], headers={}, source="arjun")
            except Exception as exc:
                logger.debug("arjun add_web_url failed: %s", exc)
            try:
                self._db.add_endpoint(program_id=program_id, method=str(item.get("method") or "GET"), path=parsed.path or "/", params=names, auth="unknown", response_types=[], source="arjun")
            except Exception as exc:
                logger.debug("arjun add_endpoint failed: %s", exc)
            for name in names:
                try:
                    self._db.record_web_parameter(program_id, host, url, str(item.get("method") or "GET"), name, "query", "other", sample="", source="arjun")
                    param_count += 1
                except Exception as exc:
                    logger.debug("arjun record_web_parameter failed: %s", exc)
            raw = {"kind": "arjun", "url": url, "parameters": names, "source_engine": "arjun"}
            try:
                self._db.record_recon_result(source_id=source_id, asset_value=host or url, confidence=confidence, raw=raw)
            except Exception as exc:
                logger.debug("arjun record_recon_result failed: %s", exc)
            count += 1
        self._db.finish_recon_source(source_id=source_id, status="completed", result_count=count)
        self._audit().write("parameter_discovery", kind="arjun", query=query, found=count, confidence=confidence)
        return {"source_id": source_id, "recorded": count, "parameters": param_count}

    def __repr__(self):
        return "<ArjunEngine " + str(self.engine_id) + " binary=" + str(self._resolve_binary()) + " status=" + str(self.status.value) + ">"
