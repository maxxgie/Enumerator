"""Feroxbuster engine adapter - content discovery."""

from __future__ import annotations

import json
import logging
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .cli_base import ExternalCliEngine, host_from

logger = logging.getLogger("enumerator.engine_ecosystem.engines.feroxbuster")

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_TEXT_RE = re.compile(r"^(?P<status>\d{3})\s+\S+\s+\S+\s+\S+\s+\S+\s+(?P<url>\S+?)(?:\s*=>\s*(?P<redirect>\S+))?\s*$")


class FeroxbusterEngine(ExternalCliEngine):
    key = "feroxbuster"
    binary_names = ("feroxbuster",)
    output_format = "json"
    version_args = ("--version",)
    default_timeout_seconds = 300.0

    def _wordlist(self):
        value = self._value("feroxbuster_wordlist")
        if value and Path(str(value)).is_file():
            return str(value)
        return None

    def _target_url(self, target):
        base = str(target).strip()
        if not base.lower().startswith(("http://", "https://")):
            base = "http://" + base
        return base

    def _build_command(self, targets, *extra):
        target = targets[0] if isinstance(targets, (list, tuple)) else targets
        url = self._target_url(target)
        cmd = [str(self._resolve_binary()), "-u", url, "--json", "--silent"]
        wordlist = None
        if extra and isinstance(extra[0], str) and Path(extra[0]).is_file():
            wordlist = extra[0]
        if wordlist is None:
            wordlist = self._wordlist()
        if wordlist:
            cmd.extend(["-w", wordlist])
        return cmd

    def _parse_output(self, output, targets):
        confidence = self._float("confidence", 0.75)
        target = targets[0] if isinstance(targets, (list, tuple)) else targets if targets else ""
        base = self._target_url(target) if target else ""
        results = []
        seen = set()
        for line in (output or "").splitlines():
            text = line.strip()
            if not text:
                continue
            parsed_json = None
            try:
                parsed_json = json.loads(text)
            except Exception:
                parsed_json = None
            if isinstance(parsed_json, dict):
                if parsed_json.get("type") not in (None, "response"):
                    continue
                url = str(parsed_json.get("url") or "").strip()
                if not url:
                    continue
                if url in seen:
                    continue
                seen.add(url)
                try:
                    status = int(parsed_json.get("status") or 0)
                except (TypeError, ValueError):
                    status = 0
                try:
                    length = int(parsed_json.get("content_length") or parsed_json.get("length") or 0)
                except (TypeError, ValueError):
                    length = 0
                content_type = str(parsed_json.get("content_type") or "")
                redirect = str(parsed_json.get("redirectlocation") or parsed_json.get("redirect") or "")
                host = host_from(url)
                item = self._base_result(
                    title="Feroxbuster found: " + url,
                    description=url + " returned HTTP " + str(status),
                    target=host or url,
                    endpoint=url,
                    asset_type="url",
                    scope_host=host,
                    confidence_label="medium",
                )
                item.update({
                    "confidence_score": confidence,
                    "source_engine": "feroxbuster",
                    "discovery_method": "content_discovery",
                    "url": url,
                    "path": urlparse(url).path or "/",
                    "status_code": status,
                    "content_length": length,
                    "content_type": content_type,
                    "redirect": redirect,
                    "asset": {"asset_type": "url", "value": url},
                    "timestamp": datetime.now(UTC).isoformat(),
                })
                results.append(item)
                continue
            clean = _ANSI_RE.sub("", text)
            m = _TEXT_RE.match(clean)
            if not m:
                continue
            try:
                status = int(m.group("status"))
            except ValueError:
                continue
            url = m.group("url").strip()
            redirect = (m.group("redirect") or "").strip()
            if url in seen:
                continue
            seen.add(url)
            host = host_from(url)
            item = self._base_result(
                title="Feroxbuster found: " + url,
                description=url + " returned HTTP " + str(status),
                target=host or url,
                endpoint=url,
                asset_type="url",
                scope_host=host,
                confidence_label="medium",
            )
            item.update({
                "confidence_score": confidence,
                "source_engine": "feroxbuster",
                "discovery_method": "content_discovery",
                "url": url,
                "path": urlparse(url).path or "/",
                "status_code": status,
                "content_length": 0,
                "content_type": "",
                "redirect": redirect,
                "asset": {"asset_type": "url", "value": url},
                "timestamp": datetime.now(UTC).isoformat(),
            })
            results.append(item)
        return results

    async def _collect(self, targets, context):
        cleaned = [str(t).strip() for t in targets if str(t).strip()]
        if not cleaned:
            return [], ["no valid feroxbuster targets"], 0
        timeout = self._float("feroxbuster_timeout_seconds", 300.0)
        cmd = self._build_command(cleaned)
        try:
            rc, out, err = await self._run_command(cmd, timeout=timeout + 30)
        except Exception as exc:
            return [], [str(exc)], len(cleaned)
        results = self._parse_output(out or "", cleaned)
        errors = []
        if rc not in (0, None) and not results:
            errors.append("feroxbuster exited with code " + str(rc) + ": " + (err or "")[:300])
        return results, errors, len(cleaned)

    def _persist(self, targets, results, program_id):
        if self._db is None:
            return {}
        confidence = self._float("confidence", 0.75)
        conf_int = int(confidence * 100)
        query = "feroxbuster " + " ".join(targets)
        source_id = self._db.create_recon_source(program_id=program_id, kind="feroxbuster", query=query, status="running")
        count = 0
        param_count = 0
        for item in results:
            url = str(item.get("url") or item.get("endpoint") or "").strip()
            if not url:
                continue
            host = str(item.get("scope_host") or "") or host_from(url)
            from urllib.parse import parse_qs
            parsed = urlparse(url)
            qparams = parse_qs(parsed.query)
            names = list(qparams)
            content_type = str(item.get("content_type") or "")
            try:
                self._db.add_web_url(program_id, url, method="GET", status=int(item.get("status_code") or 0), content_type=content_type, depth=1, params=names, forms=[], headers={}, source="feroxbuster")
            except Exception as exc:
                logger.debug("feroxbuster add_web_url failed: %s", exc)
            try:
                self._db.add_endpoint(program_id=program_id, method="GET", path=parsed.path or "/", params=names, auth="unknown", response_types=[content_type] if content_type else [], source="feroxbuster")
            except Exception as exc:
                logger.debug("feroxbuster add_endpoint failed: %s", exc)
            for name, values in qparams.items():
                try:
                    self._db.record_web_parameter(program_id, host, url, "GET", name, "query", "other", sample=(
values[0] if values else "")[:200], source="feroxbuster")
                    param_count += 1
                except Exception as exc:
                    logger.debug("feroxbuster record_web_parameter failed: %s", exc)
            raw = {"kind": "feroxbuster", "url": url, "status_code": item.get("status_code", 0), "source_engine": "feroxbuster"}
            try:
                self._db.record_recon_result(source_id=source_id, asset_value=host or url, confidence=confidence, raw=raw)
            except Exception as exc:
                logger.debug("feroxbuster record_recon_result failed: %s", exc)
            count += 1
        self._db.finish_recon_source(source_id=source_id, status="completed", result_count=count)
        self._audit().write("content_discovery", kind="feroxbuster", query=query, found=count, confidence=confidence)
        return {"source_id": source_id, "recorded": count, "parameters": param_count}

    def __repr__(self):
        return "<FeroxbusterEngine " + str(self.engine_id) + " binary=" + str(self._resolve_binary()) + " status=" + str(self.status.value) + ">"
