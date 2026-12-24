"""ffuf engine adapter — content and path discovery."""

from __future__ import annotations

import json
import logging
import tempfile
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .cli_base import ExternalCliEngine, host_from

logger = logging.getLogger("enumerator.engine_ecosystem.engines.ffuf")


class FfufEngine(ExternalCliEngine):
    key = "ffuf"
    binary_names = ("ffuf", "ffuf.exe")
    output_format = "json"
    version_args = ("-V",)
    default_timeout_seconds = 300.0

    def _wordlist_path(self) -> Path | None:
        configured = self._value("ffuf_wordlist")
        if configured and Path(str(configured)).is_file():
            return Path(str(configured))
        root = Path(__file__).resolve().parent.parent.parent.parent
        bundled = root / "scanner" / "content_wordlist.txt"
        if bundled.is_file():
            return bundled
        return None

    def _fuzz_url(self, target: str) -> str:
        base = target.strip()
        if not base.lower().startswith(("http://", "https://")):
            base = "http://" + base
        if "FUZZ" not in base:
            base = base.rstrip("/") + "/FUZZ"
        return base

    def _build_command(self, target: str, wordlist: str, out_file: str):
        timeout = self._float("ffuf_timeout_seconds", 300)
        cmd = [
            str(self._binary_path),
            "-u",
            self._fuzz_url(target),
            "-w",
            wordlist,
            "-of",
            "json",
            "-o",
            out_file,
            "-s",
            "-t",
            str(max(1, self._int("ffuf_threads", 40))),
            "-timeout",
            str(max(1, min(int(timeout), 30))),
        ]
        rate = self._int("ffuf_rate_limit", 100)
        if rate > 0:
            cmd.extend(["-rate", str(rate)])
        return cmd

    def _parse_output(
        self, text: str, target: str
    ) -> list[dict[str, Any]]:
        confidence = self._float("confidence", 0.75)
        from ..parsers import JsonParser
        parsed = JsonParser().parse(text)
        if not parsed:
            return []
        data = parsed[0] if isinstance(parsed[0], dict) else {}
        items = data.get("results") if isinstance(data, dict) else data
        if not isinstance(items, list):
            return []
        results: list[dict[str, Any]] = []
        for entry in items:
            if not isinstance(entry, dict):
                continue
            url = str(entry.get("url") or "").strip()
            if not url:
                continue
            host = host_from(url)
            if not host:
                continue
            status = 0
            try:
                status = int(entry.get("status") or 0)
            except (TypeError, ValueError):
                status = 0
            length = 0
            try:
                length = int(entry.get("length") or 0)
            except (TypeError, ValueError):
                length = 0
            content_type = str(entry.get("content_type") or "")
            redirect = str(
                entry.get("redirectlocation") or entry.get("redirect") or ""
            )
            item = {
                "result_id": uuid.uuid4().hex,
                "title": f"Content discovered: {url} ({status})",
                "description": (
                    f"ffuf discovered {url} with status {status} "
                    f"for target {host}"
                ),
                "target": host,
                "endpoint": url,
                "url": url,
                "method": "GET",
                "scope_host": host,
                "status_code": status,
                "content_length": length,
                "content_type": content_type,
                "redirect": redirect,
                "input": entry.get("input") or {},
                "asset": {"asset_type": "url", "value": url},
                "severity": "info",
                "confidence": "medium",
                "confidence_score": confidence,
                "source_engine": "ffuf",
                "discovery_method": "content_discovery",
                "parent": target,
                "timestamp": self._now(),
                "raw_ffuf_entry": entry,
            }
            results.append(item)
        return results

    @staticmethod
    def _now() -> str:
        from datetime import UTC, datetime

        return datetime.now(UTC).isoformat()

    async def _collect(self, targets, context):
        wordlist = self._wordlist_path()
        if wordlist is None:
            return [], ["ffuf wordlist not found"], 0
        results: list[dict[str, Any]] = []
        errors: list[str] = []
        scanned = 0
        timeout = self._float("ffuf_timeout_seconds", 300)
        for target in targets:
            scanned += 1
            with tempfile.TemporaryDirectory(prefix="ffuf-") as tmp:
                out_file = Path(tmp) / "result.json"
                cmd = self._build_command(
                    target, str(wordlist), str(out_file)
                )
                try:
                    rc, out, err = await self._run_command(
                        cmd, timeout=timeout + 30
                    )
                except Exception as exc:
                    errors.append(f"{target}: {exc}")
                    continue
                text = ""
                if out_file.exists():
                    text = out_file.read_text(
                        encoding="utf-8", errors="replace"
                    )
                if not text.strip():
                    if rc not in (0, None) and not (out or "").strip():
                        errors.append(
                            f"{target}: ffuf exited with code {rc}: "
                            f"{(err or '').strip()[:300]}"
                        )
                    continue
                results.extend(self._parse_output(text, target))
                if (err or "").strip():
                    self._log(f"ffuf stderr for {target}: {err[:300]}")
        return results, errors, scanned

    def _persist(self, targets, results, program_id):
        if self._db is None:
            return {}
        confidence = self._float("confidence", 0.75)
        query = "ffuf " + " ".join(targets)
        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind="ffuf",
            query=query,
            status="running",
        )
        count = 0
        param_count = 0
        for item in results:
            url = str(item.get("url") or item.get("endpoint") or "")
            if not url:
                continue
            host = str(item.get("scope_host") or "") or host_from(url)
            parsed = urlparse(url)
            qparams = parse_qs(parsed.query)
            names = list(qparams)
            content_type = str(item.get("content_type") or "")
            url_id = None
            try:
                url_id = self._db.add_web_url(
                    program_id,
                    url,
                    method="GET",
                    status=int(item.get("status_code") or 0),
                    content_type=content_type,
                    depth=1,
                    params=names,
                    forms=[],
                    headers=(
                        {"location": item["redirect"]}
                        if item.get("redirect") else {}
                    ),
                    source="ffuf",
                )
            except Exception as exc:
                logger.debug("ffuf add_web_url failed: %s", exc)
            try:
                self._db.add_endpoint(
                    program_id=program_id,
                    method="GET",
                    path=parsed.path or "/",
                    params=names,
                    auth="unknown",
                    response_types=[content_type] if content_type else [],
                    source="ffuf",
                    web_url_id=url_id,
                )
            except Exception as exc:
                logger.debug("ffuf add_endpoint failed: %s", exc)
            for name, values in qparams.items():
                try:
                    self._db.record_web_parameter(
                        program_id,
                        host,
                        url,
                        "GET",
                        name,
                        "query",
                        "other",
                        sample=(values[0] if values else "")[:200],
                        source="ffuf",
                    )
                    param_count += 1
                except Exception as exc:
                    logger.debug("ffuf record_web_parameter failed: %s", exc)
            if host:
                try:
                    self._db.record_intel(
                        program_id=program_id,
                        asset_value=host,
                        kind="recon",
                        source="ffuf",
                        confidence=int(confidence * 100),
                        data={
                            "url": url,
                            "status_code": item.get("status_code", 0),
                            "content_type": content_type,
                            "content_length": item.get("content_length", 0),
                            "source_engine": "ffuf",
                        },
                    )
                except Exception as exc:
                    logger.debug("ffuf record_intel failed: %s", exc)
            count += 1
        self._db.finish_recon_source(
            source_id=source_id, status="completed", result_count=count
        )
        self._audit().write(
            "content_discovery",
            kind="ffuf",
            query=query,
            found=count,
            confidence=confidence,
        )
        return {
            "source_id": source_id,
            "recorded": count,
            "parameters": param_count,
        }

    def __repr__(self) -> str:  # pragma: no cover
        return (
            f"<FfufEngine {self.engine_id} binary={self._binary_path} "
            f"status={self.status.value}>"
        )
