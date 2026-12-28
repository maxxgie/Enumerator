"""Gobuster engine adapter — directory/endpoint brute force."""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, urlparse

from .cli_base import ExternalCliEngine, host_from

logger = logging.getLogger("enumerator.engine_ecosystem.engines.gobuster")

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_RESULT_RE = re.compile(
    r"^(?P<path>.+?)\s+\(Status:\s*(?P<status>\d{3})\)(?P<rest>.*)$"
)
_SIZE_RE = re.compile(r"\[(?:Size|Length):\s*(\d+)\]", re.IGNORECASE)
_REDIRECT_RE = re.compile(r"\[-->\s*([^\]]+?)\]")


class GobusterEngine(ExternalCliEngine):
    key = "gobuster"
    binary_names = ("gobuster", "gobuster.exe")
    output_format = "text"
    version_args = ("version",)
    default_timeout_seconds = 300.0

    def _wordlist(self) -> str:
        value = self._value("gobuster_wordlist")
        if value:
            return str(value)
        return "/usr/share/wordlists/dirb/common.txt"

    def _build_command(self, targets: list[str]) -> list[str]:
        hosts = [host_from(t) or str(t).strip() for t in targets]
        base = hosts[0] if hosts else ""
        if base and "://" not in base and "." in base:
            base = f"http://{base}"
        cmd = [
            str(self._binary_path), "dir",
            "-u", base,
            "-w", self._wordlist(),
        ]
        return cmd

    def _parse_output(self, output: str, targets: list[str]) -> list[dict[str, Any]]:
        confidence = self._float("confidence", 0.75)
        base = str(targets[0]).strip() if targets else ""
        if base and "://" not in base:
            base = f"http://{base}"
        results: list[dict[str, Any]] = []
        seen: set[str] = set()
        for line in (output or "").splitlines():
            text = _ANSI_RE.sub("", line).strip()
            if not text:
                continue
            match = _RESULT_RE.match(text)
            if not match:
                continue
            raw_path = match.group("path").strip()
            try:
                status = int(match.group("status"))
            except ValueError:
                continue
            rest = match.group("rest") or ""
            size_match = _SIZE_RE.search(rest)
            try:
                size = int(size_match.group(1)) if size_match else 0
            except ValueError:
                size = 0
            redirect_match = _REDIRECT_RE.search(rest)
            redirect = (
                redirect_match.group(1).strip() if redirect_match else ""
            )
            if raw_path.startswith(("http://", "https://")):
                url = raw_path
            elif base:
                url = base.rstrip("/") + "/" + raw_path.lstrip("/")
            else:
                url = raw_path
            if url in seen:
                continue
            seen.add(url)
            host = host_from(url)
            parsed = urlparse(url)
            item = self._base_result(
                title=f"Gobuster found: {url}",
                description=f"{url} returned HTTP {status}",
                target=host or url,
                endpoint=url,
                asset_type="url",
                scope_host=host,
                confidence_label="medium",
            )
            item.update({
                "confidence_score": confidence,
                "source_engine": "gobuster",
                "discovery_method": "content_discovery",
                "url": url,
                "path": parsed.path or "/",
                "status_code": status,
                "content_length": size,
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
            return [], ["no valid gobuster targets"], 0
        timeout = self._float("gobuster_timeout_seconds", 300.0)
        cmd = self._build_command(cleaned)
        try:
            rc, out, err = await self._run_command(cmd, timeout=timeout + 30)
        except Exception as exc:
            return [], [str(exc)], len(cleaned)
        results = self._parse_output(out or "", cleaned)
        errors: list[str] = []
        if rc not in (0, None) and not results:
            errors.append(f"gobuster exited with code {rc}: {(err or '')[:300]}")
        return results, errors, len(cleaned)

    def _persist(self, targets, results, program_id):
        if self._db is None:
            return {}
        confidence = self._float("confidence", 0.75)
        conf_int = int(confidence * 100)
        query = "gobuster " + " ".join(targets)
        source_id = self._db.create_recon_source(
            program_id=program_id, kind="gobuster",
            query=query, status="running",
        )
        count = 0
        param_count = 0
        for item in results:
            url = str(item.get("url") or item.get("endpoint") or "").strip()
            if not url:
                continue
            host = str(item.get("scope_host") or "") or host_from(url)
            parsed = urlparse(url)
            qparams = parse_qs(parsed.query)
            names = list(qparams)
            redirect = str(item.get("redirect") or "")
            url_id = None
            try:
                url_id = self._db.add_web_url(
                    program_id,
                    url,
                    method="GET",
                    status=int(item.get("status_code") or 0),
                    content_type=str(item.get("content_type") or ""),
                    depth=1,
                    params=names,
                    forms=[],
                    headers={"location": redirect} if redirect else {},
                    source="gobuster",
                )
            except Exception as exc:
                logger.debug("gobuster add_web_url failed: %s", exc)
            try:
                self._db.add_endpoint(
                    program_id=program_id,
                    method="GET",
                    path=parsed.path or "/",
                    params=names,
                    auth="unknown",
                    response_types=[],
                    source="gobuster",
                    web_url_id=url_id,
                )
            except Exception as exc:
                logger.debug("gobuster add_endpoint failed: %s", exc)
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
                        source="gobuster",
                    )
                    param_count += 1
                except Exception as exc:
                    logger.debug("gobuster record_web_parameter failed: %s", exc)
            raw = {
                "kind": "gobuster",
                "url": url,
                "path": parsed.path or "/",
                "status_code": item.get("status_code", 0),
                "content_length": item.get("content_length", 0),
                "redirect": redirect,
                "source_engine": "gobuster",
            }
            self._db.record_recon_result(
                source_id=source_id,
                asset_value=host or url,
                confidence=confidence,
                raw=raw,
            )
            if host:
                try:
                    self._db.record_intel(
                        program_id=program_id,
                        asset_value=host,
                        kind="recon",
                        source="gobuster",
                        confidence=conf_int,
                        data=raw,
                    )
                except Exception as exc:
                    logger.debug("gobuster record_intel failed: %s", exc)
            count += 1
        self._db.finish_recon_source(
            source_id=source_id, status="completed", result_count=count
        )
        self._audit().write(
            "content_discovery",
            kind="gobuster",
            query=query,
            found=count,
            confidence=confidence,
        )
        return {
            "source_id": source_id,
            "recorded": count,
            "parameters": param_count,
        }

    def __repr__(self) -> str:
        return f"<GobusterEngine {self.engine_id} binary={self._binary_path} status={self.status.value}>"
