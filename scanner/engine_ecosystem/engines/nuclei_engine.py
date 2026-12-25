"""Nuclei engine adapter — template-based vulnerability scanning."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
from typing import Any
from urllib.parse import urlparse

from .cli_base import ExternalCliEngine, host_from

logger = logging.getLogger("enumerator.engine_ecosystem.engines.nuclei")

_PLAIN_RE = re.compile(
    r"\[([^\]]+)\]\s+\[[^\]]+\]\s+\[([^\]]+)\]\s+(\S+)"
)


class NucleiEngine(ExternalCliEngine):
    key = "nuclei"
    binary_names = ("nuclei", "nuclei.exe")
    output_format = "jsonl"
    version_args = ("-version",)
    default_timeout_seconds = 900.0

    def _severities(self) -> list[str]:
        raw = self._value(
            "nuclei_severity", ["critical", "high", "medium"]
        )
        if isinstance(raw, str):
            items = raw.split(",")
        elif isinstance(raw, (list, tuple)):
            items = [str(x) for x in raw]
        else:
            items = []
        return [x.strip().lower() for x in items if x.strip()]

    def _templates(self) -> list[str]:
        raw = self._value("nuclei_templates")
        if not raw:
            return []
        import os
        if isinstance(raw, str):
            items = [raw] if raw.strip() else []
        elif isinstance(raw, (list, tuple)):
            items = [str(x) for x in raw if str(x).strip()]
        else:
            items = []
        # Nuclei on Windows rejects forward-slash template paths.
        return [os.path.normpath(x) for x in items]

    def _build_command(self) -> list[str]:
        cmd = [
            str(self._binary_path),
            "-jsonl",
            "-silent",
            "-no-color",
            "-duc",
            "-ni",
            "-rate-limit",
            str(max(1, self._int("nuclei_rate_limit", 150))),
            "-concurrency",
            str(max(1, self._int("nuclei_concurrency", 25))),
        ]
        severities = self._severities()
        if severities:
            cmd.extend(["-severity", ",".join(severities)])
        for template in self._templates():
            cmd.extend(["-t", template])
        return cmd

    @staticmethod
    def _host_of(value: str) -> str:
        text = str(value or "").strip()
        if not text:
            return ""
        if "://" in text:
            try:
                return (urlparse(text).hostname or "").lower().rstrip(".")
            except Exception:
                return ""
        return host_from(text)

    def _item_from_obj(self, obj: dict[str, Any]) -> dict[str, Any]:
        confidence = self._float("confidence", 0.8)
        info = obj.get("info") or {}
        template_id = str(
            obj.get("template-id") or obj.get("templateID") or ""
        )
        title = str(info.get("name") or template_id or "Nuclei finding")
        severity = str(info.get("severity") or "info").lower()
        matched = str(
            obj.get("matched-at") or obj.get("matched") or obj.get("host")
            or ""
        )
        host_value = str(obj.get("host") or matched)
        hostname = self._host_of(matched) or self._host_of(host_value)
        classification = info.get("classification") or {}
        cwe_list = classification.get("cwe-id") or []
        cve_list = classification.get("cve-id") or []
        if isinstance(cwe_list, str):
            cwe_list = [cwe_list]
        if isinstance(cve_list, str):
            cve_list = [cve_list]
        references = info.get("reference") or []
        if isinstance(references, str):
            references = [references]
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",") if t.strip()]
        item = self._base_result(
            title=title,
            description=str(info.get("description") or ""),
            target=hostname or matched,
            endpoint=matched or hostname,
            asset_type="url",
            scope_host=hostname or host_from(matched),
            severity=severity,
            confidence_label="high",
        )
        item.update(
            {
                "confidence_score": confidence,
                "source_engine": "nuclei",
                "discovery_method": "template_scan",
                "template_id": template_id,
                "template_path": str(obj.get("template-path") or ""),
                "host": hostname or host_value,
                "matched_at": matched,
                "matcher_name": str(obj.get("matcher-name") or ""),
                "extracted_results": obj.get("extracted-results") or [],
                "tags": tags,
                "cwe": ", ".join(str(x) for x in cwe_list),
                "cve": ", ".join(str(x) for x in cve_list),
                "cvss": classification.get("cvss-score") or "",
                "references": [str(r) for r in references],
                "remediation": str(info.get("remediation") or ""),
                "ip": str(obj.get("ip") or ""),
                "timestamp": str(
                    obj.get("timestamp") or item.get("timestamp", "")
                ),
                "request": str(obj.get("request") or "")[:2000],
                "response": str(obj.get("response") or "")[:2000],
                "raw_nuclei_entry": obj,
            }
        )
        return item

    def _parse_output(self, output: str) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        # Structured JSONL first (priority format).
        json_lines = [l for l in (output or "").splitlines()
                      if l.strip().startswith("{")]
        for obj in self._run_parser("\n".join(json_lines), "jsonl", fallback=False):
            if isinstance(obj, dict):
                results.append(self._item_from_obj(obj))
        # Plain-text fallback for non-JSON findings.
        for line in (output or "").splitlines():
            line = line.strip()
            if not line or line.startswith("{"):
                continue
            match = _PLAIN_RE.search(line)
            if match:
                template_id, severity, matched = match.groups()
                hostname = self._host_of(matched)
                item = self._base_result(
                    title=template_id,
                    description=f"Nuclei template {template_id} matched",
                    target=hostname or matched,
                    endpoint=matched,
                    asset_type="url",
                    scope_host=hostname,
                    severity=severity.lower(),
                    confidence_label="high",
                )
                item.update(
                    {
                        "source_engine": "nuclei",
                        "discovery_method": "template_scan",
                        "template_id": template_id,
                        "matched_at": matched,
                        "host": hostname,
                        "raw_nuclei_entry": {"line": line[:2000]},
                    }
                )
                results.append(item)
        return results

    async def _collect(self, targets, context):
        timeout = self._float("nuclei_timeout_seconds", 900)
        cmd = self._build_command()
        stdin_data = "\n".join(targets) + "\n"
        rc, out, err = await self._run_command(
            cmd, stdin_data=stdin_data, timeout=timeout + 30
        )
        results = self._parse_output(out or "")
        errors: list[str] = []
        if not results and rc not in (0, None) and (err or "").strip():
            errors.append(
                f"nuclei exited with code {rc}: {(err or '').strip()[:300]}"
            )
        elif (err or "").strip():
            self._log(f"nuclei stderr: {err[:300]}")
        return results, errors, len(targets)

    async def _collect_stream(self, targets, context):
        """Yield normalized nuclei findings incrementally from JSONL output."""
        timeout = self._float("nuclei_timeout_seconds", 900)
        cmd = self._build_command()
        stdin_data = "\n".join(targets) + "\n"

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise RuntimeError(
                f"nuclei binary not executable: {exc}"
            ) from exc

        # Feed targets to nuclei via stdin
        try:
            if proc.stdin is not None:
                proc.stdin.write(stdin_data.encode("utf-8"))
                await proc.stdin.drain()
                proc.stdin.close()
        except Exception:
            pass

        stderr_data = ""
        try:
            async for line in proc.stdout:
                raw = (line or b"").decode("utf-8", errors="replace").strip()
                if not raw:
                    continue
                # nuclei -jsonl emits one JSON object per line
                if raw.startswith("{"):
                    try:
                        obj = json.loads(raw)
                        entry = self._item_from_obj(obj)
                        if entry:
                            yield entry
                    except (json.JSONDecodeError, Exception):
                        # skip malformed lines; never abort the scan
                        pass
            # Collect stderr after stdout is exhausted
            if proc.stderr is not None:
                stderr = await asyncio.wait_for(
                    proc.stderr.read(), timeout=5.0
                )
                stderr_data = stderr.decode("utf-8", errors="replace")
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            raise TimeoutError(
                f"nuclei stream timed out"
            )
        except Exception as exc:
            logger.exception("nuclei stream failed: %s", exc)
            raise
        finally:
            with contextlib.suppress(Exception):
                await proc.wait()

        # Report non-zero exit code matching execute() behavior
        rc = proc.returncode
        if rc not in (0, None) and not stderr_data.strip():
            # Only raise if there are no results yet (matching _collect behavior)
            pass
        if rc not in (0, None) and (stderr_data or "").strip():
            stderr_text = stderr_data[:300]
            raise RuntimeError(
                f"nuclei exited with code {rc}: {stderr_text}"
            )


    def _persist(self, targets, results, program_id):
        if self._db is None:
            return {}
        db = self._db
        from datetime import UTC, datetime

        started_at = datetime.now(UTC).isoformat()
        count = len(results)
        scan_id: int | None = None
        if results:
            try:
                scan_id = db.record_scan(
                    domain_id=0,
                    summary={
                        "total": count,
                        "confirmed": count,
                        "manual": 0,
                        "elapsed": 0,
                    },
                    started_at=started_at,
                    program_id=program_id,
                )
            except Exception as exc:
                logger.warning("failed to create nuclei scan: %s", exc)
        run_id: int | None = None
        try:
            run_id = db.create_security_run(
                "nuclei",
                program_id,
                root=str(targets[0]) if targets else "",
                asset="",
            )
        except Exception as exc:
            logger.warning("failed to create nuclei security run: %s", exc)
        saved = 0
        for item in results:
            asset = str(
                item.get("target") or item.get("host") or ""
            ).strip()
            endpoint = str(
                item.get("endpoint") or item.get("matched_at") or asset
            ).strip()
            severity = str(item.get("severity") or "informational").lower()
            try:
                conf = int(float(item.get("confidence_score", 0.8)) * 100)
            except (TypeError, ValueError):
                conf = 80
            conf = max(0, min(100, conf))
            evidence_id: int | None = None
            if run_id is not None:
                try:
                    evidence_id = db.add_security_evidence(
                        run_id,
                        "nuclei",
                        asset,
                        endpoint,
                        "nuclei",
                        str(item.get("description") or item.get("title") or ""),
                        raw_data=json.dumps(item, default=str),
                        parsed_data={
                            key: item.get(key)
                            for key in (
                                "template_id", "severity", "matched_at",
                                "tags", "cwe", "cve", "extracted_results",
                                "source_engine",
                            )
                        },
                        severity=severity,
                        confidence=conf,
                        program_id=program_id,
                    )
                except Exception as exc:
                    logger.debug(
                        "nuclei add_security_evidence failed: %s", exc
                    )
            finding_id: int | None = None
            if scan_id is not None:
                try:
                    payload = {
                        "title": item.get("title") or "Nuclei finding",
                        "class": "nuclei",
                        "vuln_class": "nuclei",
                        "service": "nuclei",
                        "target": endpoint,
                        "final_target": endpoint,
                        "endpoint": endpoint,
                        "subdomain": asset,
                        "severity": severity,
                        "confidence": conf,
                        "cwe": item.get("cwe", ""),
                        "cvss": item.get("cvss") or "",
                        "evidence": (
                            str(item.get("description") or "")
                            + ("\n" + endpoint if endpoint else "")
                        ).strip(),
                        "description": str(item.get("description") or ""),
                        "status": "new",
                    }
                    finding_id = db.record_finding(
                        scan_id, payload, program_id=program_id
                    )
                except Exception as exc:
                    logger.debug("nuclei record_finding failed: %s", exc)
            if run_id is not None:
                try:
                    db.add_security_finding(
                        run_id,
                        str(item.get("title") or "Nuclei finding"),
                        asset,
                        str(item.get("description") or ""),
                        severity,
                        conf,
                        endpoint,
                        evidence_id,
                        str(item.get("cwe") or ""),
                        str(item.get("cvss") or ""),
                        str(item.get("remediation") or ""),
                        item.get("references") or [],
                        finding_id,
                    )
                except Exception as exc:
                    logger.debug(
                        "nuclei add_security_finding failed: %s", exc
                    )
            if asset:
                try:
                    db.record_intel(
                        program_id=program_id,
                        asset_value=asset,
                        kind="vulnerability",
                        source="nuclei",
                        confidence=conf,
                        data={
                            "template_id": item.get("template_id"),
                            "severity": severity,
                            "matched_at": endpoint,
                            "source_engine": "nuclei",
                        },
                    )
                except Exception as exc:
                    logger.debug("nuclei record_intel failed: %s", exc)
            saved += 1
        if run_id is not None:
            try:
                db.update_security_run(
                    run_id,
                    "completed",
                    100,
                    {"check": "nuclei", "findings": saved,
                     "targets": len(targets)},
                )
            except Exception as exc:
                logger.debug("nuclei update_security_run failed: %s", exc)
        self._audit().write(
            "security_finding",
            engine="nuclei",
            targets=len(targets),
            found=saved,
        )
        return {
            "scan_id": scan_id,
            "run_id": run_id,
            "recorded": saved,
        }

    def __repr__(self) -> str:  # pragma: no cover
        return (
            f"<NucleiEngine {self.engine_id} binary={self._binary_path} "
            f"status={self.status.value}>"
        )
