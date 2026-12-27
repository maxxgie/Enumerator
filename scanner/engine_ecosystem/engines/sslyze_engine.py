"""SSLyze engine adapter — TLS/SSL configuration analysis."""

from __future__ import annotations

import logging
from typing import Any

from .cli_base import ExternalCliEngine, host_from

logger = logging.getLogger("enumerator.engine_ecosystem.engines.sslyze")


class SslyzeEngine(ExternalCliEngine):
    key = "sslyze"
    binary_names = ("sslyze", "sslyze.exe")
    output_format = "json"
    version_args = ("--version",)
    default_timeout_seconds = 300.0

    def _build_command(self, targets: list[str]) -> list[str]:
        hosts = [host_from(t) or t for t in targets]
        cmd = [str(self._binary_path), "--json_out=-", *hosts]
        return cmd

    def _parse_output(self, output: str, targets: list[str]) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for line in (output or "").splitlines():
            line = line.strip()
            if not line:
                continue
            results.append({"raw": line[:2000], "source_engine": "sslyze"})
        return results

    async def _collect(self, targets, context):
        cleaned = [host_from(t) or t for t in targets]
        cleaned = [c for c in cleaned if c]
        if not cleaned:
            return [], ["no valid sslyze targets"], 0
        timeout = self._float("sslyze_timeout_seconds", 300.0)
        cmd = self._build_command(cleaned)
        try:
            rc, out, err = await self._run_command(cmd, timeout=timeout + 30)
        except Exception as exc:
            return [], [str(exc)], len(cleaned)
        results = self._parse_output(out or "", cleaned)
        errors: list[str] = []
        if rc not in (0, None) and not results:
            errors.append(f"sslyze exited with code {rc}: {(err or '')[:300]}")
        return results, errors, len(cleaned)

    def _persist(self, targets, results, program_id):
        if self._db is None:
            return {}
        source_id = self._db.create_recon_source(
            program_id=program_id, kind="sslyze",
            query="sslyze " + " ".join(targets), status="running",
        )
        self._db.finish_recon_source(source_id=source_id, status="completed", result_count=len(results))
        return {"source_id": source_id, "recorded": len(results)}

    def __repr__(self) -> str:
        return f"<SslyzeEngine {self.engine_id} binary={self._binary_path} status={self.status.value}>"