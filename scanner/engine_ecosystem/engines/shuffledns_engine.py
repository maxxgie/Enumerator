"""Shuffledns engine adapter - subdomain bruteforce."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .cli_base import ExternalCliEngine, host_from

logger = logging.getLogger("enumerator.engine_ecosystem.engines.shuffledns")


class ShufflednsEngine(ExternalCliEngine):
    key = "shuffledns"
    binary_names = ("shuffledns",)
    output_format = "text"
    version_args = ("-version",)
    default_timeout_seconds = 300.0

    def _wordlist(self):
        value = self._value("shuffledns_wordlist")
        if value:
            return str(value)
        return None

    def _resolvers(self):
        value = self._value("shuffledns_resolvers")
        if value:
            return str(value)
        return None

    def _build_command(self, targets):
        hosts = [host_from(t) or str(t).strip() for t in targets]
        domain = hosts[0] if hosts else ""
        cmd = [str(self._resolve_binary()), "-d", domain, "-mode", "bruteforce", "-silent"]
        wordlist = self._wordlist()
        if wordlist:
            cmd.extend(["-w", wordlist])
        resolvers = self._resolvers()
        if resolvers:
            cmd.extend(["-r", resolvers])
        return cmd

    def _parse_output(self, output, targets):
        confidence = self._float("confidence", 0.75)
        domain = ""
        if targets:
            domain = host_from(str(targets[0])) or str(targets[0]).strip()
        results = []
        seen = set()
        for line in (output or "").splitlines():
            host = line.strip().lower().rstrip(".")
            if not host or host in seen:
                continue
            if host.startswith(("{", "[")):
                continue
            seen.add(host)
            item = self._base_result(
                title="Shuffledns: " + host,
                description="Subdomain discovered by shuffledns for " + (domain or host),
                target=host,
                endpoint=host,
                asset_type="subdomain",
                scope_host=host,
                confidence_label="medium",
            )
            item.update({
                "confidence_score": confidence,
                "source_engine": "shuffledns",
                "discovery_method": "subdomain_bruteforce",
                "hostname": host,
                "parent": domain,
                "timestamp": datetime.now(UTC).isoformat(),
            })
            results.append(item)
        return results

    async def _collect(self, targets, context):
        cleaned = [str(t).strip() for t in targets if str(t).strip()]
        if not cleaned:
            return [], ["no valid shuffledns targets"], 0
        timeout = self._float("shuffledns_timeout_seconds", 300.0)
        cmd = self._build_command(cleaned)
        try:
            rc, out, err = await self._run_command(cmd, timeout=timeout + 30)
        except Exception as exc:
            return [], [str(exc)], len(cleaned)
        results = self._parse_output(out or "", cleaned)
        errors = []
        if rc not in (0, None) and not results:
            errors.append("shuffledns exited with code " + str(rc) + ": " + (err or "")[:300])
        return results, errors, len(cleaned)

    def _persist(self, targets, results, program_id):
        return self._persist_host_discovery(targets, results, program_id, discovery_method="subdomain_bruteforce")

    def __repr__(self):
        return "<ShufflednsEngine " + str(self.engine_id) + " binary=" + str(self._resolve_binary()) + " status=" + str(self.status.value) + ">"
