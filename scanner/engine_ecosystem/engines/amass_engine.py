"""OWASP Amass engine adapter — DNS enumeration and asset mapping."""

from __future__ import annotations

import json
import logging
from typing import Any

from ...core.hostname import valid_hostname
from .cli_base import ExternalCliEngine

logger = logging.getLogger("enumerator.engine_ecosystem.engines.amass")


class AmassEngine(ExternalCliEngine):
    key = "amass"
    binary_names = (("amass",))
    output_format = "text"
    version_args = ("-version",)
    default_timeout_seconds = 600.0

    def __init__(self, descriptor, config=None, *, db=None, program_id=None):
        super().__init__(descriptor, config, db=db, program_id=program_id)

    def _build_command(self, domain: str) -> list[str]:
        timeout = max(1, int(self._float("amass_timeout_seconds", 600) // 60))
        cmd = [
            str(self._resolve_binary()),
            "enum",
            "-d",
            domain,
            "-timeout",
            str(timeout),
            "-nocolor",
        ]
        if self._bool("amass_passive", True):
            cmd.append("-passive")
        else:
            depth = self._int("amass_max_depth", 3)
            if depth > 0:
                cmd.extend(["-max-depth", str(depth)])
            wordlist = self._value("amass_wordlist")
            if wordlist:
                cmd.extend(["-w", str(wordlist)])
        return cmd

    def _normalize_host(
        self, host: str, root: str, raw: Any
    ) -> dict[str, Any]:
        item = self._base_result(
            title=f"Amass discovered {host}",
            description=f"{host} discovered by amass for {root}",
            target=host,
            endpoint=host,
            asset_type="subdomain",
            scope_host=host,
            confidence_label="medium",
        )
        item["source_engine"] = "amass"
        item["discovery_method"] = "dns_enumeration"
        item["subdomain_source"] = "amass"
        item["parent"] = root
        item["raw_amass_entry"] = raw
        return item

    def _parse_output(self, output: str, root: str) -> list[dict[str, Any]]:
        root = root.strip().lower().rstrip(".")
        results: list[dict[str, Any]] = []
        seen: set[str] = set()
        for line in (output or "").splitlines():
            line = line.strip()
            if not line:
                continue
            raw: Any
            if line.startswith("{"):
                objs = self._run_parser(line, "jsonl", fallback=False)
                if not objs:
                    continue
                obj = objs[0]
                candidate = str(
                    obj.get("name") or obj.get("domain") or obj.get("host")
                    or ""
                )
                raw = obj
            else:
                candidate = line.split()[0].strip("(),")
                raw = {"line": line[:2000]}
            host = candidate.strip().lower().rstrip(".")
            if not host or host in seen or host == root:
                continue
            if not valid_hostname(host):
                continue
            if root and not (host == root or host.endswith("." + root)):
                continue
            seen.add(host)
            results.append(self._normalize_host(host, root, raw))
        return results

    async def _collect(self, targets, context):
        results: list[dict[str, Any]] = []
        errors: list[str] = []
        scanned = 0
        timeout = self._float("amass_timeout_seconds", 600)
        max_results = self._int("amass_max_results", 20000)
        for target in targets:
            domain = target.split("://")[-1].split("/")[0].strip().lower().rstrip(".")
            if not domain:
                continue
            scanned += 1
            # Amass v5 stores results in its OAM database; run enum then collect via subs.
            cmd = self._build_command(domain)
            try:
                rc, out, err = await self._run_command(
                    cmd, timeout=timeout + 30
                )
                if rc not in (0, None) and not (out or "").strip():
                    errors.append(
                        f"{domain}: amass exited with code {rc}: "
                        f"{(err or '').strip()[:300]}"
                    )
                # Collect discovered names from the OAM database.
                rc2, out2, err2 = await self._run_command(
                    [str(self._resolve_binary()), "subs", "-d", domain, "-names", "-nocolor"],
                    timeout=60.0,
                )
                if rc2 not in (0, None) and not (out2 or "").strip():
                    errors.append(
                        f"{domain}: amass subs exited with code {rc2}: "
                        f"{(err2 or '').strip()[:300]}"
                    )
                parsed = self._parse_output(out2 or "", domain)
                results.extend(parsed)
                if (err or "").strip():
                    self._log(f"amass stderr for {domain}: {err[:300]}")
            except Exception as exc:
                errors.append(f"{domain}: {exc}")
            if len(results) >= max_results:
                break
        return results[:max_results], errors, scanned

    def _persist(self, targets, results, program_id):
        return self._persist_host_discovery(
            targets, results, program_id,
            discovery_method="dns_enumeration",
        )

    def __repr__(self) -> str:  # pragma: no cover
        return (
            f"<AmassEngine {self.engine_id} binary={self._resolve_binary()} "
            f"status={self.status.value}>"
        )
