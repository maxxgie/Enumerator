"""massdns engine adapter — bulk DNS resolution."""

from __future__ import annotations

import json
import logging
import tempfile
from pathlib import Path
from typing import Any

from ...core.hostname import valid_hostname
from .cli_base import ExternalCliEngine

logger = logging.getLogger("enumerator.engine_ecosystem.engines.massdns")

DEFAULT_RESOLVERS = (
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "208.67.222.222",
)


class MassdnsEngine(ExternalCliEngine):
    key = "massdns"
    binary_names = ("massdns", "massdns.exe")
    version_args = ("--version",)
    default_timeout_seconds = 300.0

    def _build_command(
        self, resolvers_path: str, domains_path: str
    ) -> list[str]:
        return [
            str(self._binary_path),
            "-r",
            resolvers_path,
            "-t",
            "A",
            "-o",
            "J",
            domains_path,
        ]

    def _parse_output(
        self, output: str, targets: list[str]
    ) -> list[dict[str, Any]]:
        confidence = self._float("confidence", 0.8)
        by_host: dict[str, dict[str, Any]] = {}
        for line in (output or "").splitlines():
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            name = str(entry.get("name") or "").strip().lower().rstrip(".")
            if not name or not valid_hostname(name):
                continue
            status = str(entry.get("status") or "").upper()
            if status and status != "NOERROR":
                continue
            rtype = str(entry.get("type") or "A").upper()
            data = str(entry.get("data") or "").strip()
            rec = by_host.setdefault(
                name, {"a": [], "aaaa": [], "cname": [], "entries": []}
            )
            if rtype == "A" and data:
                rec["a"].append(data)
            elif rtype == "AAAA" and data:
                rec["aaaa"].append(data)
            elif rtype == "CNAME" and data:
                rec["cname"].append(data.rstrip(".").lower())
            rec["entries"].append(entry)

        results: list[dict[str, Any]] = []
        for host, data in by_host.items():
            if not (data["a"] or data["aaaa"] or data["cname"]):
                continue
            parent = ""
            for target in targets:
                t = target.strip().lower().rstrip(".")
                if t and (host == t or host.endswith("." + t)):
                    if len(t) > len(parent):
                        parent = t
            item = self._base_result(
                title=f"DNS resolution: {host}",
                description=f"DNS records resolved for {host} by massdns",
                target=host,
                endpoint=host,
                asset_type="subdomain",
                scope_host=host,
                confidence_label="medium",
            )
            item.update(
                {
                    "confidence_score": confidence,
                    "source_engine": "massdns",
                    "discovery_method": "dns_resolution",
                    "subdomain_source": "massdns",
                    "parent": parent,
                    "ip": data["a"][0] if data["a"] else None,
                    "a_records": data["a"],
                    "aaaa_records": data["aaaa"],
                    "cname_records": data["cname"],
                    "raw_massdns_entry": {
                        "entries": data["entries"][:10]
                    },
                }
            )
            results.append(item)
        return results

    async def _collect(self, targets, context):
        cleaned: list[str] = []
        for target in targets:
            host = (
                target.split("://")[-1].split("/")[0]
                .strip().lower().rstrip(".")
            )
            if host and valid_hostname(host) and host not in cleaned:
                cleaned.append(host)
        if not cleaned:
            return [], [], 0
        timeout = self._float("massdns_timeout_seconds", 300)
        errors: list[str] = []
        results: list[dict[str, Any]] = []
        with tempfile.TemporaryDirectory(prefix="massdns-") as tmp:
            domains_path = Path(tmp) / "domains.txt"
            domains_path.write_text("\n".join(cleaned) + "\n", encoding="utf-8")
            configured = self._value("massdns_resolvers")
            if configured and Path(str(configured)).is_file():
                resolvers_path = str(configured)
            else:
                resolver_file = Path(tmp) / "resolvers.txt"
                resolver_file.write_text(
                    "\n".join(DEFAULT_RESOLVERS) + "\n", encoding="utf-8"
                )
                resolvers_path = str(resolver_file)
            cmd = self._build_command(resolvers_path, str(domains_path))
            rc, out, err = await self._run_command(
                cmd, timeout=timeout + 30
            )
            if rc not in (0, None) and not (out or "").strip():
                errors.append(
                    f"massdns exited with code {rc}: "
                    f"{(err or '').strip()[:300]}"
                )
            else:
                results = self._parse_output(out or "", cleaned)
            if (err or "").strip() and not errors:
                self._log(f"massdns stderr: {err[:300]}")
        return results, errors, len(cleaned)

    def _persist(self, targets, results, program_id):
        if self._db is None:
            return {}
        confidence = self._float("confidence", 0.8)
        query = "massdns " + " ".join(targets)
        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind="massdns",
            query=query,
            status="running",
        )
        count = 0
        for item in results:
            host = str(item.get("target") or "").strip().lower().rstrip(".")
            if not host:
                continue
            raw = {
                "source": "massdns",
                "parent": item.get("parent", ""),
                "a_records": item.get("a_records", []),
                "aaaa_records": item.get("aaaa_records", []),
                "cname_records": item.get("cname_records", []),
                "ip": item.get("ip"),
                "raw_massdns_entry": item.get("raw_massdns_entry", {}),
            }
            try:
                asset_id = self._db.upsert_target(
                    program_id, host, "subdomain"
                )
            except Exception:
                asset_id = None
            self._db.record_recon_result(
                source_id=source_id,
                asset_value=host,
                confidence=confidence,
                raw=raw,
                asset_id=asset_id,
            )
            self._db.record_intel(
                program_id=program_id,
                asset_value=host,
                kind="recon",
                source="massdns",
                confidence=int(confidence * 100),
                data=raw,
            )
            for ip in item.get("a_records", []):
                try:
                    self._db.cache_dns(host, "A", ip, 0, "massdns")
                except Exception:
                    pass
            count += 1
        self._db.finish_recon_source(
            source_id=source_id, status="completed", result_count=count
        )
        self._audit().write(
            "recon_source",
            kind="massdns",
            query=query,
            found=count,
            confidence=confidence,
        )
        return {"source_id": source_id, "recorded": count}

    def __repr__(self) -> str:  # pragma: no cover
        return (
            f"<MassdnsEngine {self.engine_id} binary={self._binary_path} "
            f"status={self.status.value}>"
        )
