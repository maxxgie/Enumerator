"""ASNMap engine adapter — ASN/IP range discovery."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any

from ...core.hostname import valid_hostname
from .cli_base import ExternalCliEngine, host_from

logger = logging.getLogger("enumerator.engine_ecosystem.engines.asnmap")


class AsnmapEngine(ExternalCliEngine):
    key = "asnmap"
    binary_names = ("asnmap", "asnmap.exe")
    output_format = "json"
    version_args = ("-version",)
    default_timeout_seconds = 300.0

    def _build_command(self, targets: list[str]) -> list[str]:
        hosts = [host_from(t) or str(t).strip() for t in targets]
        cmd = [str(self._binary_path), "-d", ",".join(hosts), "-json"]
        return cmd

    def _parse_output(self, output: str, targets: list[str]) -> list[dict[str, Any]]:
        confidence = self._float("confidence", 0.85)
        default_target = str(targets[0]).strip().lower() if len(targets) == 1 else ""
        results: list[dict[str, Any]] = []
        seen: set[tuple[str, str, tuple[str, ...]]] = set()
        for line in (output or "").splitlines():
            text = line.strip().lstrip("\ufeff")
            if not text:
                continue
            entry: dict[str, Any] | None = None
            if text.startswith("{"):
                try:
                    parsed = json.loads(text)
                except Exception:
                    continue
                if isinstance(parsed, dict):
                    entry = parsed
            elif "/" in text and not any(ch.isspace() for ch in text):
                entry = {"as_range": [text]}
            if entry is None:
                continue
            domain = str(
                entry.get("input")
                or entry.get("domain")
                or entry.get("host")
                or default_target
                or ""
            ).strip().lower().rstrip(".")
            raw_asn = entry.get("as_number") or entry.get("asn") or entry.get("as") or ""
            asn = ""
            if raw_asn not in ("", None):
                value = str(raw_asn).strip()
                digits = "".join(ch for ch in value if ch.isdigit())
                if value.upper().startswith("AS"):
                    asn = f"AS{digits}" if digits else value.upper()
                elif digits:
                    asn = f"AS{digits}"
                else:
                    asn = value
            name = str(
                entry.get("as_name")
                or entry.get("name")
                or entry.get("as_description")
                or entry.get("org")
                or ""
            ).strip()
            country = str(
                entry.get("as_country") or entry.get("country") or ""
            ).strip()
            raw_ranges = (
                entry.get("as_range")
                or entry.get("ranges")
                or entry.get("cidr")
                or []
            )
            if isinstance(raw_ranges, (str, dict)):
                raw_ranges = [raw_ranges]
            ranges: list[str] = []
            for raw_range in raw_ranges or []:
                if raw_range is None:
                    continue
                if isinstance(raw_range, dict):
                    raw_range = (
                        raw_range.get("cidr")
                        or raw_range.get("range")
                        or raw_range.get("ip_range")
                        or ""
                    )
                value = str(raw_range).strip()
                if value:
                    ranges.append(value)
            if not asn and not ranges:
                continue
            key = (domain, asn, tuple(ranges))
            if key in seen:
                continue
            seen.add(key)
            target = domain or asn
            title = " ".join(x for x in (asn, name) if x).strip() or (
                f"ASN range for {target}"
            )
            description = (
                f"{target} maps to {asn or 'unknown ASN'}"
                + (f" ({name})" if name else "")
                + (f": {', '.join(ranges)}" if ranges else "")
            )
            item = self._base_result(
                title=title,
                description=description,
                target=target,
                endpoint=target,
                asset_type="ip_range",
                scope_host=target,
                confidence_label="high",
            )
            item.update({
                "confidence_score": confidence,
                "source_engine": "asnmap",
                "discovery_method": "asn_discovery",
                "domain": domain,
                "asn": asn,
                "as_name": name,
                "org": name,
                "as_country": country,
                "as_range": ranges,
                "cidrs": ranges,
                "timestamp": datetime.now(UTC).isoformat(),
            })
            results.append(item)
        return results

    async def _collect(self, targets, context):
        cleaned = [host_from(t) or str(t).strip() for t in targets]
        cleaned = [c for c in cleaned if c]
        if not cleaned:
            return [], ["no valid asnmap targets"], 0
        timeout = self._float("asnmap_timeout_seconds", 300.0)
        cmd = self._build_command(cleaned)
        try:
            rc, out, err = await self._run_command(cmd, timeout=timeout + 30)
        except Exception as exc:
            return [], [str(exc)], len(cleaned)
        results = self._parse_output(out or "", cleaned)
        errors: list[str] = []
        if rc not in (0, None) and not results:
            errors.append(f"asnmap exited with code {rc}: {(err or '')[:300]}")
        return results, errors, len(cleaned)

    def _persist(self, targets, results, program_id):
        if self._db is None:
            return {}
        confidence = self._float("confidence", 0.85)
        conf_int = int(confidence * 100)
        query = "asnmap " + " ".join(targets)
        source_id = self._db.create_recon_source(
            program_id=program_id, kind="asnmap",
            query=query, status="running",
        )
        count = 0
        range_count = 0
        for item in results:
            domain = str(
                item.get("domain") or item.get("target") or ""
            ).strip().lower()
            asn = str(item.get("asn") or "")
            name = str(item.get("as_name") or "")
            country = str(item.get("as_country") or "")
            ranges = [str(r) for r in (item.get("as_range") or [])]
            asset_value = domain or asn
            if not asset_value:
                continue
            raw = {
                "kind": "asnmap",
                "domain": domain,
                "asn": asn,
                "as_name": name,
                "as_country": country,
                "as_range": ranges,
                "source_engine": "asnmap",
            }
            asset_id = None
            if domain and valid_hostname(domain):
                try:
                    asset_id = self._db.upsert_target(
                        program_id, domain, "domain"
                    )
                except Exception as exc:
                    logger.debug("asnmap upsert_target failed: %s", exc)
            self._db.record_recon_result(
                source_id=source_id,
                asset_value=asset_value,
                confidence=confidence,
                raw=raw,
                asset_id=asset_id,
            )
            try:
                self._db.record_intel(
                    program_id=program_id,
                    asset_value=asset_value,
                    kind="recon",
                    source="asnmap",
                    confidence=conf_int,
                    data=raw,
                )
            except Exception as exc:
                logger.debug("asnmap record_intel failed: %s", exc)
            try:
                self._db.record_network_asset(
                    program_id=program_id,
                    asset_value=asset_value,
                    asset_type="domain" if valid_hostname(asset_value) else "asn",
                    asn=asn,
                    org=name,
                    source="asnmap",
                    confidence=conf_int,
                    metadata={"as_country": country, "as_range": ranges},
                )
            except Exception as exc:
                logger.debug("asnmap record_network_asset failed: %s", exc)
            for cidr in ranges:
                try:
                    self._db.record_network_asset(
                        program_id=program_id,
                        asset_value=cidr,
                        asset_type="cidr",
                        asn=asn,
                        org=name,
                        source="asnmap",
                        confidence=conf_int,
                        metadata={
                            "as_country": country,
                            "domain": domain,
                        },
                    )
                    range_count += 1
                except Exception as exc:
                    logger.debug("asnmap record_network_asset(cidr) failed: %s", exc)
            count += 1
        self._db.finish_recon_source(
            source_id=source_id, status="completed", result_count=count
        )
        self._audit().write(
            "asn_discovery",
            kind="asnmap",
            query=query,
            found=count,
            ranges=range_count,
            confidence=confidence,
        )
        return {
            "source_id": source_id,
            "recorded": count,
            "ranges": range_count,
        }

    def __repr__(self) -> str:
        return f"<AsnmapEngine {self.engine_id} binary={self._binary_path} status={self.status.value}>"
