"""CloudFox engine adapter — cloud asset enumeration."""

from __future__ import annotations

import ipaddress
import logging
import re
from datetime import UTC, datetime
from typing import Any

from ...core.hostname import valid_hostname
from .cli_base import ExternalCliEngine, host_from

logger = logging.getLogger("enumerator.engine_ecosystem.engines.cloudfox")

_INDICATORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("url", re.compile(r"https?://[^\s\"'<>|,]+", re.IGNORECASE)),
    ("arn", re.compile(r"\barn:[a-z0-9-]+:[^\s\"'<>|,]+", re.IGNORECASE)),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("cidr", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b")),
    ("ip", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    (
        "host",
        re.compile(
            r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
            r"[A-Za-z]{2,24}\b"
        ),
    ),
)

_KEY_VALUE_RE = re.compile(
    r"^\s*([A-Za-z][A-Za-z0-9 _-]{1,40}?)\s*[:=]\s*(.+?)\s*$"
)
_DECORATION_RE = re.compile(
    r"^[\s\-=+*_|│┌┐└┘├┤┬┴┼─╒╤╕╘╧╛╔╦╗╠╬╣╚╩╝┬┴]+$"
)
_TABLE_SEPARATOR_RE = re.compile(r"^[-=:_. ]+$")
_HEADER_WORDS = {
    "id", "name", "arn", "region", "account", "account id", "resource",
    "resource type", "resource id", "resource name", "role", "role name",
    "role arn", "user", "user name", "policy", "policy name", "instance",
    "instance id", "type", "value", "details", "service", "services",
    "endpoint", "endpoints", "uri", "url", "status", "state", "bucket",
    "key", "path", "domain", "ip", "ip address", "public ip",
    "private ip", "description", "date", "permissions", "action",
    "actions", "principal", "target", "source", "profile", "severity",
    "finding", "findings", "resource arn", "resource url",
}
_KV_SKIP_KEYS = {
    "progress", "error", "warning", "info", "note", "status",
    "http", "https", "arn",
}
_FILE_EXTENSIONS = {
    "txt", "json", "csv", "log", "html", "htm", "xml", "js", "css", "md",
    "py", "sh", "yaml", "yml", "zip", "gz", "tar", "exe", "dll",
}


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _valid_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def _provider(line: str, value: str) -> str:
    lower = f"{line} {value}".lower()
    if value.lower().startswith("arn:aws") or "aws" in lower:
        return "aws"
    if "gcp" in lower or "google" in lower or "cloudresourcemanager" in lower:
        return "gcp"
    if "azure" in lower or "microsoft" in lower:
        return "azure"
    return ""


class CloudfoxEngine(ExternalCliEngine):
    key = "cloudfox"
    binary_names = ("cloudfox", "cloudfox.exe")
    output_format = "text"
    version_args = ("version",)
    default_timeout_seconds = 300.0

    def _build_command(self, targets: list[str]) -> list[str]:
        hosts = [host_from(t) or str(t).strip() for t in targets]
        cmd = [str(self._binary_path), "all-checks", "--outdir", ".", *hosts]
        return cmd

    def _parse_output(self, output: str, targets: list[str]) -> list[dict[str, Any]]:
        confidence = self._float("confidence", 0.7)
        default_target = str(targets[0]).strip().lower() if len(targets) == 1 else ""
        results: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str]] = set()

        def _emit(
            finding_type: str,
            value: str,
            line: str,
            key: str = "",
        ) -> None:
            value = value.strip().strip(",;\"'")
            if not value or len(value) > 500:
                return
            dedup = (finding_type, key.lower(), value.lower())
            if dedup in seen:
                return
            if finding_type == "host":
                if value.lower().endswith(
                    tuple(f".{ext}" for ext in _FILE_EXTENSIONS)
                ):
                    return
                if not valid_hostname(value):
                    return
            elif finding_type == "ip" and not _valid_ip(value):
                return
            elif finding_type == "cidr" and not _valid_cidr(value):
                return
            seen.add(dedup)
            provider = _provider(line, value)
            if finding_type == "url":
                host = host_from(value)
                asset_value = host or value
            elif finding_type in ("host", "ip", "cidr", "arn", "email"):
                asset_value = value.lower() if finding_type == "host" else value
            else:
                host = host_from(value)
                asset_value = (
                    host if valid_hostname(host) and "." in host else default_target
                )
            target = default_target or asset_value
            scope_host = target or asset_value
            title = f"CloudFox {finding_type}: {value[:120]}"
            description = (
                f"{key}: {value}" if key
                else f"{finding_type} found by cloudfox"
            )
            item = self._base_result(
                title=title,
                description=description,
                target=target or value,
                endpoint=value if finding_type == "url" else (target or value),
                asset_type="cloud_asset",
                scope_host=scope_host,
                confidence_label="medium",
            )
            item.update({
                "confidence_score": confidence,
                "source_engine": "cloudfox",
                "discovery_method": "cloud_enumeration",
                "finding_type": finding_type,
                "value": value,
                "asset_value": asset_value,
                "key": key,
                "provider": provider,
                "evidence": line[:500],
                "asset": {"asset_type": "cloud_asset", "value": value},
                "timestamp": datetime.now(UTC).isoformat(),
            })
            results.append(item)

        def _emit_cell_indicators(
            cell: str, line: str, key: str = ""
        ) -> bool:
            matches: list[tuple[str, str]] = []
            for finding_type, pattern in _INDICATORS:
                for match in pattern.finditer(cell):
                    value = match.group(0)
                    # Avoid duplicate nested matches (e.g. host inside a URL).
                    if any(value in existing for _, existing in matches):
                        continue
                    matches.append((finding_type, value))
            for finding_type, value in matches:
                _emit(finding_type, value, line, key=key)
            return bool(matches)

        for raw_line in (output or "").splitlines():
            line = raw_line.strip()
            if not line or _DECORATION_RE.match(line):
                continue
            if "│" in line or line.count("|") >= 2:
                cells = [
                    cell.strip()
                    for cell in re.split(r"[│|]", line.strip("│|"))
                    if cell.strip()
                ]
                if len(cells) >= 2:
                    if all(_TABLE_SEPARATOR_RE.match(c) for c in cells):
                        continue
                    lowered = [c.lower() for c in cells]
                    if (
                        lowered[0] in _HEADER_WORDS
                        or all(c in _HEADER_WORDS for c in lowered)
                        or any(c in ("account id", "resource type") for c in lowered)
                    ):
                        continue
                    key = cells[0]
                    plain_cells: list[str] = []
                    for cell in cells[1:]:
                        if not _emit_cell_indicators(cell, line, key=key):
                            plain_cells.append(cell)
                    if plain_cells:
                        _emit("attribute", " | ".join(plain_cells), line, key=key)
                    continue
            kv = _KEY_VALUE_RE.match(line)
            if kv:
                key = kv.group(1).strip()
                value = kv.group(2).strip()
                if key.lower() in _KV_SKIP_KEYS:
                    if key.lower() not in ("http", "https", "arn"):
                        continue
                else:
                    if not _emit_cell_indicators(value, line, key=key):
                        if value and len(value) <= 200:
                            _emit("attribute", value, line, key=key)
                    continue
            _emit_cell_indicators(line, line)
        return results

    async def _collect(self, targets, context):
        cleaned = [host_from(t) or str(t).strip() for t in targets]
        cleaned = [c for c in cleaned if c]
        if not cleaned:
            return [], ["no valid cloudfox targets"], 0
        timeout = self._float("cloudfox_timeout_seconds", 300.0)
        cmd = self._build_command(cleaned)
        try:
            rc, out, err = await self._run_command(cmd, timeout=timeout + 30)
        except Exception as exc:
            return [], [str(exc)], len(cleaned)
        results = self._parse_output(out or "", cleaned)
        errors: list[str] = []
        if rc not in (0, None) and not results:
            errors.append(f"cloudfox exited with code {rc}: {(err or '')[:300]}")
        return results, errors, len(cleaned)

    def _persist(self, targets, results, program_id):
        if self._db is None:
            return {}
        confidence = self._float("confidence", 0.7)
        conf_int = int(confidence * 100)
        query = "cloudfox " + " ".join(targets)
        source_id = self._db.create_recon_source(
            program_id=program_id, kind="cloudfox",
            query=query, status="running",
        )
        count = 0
        for item in results:
            value = str(item.get("value") or "").strip()
            if not value:
                continue
            finding_type = str(item.get("finding_type") or "finding")
            key = str(item.get("key") or "")
            provider = str(item.get("provider") or "")
            asset_value = str(
                item.get("asset_value") or item.get("target") or value
            ).strip()
            raw = {
                "kind": "cloudfox",
                "finding_type": finding_type,
                "value": value,
                "key": key,
                "provider": provider,
                "evidence": item.get("evidence", ""),
                "source_engine": "cloudfox",
            }
            asset_id = None
            if asset_value and valid_hostname(asset_value) and "." in asset_value:
                try:
                    asset_id = self._db.upsert_target(
                        program_id, asset_value, "subdomain"
                    )
                except Exception as exc:
                    logger.debug("cloudfox upsert_target failed: %s", exc)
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
                    kind="cloud",
                    source="cloudfox",
                    confidence=conf_int,
                    data=raw,
                )
            except Exception as exc:
                logger.debug("cloudfox record_intel failed: %s", exc)
            try:
                asset_type = {
                    "url": "host",
                    "host": "host",
                    "ip": "ip",
                    "cidr": "cidr",
                    "arn": "cloud_resource",
                    "email": "email",
                }.get(finding_type, "cloud_asset")
                network_value = asset_value or value
                if finding_type == "url":
                    network_value = host_from(value) or network_value
                self._db.record_network_asset(
                    program_id=program_id,
                    asset_value=network_value,
                    asset_type=asset_type,
                    cloud=provider,
                    source="cloudfox",
                    confidence=conf_int,
                    metadata=raw,
                )
            except Exception as exc:
                logger.debug("cloudfox record_network_asset failed: %s", exc)
            count += 1
        self._db.finish_recon_source(
            source_id=source_id, status="completed", result_count=count
        )
        self._audit().write(
            "cloud_enumeration",
            kind="cloudfox",
            query=query,
            found=count,
            confidence=confidence,
        )
        return {"source_id": source_id, "recorded": count}

    def __repr__(self) -> str:
        return f"<CloudfoxEngine {self.engine_id} binary={self._binary_path} status={self.status.value}>"
