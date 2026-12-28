"""SSLyze engine adapter — TLS/SSL configuration analysis."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any

from ...core.hostname import valid_hostname
from .cli_base import ExternalCliEngine, host_from

logger = logging.getLogger("enumerator.engine_ecosystem.engines.sslyze")

_TLS_VERSION_KEYS: dict[str, str] = {
    "ssl_2_0_cipher_suites": "SSL 2.0",
    "ssl_3_0_cipher_suites": "SSL 3.0",
    "tls_1_0_cipher_suites": "TLS 1.0",
    "tls_1_1_cipher_suites": "TLS 1.1",
    "tls_1_2_cipher_suites": "TLS 1.2",
    "tls_1_3_cipher_suites": "TLS 1.3",
}

_VULN_FLAGS: tuple[tuple[str, str, str], ...] = (
    ("heartbleed", "is_vulnerable_to_heartbleed", "Heartbleed"),
    (
        "openssl_ccs_injection",
        "is_vulnerable_to_ccs_injection",
        "OpenSSL CCS injection",
    ),
    (
        "http_request_smuggling",
        "is_vulnerable_to_http_request_smuggling",
        "HTTP request smuggling",
    ),
    ("tls_compression", "supports_compression", "TLS compression enabled"),
    ("tls_1_3_early_data", "supports_early_data", "TLS 1.3 early data supported"),
)


def _load_json(output: str) -> dict[str, Any] | None:
    """Return the first JSON object in mixed stdout (log lines before/after)."""
    text = (output or "").strip()
    if not text:
        return None
    decoder = json.JSONDecoder()
    index = text.find("{")
    while index != -1:
        try:
            data, _end = decoder.raw_decode(text, index)
        except ValueError:
            index = text.find("{", index + 1)
            continue
        if isinstance(data, dict):
            return data
        index = text.find("{", index + 1)
    return None


def _name(value: Any) -> str:
    if isinstance(value, dict):
        for key in ("rfc4514_string", "value", "name"):
            if value.get(key):
                return str(value[key])
        return ""
    return str(value or "")


def _extract_sans(leaf: dict[str, Any]) -> list[str]:
    raw = (
        leaf.get("subject_alternative_name")
        or leaf.get("sans")
        or leaf.get("subject_alt_name")
        or []
    )
    if isinstance(raw, str):
        return [raw]
    sans: list[str] = []
    for item in raw or []:
        if isinstance(item, str) and item:
            sans.append(item)
        elif isinstance(item, dict):
            val = item.get("dns_name") or item.get("value") or item.get("name")
            if val:
                sans.append(str(val))
    return sans


def _block_result(scan: dict[str, Any], key: str) -> dict[str, Any]:
    block = scan.get(key) or {}
    if not isinstance(block, dict):
        return {}
    if block.get("status") not in (None, "COMPLETED"):
        return {}
    result = block.get("result") or {}
    return result if isinstance(result, dict) else {}


class SslyzeEngine(ExternalCliEngine):
    key = "sslyze"
    binary_names = ("sslyze", "sslyze.exe")
    output_format = "json"
    version_args = ("--version",)
    default_timeout_seconds = 300.0

    def _build_command(self, targets: list[str]) -> list[str]:
        hosts = [host_from(t) or str(t).strip() for t in targets]
        cmd = [str(self._binary_path), "--json_out=-", *hosts]
        return cmd

    def _parse_output(self, output: str, targets: list[str]) -> list[dict[str, Any]]:
        data = _load_json(output)
        if not data:
            return []
        confidence = self._float("confidence", 0.85)
        servers = data.get("server_scan_results") or []
        if not isinstance(servers, list):
            return []
        results: list[dict[str, Any]] = []
        for server in servers:
            if not isinstance(server, dict):
                continue
            location = server.get("server_location") or {}
            scan = server.get("scan_result") or {}
            if not isinstance(scan, dict):
                scan = {}
            hostname = str(location.get("hostname") or "").strip().lower()
            ip = str(location.get("ip_address") or "").strip()
            try:
                port = int(location.get("port") or 443)
            except (TypeError, ValueError):
                port = 443
            if not hostname and not ip:
                if len(targets) == 1:
                    hostname = host_from(str(targets[0]))
                if not hostname and not ip:
                    continue
            target = hostname or ip

            cert_info = _block_result(scan, "certificate_info")
            deployments = cert_info.get("certificate_deployments") or []
            certificate: dict[str, Any] = {}
            hostname_matches: bool | None = None
            if deployments and isinstance(deployments[0], dict):
                deployment = deployments[0]
                match = deployment.get("leaf_certificate_subject_matches_hostname")
                if isinstance(match, bool):
                    hostname_matches = match
                chain = deployment.get("received_certificate_chain") or []
                leaf = chain[0] if chain and isinstance(chain[0], dict) else {}
                if leaf:
                    validations = deployment.get("path_validation_results") or []
                    trusted: bool | None = None
                    if isinstance(validations, list) and validations:
                        first = validations[0]
                        if isinstance(first, dict) and "was_validation_successful" in first:
                            trusted = bool(first.get("was_validation_successful"))
                    certificate = {
                        "subject": _name(leaf.get("subject")),
                        "issuer": _name(leaf.get("issuer")),
                        "serial": str(leaf.get("serial_number") or ""),
                        "not_before": str(
                            leaf.get("not_valid_before")
                            or leaf.get("not_before")
                            or ""
                        ),
                        "not_after": str(
                            leaf.get("not_valid_after")
                            or leaf.get("not_after")
                            or ""
                        ),
                        "sans": _extract_sans(leaf),
                        "sha256": str(
                            leaf.get("sha256_fingerprint")
                            or leaf.get("sha256")
                            or ""
                        ),
                        "pem": str(leaf.get("as_pem") or leaf.get("pem") or ""),
                        "trusted": trusted,
                        "hostname_matches": hostname_matches,
                    }

            tls_versions: list[str] = []
            cipher_count = 0
            for key, label in _TLS_VERSION_KEYS.items():
                res = _block_result(scan, key)
                if not res:
                    continue
                accepted = res.get("accepted_cipher_suites") or []
                supported = res.get("is_tls_version_supported")
                if (isinstance(accepted, list) and accepted) or supported is True:
                    tls_versions.append(label)
                    if isinstance(accepted, list):
                        cipher_count += len(accepted)

            vulnerabilities: list[str] = []
            for key, flag, label in _VULN_FLAGS:
                res = _block_result(scan, key)
                if res.get(flag) is True:
                    vulnerabilities.append(label)
            robot = _block_result(scan, "robot")
            robot_result = str(robot.get("robot_result") or "")
            if "VULNERABLE" in robot_result and not robot_result.startswith(
                "NOT_VULNERABLE"
            ):
                vulnerabilities.append("ROBOT attack")

            if not tls_versions and not certificate and not vulnerabilities:
                continue

            service = "https" if port in (443, 8443) else "tls"
            version_text = " / ".join(tls_versions)
            description_parts = [f"sslyze scanned {target}:{port}"]
            if version_text:
                description_parts.append(f"versions: {version_text}")
            if certificate.get("issuer"):
                description_parts.append(f"issuer: {certificate['issuer']}")
            if vulnerabilities:
                description_parts.append(
                    "issues: " + ", ".join(vulnerabilities)
                )
            tls_subject = str(certificate.get("subject") or "")
            tls_issuer = str(certificate.get("issuer") or "")
            sans = list(certificate.get("sans") or [])
            item = self._base_result(
                title=f"SSLyze TLS scan: {target}:{port}",
                description="; ".join(description_parts),
                target=target,
                endpoint=f"{target}:{port}",
                asset_type="host",
                scope_host=target,
                severity="high" if vulnerabilities else "info",
                confidence_label="high",
            )
            item.update({
                "confidence_score": confidence,
                "source_engine": "sslyze",
                "discovery_method": "tls_analysis",
                "hostname": hostname,
                "ip": ip,
                "port": port,
                "tls_versions": tls_versions,
                "accepted_cipher_count": cipher_count,
                "certificate": certificate,
                "certificate_sans": sans,
                "vulnerabilities": vulnerabilities,
                "port_details": [{
                    "port": port,
                    "protocol": "tcp",
                    "state": "open",
                    "service": service,
                    "product": "",
                    "version": version_text,
                    "extrainfo": "",
                    "tls_enabled": bool(tls_versions or certificate),
                    "tls_subject": tls_subject,
                    "tls_issuer": tls_issuer,
                    "sans": sans,
                    "tls_versions": tls_versions,
                }],
                "timestamp": datetime.now(UTC).isoformat(),
            })
            results.append(item)
        return results

    async def _collect(self, targets, context):
        cleaned = [host_from(t) or str(t).strip() for t in targets]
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
        confidence = self._float("confidence", 0.85)
        query = "sslyze " + " ".join(targets)
        source_id = self._db.create_recon_source(
            program_id=program_id, kind="sslyze",
            query=query, status="running",
        )
        count = 0
        cert_count = 0
        for item in results:
            target = str(item.get("target") or "").strip().lower()
            if not target:
                continue
            ip = str(item.get("ip") or "")
            port = int(item.get("port") or 443)
            certificate = item.get("certificate") or {}
            versions = list(item.get("tls_versions") or [])
            vulnerabilities = list(item.get("vulnerabilities") or [])
            subject = str(certificate.get("subject") or "")
            issuer = str(certificate.get("issuer") or "")
            version_text = " / ".join(versions)
            conf_int = int(confidence * 100)
            raw = {
                "kind": "sslyze",
                "hostname": item.get("hostname", ""),
                "ip": ip,
                "port": port,
                "tls_versions": versions,
                "accepted_cipher_count": item.get("accepted_cipher_count", 0),
                "certificate": certificate,
                "vulnerabilities": vulnerabilities,
                "source_engine": "sslyze",
            }
            asset_id = None
            if valid_hostname(target):
                try:
                    asset_id = self._db.upsert_target(
                        program_id, target, "subdomain"
                    )
                except Exception as exc:
                    logger.debug("sslyze upsert_target failed: %s", exc)
            self._db.record_recon_result(
                source_id=source_id,
                asset_value=target,
                confidence=confidence,
                raw=raw,
                asset_id=asset_id,
            )
            self._db.record_intel(
                program_id=program_id,
                asset_value=target,
                kind="recon",
                source="sslyze",
                confidence=conf_int,
                data=raw,
            )
            service = "https" if port in (443, 8443) else "tls"
            tls_enabled = bool(versions or certificate)
            try:
                self._db.record_port_scan(
                    program_id=program_id,
                    asset_value=target,
                    ip=ip,
                    port=port,
                    protocol="tcp",
                    state="open",
                    service=service,
                    version=version_text,
                    tls_enabled=tls_enabled,
                )
            except Exception as exc:
                logger.debug("sslyze record_port_scan failed: %s", exc)
            try:
                self._db.record_port_observation(
                    program_id=program_id,
                    asset_value=target,
                    ip=ip,
                    port=port,
                    protocol="tcp",
                    service=service,
                    banner=version_text,
                    version=version_text,
                    tls_enabled=tls_enabled,
                    tls_subject=subject,
                    tls_issuer=issuer,
                    source="sslyze",
                    raw_data=raw,
                )
            except Exception as exc:
                logger.debug("sslyze record_port_observation failed: %s", exc)
            try:
                self._db.record_network_service(
                    program_id=program_id,
                    asset_value=target,
                    ip=ip,
                    port=port,
                    protocol="tcp",
                    service=service,
                    version=version_text,
                    category="web" if service == "https" else "other",
                    risk_level="high" if vulnerabilities else "informational",
                    confidence=conf_int,
                    source="sslyze",
                )
            except Exception as exc:
                logger.debug("sslyze record_network_service failed: %s", exc)
            fingerprint = "|".join(
                part for part in (subject, issuer, version_text) if part
            ) or service
            try:
                self._db.record_service_fingerprint(
                    program_id=program_id,
                    asset_value=target,
                    port=port,
                    protocol="tcp",
                    service=service,
                    version=version_text,
                    fingerprint=fingerprint,
                    source="sslyze",
                    confidence=conf_int,
                )
            except Exception as exc:
                logger.debug("sslyze record_service_fingerprint failed: %s", exc)
            if certificate and (
                subject or issuer or certificate.get("serial")
                or certificate.get("sans")
            ):
                try:
                    self._db.record_cert(
                        asset_value=target,
                        serial=str(certificate.get("serial") or ""),
                        subject=subject,
                        issuer=issuer,
                        sans=list(certificate.get("sans") or []),
                        not_before=str(certificate.get("not_before") or ""),
                        not_after=str(certificate.get("not_after") or ""),
                        sha256=str(certificate.get("sha256") or ""),
                        source="sslyze",
                        asset_id=asset_id,
                        pem=str(certificate.get("pem") or ""),
                    )
                    cert_count += 1
                except Exception as exc:
                    logger.debug("sslyze record_cert failed: %s", exc)
            if ip:
                try:
                    self._db.record_ip_asset(
                        program_id, ip, "", "", [port], [service], "sslyze"
                    )
                except Exception as exc:
                    logger.debug("sslyze record_ip_asset failed: %s", exc)
            if vulnerabilities:
                try:
                    self._db.record_network_exposure(
                        program_id=program_id,
                        asset_value=target,
                        exposure_type="tls_vulnerability",
                        severity="high",
                        score=80,
                        evidence={
                            "vulnerabilities": vulnerabilities,
                            "port": port,
                            "tls_versions": versions,
                        },
                        source="sslyze",
                    )
                except Exception as exc:
                    logger.debug("sslyze record_network_exposure failed: %s", exc)
            count += 1
        self._db.finish_recon_source(
            source_id=source_id, status="completed", result_count=count
        )
        self._audit().write(
            "tls_analysis",
            kind="sslyze",
            query=query,
            found=count,
            certificates=cert_count,
            confidence=confidence,
        )
        return {
            "source_id": source_id,
            "recorded": count,
            "certificates": cert_count,
        }

    def __repr__(self) -> str:
        return f"<SslyzeEngine {self.engine_id} binary={self._binary_path} status={self.status.value}>"
