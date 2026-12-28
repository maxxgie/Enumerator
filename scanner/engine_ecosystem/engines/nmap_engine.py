"""Nmap engine adapter — network port and service scanning."""

from __future__ import annotations

import hashlib
import ipaddress
import logging
from typing import Any

from ...core.hostname import valid_hostname
from .cli_base import ExternalCliEngine, host_from

logger = logging.getLogger("enumerator.engine_ecosystem.engines.nmap")


class NmapEngine(ExternalCliEngine):
    key = "nmap"
    binary_names = (("nmap",))
    output_format = "xml"
    version_args = ("--version",)
    default_timeout_seconds = 600.0

    def _build_command(self, targets: list[str]) -> list[str]:
        timing = self._int("nmap_timing", 4)
        if timing < 0 or timing > 5:
            timing = 4
        cmd = [str(self._resolve_binary()), f"-T{timing}", "-oX", "-"]
        scan_type = str(self._value("nmap_scan_type") or "syn").lower()
        if scan_type == "connect":
            cmd.append("-sT")
        elif scan_type == "udp":
            cmd.append("-sU")
        else:
            cmd.append("-sS")
        ports = self._value("nmap_ports")
        if ports:
            if isinstance(ports, (list, tuple)):
                ports = ",".join(str(p) for p in ports)
            cmd.extend(["-p", str(ports)])
        else:
            top_ports = self._int("nmap_top_ports", 1000)
            if top_ports > 0:
                cmd.extend(["--top-ports", str(top_ports)])
        if self._bool("nmap_service_detection", True):
            cmd.append("-sV")
            intensity = self._int("nmap_version_intensity", 0)
            if 0 < intensity <= 9:
                cmd.extend(["--version-intensity", str(intensity)])
        if self._bool("nmap_os_detection", False):
            cmd.append("-O")
        scripts = self._value("nmap_scripts")
        if scripts:
            if isinstance(scripts, (list, tuple)):
                scripts = ",".join(str(s) for s in scripts)
            cmd.extend(["--script", str(scripts)])
        rate_limit = self._int("nmap_rate_limit", 0)
        if rate_limit > 0:
            cmd.extend(["--max-rate", str(rate_limit)])
        min_par = self._int("nmap_min_parallelism", 0)
        if min_par > 0:
            cmd.extend(["--min-parallelism", str(min_par)])
        host_timeout = self._int("nmap_host_timeout", 0)
        if host_timeout > 0:
            cmd.extend(["--host-timeout", f"{host_timeout}s"])
        cmd.extend(targets)
        return cmd

    def _clean_target(self, target: str) -> str:
        host = host_from(target) or str(target).strip()
        return host

    def _parse_output(
        self, output: str, targets: list[str]
    ) -> list[dict[str, Any]]:
        confidence = self._float("confidence", 0.9)
        return parse_nmap_output(output, confidence=confidence)


    async def _collect(self, targets, context):
        cleaned: list[str] = []
        for target in targets:
            host = self._clean_target(target)
            if host and host not in cleaned:
                cleaned.append(host)
        if not cleaned:
            return [], ["no valid nmap targets"], 0
        timeout = self._float("nmap_timeout_seconds", 600)
        cmd = self._build_command(cleaned)
        rc, out, err = await self._run_command(cmd, timeout=timeout + 30)
        results = self._parse_output(out or "", cleaned)
        errors: list[str] = []
        if not results and rc not in (0, None):
            errors.append(
                f"nmap exited with code {rc}: {(err or '').strip()[:300]}"
            )
        elif (err or "").strip():
            self._log(f"nmap stderr: {err[:300]}")
        return results, errors, len(cleaned)

    @staticmethod
    def _is_ip(value: str) -> bool:
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False

    def _persist(self, targets, results, program_id):
        if self._db is None:
            return {}
        confidence = self._float("confidence", 0.9)
        query = "nmap " + " ".join(targets)
        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind="nmap",
            query=query,
            status="running",
        )
        count = 0
        port_count = 0
        for item in results:
            name = str(item.get("target") or "").strip().lower()
            if not name:
                continue
            ip = str(item.get("ip") or "")
            ports = [int(p) for p in (item.get("open_ports") or [])]
            services = [str(s) for s in (item.get("services") or [])]
            raw = {
                "kind": "nmap",
                "ip": ip,
                "ports": ports,
                "services": services,
                "port_details": item.get("port_details", []),
                "os_matches": item.get("os_matches", []),
                "source_engine": "nmap",
            }
            asset_id = None
            try:
                target_type = (
                    "subdomain"
                    if valid_hostname(name) and not self._is_ip(name)
                    else "ip"
                )
                asset_id = self._db.upsert_target(
                    program_id, name, target_type
                )
            except Exception as exc:
                logger.debug("nmap upsert_target failed: %s", exc)
            self._db.record_recon_result(
                source_id=source_id,
                asset_value=name,
                confidence=confidence,
                raw=raw,
                asset_id=asset_id,
            )
            if name:
                self._db.record_intel(
                    program_id=program_id,
                    asset_value=name,
                    kind="recon",
                    source="nmap",
                    confidence=int(confidence * 100),
                    data=raw,
                )
            for detail in item.get("port_details") or []:
                try:
                    port = int(detail.get("port") or 0)
                except (TypeError, ValueError):
                    continue
                if port <= 0:
                    continue
                protocol = str(detail.get("protocol") or "tcp")
                service = str(detail.get("service") or "")
                product = str(detail.get("product") or "")
                version = str(detail.get("version") or "")
                extrainfo = str(detail.get("extrainfo") or "")
                full_version = " ".join(
                    x for x in (product, version, extrainfo) if x
                ).strip()
                try:
                    self._db.record_port_scan(
                        program_id=program_id,
                        asset_value=name,
                        ip=ip,
                        port=port,
                        protocol=protocol,
                        state="open",
                        service=service,
                        version=full_version,
                    )
                except Exception as exc:
                    logger.debug("nmap record_port_scan failed: %s", exc)
                try:
                    self._db.record_port_observation(
                        program_id=program_id,
                        asset_value=name,
                        ip=ip,
                        port=port,
                        protocol=protocol,
                        service=service,
                        banner=full_version,
                        version=full_version,
                        source="nmap",
                        raw_data=detail,
                    )
                except Exception as exc:
                    logger.debug(
                        "nmap record_port_observation failed: %s", exc
                    )
                try:
                    self._db.record_network_service(
                        program_id=program_id,
                        asset_value=name,
                        ip=ip,
                        port=port,
                        protocol=protocol,
                        service=service,
                        version=full_version,
                        category=self._classify_service(service, port),
                        risk_level="informational",
                        confidence=int(confidence * 100),
                        source="nmap",
                    )
                except Exception as exc:
                    logger.debug(
                        "nmap record_network_service failed: %s", exc
                    )
                try:
                    self._db.record_service_fingerprint(
                        program_id=program_id,
                        asset_value=name,
                        port=port,
                        protocol=protocol,
                        service=service,
                        version=full_version,
                        fingerprint=full_version or service,
                        source="nmap",
                        confidence=int(confidence * 100),
                    )
                except Exception as exc:
                    logger.debug(
                        "nmap record_service_fingerprint failed: %s", exc
                    )
                if full_version:
                    try:
                        self._db.record_banner_evidence(
                            program_id=program_id,
                            asset_value=name,
                            ip=ip,
                            port=port,
                            protocol=protocol,
                            raw=full_version,
                            digest=hashlib.sha256(
                                full_version.encode("utf-8")
                            ).hexdigest()[:32],
                            source="nmap",
                        )
                    except Exception as exc:
                        logger.debug(
                            "nmap record_banner_evidence failed: %s", exc
                        )
                port_count += 1
            if ip:
                try:
                    self._db.record_ip_asset(
                        program_id,
                        ip,
                        "",
                        "",
                        ports,
                        services,
                        "nmap",
                    )
                except Exception as exc:
                    logger.debug("nmap record_ip_asset failed: %s", exc)
            count += 1
        self._db.finish_recon_source(
            source_id=source_id, status="completed", result_count=count
        )
        self._audit().write(
            "port_scan",
            kind="nmap",
            query=query,
            found=count,
            ports=port_count,
            confidence=confidence,
        )
        return {
            "source_id": source_id,
            "recorded": count,
            "ports": port_count,
        }

    @staticmethod
    def _classify_service(service: str, port: int) -> str:
        name = (service or "").lower()
        if "http" in name or port in (80, 443, 8000, 8080, 8443, 8888):
            return "web"
        if name in ("ssh", "telnet", "rdp", "ftp"):
            return "remote_access"
        if name in ("mysql", "postgres", "postgresql", "mssql", "redis",
                    "mongodb", "elasticsearch"):
            return "database"
        if name in ("smtp", "imap", "pop3", "dns"):
            return "mail"
        return "other"

    def __repr__(self) -> str:  # pragma: no cover
        return (
            f"<NmapEngine {self.engine_id} binary={self._resolve_binary()} "
            f"status={self.status.value}>"
        )

def parse_nmap_output(output: str, *, confidence: float = 0.9) -> list[dict[str, Any]]:
        text = (output or "").strip()
        if not text:
            return []
        start = text.find("<?xml")
        if start == -1:
            start = text.find("<nmaprun")
        if start == -1:
            return []
        from ..parsers import XmlParser
        root = XmlParser().element_tree(text[start:])
        if root is None:
            return []
        results: list[dict[str, Any]] = []
        for host_el in root.findall(".//host"):
            status_el = host_el.find("status")
            if status_el is not None and status_el.get("state") not in (
                None, "up"
            ):
                continue
            addresses = host_el.findall("address")
            ip = ""
            for addr in addresses:
                if addr.get("addrtype") in ("ipv4", "ipv6"):
                    ip = str(addr.get("addr") or "")
                    break
            if not ip:
                for addr in addresses:
                    if addr.get("addr"):
                        ip = str(addr.get("addr"))
                        break
            hostnames = [
                str(h.get("name")).strip().lower()
                for h in host_el.findall(".//hostnames/hostname")
                if h.get("name")
            ]
            os_matches: list[str] = []
            for os_el in host_el.findall(".//os/osmatch"):
                name = str(os_el.get("name") or "").strip()
                if name:
                    os_matches.append(name)
            name = hostnames[0] if hostnames else ip
            if not name:
                continue
            ports: list[int] = []
            services: list[str] = []
            details: list[dict[str, Any]] = []
            for port_el in host_el.findall(".//ports/port"):
                state_el = port_el.find("state")
                state = state_el.get("state") if state_el is not None else ""
                if state != "open":
                    continue
                try:
                    port = int(port_el.get("portid") or 0)
                except (TypeError, ValueError):
                    continue
                if port <= 0:
                    continue
                svc = port_el.find("service")
                service = str(svc.get("name") or "") if svc is not None else ""
                product = str(svc.get("product") or "") if svc is not None else ""
                version = str(svc.get("version") or "") if svc is not None else ""
                extrainfo = (
                    str(svc.get("extrainfo") or "") if svc is not None else ""
                )
                tunnel = (
                    str(svc.get("tunnel") or "") if svc is not None else ""
                )
                ports.append(port)
                if service:
                    services.append(service)
                details.append(
                    {
                        "port": port,
                        "protocol": str(port_el.get("protocol") or "tcp"),
                        "state": "open",
                        "service": service,
                        "product": product,
                        "version": version,
                        "extrainfo": extrainfo,
                        "tunnel": tunnel,
                    }
                )
            if not ports:
                continue
            import uuid as _uuid
            item = {
                "result_id": str(_uuid.uuid4()),
                "title": f"Nmap scan: {name}",
                "description": f"nmap found {len(ports)} open port(s) on {name} ({ip})",
                "target": name,
                "endpoint": name,
                "scope_host": name,
                "asset": {"asset_type": "host", "value": name},
                "severity": "info",
                "confidence": "high",
                "confidence_score": confidence,
                "source_engine": "nmap",
                "timestamp": __import__("datetime").datetime.now(__import__("datetime").UTC).isoformat(),
            }
            item.update(
                {
                    "discovery_method": "port_scan",
                    "ip": ip,
                    "hostnames": hostnames,
                    "open_ports": ports,
                    "ports": ports,
                    "port_details": details,
                    "services": services,
                    "os_matches": os_matches,
                    "raw_nmap_host": {
                        "ip": ip,
                        "hostnames": hostnames,
                        "ports": details,
                        "os_matches": os_matches,
                    },
                }
            )
            results.append(item)
        return results

