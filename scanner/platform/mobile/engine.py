from __future__ import annotations

from typing import cast

import hashlib
from pathlib import Path

from ..contracts.events import DEFAULT_BUS, PlatformEventBus
from ..contracts.knowledge import KnowledgeService
from ..contracts.lifecycle import FindingLifecycle
from .analysis import analyze
from .apk import inspect_app
from .diff import diff_apps
from .models import MobileApp
from .scoring import score_app

MODULE = "mobile"


class MobileEngine:
    def __init__(self, db, program_id: int, bus: PlatformEventBus | None = None) -> None:
        self.db = db
        self.program_id = int(program_id)
        self.bus = bus or DEFAULT_BUS
        self.knowledge = KnowledgeService(db, self.bus)
        self.lifecycle = FindingLifecycle(db, self.bus)
        self._sha_cache: dict[str, MobileApp] = {}

    @classmethod
    def for_program(cls, db, program_id: int, bus: PlatformEventBus | None = None) -> MobileEngine:
        return cls(db, program_id, bus)

    def inspect(self, path: str | Path) -> MobileApp:
        return inspect_app(path)

    def analyze_apk(
        self, path: str | Path, *, submit_findings: bool = True, verify_hosts: bool = False
    ) -> dict:
        digest = hashlib.sha256()
        with Path(path).open("rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(block)
        key = digest.hexdigest()
        cached_app = self._sha_cache.get(key)
        if cached_app is not None:
            import copy

            app = copy.deepcopy(cached_app)
            result = self.analyze_app(
                app, submit_findings=submit_findings, verify_hosts=verify_hosts
            )
            result["cached"] = True
            return result
        app = inspect_app(path)
        import copy

        self._sha_cache[key] = copy.deepcopy(app)
        result = self.analyze_app(app, submit_findings=submit_findings, verify_hosts=verify_hosts)
        result["cached"] = False
        return result

    analyze_file = analyze_apk

    def analyze_app(
        self, app: MobileApp, *, submit_findings: bool = True, verify_hosts: bool = False
    ) -> dict:
        pid = self.program_id
        package = app.package_name or app.sha256
        observations = analyze(app)
        diff: dict = {}
        previous_getter = getattr(self.db, "get_previous_mobile_app", None)
        if callable(previous_getter):
            try:
                previous = previous_getter(pid, package, exclude_sha256=app.sha256)
            except Exception:
                previous = None
            if previous:
                diff = diff_apps(previous, app.to_dict())
                for comp in diff.get("newly_exported_components") or []:
                    from .analysis import MobileObservation

                    observations.append(
                        MobileObservation(
                            "mobile-new-exported-surface",
                            f"{package}/{comp['kind']}:{comp['name']}",
                            "medium",
                            "medium",
                            f"became exported in {app.version_name or app.version_code}",
                        )
                    )
        if verify_hosts:
            from .verify import unclaimed_results, verify_deep_link_hosts

            cert_sha = app.certificates[0].sha256 if app.certificates else ""
            hosts = [ep.host for ep in app.endpoints if ep.host]
            from urllib.parse import urlparse as _up

            hosts += [_up(link).hostname or "" for link in app.deep_links]
            for res in unclaimed_results(
                verify_deep_link_hosts(hosts, package, cert_sha, platform=app.platform)
            ):
                from .analysis import MobileObservation

                observations.append(
                    MobileObservation(
                        "mobile-deep-link-unclaimed",
                        f"{package}/assetlinks:{res['host']}",
                        "low",
                        "medium",
                        f"no assetlinks claim for {package} at {res['host']}",
                    )
                )
        risk = score_app(app, observations)
        app.risk_score = risk.score
        app.risk_band = risk.band
        counts = {
            "components": len(app.components),
            "exported": len(app.exported_components),
            "permissions": len(app.permissions),
            "certificates": len(app.certificates),
            "sdks": len(app.sdks),
            "endpoints": len(app.endpoints),
            "hosts": len(app.hosts),
            "secrets": len(app.secrets),
            "deep_links": len(app.deep_links),
        }
        db_app_id = None
        try:
            record = getattr(self.db, "record_mobile_app", None)
            if callable(record):
                db_app_id = record(pid, app.to_dict())
        except Exception:
            db_app_id = None
        self.knowledge.contribute(
            pid,
            "mobile_app",
            package,
            MODULE,
            data={
                "name": app.label or package,
                "version": str(app.version_name or app.version_code or ""),
                "category": "mobile_application",
                "platform": app.platform or "android",
                "package_name": package,
                "sha256": app.sha256,
                "target_sdk": str(app.target_sdk or ""),
                "min_sdk": str(app.min_sdk or ""),
                "source_path": app.source_path,
                "components": counts["components"],
                "exported_components": counts["exported"],
            },
            confidence=95,
        )
        for cert in app.certificates:
            self.knowledge.contribute(
                pid,
                "certificate",
                package,
                MODULE,
                data={**cert.to_dict(), "package_name": package},
                confidence=95,
            )
        for permission in app.permissions:
            self.knowledge.contribute(
                pid,
                "observation",
                package,
                MODULE,
                data={
                    "observation_kind": "mobile_permission",
                    **permission.to_dict(),
                    "package_name": package,
                },
                confidence=90,
            )
        for comp in app.components:
            self.knowledge.contribute(
                pid,
                "mobile_component",
                package,
                MODULE,
                data={
                    "observation_kind": "mobile_component",
                    "package_name": package,
                    **comp.to_dict(),
                },
                confidence=90,
            )
        for sdk in app.sdks:
            self.knowledge.contribute(
                pid,
                "technology",
                package,
                MODULE,
                data={
                    "name": sdk.name,
                    "category": sdk.category or "mobile-sdk",
                    "version": sdk.version,
                    "method": "apk-signatures",
                },
                confidence=85,
            )
        endpoint_hosts: set[str] = set()
        for endpoint in app.endpoints:
            asset = endpoint.host or package
            if endpoint.host:
                endpoint_hosts.add(endpoint.host)
            kind = "api" if endpoint.kind == "api" else "endpoint"
            self.knowledge.contribute(
                pid,
                kind,
                asset,
                MODULE,
                data={
                    "method": "GET",
                    "path": endpoint.url,
                    "auth": "unknown",
                    "package_name": package,
                    "source": endpoint.source,
                },
                confidence=75,
            )
        from urllib.parse import urlparse as _urlparse

        link_hosts = {_urlparse(link).hostname for link in app.deep_links}
        link_hosts.discard(None)
        all_hosts = ((set(app.hosts) | endpoint_hosts | link_hosts) - {""}) - {None}
        for host in sorted(cast(set[str], all_hosts)):
            host_str = cast(str, host)
            if self._is_ip(host_str):
                self.knowledge.contribute(
                    pid,
                    "host",
                    host_str,
                    MODULE,
                    data={"ip": host_str, "package_name": package},
                    confidence=80,
                )
                continue
            if not self._is_hostname(host_str):
                continue
            try:
                self.db.upsert_target(
                    pid, host, "subdomain", metadata={"source": MODULE, "package_name": package}
                )
            except Exception:
                pass
            self.knowledge.contribute(
                pid,
                "relationship",
                package,
                MODULE,
                data={
                    "src_type": "mobile_app",
                    "src_value": package,
                    "dst_type": "host",
                    "dst_value": host,
                    "relation": "connects_to",
                    "package_name": package,
                },
                confidence=80,
            )
        for link in app.deep_links:
            self.knowledge.contribute(
                pid,
                "observation",
                package,
                MODULE,
                data={
                    "observation_kind": "mobile_deep_link",
                    "deep_link": link,
                    "package_name": package,
                },
                confidence=85,
            )
        digest = hashlib.sha256((app.sha256 + package).encode()).hexdigest()
        try:
            self.db.create_evidence(
                pid,
                "mobile_apk",
                app.source_path,
                app.sha256,
                int(app.size_bytes or 0),
                mime="application/vnd.android.package-archive",
                tags=["mobile", "apk", package],
                metadata={"package_name": package, "version_name": str(app.version_name or "")},
            )
        except Exception:
            pass
        submitted: list[dict] = []
        promoted: list[dict] = []
        if submit_findings:
            for obs in observations:
                result = self.lifecycle.submit(
                    pid,
                    MODULE,
                    obs.vuln_class,
                    location=obs.location,
                    confidence=obs.confidence,
                    evidence_digest=digest,
                )
                submitted.append({**result, **obs.to_dict()})
                if obs.promote and result.get("candidate_id"):
                    try:
                        finding_id = self.lifecycle.promote(
                            pid, int(result["candidate_id"]), source_module=MODULE
                        )
                        promoted.append(
                            {
                                "candidate_id": result["candidate_id"],
                                "finding_id": finding_id,
                                "vuln_class": obs.vuln_class,
                            }
                        )
                    except Exception:
                        pass
        self.bus.publish(
            "mobile.app_analyzed",
            pid,
            asset=package,
            source_module=MODULE,
            data={
                "package_name": package,
                "sha256": app.sha256,
                "counts": counts,
                "db_app_id": db_app_id,
                "risk_score": risk.score,
                "risk_band": risk.band,
                "newly_exported": len(diff.get("newly_exported_components") or []),
            },
            confidence=95,
        )
        return {
            "program_id": pid,
            "package_name": package,
            "label": app.label,
            "version_name": str(app.version_name or ""),
            "version_code": str(app.version_code or ""),
            "sha256": app.sha256,
            "cached": False,
            "risk_score": risk.score,
            "risk_band": risk.band,
            "risk_factors": risk.factors,
            "diff": diff,
            "db_app_id": db_app_id,
            "counts": counts,
            "app": app.to_dict(),
            "observations": [o.to_dict() for o in observations],
            "submitted": submitted,
            "promoted": promoted,
        }

    def record_dynamic_result(
        self,
        package_name: str,
        script_name: str,
        output: str,
        *,
        submit_findings: bool = True,
    ) -> dict:
        """Persist a Frida/dynamic probe result into knowledge, evidence,
        and (when the script actually observed something) the lifecycle."""
        pid = self.program_id
        package = package_name or "unknown"
        observed = "[enum]" in (output or "")
        digest = hashlib.sha256(output.encode("utf-8", "replace")).hexdigest()
        self.knowledge.contribute(
            pid,
            "observation",
            package,
            MODULE,
            data={
                "observation_kind": "mobile_dynamic_probe",
                "package_name": package,
                "script": script_name,
                "observed": observed,
                "output_preview": (output or "")[:500],
            },
            confidence=90 if observed else 60,
        )
        try:
            self.db.create_evidence(
                pid,
                "mobile_dynamic",
                f"frida://{package}/{script_name}",
                digest,
                len(output or ""),
                mime="text/plain",
                tags=["mobile", "frida", package],
                metadata={
                    "package_name": package,
                    "script": script_name,
                    "observed": observed,
                    "output": (output or "")[:20000],
                },
            )
        except Exception:
            pass
        submitted = None
        promoted = None
        if submit_findings and observed:
            submitted = self.lifecycle.submit(
                pid,
                MODULE,
                "mobile-dynamic-probe",
                location=f"{package}/frida:{script_name}",
                confidence="medium",
                evidence_digest=digest,
            )
        self.bus.publish(
            "mobile.app_analyzed",
            pid,
            asset=package,
            source_module=MODULE,
            data={
                "package_name": package,
                "dynamic_script": script_name,
                "observed": observed,
            },
            confidence=90,
        )
        return {
            "package_name": package,
            "script": script_name,
            "observed": observed,
            "submitted": submitted,
            "promoted": promoted,
        }

    @staticmethod
    def _is_ip(host: str) -> bool:
        parts = host.split(".")
        return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)

    @staticmethod
    def _is_hostname(host: str) -> bool:
        return bool(host) and "." in host and " " not in host and len(host) <= 253
