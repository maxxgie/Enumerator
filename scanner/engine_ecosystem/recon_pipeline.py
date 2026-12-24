"""Recon pipeline — orchestrates ecosystem engines for reconnaissance.

Replaces the monolithic platform ReconEngine with a thin orchestrator that
runs pluggable engines (Subfinder, Permutation, Cloud, TLS, ASN, Ports).
Engines persist their own results through the same
``recon_source``/``recon_result``/``intel`` tables, so existing data and the
GUI are unchanged.

Scope is enforced by the engines themselves via
``EngineExecutionContext.scope`` (program scope rules); out-of-scope roots
are rejected up front.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from dataclasses import dataclass, field
from typing import Any, cast

from ..core.db import Database
from ..core.scope import ProgramScope
from .catalog import engine_values
from .manager import EngineManager
from .contracts import (
    EngineCapability,
    EngineConfig,
    EngineDescriptor,
    EngineExecutionContext,
    EngineExecutionResult,
    EngineType,
)
from .engines.amass_engine import AmassEngine
from .engines.asn_engine import AsnEngine
from .engines.assetfinder_engine import AssetfinderEngine
from .engines.cloud_engine import CloudEngine
from .engines.dnsx_engine import DnsxEngine
from .engines.ffuf_engine import FfufEngine
from .engines.gau_engine import GauEngine
from .engines.httpx_engine import HttpxEngine
from .engines.katana_engine import KatanaEngine
from .engines.massdns_engine import MassdnsEngine
from .engines.nabu_engine import NaabuEngine
from .engines.nmap_engine import NmapEngine
from .engines.nuclei_engine import NucleiEngine
from .engines.permutation_engine import PermutationEngine
from .engines.ports_engine import PortsEngine
from .engines.subfinder_engine import SubfinderEngine
from .engines.technology_intel_engine import TechnologyIntelEngine
from .engines.tls_engine import TlsEngine
from .engines.waybackurls_engine import WaybackurlsEngine

logger = logging.getLogger("enumerator.recon_pipeline")


@dataclass
class EngineRunSummary:
    engine_id: str
    status: str
    count: int
    errors: list[str] = field(default_factory=list)


@dataclass
class ReconPipelineResult:
    roots: list[str]
    mode: str
    total: int
    merged: dict[str, dict] = field(default_factory=dict)
    diff: dict[str, Any] = field(default_factory=dict)
    engines: list[EngineRunSummary] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        if self.errors:
            return False
        return all(s.status != "failed" for s in self.engines)

    @property
    def assets(self) -> int:
        return self.total

    @property
    def results(self) -> int:
        return sum(s.count for s in self.engines)

    def to_dict(self, root: str = "") -> dict:
        return {
            "root": root,
            "mode": self.mode,
            "assets": self.total,
            "results": self.results,
            "engines": [
                {"engine_id": s.engine_id, "status": s.status,
                 "count": s.count, "errors": s.errors}
                for s in self.engines
            ],
            "errors": self.errors,
            "merged": self.merged,
            "diff": self.diff,
        }


# Legacy platform source names mapped to the engine that supersedes them.
_LEGACY_SOURCE_KINDS: dict[str, set[str]] = {
    "subfinder": {
        "crtsh", "anubis", "rapiddns", "bufferover", "wayback", "urlscan",
        "hackertarget", "dns_history", "local_cache",
    },
    "permutation": {"wordlist", "permutation"},
    "cloud": {"cloud"},
    "tls": {"tls_sni"},
    "asn": {"asn"},
    "ports": {"ports"},
    "dnsx": {"dnsx"},
    "naabu": {"ports"},
}


def _subfinder_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="subfinder",
        name="Subfinder",
        version="2.17.0",
        engine_type=EngineType.RECON,
        description="ProjectDiscovery Subfinder — passive subdomain enumeration",
        capabilities=frozenset({
            EngineCapability.TARGET_SCOPING,
            EngineCapability.PASSIVE_SCAN,
            EngineCapability.RESULT_NORMALIZATION,
            EngineCapability.BATCH_RESULTS,
        }),
    )


def _dnsx_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="dnsx",
        name="dnsx",
        version="1.3.1",
        engine_type=EngineType.RECON,
        description="ProjectDiscovery dnsx — fast DNS resolver and validator",
        capabilities=frozenset({
            EngineCapability.TARGET_SCOPING,
            EngineCapability.ACTIVE_SCAN,
            EngineCapability.RESULT_NORMALIZATION,
            EngineCapability.BATCH_RESULTS,
        }),
    )


def _httpx_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="httpx",
        name="httpx",
        version="1.0.0",
        engine_type=EngineType.RECON,
        description="ProjectDiscovery httpx — fast HTTP probe and service enumeration",
        capabilities=frozenset({
            EngineCapability.TARGET_SCOPING,
            EngineCapability.ACTIVE_SCAN,
            EngineCapability.RESULT_NORMALIZATION,
            EngineCapability.BATCH_RESULTS,
        }),
    )


def _katana_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="katana",
        name="Katana",
        version="1.9.0",
        engine_type=EngineType.CRAWL,
        description="ProjectDiscovery Katana — fast web crawler",
        capabilities=frozenset({
            EngineCapability.TARGET_SCOPING,
            EngineCapability.ACTIVE_SCAN,
            EngineCapability.RESULT_NORMALIZATION,
            EngineCapability.BATCH_RESULTS,
        }),
    )


def _technology_intel_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="technology_intel",
        name="Technology Intel",
        version="1.0.0",
        engine_type=EngineType.INTELLIGENCE,
        description="Wappalyzer-style technology fingerprint detection",
        capabilities=frozenset({
            EngineCapability.TARGET_SCOPING,
            EngineCapability.PASSIVE_SCAN,
            EngineCapability.RESULT_NORMALIZATION,
            EngineCapability.BATCH_RESULTS,
        }),
    )


def _naabu_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="naabu",
        name="Naabu",
        version="1.2.3",
        engine_type=EngineType.RECON,
        description="ProjectDiscovery Naabu — fast TCP port/service discovery",
        capabilities=frozenset({
            EngineCapability.TARGET_SCOPING,
            EngineCapability.ACTIVE_SCAN,
            EngineCapability.RESULT_NORMALIZATION,
            EngineCapability.BATCH_RESULTS,
        }),
    )


def _permutation_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="permutation",
        name="Permutation",
        version="1.0.0",
        engine_type=EngineType.RECON,
        description="Pure-Python subdomain permutation engine (no binary)",
        capabilities=frozenset({
            EngineCapability.TARGET_SCOPING,
            EngineCapability.RESULT_NORMALIZATION,
            EngineCapability.BATCH_RESULTS,
        }),
    )


def _cloud_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="cloud",
        name="Cloud",
        version="1.0.0",
        engine_type=EngineType.RECON,
        description="Cloud/CDN infrastructure detection",
        capabilities=frozenset({
            EngineCapability.TARGET_SCOPING,
            EngineCapability.RESULT_NORMALIZATION,
            EngineCapability.BATCH_RESULTS,
        }),
    )


def _tls_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="tls",
        name="TLS",
        version="1.0.0",
        engine_type=EngineType.RECON,
        description="TLS SNI probing on port 443",
        capabilities=frozenset({
            EngineCapability.TARGET_SCOPING,
            EngineCapability.RESULT_NORMALIZATION,
            EngineCapability.BATCH_RESULTS,
        }),
    )


def _asn_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="asn",
        name="ASN",
        version="1.0.0",
        engine_type=EngineType.RECON,
        description="ASN/IP/Org mapping for discovered subdomains",
        capabilities=frozenset({
            EngineCapability.TARGET_SCOPING,
            EngineCapability.RESULT_NORMALIZATION,
            EngineCapability.BATCH_RESULTS,
        }),
    )


def _ports_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="ports",
        name="Ports",
        version="1.0.0",
        engine_type=EngineType.RECON,
        description="TCP port/service scanning",
        capabilities=frozenset({
            EngineCapability.TARGET_SCOPING,
            EngineCapability.RESULT_NORMALIZATION,
            EngineCapability.BATCH_RESULTS,
        }),
    )


def _external_descriptor(
    engine_id: str,
    name: str,
    version: str,
    engine_type: EngineType,
    description: str,
    *,
    active: bool = True,
) -> EngineDescriptor:
    caps = {
        EngineCapability.TARGET_SCOPING,
        EngineCapability.RESULT_NORMALIZATION,
        EngineCapability.BATCH_RESULTS,
        EngineCapability.ACTIVE_SCAN if active
        else EngineCapability.PASSIVE_SCAN,
    }
    return EngineDescriptor(
        engine_id=engine_id,
        name=name,
        version=version,
        engine_type=engine_type,
        description=description,
        capabilities=frozenset(caps),
    )


class ReconPipeline:
    """Runs the configured recon engines for a program's roots.

    Mode selection:
        passive  — subfinder only (plus cloud/asn/tls if explicitly enabled)
        active   — subfinder + permutation (+ tls/asn/cloud if enabled)
        full     — all engines incl. ports (requires authorization)
    """

    def __init__(
        self,
        db: Database,
        program_id: int,
        cfg: dict[str, Any] | None = None,
        engines: list[Any] | None = None,
        on_event: Any = None,
    ):
        self.db = db
        self.program_id = program_id
        self.cfg = cfg or {}
        self._engines_override = engines
        self._manager = EngineManager()
        self._on_event = on_event

    def _build_engines(self) -> list[Any]:
        engines = [
            SubfinderEngine(
                _subfinder_descriptor(),
                EngineConfig(engine_id="subfinder",
                             values=engine_values(self.cfg, "subfinder")),
                db=self.db,
                program_id=self.program_id,
            ),
            DnsxEngine(
                _dnsx_descriptor(),
                EngineConfig(engine_id="dnsx",
                             values=engine_values(self.cfg, "dnsx")),
                db=self.db,
                program_id=self.program_id,
            ),
            PermutationEngine(
                _permutation_descriptor(),
                EngineConfig(engine_id="permutation",
                             values=engine_values(self.cfg, "permutation")),
                db=self.db,
                program_id=self.program_id,
            ),
            CloudEngine(
                _cloud_descriptor(),
                EngineConfig(engine_id="cloud",
                             values=engine_values(self.cfg, "cloud")),
                db=self.db,
                program_id=self.program_id,
            ),
            TlsEngine(
                _tls_descriptor(),
                EngineConfig(engine_id="tls",
                             values=engine_values(self.cfg, "tls")),
                db=self.db,
                program_id=self.program_id,
            ),
            AsnEngine(
                _asn_descriptor(),
                EngineConfig(engine_id="asn",
                             values=engine_values(self.cfg, "asn")),
                db=self.db,
                program_id=self.program_id,
            ),
            PortsEngine(
                _ports_descriptor(),
                EngineConfig(engine_id="ports",
                             values=engine_values(self.cfg, "ports")),
                db=self.db,
                program_id=self.program_id,
            ),
            HttpxEngine(
                _httpx_descriptor(),
                EngineConfig(engine_id="httpx",
                             values=engine_values(self.cfg, "httpx")),
                db=self.db,
                program_id=self.program_id,
            ),
            KatanaEngine(
                _katana_descriptor(),
                EngineConfig(engine_id="katana",
                             values=engine_values(self.cfg, "katana")),
                db=self.db,
                program_id=self.program_id,
            ),
            TechnologyIntelEngine(
                _technology_intel_descriptor(),
                EngineConfig(engine_id="technology_intel",
                             values=engine_values(self.cfg, "technology_intel")),
                db=self.db,
                program_id=self.program_id,
            ),
            NaabuEngine(
                _naabu_descriptor(),
                EngineConfig(engine_id="naabu",
                             values=engine_values(self.cfg, "naabu")),
                db=self.db,
                program_id=self.program_id,
            ),
            AmassEngine(
                _external_descriptor(
                    "amass", "Amass", "4.2.0", EngineType.RECON,
                    "OWASP Amass — DNS enumeration and asset mapping",
                    active=False,
                ),
                EngineConfig(engine_id="amass",
                             values=engine_values(self.cfg, "amass")),
                db=self.db, program_id=self.program_id,
            ),
            AssetfinderEngine(
                _external_descriptor(
                    "assetfinder", "Assetfinder", "0.1.1",
                    EngineType.RECON,
                    "Assetfinder — passive related domain discovery",
                    active=False,
                ),
                EngineConfig(engine_id="assetfinder",
                             values=engine_values(self.cfg, "assetfinder")),
                db=self.db, program_id=self.program_id,
            ),
            MassdnsEngine(
                _external_descriptor(
                    "massdns", "massdns", "1.1.0", EngineType.RECON,
                    "massdns — bulk DNS resolution",
                ),
                EngineConfig(engine_id="massdns",
                             values=engine_values(self.cfg, "massdns")),
                db=self.db, program_id=self.program_id,
            ),
            GauEngine(
                _external_descriptor(
                    "gau", "gau", "2.2.4", EngineType.RECON,
                    "gau — historical URL discovery",
                    active=False,
                ),
                EngineConfig(engine_id="gau",
                             values=engine_values(self.cfg, "gau")),
                db=self.db, program_id=self.program_id,
            ),
            WaybackurlsEngine(
                _external_descriptor(
                    "waybackurls", "waybackurls", "0.1.0",
                    EngineType.RECON,
                    "waybackurls — Wayback Machine URL discovery",
                    active=False,
                ),
                EngineConfig(engine_id="waybackurls",
                             values=engine_values(self.cfg, "waybackurls")),
                db=self.db, program_id=self.program_id,
            ),
            NmapEngine(
                _external_descriptor(
                    "nmap", "Nmap", "7.95", EngineType.RECON,
                    "Nmap — network port and service scanning",
                ),
                EngineConfig(engine_id="nmap",
                             values=engine_values(self.cfg, "nmap")),
                db=self.db, program_id=self.program_id,
            ),
            FfufEngine(
                _external_descriptor(
                    "ffuf", "ffuf", "2.1.0", EngineType.RECON,
                    "ffuf — content and path discovery",
                ),
                EngineConfig(engine_id="ffuf",
                             values=engine_values(self.cfg, "ffuf")),
                db=self.db, program_id=self.program_id,
            ),
            NucleiEngine(
                _external_descriptor(
                    "nuclei", "Nuclei", "3.3.0",
                    EngineType.VULN_TEMPLATE,
                    "Nuclei — template-based vulnerability scanner",
                ),
                EngineConfig(engine_id="nuclei",
                             values=engine_values(self.cfg, "nuclei")),
                db=self.db, program_id=self.program_id,
            ),
        ]
        for engine in engines:
            try:
                self._manager.register_engine(engine)
            except Exception:
                pass  # already registered or incompatible (e.g. test fakes)
        return engines

    def _engine_enabled(self, engine_id: str) -> bool:
        enabled = self.cfg.get("recon_enabled_sources") or []
        disabled = set(self.cfg.get("recon_disabled_sources") or [])
        if engine_id in disabled:
            return False
        if not enabled:
            return True
        if engine_id in enabled:
            return True
        legacy = _LEGACY_SOURCE_KINDS.get(engine_id, set())
        return bool(legacy & set(enabled))

    def _ports_authorized(self) -> bool:
        return bool((self.cfg.get("authorization") or {}).get("ports") is True)

    async def _run_engine(self, engine: Any, roots: list[str],
                          scope_rules: list[dict], mode: str,
                          execution_id: str,
                          metadata: dict | None = None
                          ) -> tuple[EngineRunSummary, list[dict]]:
        context = EngineExecutionContext(
            execution_id=execution_id,
            program_id=self.program_id,
            targets=list(roots),
            scope=scope_rules or None,
            mode=mode,
            metadata=dict(metadata or {}),
        )
        try:
            if self._manager.get_engine(engine.engine_id) is None:
                try:
                    self._manager.register_engine(engine)
                except Exception:
                    pass
            if self._manager.get_engine(engine.engine_id) is not None:
                result: EngineExecutionResult = await self._manager.execute_engine(
                    engine.engine_id, context)
            else:
                # Direct-execute fallback (e.g. test fakes, or an engine that
                # could not be registered). The manager normally calls
                # install_check() via start_engine(); on this path we must do
                # it ourselves, otherwise binary-backed engines report
                # "<Engine> not installed" because their binary path was never
                # discovered.
                with contextlib.suppress(Exception):
                    if not getattr(engine, "_installed_checked", False):
                        await engine.install_check()
                        engine._installed_checked = True
                result = await engine.execute(context)
        except Exception as exc:  # surface per-engine failure
            logger.exception("Engine %s failed", engine.engine_id)
            summary = EngineRunSummary(
                engine_id=engine.engine_id,
                status="failed",
                count=0,
                errors=[str(exc)],
            )
            return summary, []
        summary = EngineRunSummary(
            engine_id=engine.engine_id,
            status=result.status,
            count=len(result.raw_results or []),
            errors=list(result.errors or []),
        )
        return summary, list(result.raw_results or [])

    async def _enrich(self, roots: list[str]) -> None:
        """Best-effort enrichment: collect tech hints per subdomain."""
        try:
            from ..intel.intelligence import IntelStore
            store = IntelStore.for_program(self.db, self.program_id, self.cfg)
        except Exception as exc:
            logger.debug("IntelStore unavailable, skipping enrichment: %s", exc)
            return
        for root in roots:
            try:
                await store.collect_target(root, do_http=True)
            except Exception:
                continue

    def _merged_assets(self) -> dict[str, dict]:
        merged: dict[str, dict] = {}
        try:
            rows = self.db.list_recon_results(self.program_id, limit=5000)
        except Exception as exc:
            logger.debug("cannot list recon results: %s", exc)
            return merged
        for row in rows:
            host = row["asset_value"]
            confidence = float(row.get("confidence") or 0.0)
            current = merged.get(host)
            if current is None:
                merged[host] = {
                    "asset": host,
                    "confidence": confidence,
                    "sources": [row["source_id"]],
                }
            else:
                current["sources"].append(row["source_id"])
                current["confidence"] = max(current["confidence"], confidence)
        return merged

    def _diff(self, previous: dict, current: dict) -> dict:
        prev = previous or {}
        added = sorted(set(current) - set(prev))
        removed = sorted(set(prev) - set(current))
        changed = sorted(
            host for host in set(prev) & set(current)
            if float(prev[host].get("confidence", 0)) !=
            float(current[host].get("confidence", 0)))
        return {
            "added": added, "removed": removed, "changed": changed,
            "added_count": len(added), "removed_count": len(removed),
            "changed_count": len(changed),
        }

    async def run(self, roots: list[str], mode: str = "passive") -> ReconPipelineResult:
        """Run the recon pipeline through the centralized task scheduler.

        Stages (subfinder -> dnsx -> httpx -> technology_intel/katana) are
        submitted as scheduler tasks with dependency edges so downstream stages
        start as soon as their inputs are available, while independent engines
        run in parallel. Falls back to ``_run_legacy`` on scheduler error.
        """
        try:
            return await self.run_scheduled(roots, mode)
        except Exception as exc:  # pragma: no cover - defensive
            import logging
            logging.getLogger("enumerator.recon_pipeline").exception(
                "scheduled run failed, falling back to legacy: %s", exc)
            return await self._run_legacy(roots, mode)

    async def _run_legacy(self, roots: list[str], mode: str = "passive") -> ReconPipelineResult:
        """Run enabled recon engines for ``roots`` in the given mode."""
        cleaned = [r.strip().lower().rstrip(".") for r in roots if r and r.strip()]
        scope_rules = self.db.list_scope_rules(self.program_id)
        scope = ProgramScope.from_rules(scope_rules)
        in_scope = [r for r in cleaned if scope.is_in_scope(r)]
        errors = [f"out-of-scope root: {r}" for r in cleaned if r not in in_scope]
        if not in_scope:
            return ReconPipelineResult(
                roots=[], mode=mode, total=0, engines=[], errors=errors
            )

        # Previous manifest for diff.
        previous = {}
        try:
            prev_rows = self.db.list_intel(
                self.program_id, kind="recon_manifest",
                asset_value=in_scope[0], limit=1)
            if prev_rows:
                previous = prev_rows[0]["data"].get("merged", {})
        except Exception as exc:
            logger.debug("cannot read previous manifest: %s", exc)

        engines = self._engines_override if self._engines_override is not None \
            else self._build_engines()

        # Separate subfinder (discovery), dnsx (validation), httpx (HTTP
        # probing, depends on dnsx output), katana (crawl, depends on httpx
        # output), and other engines (parallel).
        subfinder_engine = None
        dnsx_engine = None
        httpx_engine = None
        katana_engine = None
        technology_intel_engine = None
        naabu_engine = None
        other_engines: list[Any] = []
        for engine in engines:
            if engine.engine_id == "subfinder":
                subfinder_engine = engine
            elif engine.engine_id == "dnsx":
                dnsx_engine = engine
            elif engine.engine_id == "httpx":
                httpx_engine = engine
            elif engine.engine_id == "katana":
                katana_engine = engine
            elif engine.engine_id == "technology_intel":
                technology_intel_engine = engine
            elif engine.engine_id == "naabu":
                naabu_engine = engine
            else:
                other_engines.append(engine)

        summaries: list[EngineRunSummary] = []
        all_raw: list[dict] = []

        # Step 1: Run subfinder first (always enabled in passive mode).
        if subfinder_engine is not None and self._engine_enabled("subfinder"):
            subfinder_summary, subfinder_raw = await self._run_engine(
                subfinder_engine, in_scope, scope_rules, mode,
                f"recon-subfinder-{self.program_id}",
            )
            summaries.append(subfinder_summary)
            all_raw.extend(subfinder_raw)
            errors.extend(subfinder_summary.errors)
        else:
            subfinder_raw = []

        # Step 2: Run dnsx. Prefer subfinder's discovered targets; fall back to
        # the scan roots when subfinder is disabled or returned nothing so dnsx
        # is not silently skipped.
        dnsx_targets: list[str] = []
        if subfinder_raw:
            dnsx_targets = [
                str(entry.get("target") or "").strip().lower().rstrip(".")
                for entry in subfinder_raw
                if entry.get("target")
            ]
        if not dnsx_targets:
            dnsx_targets = list(in_scope)
        dnsx_raw: list[dict] = []
        if dnsx_engine is not None and self._engine_enabled("dnsx") \
                and dnsx_targets:
            dnsx_summary, dnsx_raw = await self._run_engine(
                dnsx_engine, dnsx_targets, scope_rules, mode,
                f"recon-dnsx-{self.program_id}",
            )
            summaries.append(dnsx_summary)
            all_raw.extend(dnsx_raw)
            errors.extend(dnsx_summary.errors)
        elif dnsx_engine is not None:
            # dnsx disabled.
            logger.info("Skipping dnsx: disabled by source list")

        # Step 3: Run httpx against dnsx-verified hosts (live web services).
        httpx_raw: list[dict] = []
        httpx_targets: list[str] = []
        if dnsx_raw:
            httpx_targets = [
                str(entry.get("target") or "").strip().lower().rstrip(".")
                for entry in dnsx_raw
                if entry.get("target")
            ]
        if not httpx_targets:
            # dnsx disabled or returned nothing — fall back to dnsx's input
            # targets so httpx still probes the roots.
            httpx_targets = list(dnsx_targets)
        if httpx_engine is not None and self._engine_enabled("httpx") \
                and httpx_targets:
            httpx_summary, httpx_raw = await self._run_engine(
                httpx_engine, httpx_targets, scope_rules, mode,
                f"recon-httpx-{self.program_id}",
            )
            summaries.append(httpx_summary)
            all_raw.extend(httpx_raw)
            errors.extend(httpx_summary.errors)
        elif httpx_engine is not None:
            # httpx disabled.
            logger.info("Skipping httpx: disabled by source list")

        # Step 3.5: Run Technology Intel against httpx results to detect
        # technologies (Wappalyzer-style fingerprinting).
        technology_intel_detections: list[dict] = []
        if technology_intel_engine is not None \
                and self._engine_enabled("technology_intel") \
                and httpx_raw:
            tech_intel_summary, tech_intel_raw = await self._run_engine(
                technology_intel_engine, httpx_raw, scope_rules, mode,
                f"recon-technology-intel-{self.program_id}",
            )
            summaries.append(tech_intel_summary)
            all_raw.extend(tech_intel_raw)
            errors.extend(tech_intel_summary.errors)
            technology_intel_detections = list(tech_intel_raw or [])
        elif technology_intel_engine is not None:
            logger.info("Skipping technology_intel: disabled by source list")

        # Step 3.6: Run Naabu (managed external port/service discovery) in
        # full mode when port scanning is authorized.
        naabu_raw: list[dict] = []
        if naabu_engine is not None and self._engine_enabled("naabu") \
                and mode == "full" and self._ports_authorized():
            naabu_summary, naabu_raw = await self._run_engine(
                naabu_engine, in_scope, scope_rules, mode,
                f"recon-naabu-{self.program_id}",
            )
            summaries.append(naabu_summary)
            all_raw.extend(naabu_raw)
            errors.extend(naabu_summary.errors)
        elif naabu_engine is not None:
            logger.info(
                "Skipping naabu: requires full mode + port authorization"
            )

        # Step 4: Run Katana against httpx live URLs (web crawl).
        # NOTE: do not reset ``httpx_raw`` here — it carries the live URLs
        # produced by Step 3 and is consumed below.
        katana_targets: list[str] = []
        if httpx_raw:
            katana_targets = [
                str(entry.get("url") or entry.get("endpoint") or "")
                for entry in httpx_raw
                if entry.get("url") or entry.get("endpoint")
            ]
        if not katana_targets:
            # Katana has no live URLs to crawl; skip silently.
            katana_raw: list[dict] = []
        elif katana_engine is not None and self._engine_enabled("katana"):
            katana_summary, katana_raw = await self._run_engine(
                katana_engine, katana_targets, scope_rules, mode,
                f"recon-katana-{self.program_id}",
                metadata={"katana_depth": 2, "katana_concurrency": 10},
            )
            summaries.append(katana_summary)
            all_raw.extend(katana_raw)
            errors.extend(katana_summary.errors)
        else:
            katana_raw: list[dict] = []
            if katana_engine is not None:
                logger.info("Skipping katana: disabled by source list")

        # Step 5: Run remaining engines in parallel against roots.
        remaining_selected: list[Any] = []
        for engine in other_engines:
            if engine.engine_id == "permutation" \
                    and mode not in ("active", "full"):
                continue
            if engine.engine_id in ("cloud", "tls", "asn") and mode == "passive":
                if not self._engine_enabled(engine.engine_id):
                    continue
            if engine.engine_id == "ports":
                if mode != "full" or not self._ports_authorized():
                    continue
            if engine.engine_id == "nmap":
                if mode != "full" or not self._ports_authorized():
                    continue
            if engine.engine_id in ("ffuf", "nuclei") \
                    and mode == "passive":
                continue
            if not self._engine_enabled(engine.engine_id):
                logger.info(
                    "Skipping engine %s (source list)", engine.engine_id
                )
                continue
            remaining_selected.append(engine)

        if remaining_selected:
            remaining_pairs = await asyncio.gather(*[
                self._run_engine(
                    engine, in_scope, scope_rules, mode,
                    f"recon-{engine.engine_id}-{self.program_id}",
                )
                for engine in remaining_selected
            ])
            remaining_summaries = [pair[0] for pair in remaining_pairs]
            for raw in [r for _, r in remaining_pairs]:
                all_raw.extend(raw)
            summaries.extend(remaining_summaries)
            for s in remaining_summaries:
                errors.extend(s.errors)

        if not summaries:
            if not errors:
                errors.append(
                    "no recon engines enabled for the given mode/source list"
                )
            return ReconPipelineResult(
                roots=in_scope, mode=mode, total=0, engines=[],
                errors=errors,
            )

        unique = {
            str(entry.get("target") or "").strip().lower().rstrip(".")
            for entry in all_raw if entry.get("target")
        }

        # Post-processing: enrichment + merged assets + diff.
        if mode in ("active", "full"):
            await self._enrich(list(unique))

        merged = self._merged_assets()
        diff = self._diff(previous, merged)

        return ReconPipelineResult(
            roots=in_scope,
            mode=mode,
            total=len(unique),
            merged=merged,
            diff=diff,
            engines=summaries,
            errors=errors,
        )



    def cancel(self) -> None:
        """Cancel the in-progress scheduled run (Stop button)."""
        sched = getattr(self, "_scheduler", None)
        if sched is not None:
            with contextlib.suppress(Exception):
                sched.request_cancel()

    async def run_scheduled(self, roots: list[str], mode: str = "passive") -> ReconPipelineResult:
        """Run recon stages through the centralized TaskScheduler."""
        cleaned = [r.strip().lower().rstrip(".") for r in roots if r and r.strip()]
        scope_rules = self.db.list_scope_rules(self.program_id)
        scope = ProgramScope.from_rules(scope_rules)
        in_scope = [r for r in cleaned if scope.is_in_scope(r)]
        errors: list[str] = [f"out-of-scope root: {r}" for r in cleaned if r not in in_scope]
        if not in_scope:
            return ReconPipelineResult(roots=[], mode=mode, total=0, engines=[], errors=errors)

        previous = {}
        try:
            prev_rows = self.db.list_intel(
                self.program_id, kind="recon_manifest",
                asset_value=in_scope[0], limit=1)
            if prev_rows:
                previous = prev_rows[0]["data"].get("merged", {})
        except Exception as exc:
            logger.debug("cannot read previous manifest: %s", exc)

        engines = self._engines_override if self._engines_override is not None else self._build_engines()

        subfinder_engine = dnsx_engine = httpx_engine = None
        katana_engine = technology_intel_engine = naabu_engine = None
        amass_engine = assetfinder_engine = massdns_engine = None
        gau_engine = waybackurls_engine = nmap_engine = None
        ffuf_engine = nuclei_engine = None
        other_engines: list[Any] = []
        for engine in engines:
            if engine.engine_id == "subfinder":
                subfinder_engine = engine
            elif engine.engine_id == "dnsx":
                dnsx_engine = engine
            elif engine.engine_id == "httpx":
                httpx_engine = engine
            elif engine.engine_id == "katana":
                katana_engine = engine
            elif engine.engine_id == "technology_intel":
                technology_intel_engine = engine
            elif engine.engine_id == "naabu":
                naabu_engine = engine
            elif engine.engine_id == "amass":
                amass_engine = engine
            elif engine.engine_id == "assetfinder":
                assetfinder_engine = engine
            elif engine.engine_id == "massdns":
                massdns_engine = engine
            elif engine.engine_id == "gau":
                gau_engine = engine
            elif engine.engine_id == "waybackurls":
                waybackurls_engine = engine
            elif engine.engine_id == "nmap":
                nmap_engine = engine
            elif engine.engine_id == "ffuf":
                ffuf_engine = engine
            elif engine.engine_id == "nuclei":
                nuclei_engine = engine
            else:
                other_engines.append(engine)

        ctx: dict[str, Any] = {
            "subfinder_raw": [], "dnsx_raw": [], "dnsx_targets": [],
            "httpx_raw": [], "httpx_targets": [], "tech_raw": [],
            "katana_raw": [], "naabu_raw": [],
        }
        summaries_by_id: dict[str, EngineRunSummary] = {}
        all_raw: list[dict] = []

        from scanner.platform.infra.central_scheduler import TaskScheduler
        _maxw = int((self.cfg or {}).get('execution_max_parallel_network', 8) or 8)
        _per_engine = {
            'katana': int((self.cfg or {}).get('execution_max_parallel_browser', 2) or 2),
        }
        sched = TaskScheduler(max_workers=_maxw, per_engine_limits=_per_engine,
                              on_event=self._on_event)
        self._scheduler = sched

        subfinder_task_id = None
        if subfinder_engine is not None and self._engine_enabled("subfinder"):
            async def h_subfinder(payload):
                s, raw = await self._run_engine(
                    subfinder_engine, in_scope, scope_rules, mode,
                    f"recon-subfinder-{self.program_id}")
                ctx["subfinder_raw"] = raw
                summaries_by_id["subfinder"] = s
                all_raw.extend(raw)
                errors.extend(s.errors)
                return s
            sched.register("subfinder", h_subfinder)
            subfinder_task_id = sched.submit("subfinder", {})

        dnsx_task_id = None
        if dnsx_engine is not None and self._engine_enabled("dnsx"):
            async def h_dnsx(payload):
                targets = [str(e.get("target") or "").strip().lower().rstrip(".")
                           for e in ctx["subfinder_raw"] if e.get("target")]
                if not targets:
                    targets = list(in_scope)
                ctx["dnsx_targets"] = targets
                if not targets:
                    return None
                s, raw = await self._run_engine(
                    dnsx_engine, targets, scope_rules, mode,
                    f"recon-dnsx-{self.program_id}")
                ctx["dnsx_raw"] = raw
                summaries_by_id["dnsx"] = s
                all_raw.extend(raw)
                errors.extend(s.errors)
                return s
            sched.register("dnsx", h_dnsx)
            deps = [subfinder_task_id] if subfinder_task_id else []
            dnsx_task_id = sched.submit("dnsx", {}, deps=deps)

        httpx_task_id = None
        if httpx_engine is not None and self._engine_enabled("httpx"):
            async def h_httpx(payload):
                targets = [str(e.get("target") or "").strip().lower().rstrip(".")
                           for e in ctx["dnsx_raw"] if e.get("target")]
                if not targets:
                    targets = list(ctx["dnsx_targets"]) if ctx["dnsx_targets"] else list(in_scope)
                ctx["httpx_targets"] = targets
                if not targets:
                    return None
                s, raw = await self._run_engine(
                    httpx_engine, targets, scope_rules, mode,
                    f"recon-httpx-{self.program_id}")
                ctx["httpx_raw"] = raw
                summaries_by_id["httpx"] = s
                all_raw.extend(raw)
                errors.extend(s.errors)
                return s
            sched.register("httpx", h_httpx)
            if dnsx_task_id:
                deps = [dnsx_task_id]
            elif subfinder_task_id:
                deps = [subfinder_task_id]
            else:
                deps = []
            httpx_task_id = sched.submit("httpx", {}, deps=deps)

        tech_task_id = None
        if technology_intel_engine is not None and self._engine_enabled("technology_intel"):
            async def h_tech(payload):
                if not ctx["httpx_raw"]:
                    return None
                s, raw = await self._run_engine(
                    technology_intel_engine, ctx["httpx_raw"], scope_rules, mode,
                    f"recon-technology-intel-{self.program_id}")
                summaries_by_id["technology_intel"] = s
                all_raw.extend(raw)
                errors.extend(s.errors)
                ctx["tech_raw"] = raw
                return s
            sched.register("technology_intel", h_tech)
            deps = [httpx_task_id] if httpx_task_id else []
            tech_task_id = sched.submit("technology_intel", {}, deps=deps)

        naabu_task_id = None
        if naabu_engine is not None and self._engine_enabled("naabu") and mode == "full" and self._ports_authorized():
            async def h_naabu(payload):
                s, raw = await self._run_engine(
                    naabu_engine, in_scope, scope_rules, mode,
                    f"recon-naabu-{self.program_id}")
                summaries_by_id["naabu"] = s
                all_raw.extend(raw)
                errors.extend(s.errors)
                ctx["naabu_raw"] = raw
                return s
            sched.register("naabu", h_naabu)
            naabu_task_id = sched.submit("naabu", {})

        katana_task_id = None
        if katana_engine is not None and self._engine_enabled("katana"):
            async def h_katana(payload):
                targets = [str(e.get("url") or e.get("endpoint") or "")
                           for e in ctx["httpx_raw"]
                           if e.get("url") or e.get("endpoint")]
                if not targets:
                    ctx["katana_raw"] = []
                    return None
                s, raw = await self._run_engine(
                    katana_engine, targets, scope_rules, mode,
                    f"recon-katana-{self.program_id}",
                    metadata={"katana_depth": 2, "katana_concurrency": 10})
                summaries_by_id["katana"] = s
                all_raw.extend(raw)
                errors.extend(s.errors)
                ctx["katana_raw"] = raw
                return s
            sched.register("katana", h_katana)
            deps = [httpx_task_id] if httpx_task_id else []
            katana_task_id = sched.submit("katana", {}, deps=deps)

        amass_task_id = None
        if amass_engine is not None and self._engine_enabled("amass"):
            async def h_amass(payload):
                s, raw = await self._run_engine(
                    amass_engine, in_scope, scope_rules, mode,
                    f"recon-amass-{self.program_id}")
                summaries_by_id["amass"] = s
                all_raw.extend(raw)
                errors.extend(s.errors)
                return s
            sched.register("amass", h_amass)
            amass_task_id = sched.submit("amass", {})

        assetfinder_task_id = None
        if assetfinder_engine is not None \
                and self._engine_enabled("assetfinder"):
            async def h_assetfinder(payload):
                s, raw = await self._run_engine(
                    assetfinder_engine, in_scope, scope_rules, mode,
                    f"recon-assetfinder-{self.program_id}")
                summaries_by_id["assetfinder"] = s
                all_raw.extend(raw)
                errors.extend(s.errors)
                return s
            sched.register("assetfinder", h_assetfinder)
            assetfinder_task_id = sched.submit("assetfinder", {})

        massdns_task_id = None
        if massdns_engine is not None and self._engine_enabled("massdns"):
            async def h_massdns(payload):
                targets = [
                    str(e.get("target") or "").strip().lower().rstrip(".")
                    for e in ctx["subfinder_raw"] if e.get("target")
                ]
                if not targets:
                    targets = list(in_scope)
                s, raw = await self._run_engine(
                    massdns_engine, targets, scope_rules, mode,
                    f"recon-massdns-{self.program_id}")
                summaries_by_id["massdns"] = s
                all_raw.extend(raw)
                errors.extend(s.errors)
                return s
            sched.register("massdns", h_massdns)
            deps = [subfinder_task_id] if subfinder_task_id else []
            massdns_task_id = sched.submit("massdns", {}, deps=deps)

        def _history_targets() -> list[str]:
            hosts = list(in_scope)
            for entry in ctx["subfinder_raw"]:
                host = str(
                    entry.get("target") or ""
                ).strip().lower().rstrip(".")
                if host and host not in hosts:
                    hosts.append(host)
            return hosts[:100]

        gau_task_id = None
        if gau_engine is not None and self._engine_enabled("gau"):
            async def h_gau(payload):
                targets = _history_targets()
                s, raw = await self._run_engine(
                    gau_engine, targets, scope_rules, mode,
                    f"recon-gau-{self.program_id}")
                summaries_by_id["gau"] = s
                all_raw.extend(raw)
                errors.extend(s.errors)
                return s
            sched.register("gau", h_gau)
            deps = [subfinder_task_id] if subfinder_task_id else []
            gau_task_id = sched.submit("gau", {}, deps=deps)

        wayback_task_id = None
        if waybackurls_engine is not None \
                and self._engine_enabled("waybackurls"):
            async def h_waybackurls(payload):
                targets = _history_targets()
                s, raw = await self._run_engine(
                    waybackurls_engine, targets, scope_rules, mode,
                    f"recon-waybackurls-{self.program_id}")
                summaries_by_id["waybackurls"] = s
                all_raw.extend(raw)
                errors.extend(s.errors)
                return s
            sched.register("waybackurls", h_waybackurls)
            deps = [subfinder_task_id] if subfinder_task_id else []
            wayback_task_id = sched.submit("waybackurls", {}, deps=deps)

        def _http_targets() -> list[str]:
            urls = [
                str(e.get("url") or e.get("endpoint") or "")
                for e in ctx["httpx_raw"]
                if e.get("url") or e.get("endpoint")
            ]
            if not urls:
                urls = [
                    r if r.startswith(("http://", "https://"))
                    else "https://" + r
                    for r in in_scope
                ]
            return urls

        ffuf_task_id = None
        if ffuf_engine is not None and self._engine_enabled("ffuf") \
                and mode in ("active", "full"):
            async def h_ffuf(payload):
                s, raw = await self._run_engine(
                    ffuf_engine, _http_targets(), scope_rules, mode,
                    f"recon-ffuf-{self.program_id}")
                summaries_by_id["ffuf"] = s
                all_raw.extend(raw)
                errors.extend(s.errors)
                return s
            sched.register("ffuf", h_ffuf)
            deps = [httpx_task_id] if httpx_task_id else []
            ffuf_task_id = sched.submit("ffuf", {}, deps=deps)

        nuclei_task_id = None
        if nuclei_engine is not None and self._engine_enabled("nuclei") \
                and mode in ("active", "full"):
            async def h_nuclei(payload):
                s, raw = await self._run_engine(
                    nuclei_engine, _http_targets(), scope_rules, mode,
                    f"recon-nuclei-{self.program_id}")
                summaries_by_id["nuclei"] = s
                all_raw.extend(raw)
                errors.extend(s.errors)
                return s
            sched.register("nuclei", h_nuclei)
            deps = [httpx_task_id] if httpx_task_id else []
            nuclei_task_id = sched.submit("nuclei", {}, deps=deps)

        nmap_task_id = None
        if nmap_engine is not None and self._engine_enabled("nmap") \
                and mode == "full" and self._ports_authorized():
            async def h_nmap(payload):
                targets = [
                    str(e.get("target") or e.get("ip") or "")
                    .strip().lower().rstrip(".")
                    for e in ctx["naabu_raw"]
                    if e.get("target") or e.get("ip")
                ]
                targets = list(dict.fromkeys(t for t in targets if t))
                if not targets:
                    targets = list(in_scope)
                s, raw = await self._run_engine(
                    nmap_engine, targets, scope_rules, mode,
                    f"recon-nmap-{self.program_id}")
                summaries_by_id["nmap"] = s
                all_raw.extend(raw)
                errors.extend(s.errors)
                return s
            sched.register("nmap", h_nmap)
            deps = [naabu_task_id] if naabu_task_id else []
            nmap_task_id = sched.submit("nmap", {}, deps=deps)

        remaining_selected: list[Any] = []
        for engine in other_engines:
            if engine.engine_id == "permutation" and mode not in ("active", "full"):
                continue
            if engine.engine_id in ("cloud", "tls", "asn") and mode == "passive":
                if not self._engine_enabled(engine.engine_id):
                    continue
            if engine.engine_id == "ports":
                if mode != "full" or not self._ports_authorized():
                    continue
            if not self._engine_enabled(engine.engine_id):
                continue
            remaining_selected.append(engine)

        for engine in remaining_selected:
            async def h_other(payload, eng=engine):
                s, raw = await self._run_engine(
                    eng, in_scope, scope_rules, mode,
                    f"recon-{eng.engine_id}-{self.program_id}")
                summaries_by_id[eng.engine_id] = s
                all_raw.extend(raw)
                errors.extend(s.errors)
                return s
            sched.register(engine.engine_id, h_other)
            sched.submit(engine.engine_id, {})

        await asyncio.to_thread(sched.run)
        sched.shutdown(wait=False)

        ordered_ids = ["subfinder", "amass", "assetfinder", "dnsx",
                       "massdns", "httpx", "technology_intel", "naabu",
                       "nmap", "katana", "gau", "waybackurls", "ffuf",
                       "nuclei"] + [e.engine_id for e in remaining_selected]
        summaries = [summaries_by_id[i] for i in ordered_ids
                     if i in summaries_by_id]

        if not summaries:
            if not errors:
                errors.append("no recon engines enabled for the given mode/source list")
            return ReconPipelineResult(
                roots=in_scope, mode=mode, total=0, engines=[], errors=errors)

        unique = {
            str(entry.get("target") or "").strip().lower().rstrip(".")
            for entry in all_raw if entry.get("target")
        }

        if mode in ("active", "full"):
            await self._enrich(list(unique))

        merged = self._merged_assets()
        diff = self._diff(previous, merged)

        return ReconPipelineResult(
            roots=in_scope, mode=mode, total=len(unique), merged=merged,
            diff=diff, engines=summaries, errors=errors)

def run_recon_sync(
    db: Database,
    program_id: int,
    roots: list[str],
    mode: str = "passive",
    cfg: dict[str, Any] | None = None,
    engines: list[Any] | None = None,
) -> ReconPipelineResult:
    """Synchronous convenience wrapper used by the CLI."""
    return asyncio.run(
        ReconPipeline(db, program_id, cfg, engines).run(roots, mode)
    )


# ---------------------------------------------------------------------------
# Data-layer helpers (ported from platform ReconEngine) — no engine needed.
# ---------------------------------------------------------------------------

def export_recon(db: Database, program_id: int, root: str,
                 out_dir: str) -> dict:
    """Export a recon job manifest, raw source JSON, and diff to ``out_dir``."""
    import json
    from pathlib import Path

    out = Path(out_dir)
    raw_dir = out / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)

    rows = db.list_intel(
        program_id, kind="recon_manifest", asset_value=root, limit=1)
    manifest = rows[0]["data"] if rows else {
        "root": root, "merged": {}, "sources": []}
    manifest_path = out / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, default=str), encoding="utf-8")

    for source in db.list_recon_sources(program_id):
        results = db.list_recon_results(
            program_id, source["id"], limit=5000)
        raw_path = raw_dir / f"{source['kind']}-{source['id']}.json"
        raw_path.write_text(
            json.dumps({"source": source, "results": results},
                       indent=2, default=str), encoding="utf-8")

    previous = (rows[1]["data"].get("merged", {})
                if len(rows) > 1 else {})
    diff = {
        "added": sorted(set(manifest.get("merged", {})) - set(previous)),
        "removed": sorted(set(previous) - set(manifest.get("merged", {}))),
        "changed": sorted(
            host for host in set(previous) & set(manifest.get("merged", {}))
            if float(previous[host].get("confidence", 0)) !=
            float(manifest.get("merged", {}).get(host, {}).get(
                "confidence", 0))),
    }
    diff["added_count"] = len(diff["added"])
    diff["removed_count"] = len(diff["removed"])
    diff["changed_count"] = len(diff["changed"])
    diff_path = out / "diff.json"
    diff_path.write_text(json.dumps(diff, indent=2), encoding="utf-8")
    return {
        "root": root, "manifest": str(manifest_path),
        "raw_dir": str(raw_dir), "diff": str(diff_path),
    }


def import_recon_results(db: Database, program_id: int,
                         path: str) -> dict:
    """Import reconnaissance assets from a JSON file."""
    import json

    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    rows = data.get("assets", data) if isinstance(data, dict) else data
    source_id = db.create_recon_source(program_id, "import", path)
    count = 0
    from ..core.hostname import valid_hostname
    from ..core.scope import ProgramScope
    scope_rules = db.list_scope_rules(program_id)
    scope = ProgramScope.from_rules(scope_rules)
    for item in rows:
        host = item if isinstance(item, str) else item.get("host", "")
        host = host.strip().lower().rstrip(".")
        if not host or not valid_hostname(host):
            continue
        if scope_rules and not scope.is_in_scope(host):
            continue
        asset_id = db.upsert_target(program_id, host, "subdomain")
        db.record_recon_result(
            source_id, host, 0.5,
            item if isinstance(item, dict) else {},
            asset_id)
        count += 1
    db.finish_recon_source(source_id, "completed", count)
    return {"source_id": source_id, "assets": count}


def import_nmap(db: Database, program_id: int, path: str) -> dict:
    """Import nmap-compatible XML or grepable output."""
    import re
    import xml.etree.ElementTree as ET

    source_id = db.create_recon_source(program_id, "nmap", path)
    count = 0
    from ..core.hostname import valid_hostname
    from ..core.scope import ProgramScope
    scope_rules = db.list_scope_rules(program_id)
    scope = ProgramScope.from_rules(scope_rules)
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if text.lstrip().startswith("<"):
        root_el = ET.fromstring(text)
        for host in root_el.findall(".//host"):
            addresses = {a.get("addrtype"): a.get("addr")
                         for a in host.findall("address")}
            ip = addresses.get("ipv4") or addresses.get("ipv6") or ""
            hostnames = [h.get("name") or h.text for h in host.findall(
                ".//hostnames/hostname") if (h.get("name") or h.text)]
            ports: list[int] = []
            services: list[str] = []
            for port in host.findall(".//ports/port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                if port.get("portid", "").isdigit():
                    ports.append(int(port.get("portid")))
                service = port.find("service")
                if service is not None:
                    services.append(service.get("name", ""))
            for name in hostnames or [ip]:
                if not name or not scope.is_in_scope(name):
                    continue
                if not valid_hostname(name) and not _is_ip(name):
                    continue
                asset_id = db.upsert_target(
                    program_id, name, "subdomain")
                db.record_recon_result(
                    source_id, name, 0.9,
                    {"kind": "nmap", "ip": ip, "ports": ports,
                     "services": services}, asset_id)
                count += 1
            if ip:
                db.record_ip_asset(
                    program_id, ip, "", "", ports, services, "nmap")
    else:
        for line in text.splitlines():
            if not line.startswith("Host:"):
                continue
            left, _, right = line.partition("Ports:")
            match = re.search(r"\(([^)]+)\)", left)
            ip_match = re.search(r"Host:\s*([0-9a-fA-F:.]+)", left)
            ip = ip_match.group(1) if ip_match else ""
            host_str = cast(str, (match.group(1) if match else
                    left.split("Host:")[1].strip())).lower()
            if not host_str or not scope.is_in_scope(host_str):
                continue
            if not valid_hostname(host_str) and not _is_ip(host_str):
                continue
            ports = []
            services = []
            for item in right.split(","):
                fields = item.strip().split("/")
                if len(fields) >= 2 and fields[0].isdigit():
                    ports.append(int(fields[0]))
                    if len(fields) >= 4:
                        services.append(fields[3])
            asset_id = db.upsert_target(
                program_id, host_str, "subdomain")
            db.record_recon_result(
                source_id, host_str, 0.9,
                {"kind": "nmap", "ports": ports, "services": services},
                asset_id)
            if ip:
                db.record_ip_asset(
                    program_id, ip, "", "", ports, services, "nmap")
            count += 1
    db.finish_recon_source(source_id, "completed", count)
    return {"source_id": source_id, "assets": count}


def _is_ip(value: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
