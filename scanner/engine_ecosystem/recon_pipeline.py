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
import logging
from dataclasses import dataclass, field
from typing import Any

from ..core.db import Database
from ..core.scope import ProgramScope
from .contracts import (
    EngineCapability,
    EngineConfig,
    EngineDescriptor,
    EngineExecutionContext,
    EngineExecutionResult,
    EngineType,
)
from .engines.asn_engine import AsnEngine
from .engines.cloud_engine import CloudEngine
from .engines.permutation_engine import PermutationEngine
from .engines.ports_engine import PortsEngine
from .engines.subfinder_engine import SubfinderEngine
from .engines.tls_engine import TlsEngine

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
    ):
        self.db = db
        self.program_id = program_id
        self.cfg = cfg or {}
        self._engines_override = engines

    def _build_engines(self) -> list[Any]:
        return [
            SubfinderEngine(
                _subfinder_descriptor(),
                EngineConfig(engine_id="subfinder", values=dict(self.cfg)),
                db=self.db,
                program_id=self.program_id,
            ),
            PermutationEngine(
                _permutation_descriptor(),
                EngineConfig(engine_id="permutation", values=dict(self.cfg)),
                db=self.db,
                program_id=self.program_id,
            ),
            CloudEngine(
                _cloud_descriptor(),
                EngineConfig(engine_id="cloud", values=dict(self.cfg)),
                db=self.db,
                program_id=self.program_id,
            ),
            TlsEngine(
                _tls_descriptor(),
                EngineConfig(engine_id="tls", values=dict(self.cfg)),
                db=self.db,
                program_id=self.program_id,
            ),
            AsnEngine(
                _asn_descriptor(),
                EngineConfig(engine_id="asn", values=dict(self.cfg)),
                db=self.db,
                program_id=self.program_id,
            ),
            PortsEngine(
                _ports_descriptor(),
                EngineConfig(engine_id="ports", values=dict(self.cfg)),
                db=self.db,
                program_id=self.program_id,
            ),
        ]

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
                          execution_id: str) -> tuple[EngineRunSummary, list[dict]]:
        context = EngineExecutionContext(
            execution_id=execution_id,
            program_id=self.program_id,
            targets=list(roots),
            scope=scope_rules or None,
            mode=mode,
        )
        try:
            result: EngineExecutionResult = await engine.execute(context)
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

        # Select engines by mode.
        selected: list[Any] = []
        for engine in engines:
            if engine.engine_id == "permutation" and mode not in ("active", "full"):
                continue
            if engine.engine_id in ("cloud", "tls", "asn") and mode == "passive":
                # Cloud/TLS/ASN need discovered subdomains first; only run if
                # explicitly enabled in passive mode.
                if not self._engine_enabled(engine.engine_id):
                    continue
            if engine.engine_id == "ports":
                if mode != "full" or not self._ports_authorized():
                    continue
            if not self._engine_enabled(engine.engine_id):
                logger.info("Skipping engine %s (source list)", engine.engine_id)
                continue
            selected.append(engine)

        if not selected:
            if not errors:
                errors.append("no recon engines enabled for the given mode/source list")
            return ReconPipelineResult(
                roots=in_scope, mode=mode, total=0, engines=[], errors=errors
            )

        pairs = await asyncio.gather(*[
            self._run_engine(
                engine, in_scope, scope_rules, mode,
                f"recon-{engine.engine_id}-{self.program_id}",
            )
            for engine in selected
        ])

        summaries = [pair[0] for pair in pairs]
        all_raw = [entry for _, raw in pairs for entry in raw]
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
