"""Subdomain Permutation Engine — generates candidate subdomains from known hosts.

This is a pure-Python engine (no external binary). It takes discovered
subdomains (e.g. from Subfinder) and produces additional candidate hostnames
by prepending common words (dev, staging, test, api, www, mail, admin, ...).
The output becomes usable input for downstream engines (httpx, nuclei, katana,
naabu, etc.).

The engine implements the same Engine contract as Subfinder so the orchestrator
can schedule it interchangeably.
"""

from __future__ import annotations

import asyncio
import json
import logging
import shutil
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from ...core.db import Database
from ..contracts import (
    Engine,
    EngineConfig,
    EngineDescriptor,
    EngineExecutionContext,
    EngineExecutionResult,
    EngineHealth,
    EngineStatus,
    StreamResult,
)

logger = logging.getLogger("enumerator.engine_ecosystem.engines.permutation")

# Common subdomain prefixes used for permutation.
_PERMUTATION_PREFIXES = [
    "dev", "develop", "development", "staging", "stage", "uat", "preprod",
    "pre-production", "prod", "production", "live", "test", "testing", "qa",
    "demo", "sandbox", "trial", "beta", "alpha", "rc", "release", "legacy",
    "old", "new", "v1", "v2", "v3", "api", "api-v1", "api-v2", "api-v3",
    "rest", "graphql", "grpc", "web", "www", "app", "application", "webapp",
    "mobile", "m", "wap", "amp", "amphtml", "admin", "administrator",
    "admins", "manage", "management", "control", "panel", "cpanel", "whm",
    "webmail", "mail", "email", "mx", "smtp", "imap", "pop", "autodiscover",
    "autoconfig", "ns", "ns1", "ns2", "ns3", "ns4", "dns", "dns1", "dns2",
    "ftp", "sftp", "ssh", "git", "svn", "hg", "repo", "repository", "svn",
    "gitlab", "github", "jenkins", "ci", "cd", "build", "builds", "deploy",
    "deployer", "release", "releases", "artifactory", "nexus", "registry",
    "docker", "k8s", "kubernetes", "swarm", "mesos", "marathon", "consul",
    "etcd", "vault", "nomad", "terraform", "ansible", "puppet", "chef",
    "monitor", "monitoring", "metrics", "stats", "statistics", "graphite",
    "grafana", "kibana", "elasticsearch", "log", "logs", "logging", "logstash",
    "filebeat", "metricbeat", "prometheus", "alertmanager", "status", "health",
    "healthz", "ping", "uptime", "uptimerobot", "nagios", "icinga", "zabbix",
    "cdn", "static", "statics", "assets", "asset", "img", "images", "image",
    "photo", "photos", "pic", "pics", "picture", "pictures", "media", "file",
    "files", "download", "downloads", "upload", "uploads", "doc", "docs",
    "document", "documents", "pdf", "pdfs", "help", "support", "faq", "wiki",
    "kb", "knowledgebase", "blog", "news", "press", "about", "contact",
    "contactus", "sales", "careers", "jobs", "hr", "legal", "privacy",
    "terms", "tos", "sitemap", "robots", "status", "version", "info",
    "info-dev", "dev-info", "test-dev", "dev-test", "staging-dev",
    "dev-staging", "test-staging", "staging-test", "dev-prod", "prod-dev",
    "internal", "external", "intranet", "extranet", "vpn", "remote", "ssh",
    "telnet", "rdp", "desktop", "workspace", "office", "sharepoint", "teams",
    "zoom", "webex", "meet", "meeting", "call", "calls", "chat", "message",
    "messages", "notify", "notification", "notifications", "alert", "alerts",
    "event", "events", "calendar", "cal", "schedule", "booking", "reserve",
    "ticket", "tickets", "support", "helpdesk", "desk", "service", "services",
    "microservice", "microservices", "service1", "service2", "backend",
    "frontend", "api-gateway", "gateway", "gw", "proxy", "lb", "loadbalancer",
    "balance", "ha", "keepalived", "haproxy", "nginx", "apache", "httpd",
    "iis", "tomcat", "jboss", "wildfly", "glassfish", "jetty", "weblogic",
    "node", "nodejs", "react", "angular", "vue", "svelte", "next", "nuxt",
    "python", "java", "ruby", "php", "perl", "csharp", "dotnet", "go", "golang",
    "rust", "swift", "kotlin", "scala", "clojure", "erlang", "elixir",
    "haskell", "ocaml", "fsharp", "dart", "lua", "r", "matlab",
]

# Maximum number of permutations per input host to avoid explosion.
_MAX_PERMUTATIONS_PER_HOST = 60


@dataclass
class PermutationEngineConfig:
    """Configuration for the permutation engine."""

    prefixes: str | None = None  # comma-separated override
    max_per_host: int = _MAX_PERMUTATIONS_PER_HOST
    record_to_db: bool = True
    confidence: float = 0.5

    @classmethod
    def from_engine_config(cls, config: EngineConfig) -> PermutationEngineConfig:
        values = config.values or {}
        return cls(
            prefixes=values.get("permutation_prefixes"),
            max_per_host=int(
                values.get("permutation_max_per_host", _MAX_PERMUTATIONS_PER_HOST)
            ),
            record_to_db=bool(values.get("permutation_record_to_db", True)),
            confidence=float(values.get("permutation_confidence", 0.5)),
        )


class PermutationEngine(Engine):
    """Subdomain permutation engine.

    Lifecycle:
        install_check -> configure -> start -> health_check ->
        execute (generate permutations) -> stop -> shutdown

    No external binary is required. ``db`` and ``program_id`` are optional.
    When provided, generated candidates are persisted as recon results.
    """

    def __init__(
        self,
        descriptor: EngineDescriptor,
        config: EngineConfig | None = None,
        *,
        db: Database | None = None,
        program_id: int | None = None,
    ):
        super().__init__(
            descriptor,
            config or EngineConfig(engine_id=descriptor.engine_id),
        )
        self._config = PermutationEngineConfig.from_engine_config(self.config)
        self._db = db
        self._program_id = program_id
        self._health = EngineHealth(status=EngineStatus.UNHEALTHY)
        self._process: asyncio.subprocess.Process | None = None
        self._background_tasks: set[asyncio.Task[None]] = set()

    # -- contract: identity (inherited from Engine via descriptor) ------

    # -- controller: lifecycle ------------------------------------------
    async def install_check(self) -> bool:
        """Permutation engine requires no binary — always available."""
        self._health.mark_healthy("Permutation engine ready (no binary)")
        return True

    async def configure(self, config: EngineConfig) -> None:
        """Validate and apply configuration."""
        self.config = config
        self._config = PermutationEngineConfig.from_engine_config(config)
        self._health.mark_healthy("Configured")

    async def start(self) -> None:
        """No-op — engine is stateless."""
        self._health.mark_healthy("Permutation engine ready")

    async def health_check(self) -> EngineHealth:
        """Always healthy — no external dependency."""
        self._health.mark_healthy("Permutation engine healthy")
        return self._health

    async def stop(self, timeout_seconds: int = 30) -> None:
        """No-op — nothing to stop."""
        for task in self._background_tasks:
            task.cancel()
        self._background_tasks.clear()
        self._health.mark_unhealthy("Permutation engine stopped")

    async def shutdown(self) -> None:
        """Release all resources."""
        await self.stop()
        self._health.mark_unhealthy("Permutation engine shut down", errors=[])

    async def _run_alterx(self, host: str) -> list[str]:
        """Run alterx binary to generate subdomain permutations."""
        binary = None
        for name in ("alterx", "alterx.exe"):
            found = shutil.which(name)
            if found:
                binary = found
                break
        if not binary:
            return []

        cmd = [binary, "-silent", "-json", "-d", host]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError:
            return []

        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(input=host.encode()),
                timeout=120,
            )
        except TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            return []

        candidates: list[str] = []
        if stdout:
            for line in stdout.decode("utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    name = entry.get("host") or entry.get("domain") or entry.get("name")
                    if name:
                        candidates.append(str(name))
                except json.JSONDecodeError:
                    candidates.append(line)
        return candidates

    async def _run_dnsgen(self, host: str) -> list[str]:
        """Run dnsgen binary to generate domain combinations."""
        binary = None
        for name in ("dnsgen", "dnsgen.exe"):
            found = shutil.which(name)
            if found:
                binary = found
                break
        if not binary:
            return []

        cmd = [binary, "-"]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError:
            return []

        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(input=host.encode()),
                timeout=120,
            )
        except TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            return []

        candidates: list[str] = []
        if stdout:
            for line in stdout.decode("utf-8", errors="replace").splitlines():
                line = line.strip()
                if line:
                    candidates.append(line)
        return candidates

    # -- controller: execution ------------------------------------------
    async def execute(self, context: EngineExecutionContext
                      ) -> EngineExecutionResult:
        """Generate subdomain permutations for each input target.

        For each target host, prepend each configured prefix to form
        ``<prefix>.<host>`` candidates. Returns normalized dicts suitable
        for the intelligence layer and downstream engines.
        """
        started_at = datetime.now(UTC)
        targets = list(context.targets or [])
        if not targets:
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                status="failed",
                started_at=started_at,
                errors=["no targets provided"],
            )

        prefixes = self._config.prefixes
        if prefixes:
            prefix_list = [p.strip() for p in prefixes.split(",") if p.strip()]
        else:
            prefix_list = _PERMUTATION_PREFIXES

        max_per_host = self._config.max_per_host
        discovered: list[dict[str, Any]] = []
        errors: list[str] = []

        for target in targets:
            host = target.strip().rstrip(".")
            if not host:
                continue
            # Try external generators first
            candidates: list[str] = []
            try:
                alterx_candidates = await self._run_alterx(host)
                if alterx_candidates:
                    candidates = alterx_candidates
                else:
                    dnsgen_candidates = await self._run_dnsgen(host)
                    if dnsgen_candidates:
                        candidates = dnsgen_candidates
            except Exception as exc:
                logger.debug("External permutation failed for %s: %s", target, exc)
            # Fall back to internal prefix generation if no external results
            if not candidates:
                for idx, prefix in enumerate(prefix_list):
                    if idx >= max_per_host:
                        break
                    candidate = f"{prefix}.{host}"
                    candidates.append(candidate)
            # Normalize all candidates
            for candidate in candidates:
                try:
                    discovered.append(self._normalize_entry(candidate, target))
                except Exception as exc:
                    logger.exception("Permutation normalization failed for %s: %s", candidate, exc)
                    errors.append(f"{target}: {exc}")

        scope_rules = context.scope if isinstance(context.scope, list) else None
        if scope_rules:
            discovered = self._filter_scope(discovered, scope_rules)

        # Record findings to the database.
        source_id = None
        if self._db is not None and self._program_id is not None:
            try:
                source_id = await self._record_to_database(
                    targets, discovered, self._program_id
                )
            except Exception as exc:
                logger.warning(
                    "failed to record permutation results to DB: %s", exc
                )
                errors.append(f"database: {exc}")

        completed_at = datetime.now(UTC)
        duration_ms = (completed_at - started_at).total_seconds() * 1000
        status = "completed" if not errors else "partial"

        return EngineExecutionResult(
            execution_id=context.execution_id,
            engine_id=self.engine_id,
            status=status,
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
            targets_scanned=len(targets),
            raw_results=discovered,
            errors=errors,
            metrics={
                "permutations_generated": len(discovered),
                "source_id": source_id,
            },
        )

    async def execute_stream(self, context: EngineExecutionContext
                             ) -> StreamResult:
        """Stream permutation results as they are generated."""
        started_at = datetime.now(UTC)
        targets = list(context.targets or [])
        if not targets:
            return StreamResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                status="failed",
                items=[],
                errors=["no targets provided"],
            )

        prefixes = self._config.prefixes
        if prefixes:
            prefix_list = [p.strip() for p in prefixes.split(",") if p.strip()]
        else:
            prefix_list = _PERMUTATION_PREFIXES

        max_per_host = self._config.max_per_host
        items: list[dict[str, Any]] = []
        errors: list[str] = []

        for target in targets:
            host = target.strip().rstrip(".")
            if not host:
                continue
            try:
                for idx, prefix in enumerate(prefix_list):
                    if idx >= max_per_host:
                        break
                    candidate = f"{prefix}.{host}"
                    items.append(self._normalize_entry(candidate, target))
            except Exception as exc:
                errors.append(f"{target}: {exc}")

        scope_rules = context.scope if isinstance(context.scope, list) else None
        if scope_rules:
            items = self._filter_scope(items, scope_rules)

        completed_at = datetime.now(UTC)
        duration_ms = (completed_at - started_at).total_seconds() * 1000

        return StreamResult(
            execution_id=context.execution_id,
            engine_id=self.engine_id,
            status="completed" if not errors else "partial",
            items=items,
            errors=errors,
            duration_ms=duration_ms,
        )

    # -- helpers --------------------------------------------------------

    def _filter_scope(self, entries: list[dict[str, Any]],
                      scope_rules: list[dict]) -> list[dict[str, Any]]:
        """Drop entries whose host is outside the provided scope rules."""
        from ...core.scope import ProgramScope

        scope = ProgramScope.from_rules(scope_rules)
        return [e for e in entries
                if scope.is_in_scope(str(e.get("target") or ""))]

    def _normalize_entry(self, candidate: str, source: str
                        ) -> dict[str, Any]:
        """Normalize a single permutation candidate into a result dict."""
        now = datetime.now(UTC)
        return {
            "result_id": str(uuid.uuid4()),
            "title": f"Permuted subdomain: {candidate}",
            "description": f"Generated by permutation of {source}",
            "target": candidate,
            "endpoint": candidate,
            "asset": candidate,
            "severity": "info",
            "confidence": "medium",
            "confidence_score": self._config.confidence,
            "source_engine": "permutation",
            "discovery_method": "subdomain_permutation",
            "subdomain_source": "permutation",
            "parent": source,
            "timestamp": now.isoformat(),
            "raw_permutation_entry": {
                "candidate": candidate,
                "source": source,
                "prefix": candidate.split(".")[0],
            },
        }

    async def _record_to_database(
        self,
        targets: list[str],
        results: list[dict[str, Any]],
        program_id: int,
    ) -> int:
        """Persist permutation results as recon results."""
        from ...core.audit import AuditLog

        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind="permutation",
            query=f"permutation {','.join(targets)}",
            status="completed",
        )
        count = 0
        for item in results:
            self._db.record_recon_result(
                source_id=source_id,
                asset_value=item.get("target", ""),
                confidence=item.get("confidence_score", 0.5),
                raw=item,
            )
            count += 1

        self._db.finish_recon_source(
            source_id=source_id,
            status="completed",
            result_count=count,
        )

        self._db.record_intel(
            program_id=program_id,
            asset_value=f"permutation:{len(results)} candidates",
            kind="recon",
            source="permutation",
            confidence=int(self._config.confidence * 100),
            data={"targets": targets, "candidate_count": len(results)},
        )

        try:
            audit = AuditLog("reports/audit.jsonl")
            audit.write(
                "permutation.completed",
                program_id=program_id,
                engine=self.engine_id,
                targets=targets,
                candidate_count=len(results),
            )
        except Exception:
            pass

        return source_id

    def get_logs(self) -> list[str]:
        """Return engine execution logs (empty — stateless)."""
        return []

    def __repr__(self) -> str:
        return f"<PermutationEngine engine_id={self.engine_id!r}>"
