"""Technology Intelligence Engine — Wappalyzer-style fingerprinting.

This engine detects technologies running on discovered assets by analyzing
httpx output (headers, HTML body, JavaScript files, cookies, URL patterns)
against a local fingerprint database.

No external binary is required. All fingerprint data is stored locally in
``engines/technology_intel/`` so the system works fully offline.

The engine never modifies httpx — it only consumes httpx's normalized output
and produces technology fingerprint findings that are persisted to the
``technology_stacks`` and ``tech_hits`` tables for the existing Technologies
and Fingerprints GUI tabs.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ...core.db import Database
from ..contracts import (
    Engine,
    EngineCapability,
    EngineConfig,
    EngineDescriptor,
    EngineExecutionContext,
    EngineExecutionResult,
    EngineHealth,
    StreamResult,
    EngineType,
    EngineStatus,
)

logger = logging.getLogger("enumerator.engine_ecosystem.engines.technology_intel")

_DEFAULT_FINGERPRINT_DB = (
    Path(__file__).resolve().parent.parent.parent.parent
    / "engines"
    / "technology_intel"
    / "fingerprints"
    / "technology_fingerprints.json"
)

# Fallback embedded fingerprints if the JSON file is missing.
_EMBEDDED_FINGERPRINTS: dict[str, Any] = {
    "version": "1.0.0",
    "categories": {
        "frontend": "Frontend Framework",
        "backend": "Backend Framework",
        "cms": "Content Management System",
        "web_server": "Web Server",
        "cdn": "CDN / Infrastructure",
        "analytics": "Analytics",
        "security": "Security",
        "javascript_library": "JavaScript Library",
        "css_framework": "CSS Framework",
        "language": "Programming Language",
    },
    "technologies": [
        {
            "name": "React",
            "category": "frontend",
            "version": "",
            "confidence": 95,
            "source": "wappalyzer",
            "html": [{"pattern": "react", "attribute": "src", "tag": "script"}],
            "js": [{"pattern": "React", "scope": "global"}],
            "headers": [],
            "cookies": [],
            "urls": [],
        },
        {
            "name": "WordPress",
            "category": "cms",
            "version": "",
            "confidence": 95,
            "source": "wappalyzer",
            "html": [
                {"pattern": "wp-content", "attribute": "", "tag": "*"},
                {"pattern": "wordpress", "attribute": "name", "tag": "generator"},
            ],
            "js": [],
            "headers": [],
            "cookies": [{"pattern": "wordpress_logged_in", "scope": "name"}],
            "urls": [{"pattern": "/wp-content/", "scope": "path"}],
        },
        {
            "name": "nginx",
            "category": "web_server",
            "version": "",
            "confidence": 95,
            "source": "wappalyzer",
            "html": [],
            "js": [],
            "headers": [{"pattern": "nginx", "header": "server"}],
            "cookies": [],
            "urls": [],
        },
        {
            "name": "Cloudflare",
            "category": "cdn",
            "version": "",
            "confidence": 95,
            "source": "wappalyzer",
            "html": [],
            "js": [],
            "headers": [{"pattern": "cloudflare", "header": "server"}],
            "cookies": [{"pattern": "__cfduid", "scope": "name"}],
            "urls": [],
        },
        {
            "name": "Google Analytics",
            "category": "analytics",
            "version": "",
            "confidence": 95,
            "source": "wappalyzer",
            "html": [{"pattern": "google-analytics", "attribute": "src", "tag": "script"}],
            "js": [{"pattern": "ga(", "scope": "global"}],
            "headers": [],
            "cookies": [{"pattern": "_ga", "scope": "name"}],
            "urls": [],
        },
        {
            "name": "Express",
            "category": "backend",
            "version": "",
            "confidence": 90,
            "source": "wappalyzer",
            "html": [],
            "js": [],
            "headers": [{"pattern": "Express", "header": "x-powered-by"}],
            "cookies": [],
            "urls": [],
        },
        {
            "name": "Laravel",
            "category": "backend",
            "version": "",
            "confidence": 90,
            "source": "wappalyzer",
            "html": [],
            "js": [],
            "headers": [],
            "cookies": [{"pattern": "laravel_session", "scope": "name"}],
            "urls": [],
        },
        {
            "name": "jQuery",
            "category": "javascript_library",
            "version": "",
            "confidence": 90,
            "source": "wappalyzer",
            "html": [{"pattern": "jquery", "attribute": "src", "tag": "script"}],
            "js": [{"pattern": "jQuery", "scope": "global"}],
            "headers": [],
            "cookies": [],
            "urls": [],
        },
        {
            "name": "Bootstrap",
            "category": "css_framework",
            "version": "",
            "confidence": 90,
            "source": "wappalyzer",
            "html": [{"pattern": "bootstrap", "attribute": "href", "tag": "link"}],
            "js": [],
            "headers": [],
            "cookies": [],
            "urls": [],
        },
    ],
    "stack_rules": {},
    "nuclei_mappings": {},
}


@dataclass
class TechFingerprint:
    """A single technology fingerprint rule."""

    name: str
    category: str
    version: str
    confidence: int
    source: str
    html: list[dict] = field(default_factory=list)
    js: list[dict] = field(default_factory=list)
    headers: list[dict] = field(default_factory=list)
    cookies: list[dict] = field(default_factory=list)
    urls: list[dict] = field(default_factory=list)


@dataclass
class TechnologyIntelConfig:
    fingerprint_db_path: str | None = None
    record_to_db: bool = True
    confidence: float = 0.8
    min_confidence: int = 50

    @classmethod
    def from_engine_config(cls, config: EngineConfig) -> TechnologyIntelConfig:
        values = config.values or {}
        return cls(
            fingerprint_db_path=values.get("fingerprint_db_path"),
            record_to_db=bool(values.get("record_to_db", True)),
            confidence=float(values.get("confidence", 0.8)),
            min_confidence=int(values.get("min_confidence", 50)),
        )


class TechnologyIntelEngine(Engine):
    """Wappalyzer-style technology fingerprint detection engine.

    Consumes httpx-normalized output and matches it against a local
    fingerprint database to detect CMS, frameworks, servers, CDNs,
    analytics, and other technologies.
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
        self._config = TechnologyIntelConfig.from_engine_config(self.config)
        self._db = db
        self._program_id = program_id
        self._fingerprints: list[TechFingerprint] = []
        self._stack_rules: dict[str, list[str]] = {}
        self._stack_patterns: dict[str, list[str]] = {}
        self._nuclei_mappings: dict[str, list[str]] = {}
        self._categories: dict[str, str] = {}
        self._health = EngineHealth(status=EngineStatus.UNREGISTERED)

    @property
    def status(self):  # type: ignore[override]
        return self._health.status

    # -- contract: lifecycle ------------------------------------------
    async def install_check(self) -> bool:
        """Return True if the fingerprint database is loadable."""
        try:
            self._load_fingerprints()
            self._health.mark_healthy(
                "Fingerprint database loaded",
                fingerprints=len(self._fingerprints),
            )
            return True
        except Exception as exc:  # pragma: no cover - defensive
            self._health.mark_unhealthy(
                f"Fingerprint database unavailable: {exc}", errors=[str(exc)]
            )
            return False

    async def configure(self, config: EngineConfig) -> None:
        self.config = config
        self._config = TechnologyIntelConfig.from_engine_config(config)
        try:
            self._load_fingerprints()
            self._health.mark_healthy("Configured")
        except Exception as exc:  # pragma: no cover - defensive
            self._health.mark_unhealthy(str(exc), errors=[str(exc)])

    async def start(self) -> None:
        self._load_fingerprints()
        self._health.mark_healthy("TechnologyIntel ready")

    async def health_check(self) -> EngineHealth:
        if not self._fingerprints:
            self._health.mark_unhealthy("No fingerprints loaded")
        else:
            self._health.mark_healthy("TechnologyIntel healthy")
        return self._health

    async def stop(self, timeout_seconds: int = 30) -> None:
        self._health.mark_unhealthy("TechnologyIntel stopped")

    async def shutdown(self) -> None:
        await self.stop()
        self._health.mark_unhealthy("TechnologyIntel shut down", errors=[])

    # -- contract: execution ------------------------------------------
    async def execute(
        self, context: EngineExecutionContext
    ) -> EngineExecutionResult:
        """Run technology detection against httpx results.

        The ``context.targets`` list should contain httpx-normalized result
        dicts (from the httpx engine raw_results). For each host, we match
        technologies against headers, HTML, JS, cookies, and URL patterns.
        """
        started_at = datetime.now(UTC)
        targets = context.targets or []
        if not targets:
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                status="failed",
                started_at=started_at,
                errors=["no targets provided"],
            )

        program_id = context.program_id or self._program_id
        if self._db is None or program_id is None:
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                status="failed",
                started_at=started_at,
                errors=["database and program_id required"],
            )

        detections: list[dict[str, Any]] = []
        errors: list[str] = []
        targets_scanned = 0

        for item in targets:
            if not item:
                continue
            targets_scanned += 1
            try:
                host_detections = self._detect_for_asset(item)
                detections.extend(host_detections)
            except Exception as exc:  # pragma: no cover - defensive
                logger.exception(
                    "Technology detection failed for %s: %s",
                    item.get("target") or item.get("url") or "unknown",
                    exc,
                )
                errors.append(
                    f"{item.get('target') or item.get('url') or 'unknown'}: {exc}"
                )

        # Persist to the database.
        job_id = None
        if self._config.record_to_db:
            try:
                job_id = self._record_to_database(detections, program_id)
            except Exception as exc:  # pragma: no cover - defensive
                logger.warning(
                    "failed to record technology results to DB: %s", exc
                )
                errors.append(f"database: {exc}")

        # BuiltWith-style stack correlation.
        stack_info = self._correlate_stacks(detections)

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
            targets_scanned=targets_scanned,
            raw_results=detections,
            errors=errors,
            metrics={
                "detections": len(detections),
                "unique_technologies": len(
                    {d.get("technology") for d in detections if d.get("technology")}
                ),
                "categories": len(stack_info["by_category"]),
                "stacks_matched": len(stack_info["stacks"]),
                "job_id": job_id,
            },
            metadata={
                "stacks": stack_info,
            },
        )

    async def execute_stream(self, context: EngineExecutionContext):
        result = await self.execute(context)
        yield StreamResult(
            execution_id=result.execution_id,
            engine_id=self.engine_id,
            sequence=0,
            kind="status",
            data={
                "status": result.status,
                "targets_scanned": result.targets_scanned,
                "metrics": result.metrics,
            },
        )
        if result.raw_results:
            for idx, item in enumerate(result.raw_results, start=1):
                yield StreamResult(
                    execution_id=result.execution_id,
                    engine_id=self.engine_id,
                    sequence=idx,
                    kind="finding",
                    data=item,
                )
        if result.errors:
            for idx, err in enumerate(
                result.errors, start=len(result.raw_results or []) + 1
            ):
                yield StreamResult(
                    execution_id=result.execution_id,
                    engine_id=self.engine_id,
                    sequence=idx,
                    kind="log",
                    data={"error": err},
                )

    # -- fingerprint loading ------------------------------------------
    def _load_fingerprints(self) -> None:
        """Load technology fingerprints from the local JSON database."""
        path = Path(self._config.fingerprint_db_path) \
            if self._config.fingerprint_db_path \
            else _DEFAULT_FINGERPRINT_DB

        data: dict[str, Any]
        if path.exists():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                logger.warning(
                    "Failed to parse fingerprint db %s, using embedded", path
                )
                data = _EMBEDDED_FINGERPRINTS
        else:
            logger.warning(
                "Fingerprint db not found at %s, using embedded", path
            )
            data = _EMBEDDED_FINGERPRINTS

        self._fingerprints = []
        self._stack_rules = {}
        self._stack_patterns = {}
        self._nuclei_mappings = {}
        self._categories = {}
        for tech in data.get("technologies", []) or []:
            self._fingerprints.append(
                TechFingerprint(
                    name=str(tech.get("name", "")),
                    category=str(tech.get("category", "other")),
                    version=str(tech.get("version", "")),
                    confidence=int(tech.get("confidence", 50)),
                    source=str(tech.get("source", "wappalyzer")),
                    html=list(tech.get("html") or []),
                    js=list(tech.get("js") or []),
                    headers=list(tech.get("headers") or []),
                    cookies=list(tech.get("cookies") or []),
                    urls=list(tech.get("urls") or []),
                )
            )

        self._categories = {
            str(k): str(v)
            for k, v in (data.get("categories") or {}).items()
        }
        self._stack_rules = {
            str(k): list(v)
            for k, v in (data.get("stack_rules") or {}).items()
        }
        self._stack_patterns = {
            str(k): list(v)
            for k, v in (data.get("stack_patterns") or {}).items()
        }
        self._nuclei_mappings = {
            str(k): list(v)
            for k, v in (data.get("nuclei_mappings") or {}).items()
        }

    def category_label(self, category: str) -> str:
        """Return the human-readable label for a technology category."""
        return str(
            self._categories.get(category, category.title())
        )

    # -- detection ----------------------------------------------------
    def _detect_for_asset(
        self, item: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """Detect technologies for one httpx-normalized asset result.

        Primary path: consume httpx tech detection results (``technologies``
        field). Falls back to Wappalyzer-style fingerprint matching when
        httpx did not report technologies.
        """
        host = str(item.get("target") or item.get("hostname") or "").strip()
        url = str(item.get("url") or item.get("endpoint") or "")
        technologies_list = item.get("technologies") or []

        # Primary path: use httpx tech detection results
        if technologies_list:
            return self._detect_from_httpx_techs(item, host, url, technologies_list)

        # Fallback: Wappalyzer-style fingerprint matching
        return self._detect_from_fingerprints(item, host, url)

    def _detect_from_httpx_techs(
        self, item: dict[str, Any], host: str, url: str,
        technologies_list: list,
    ) -> list[dict[str, Any]]:
        """Create detections from httpx tech detection results."""
        detections: list[dict[str, Any]] = []
        seen: set[str] = set()
        # Build a lookup from fingerprint name -> fingerprint for category
        fp_lookup: dict[str, TechFingerprint] = {}
        for fp in self._fingerprints:
            fp_lookup[fp.name.lower()] = fp

        for tech in technologies_list:
            if isinstance(tech, str):
                tech_name = tech.strip()
            elif isinstance(tech, dict):
                tech_name = str(tech.get("name") or tech.get("technology") or "").strip()
            else:
                tech_name = str(tech).strip()
            if not tech_name:
                continue
            if tech_name.lower() in seen:
                continue
            seen.add(tech_name.lower())

            # Try to find category from fingerprints
            fp = fp_lookup.get(tech_name.lower())
            category = fp.category if fp else "other"
            version = fp.version if fp else ""
            confidence = fp.confidence if fp else 90
            source = fp.source if fp else "httpx"
            nuclei_templates = fp._nuclei_mappings.get(fp.name, []) if fp and hasattr(fp, "_nuclei_mappings") else []
            # Actually, nuclei_mappings is on self, not fp
            nuclei_templates = self._nuclei_mappings.get(tech_name, [])

            confidence = min(confidence, int(self._config.confidence * 100))
            if confidence < self._config.min_confidence:
                continue

            detections.append({
                "result_id": hashlib.sha256(
                    f"{host}|{tech_name}|{category}".encode()
                ).hexdigest()[:16],
                "target": host,
                "url": url,
                "technology": tech_name,
                "category": category,
                "category_label": self.category_label(category),
                "version": version,
                "confidence": confidence,
                "confidence_score": confidence / 100.0,
                "source": source,
                "method": "httpx_tech_detect",
                "evidence": f"httpx tech detection: {tech_name}",
                "detection_source": "httpx",
                "timestamp": datetime.now(UTC).isoformat(),
                "raw_httpx_entry": item.get("raw_httpx_entry", {}),
                "nuclei_templates": nuclei_templates,
            })

        return detections

    def _detect_from_fingerprints(
        self, item: dict[str, Any], host: str, url: str
    ) -> list[dict[str, Any]]:
        """Match all fingerprints against one httpx-normalized asset result."""
        html_body = str(item.get("html_body") or item.get("body") or "")
        headers = item.get("headers") or {}
        if not isinstance(headers, dict):
            headers = {}
        cookies = self._extract_cookies(headers, item)
        technologies_list = item.get("technologies") or []

        detections: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()

        for fp in self._fingerprints:
            matched = False
            evidence_parts: list[str] = []

            # HTML body matching
            for rule in fp.html:
                pattern = rule.get("pattern", "")
                attr = rule.get("attribute", "")
                tag = rule.get("tag", "*")
                if self._match_html(html_body, pattern, attr, tag):
                    matched = True
                    evidence_parts.append(
                        f"html:{pattern}" + (f"[{attr}]" if attr else "")
                    )

            # JavaScript / global object matching
            for rule in fp.js:
                pattern = rule.get("pattern", "")
                scope = rule.get("scope", "global")
                if self._match_js(item, technologies_list, pattern, scope):
                    matched = True
                    evidence_parts.append(f"js:{pattern}[{scope}]")

            # Header matching
            for rule in fp.headers:
                header_name = rule.get("header", "")
                pattern = rule.get("pattern", "")
                if self._match_header(headers, header_name, pattern):
                    matched = True
                    evidence_parts.append(
                        f"header:{header_name}:{pattern}"
                    )

            # Cookie matching
            for rule in fp.cookies:
                pattern = rule.get("pattern", "")
                scope = rule.get("scope", "name")
                if self._match_cookie(cookies, pattern, scope):
                    matched = True
                    evidence_parts.append(f"cookie:{pattern}[{scope}]")

            # URL / path matching
            for rule in fp.urls:
                pattern = rule.get("pattern", "")
                scope = rule.get("scope", "path")
                if self._match_url(url, pattern, scope):
                    matched = True
                    evidence_parts.append(f"url:{pattern}[{scope}]")

            if matched:
                key = (fp.name, fp.category)
                if key in seen:
                    continue
                seen.add(key)
                confidence = min(
                    fp.confidence,
                    int(self._config.confidence * 100),
                )
                if confidence < self._config.min_confidence:
                    continue
                detections.append({
                    "result_id": hashlib.sha256(
                        f"{host}|{fp.name}|{fp.category}".encode()
                    ).hexdigest()[:16],
                    "target": host,
                    "url": url,
                    "technology": fp.name,
                    "category": fp.category,
                    "category_label": self.category_label(fp.category),
                    "version": fp.version,
                    "confidence": confidence,
                    "confidence_score": confidence / 100.0,
                    "source": fp.source,
                    "method": "signature",
                    "evidence": "; ".join(evidence_parts) or "pattern match",
                    "detection_source": "wappalyzer",
                    "timestamp": datetime.now(UTC).isoformat(),
                    "raw_httpx_entry": item.get("raw_httpx_entry", {}),
                    "nuclei_templates": self._nuclei_mappings.get(fp.name, []),
                })

        return detections

    def _match_html(
        self, html: str, pattern: str, attr: str, tag: str
    ) -> bool:
        if not html:
            return False
        try:
            if attr:
                # Match attribute value within a tag, e.g. src="react.js"
                regex = (
                    rf"<{tag}[^>]*{attr}=[\"']([^\"']*{re.escape(pattern)}[^\"']*)[\"']"
                )
            else:
                regex = re.escape(pattern)
            return bool(re.search(regex, html, re.IGNORECASE))
        except re.error:
            return pattern.lower() in html.lower()

    def _match_js(
        self, item: dict[str, Any], technologies_list: list,
        pattern: str, scope: str
    ) -> bool:
        if scope == "global":
            # Check httpx-reported technologies list
            for tech in technologies_list:
                if isinstance(tech, str) and pattern.lower() in tech.lower():
                    return True
                if isinstance(tech, dict):
                    tech_str = json.dumps(tech)
                    if pattern.lower() in tech_str.lower():
                        return True
            # Check raw entry for JS references
            raw = item.get("raw_httpx_entry") or {}
            raw_str = json.dumps(raw)
            if pattern.lower() in raw_str.lower():
                return True
        return False

    def _match_header(
        self, headers: dict[str, Any], header_name: str, pattern: str
    ) -> bool:
        for key, value in headers.items():
            if key.lower() == header_name.lower():
                if pattern.lower() in str(value).lower():
                    return True
        return False

    def _extract_cookies(
        self, headers: dict[str, Any], item: dict[str, Any]
    ) -> list[str]:
        cookies: list[str] = []
        set_cookie = headers.get("set-cookie") or headers.get("Set-Cookie")
        if isinstance(set_cookie, str):
            cookies.append(set_cookie)
        elif isinstance(set_cookie, list):
            cookies.extend(set_cookie)
        # Also check raw entry
        raw = item.get("raw_httpx_entry") or {}
        raw_set = raw.get("headers", {}).get("set-cookie")
        if isinstance(raw_set, str):
            cookies.append(raw_set)
        elif isinstance(raw_set, list):
            cookies.extend(raw_set)
        return cookies

    def _match_cookie(
        self, cookies: list[str], pattern: str, scope: str
    ) -> bool:
        if scope == "name":
            for c in cookies:
                if pattern.lower() in c.lower():
                    return True
        return False

    def _match_url(self, url: str, pattern: str, scope: str) -> bool:
        if not url:
            return False
        if scope == "path":
            return pattern.lower() in url.lower()
        return pattern.lower() in url.lower()

    # -- stack correlation (BuiltWith-style) --------------------------
    def _correlate_stacks(
        self, detections: list[dict[str, Any]]
    ) -> dict[str, list[dict[str, Any]]]:
        """Group detected technologies into stacks by category (BuiltWith-style).

        Returns a mapping of category -> list of technology detections for
        that category, plus a ``stacks`` key with named stack patterns matched.
        """
        by_category: dict[str, list[dict[str, Any]]] = {}
        for det in detections:
            cat = det.get("category", "other")
            by_category.setdefault(cat, []).append(det)

        matched_stacks: list[dict[str, Any]] = []
        detected_names = {d.get("technology", "") for d in detections}
        for stack_name, pattern_techs in (self._stack_patterns or {}).items():
            hits = [t for t in pattern_techs if t in detected_names]
            if hits:
                matched_stacks.append({
                    "stack": stack_name,
                    "technologies": hits,
                    "coverage": len(hits) / max(len(pattern_techs), 1),
                })

        return {
            "by_category": by_category,
            "stacks": matched_stacks,
            "category_labels": {
                cat: self.category_label(cat) for cat in by_category
            },
        }

    # -- persistence --------------------------------------------------
    def _record_to_database(
        self, detections: list[dict[str, Any]], program_id: int
    ) -> int | None:
        """Persist technology detections to tech_hits + technology_stacks."""
        if self._db is None:
            return None
        count = 0
        for det in detections:
            technology = det.get("technology", "")
            asset_value = det.get("target", "")
            version = det.get("version", "")
            source = det.get("source", "wappalyzer")
            confidence = float(det.get("confidence", 50)) / 100.0
            evidence = det.get("evidence", "")
            category = det.get("category", "other")

            self._db.record_tech_hit(
                program_id=program_id,
                asset_value=asset_value,
                technology=technology,
                version=version,
                source=source,
                confidence=confidence,
            )
            # Write to technology_stacks with the correct category so the
            # Technologies tab displays it under the right category.
            self._db.record_technology_stack(
                program_id=program_id,
                asset_value=asset_value,
                name=technology,
                category=category,
                version=version,
                method=source,
                confidence=int(confidence * 100),
                source=source,
            )
            count += 1

        logger.info("Recorded %d technology detections for program %s", count, program_id)
        return count

    def get_logs(self) -> list[str]:
        return []

    def _log(self, message: str) -> None:  # pragma: no cover - debugging
        logger.info(message)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (
            f"<TechnologyIntelEngine {self.engine_id} "
            f"fingerprints={len(self._fingerprints)} "
            f"status={self.status.value}>"
        )
