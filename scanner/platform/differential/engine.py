"""Differential Analysis Engine — baseline capture, diffing, drift detection, regression testing."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from ..core.db import Database
from ..platform.auth.session_manager import SessionManager, create_session_manager
from ..platform.crawl.engine import CrawlEngine


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _hash_body(body: str | bytes) -> str:
    if isinstance(body, str):
        body = body.encode("utf-8")
    return hashlib.sha256(body).hexdigest()


@dataclass
class EndpointBaseline:
    """Snapshot of an endpoint's behavior."""
    url: str
    method: str
    status_code: int
    headers: dict[str, str]
    body_hash: str
    body_size: int
    response_time_ms: float
    timestamp: str
    auth_profile_id: int | None = None
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str = ""


@dataclass
class DiffResult:
    """Result of comparing two baselines."""
    url: str
    method: str
    changed: bool
    changes: dict[str, Any]
    severity: str  # none, low, medium, high, critical
    baseline: EndpointBaseline | None = None
    current: EndpointBaseline | None = None


class BaselineCapture:
    """Capture baseline behavior of endpoints for later comparison."""

    def __init__(self, db: Database, program_id: int, auth_profile_id: int | None = None):
        self.db = db
        self.program_id = program_id
        self.auth_profile_id = auth_profile_id
        self.session_mgr: SessionManager | None = None
        if auth_profile_id:
            self.session_mgr = create_session_manager(db, program_id)

    async def capture_endpoint(self, url: str, method: str = "GET",
                               headers: dict | None = None,
                               body: str = "",
                               follow_redirects: bool = True) -> EndpointBaseline:
        """Capture a single endpoint's response."""
        import httpx

        if self.session_mgr:
            session = await self.session_mgr.get_session(self.auth_profile_id)
            if session:
                client = session.client
            else:
                client = httpx.AsyncClient(follow_redirects=follow_redirects, timeout=30.0)
        else:
            client = httpx.AsyncClient(follow_redirects=follow_redirects, timeout=30.0)

        request_headers = headers or {}
        start = time.perf_counter()

        try:
            response = await client.request(
                method, url, headers=request_headers, content=body or None
            )
            elapsed = (time.perf_counter() - start) * 1000

            baseline = EndpointBaseline(
                url=str(response.url),
                method=method,
                status_code=response.status_code,
                headers=dict(response.headers),
                body_hash=_hash_body(response.content),
                body_size=len(response.content),
                response_time_ms=elapsed,
                timestamp=_now(),
                auth_profile_id=self.auth_profile_id,
                request_headers=request_headers,
                request_body=body,
            )

            # Store in database
            self._store_baseline(baseline)

            return baseline
        finally:
            if not self.session_mgr:
                await client.aclose()

    async def capture_crawl(self, crawl_engine: CrawlEngine,
                            max_urls: int = 100) -> list[EndpointBaseline]:
        """Capture baselines for all URLs discovered in a crawl."""
        urls = crawl_engine.get_discovered_urls()[:max_urls]
        baselines = []

        for url_info in urls:
            try:
                baseline = await self.capture_endpoint(
                    url_info["url"],
                    method=url_info.get("method", "GET"),
                )
                baselines.append(baseline)
            except Exception as e:
                print(f"Failed to capture {url_info['url']}: {e}")

        return baselines

    def _store_baseline(self, baseline: EndpointBaseline) -> int:
        """Store baseline in database."""
        with self.db.session() as s:
            from ..core.db import BaselineCapture as BaselineModel
            row = BaselineModel(
                program_id=self.program_id,
                url=baseline.url,
                method=baseline.method,
                status_code=baseline.status_code,
                headers=json.dumps(baseline.headers),
                body_hash=baseline.body_hash,
                body_size=baseline.body_size,
                response_time_ms=baseline.response_time_ms,
                auth_profile_id=baseline.auth_profile_id,
                request_headers=json.dumps(baseline.request_headers),
                request_body=baseline.request_body,
                created_at=baseline.timestamp,
            )
            s.add(row)
            s.commit()
            return row.id


class DiffEngine:
    """Compare baselines to detect changes."""

    def __init__(self, db: Database, program_id: int):
        self.db = db
        self.program_id = program_id

    def load_baselines(self, auth_profile_id: int | None = None,
                       since: str | None = None) -> list[EndpointBaseline]:
        """Load baselines from database."""
        with self.db.session() as s:
            from sqlalchemy import select

            from ..core.db import BaselineCapture as BaselineModel

            stmt = select(BaselineModel).where(
                BaselineModel.program_id == self.program_id
            )
            if auth_profile_id:
                stmt = stmt.where(BaselineModel.auth_profile_id == auth_profile_id)
            if since:
                stmt = stmt.where(BaselineModel.created_at >= since)

            rows = s.execute(stmt.order_by(BaselineModel.id.desc())).scalars().all()

            return [
                EndpointBaseline(
                    url=r.url,
                    method=r.method,
                    status_code=r.status_code,
                    headers=json.loads(r.headers or "{}"),
                    body_hash=r.body_hash,
                    body_size=r.body_size,
                    response_time_ms=r.response_time_ms,
                    timestamp=r.created_at,
                    auth_profile_id=r.auth_profile_id,
                    request_headers=json.loads(r.request_headers or "{}"),
                    request_body=r.request_body,
                )
                for r in rows
            ]

    def compare(self, baseline: EndpointBaseline,
                current: EndpointBaseline) -> DiffResult:
        """Compare two endpoint snapshots."""
        changes: dict[str, Any] = {}
        severity = "none"

        # Status code change
        if baseline.status_code != current.status_code:
            changes["status_code"] = {
                "baseline": baseline.status_code,
                "current": current.status_code,
            }
            severity = self._max_severity(severity, "high")

        # Header changes (significant ones)
        sig_headers = {"server", "x-powered-by", "content-type", "set-cookie",
                       "x-frame-options", "content-security-policy", "strict-transport-security"}
        baseline_headers = {k.lower(): v for k, v in baseline.headers.items()}
        current_headers = {k.lower(): v for k, v in current.headers.items()}

        for h in sig_headers:
            if baseline_headers.get(h) != current_headers.get(h):
                changes[f"header:{h}"] = {
                    "baseline": baseline_headers.get(h),
                    "current": current_headers.get(h),
                }
                severity = self._max_severity(severity, "medium")

        # Body hash change
        if baseline.body_hash != current.body_hash:
            changes["body"] = {
                "baseline_hash": baseline.body_hash,
                "current_hash": current.body_hash,
                "baseline_size": baseline.body_size,
                "current_size": current.body_size,
            }
            severity = self._max_severity(severity, "high")

        # Response time change (>50% increase)
        if current.response_time_ms > baseline.response_time_ms * 1.5:
            changes["response_time"] = {
                "baseline_ms": baseline.response_time_ms,
                "current_ms": current.response_time_ms,
                "increase_pct": ((current.response_time_ms - baseline.response_time_ms)
                                 / baseline.response_time_ms * 100),
            }
            severity = self._max_severity(severity, "low")

        return DiffResult(
            url=baseline.url,
            method=baseline.method,
            changed=len(changes) > 0,
            changes=changes,
            severity=severity,
            baseline=baseline,
            current=current,
        )

    def compare_all(self, baselines: list[EndpointBaseline],
                    current_captures: list[EndpointBaseline]) -> list[DiffResult]:
        """Compare multiple baselines against current captures."""
        # Index current by URL+method
        current_index = {(c.url, c.method): c for c in current_captures}
        results = []

        for baseline in baselines:
            key = (baseline.url, baseline.method)
            if key in current_index:
                results.append(self.compare(baseline, current_index[key]))
            else:
                results.append(DiffResult(
                    url=baseline.url,
                    method=baseline.method,
                    changed=True,
                    changes={"endpoint": "missing_in_current"},
                    severity="high",
                    baseline=baseline,
                    current=None,
                ))

        return results

    @staticmethod
    def _max_severity(current: str, new: str) -> str:
        order = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        return new if order[new] > order[current] else current


class BehavioralDriftDetector:
    """Statistical anomaly detection on response patterns."""

    def __init__(self, db: Database, program_id: int):
        self.db = db
        self.program_id = program_id

    def analyze_timing(self, baselines: list[EndpointBaseline],
                       threshold_std: float = 3.0) -> list[dict]:
        """Detect timing anomalies using statistical analysis."""
        import statistics
        from collections import defaultdict

        by_endpoint = defaultdict(list)
        for b in baselines:
            by_endpoint[(b.url, b.method)].append(b.response_time_ms)

        anomalies = []
        for (url, method), times in by_endpoint.items():
            if len(times) < 3:
                continue
            mean = statistics.mean(times)
            stdev = statistics.stdev(times) if len(times) > 1 else 0
            if stdev > 0:
                for t in times:
                    z_score = abs(t - mean) / stdev
                    if z_score > threshold_std:
                        anomalies.append({
                            "url": url,
                            "method": method,
                            "type": "timing_anomaly",
                            "value": t,
                            "mean": mean,
                            "stdev": stdev,
                            "z_score": z_score,
                        })

        return anomalies

    def analyze_status_codes(self, baselines: list[EndpointBaseline]) -> list[dict]:
        """Detect unusual status code patterns."""
        from collections import Counter

        by_endpoint: Counter[tuple[str, str, int]] = Counter()
        for b in baselines:
            by_endpoint[(b.url, b.method, b.status_code)] += 1

        anomalies = []
        for (url, method, status), count in by_endpoint.items():
            total = sum(c for (u, m, _), c in by_endpoint.items() if u == url and m == method)
            if total > 5 and count / total < 0.1:  # Rare status code
                anomalies.append({
                    "url": url,
                    "method": method,
                    "type": "rare_status_code",
                    "status": status,
                    "count": count,
                    "total": total,
                    "rate": count / total,
                })

        return anomalies

    def analyze_body_changes(self, baselines: list[EndpointBaseline]) -> list[dict]:
        """Detect unusual body hash change patterns."""
        from collections import defaultdict

        by_endpoint = defaultdict(set)
        for b in baselines:
            by_endpoint[(b.url, b.method)].add(b.body_hash)

        anomalies = []
        for (url, method), hashes in by_endpoint.items():
            if len(hashes) > 5:  # Too many variations
                anomalies.append({
                    "url": url,
                    "method": method,
                    "type": "body_variation",
                    "unique_hashes": len(hashes),
                    "hashes": list(hashes)[:10],
                })

        return anomalies


class RegressionTestRunner:
    """Re-run finding payloads against new baselines."""

    def __init__(self, db: Database, program_id: int):
        self.db = db
        self.program_id = program_id

    def get_finding_payloads(self, finding_ids: list[int] | None = None) -> list[dict]:
        """Get payloads from stored findings."""
        with self.db.session() as s:
            from sqlalchemy import select

            from ..core.db import Finding

            stmt = select(Finding).where(Finding.program_id == self.program_id)
            if finding_ids:
                stmt = stmt.where(Finding.id.in_(finding_ids))

            rows = s.execute(stmt).scalars().all()

            return [
                {
                    "finding_id": r.id,
                    "target": r.target,
                    "service": r.service,
                    "subdomain": r.subdomain,
                    "evidence": r.evidence,
                    "severity": r.severity,
                }
                for r in rows
            ]

    async def run_regression(self, baselines: list[EndpointBaseline],
                             finding_payloads: list[dict] | None = None) -> list[dict]:
        """Run regression tests against current endpoints."""
        if finding_payloads is None:
            finding_payloads = self.get_finding_payloads()

        results = []
        for payload in finding_payloads:
            # Find matching baseline
            target = payload["target"]
            matching = [b for b in baselines if b.url == target or target in b.url]

            if matching:
                baseline = matching[0]
                # Re-capture current
                try:
                    current = await BaselineCapture(self.db, self.program_id).capture_endpoint(
                        baseline.url, baseline.method,
                        headers=baseline.request_headers,
                        body=baseline.request_body,
                    )
                    diff = DiffEngine(self.db, self.program_id).compare(baseline, current)

                    results.append({
                        "finding_id": payload["finding_id"],
                        "target": target,
                        "regressed": diff.changed,
                        "severity": diff.severity,
                        "changes": diff.changes,
                    })
                except Exception as e:
                    results.append({
                        "finding_id": payload["finding_id"],
                        "target": target,
                        "error": str(e),
                    })

        return results