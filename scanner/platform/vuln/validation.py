"""Vulnerability validation engine (spec 12).

Converts evidence-driven vulnerability candidates (spec 10) into confirmed
findings through reproduction, request replay, response comparison, evidence
collection, confidence scoring, false-positive reduction and duplicate
detection. It never exploits: payloads are the same non-destructive markers
used by the research engine, replay is scope-guarded and rate-limited, and a
candidate is only promoted when a fresh reproduction fires, the negative
control stays clean, and the confidence score clears the configured threshold.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime

from ...core.audit import AuditLog
from ...core.db import Database
from ...core.scope import ProgramScope, Scope, ScopeError, resolve_scope
from ..vuln.vuln_lifecycle import _sha
from ..vuln.vuln_research import (
    PAYLOAD_LEVELS,
    SYNTAX_CLASSES,
    VulnResearchEngine,
    _body,
    _safe_response,
    detect_context,
)

CONFIRMED = "confirmed"
CANDIDATE = "candidate"
NEEDS_MANUAL = "needs_manual"


def _now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class ValidationEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope | Scope = field(default_factory=ProgramScope)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None,
                    scope: ProgramScope | Scope | None = None) -> ValidationEngine:
        return cls(db=db, program_id=program_id, cfg=cfg or {},
                   scope=resolve_scope(db.list_scope_rules(program_id), cfg, scope))

    # ---- config ------------------------------------------------------------

    def _conf(self, name: str, default):
        data = self.cfg or {}
        nested = data.get("validation") if isinstance(
            data.get("validation"), dict) else {}
        root = data if isinstance(data, dict) else {}
        if name in nested:
            return nested[name]
        flat = f"validation_{name}"
        if flat in root:
            return root[flat]
        return default

    def _audit(self) -> AuditLog:
        return AuditLog(self._conf("audit_log", "reports/audit.jsonl"))

    def _vuln(self) -> VulnResearchEngine:
        return VulnResearchEngine.for_program(self.db, self.program_id,
                                              self.cfg, scope=self.scope)

    # ---- reproduction ------------------------------------------------------

    def _stored_request_shape(self, candidate: dict) -> dict:
        """Request shape persisted with the candidate's payload results.

        ``VulnResearchEngine.scan`` stores a sanitized request shape
        (param/method/input_location/body template) in every
        ``VulnPayload.result`` JSON. Older candidates have no shape and
        fall back to the legacy GET/no-param replay.
        """
        candidate_id = candidate.get("id")
        if candidate_id is None:
            # A caller-supplied candidate dict may carry the shape inline.
            shape = candidate.get("request")
            return dict(shape) if isinstance(shape, dict) else {}
        try:
            rows = self.db.list_vuln_payloads(int(candidate_id), limit=200)
        except Exception:
            return {}
        for row in rows or []:
            result = row.get("result") if isinstance(row, dict) else None
            if isinstance(result, dict):
                shape = result.get("request")
                if isinstance(shape, dict) and shape:
                    return dict(shape)
        return {}

    def _stored_payload_ids(self, candidate: dict) -> set:
        """Payload ids persisted for a candidate (legacy-shape upgrade)."""
        candidate_id = candidate.get("id")
        if candidate_id is None:
            return set()
        try:
            rows = self.db.list_vuln_payloads(int(candidate_id), limit=200)
        except Exception:
            return set()
        out = set()
        for row in rows or []:
            pid = row.get("payload_id") if isinstance(row, dict) else None
            if pid and pid != "negative_control" \
                    and not str(pid).endswith("_oob_callback"):
                out.add(str(pid))
        return out

    def _reproduce(self, candidate: dict, *, requester=None,
                   baseline: dict | None = None, probes: dict | None = None,
                   marker: str | None = None, param: str | None = None,
                   method: str | None = None,
                   input_location: str | None = None,
                   body: str | None = None,
                   payload_level: str | None = None) -> dict:
        v = self._vuln()
        vuln_class = str(candidate.get("class") or "").lower()
        location = str(candidate.get("location") or "")
        if not location:
            raise ValueError("candidate has no location to reproduce")
        v._guard_url(location)
        # Effective request shape: explicit kwargs > stored shape > legacy
        # GET with no param injected into the query string.
        stored = self._stored_request_shape(candidate)
        eff_param = param if param is not None else stored.get("param")
        eff_method = str(method or stored.get("method") or "GET").upper()
        eff_location = str(
            input_location or stored.get("input_location") or "query").lower()
        eff_body = body if body is not None else (stored.get("body") or "")
        eff_shape = {"param": eff_param, "method": eff_method,
                     "input_location": eff_location, "body": eff_body}
        # Payload level: explicit kwarg > level stored with the candidate >
        # configured level. Replaying a balanced-triggered candidate (e.g.
        # SQLi OR pair) at the safe default would never send the payload
        # that fired, so it could never reproduce.
        stored_level = str(stored.get("payload_level") or "").lower()
        level = str(payload_level or "").lower() or stored_level \
            or str(v._conf("payload_level", "safe")).lower()
        if level not in PAYLOAD_LEVELS:
            level = "safe"
        marker = marker or v._marker()
        ctx = detect_context(_body(baseline or {}), location)
        if ctx not in ("html", "attr", "js", "url"):
            ctx = "unknown"
        payloads = v._payloads(vuln_class, ctx, level, marker)
        # Legacy candidates stored before payload_level was persisted may
        # only be reproducible by payloads absent at the effective level;
        # merge any stored payload ids from the balanced set.
        generated = {p["id"] for p in payloads}
        missing = self._stored_payload_ids(candidate) - generated
        if missing and level != "balanced":
            for p in v._payloads(vuln_class, ctx, "balanced", marker):
                if p["id"] in missing:
                    payloads.append(p)
            level = "balanced"
        negative = v._negative_control(vuln_class, marker)
        requester = requester or v._default_requester
        maximum = int(v._conf("max_requests", 20))
        if probes is None and baseline is None:
            baseline = requester(eff_method, location, eff_body or "", {})
        baseline = baseline or {}
        results: list[dict] = []
        sent = 0
        request_records: list[dict] = []
        probes_by_id: dict = {}
        payloads_by_id: dict = {}
        for payload in payloads:
            if sent >= maximum:
                break
            if probes is not None:
                probe = probes.get(payload["id"])
                if probe is None:
                    continue
                url, body_out = location, ""
            else:
                url, body_out, headers = v._build_request(
                    location, eff_param, eff_method, eff_body or None,
                    str(payload["value"]), eff_location)
                probe = requester(eff_method, url, body_out, headers)
                sent += 1
            evaluation = v._evaluate(vuln_class, baseline, marker,
                                     payload["id"], probe,
                                     payload_value=str(payload["value"]))
            probes_by_id[payload["id"]] = probe
            payloads_by_id[payload["id"]] = str(payload["value"])
            results.append(evaluation)
            request_records.append({
                "payload_id": payload["id"], "value": payload["value"],
                "url": _sha(url), "request_hash": _sha(
                    url + str(body_out)),
                "response": _safe_response(probe)})
        neg_probe = None
        if probes is not None:
            neg_probe = probes.get("negative_control")
        else:
            url, body_out, headers = v._build_request(
                location, eff_param, eff_method, eff_body or None,
                str(negative["value"]), eff_location)
            neg_probe = requester(eff_method, url, body_out, headers)
        if vuln_class == "sqli":
            results = v._adjudicate_sqli_boolean_pair(
                results, probes_by_id, payloads_by_id, marker)
        if vuln_class in SYNTAX_CLASSES:
            neg_payload_value = [str(p["value"]) for p in payloads]
        else:
            neg_payload_value = str(negative["value"])
        neg_result = v._evaluate(vuln_class, baseline, marker,
                                 "negative_control", neg_probe or {},
                                 payload_value=neg_payload_value)
        triggered = [r for r in results if r["triggered"]]
        negative_triggered = bool(neg_result["triggered"])
        reproduced = bool(triggered) and not negative_triggered
        return {
            "vuln_class": vuln_class, "location": location, "context": ctx,
            "request": eff_shape,
            "marker": marker, "payload_level": level,
            "reproduced": reproduced, "triggered": len(triggered),
            "negative_triggered": negative_triggered,
            "negative_control": {"payload": negative, "result": neg_result},
            "baseline": _safe_response(baseline),
            "requests": request_records,
            "results": [{"payload_id": r["payload_id"],
                         "triggered": r["triggered"], "reason": r["reason"],
                         "syntax_seen": r.get("syntax_seen", False),
                         "diff": r["diff"]} for r in results],
            "timestamp": _now(),
        }

    # ---- confidence --------------------------------------------------------

    def _score(self, candidate: dict, result: dict,
               attempts: int) -> tuple[float, list[dict]]:
        signals: list[dict] = []

        def add(name: str, points: float, maximum: float, detail: str) -> None:
            signals.append({"signal": name, "points": round(points, 1),
                            "max": maximum, "detail": detail})

        reproducible = bool(result.get("reproduced"))
        add("reproducibility", 40.0 if reproducible else 0.0, 40.0,
            "fresh reproduction fired" if reproducible
            else "no fresh reproduction")
        triggered = int(result.get("triggered") or 0)
        strength = min(25.0, 10.0 + 5.0 * triggered)
        add("differential_strength", strength if reproducible else 0.0, 25.0,
            f"{triggered} payload(s) triggered a differential")
        ctx = str(result.get("context") or "unknown")
        add("context_correctness", 15.0 if ctx != "unknown" else 5.0, 15.0,
            f"reflection context={ctx}")
        negative_ok = not bool(result.get("negative_triggered"))
        add("negative_control", 15.0 if negative_ok else 0.0, 15.0,
            "negative control clean" if negative_ok
            else "negative control also fired (false positive)")
        marker = str(result.get("marker") or "")
        unique = bool(marker) and marker.startswith("kilo")
        add("uniqueness", 5.0 if unique else 0.0, 5.0,
            "unique per-run marker" if unique else "marker not unique")
        total = sum(s["points"] for s in signals)
        if attempts > 1 and reproducible:
            total = min(100.0, total + 2.0 * (attempts - 1))
            signals.append({"signal": "retry_consistency",
                            "points": round(2.0 * (attempts - 1), 1),
                            "max": 10.0,
                            "detail": f"reproduced on attempt {attempts}"})
        return round(min(100.0, total), 1), signals

    # ---- evidence ----------------------------------------------------------

    def _evidence(self, candidate: dict, result: dict, score: float,
                  signals: list[dict], attempts: int,
                  screenshot: dict | None) -> dict:
        return {
            "candidate_id": candidate.get("id"),
            "vuln_class": result.get("vuln_class"),
            "location": result.get("location"),
            "request": result.get("request"),
            "context": result.get("context"),
            "marker": result.get("marker"),
            "reproduced": result.get("reproduced"),
            "negative_control": result.get("negative_control"),
            "paired_requests": result.get("requests"),
            "baseline": result.get("baseline"),
            "confidence": score,
            "signals": signals,
            "attempts": attempts,
            "screenshot": screenshot or None,
            "timeline": [
                {"event": "candidate_loaded",
                 "candidate_id": candidate.get("id"), "at": _now()},
                {"event": "reproduced", "triggered": result.get("triggered"),
                 "negative_triggered": result.get("negative_triggered"),
                 "at": result.get("timestamp")},
                {"event": "scored", "confidence": score, "at": _now()},
            ],
            "timestamp": _now(),
        }

    # ---- public API --------------------------------------------------------

    def validate_candidate(self, candidate_id: int, *, requester=None,
                           baseline: dict | None = None,
                           probes: dict | None = None,
                           marker: str | None = None,
                           param: str | None = None,
                           method: str | None = None,
                           input_location: str | None = None,
                           body: str | None = None,
                           payload_level: str | None = None,
                           screenshot: dict | None = None) -> dict:
        candidate = self.db.get_vuln_candidate(self.program_id,
                                               int(candidate_id))
        if candidate is None:
            raise ValueError(f"unknown candidate: {candidate_id}")
        # duplicate detection: a confirmed validation is idempotent.
        prior = self.db.get_validation_for_candidate(self.program_id,
                                                     int(candidate_id))
        if prior and prior.get("status") == CONFIRMED:
            return {"candidate_id": int(candidate_id),
                    "validation_id": prior["id"], "status": CONFIRMED,
                    "confidence": prior.get("confidence"),
                    "duplicate": True,
                    "finding_links": self.db.list_finding_links(
                        self.program_id, candidate_id=int(candidate_id))}
        validation_id = self.db.create_validation(self.program_id,
                                                  int(candidate_id))
        max_attempts = int(self._conf("max_attempts", 3))
        threshold = float(self._conf("threshold", 60.0))
        require_negative = bool(self._conf("require_negative_control", True))
        attempts = 0
        result: dict = {}
        while attempts < max_attempts:
            attempts += 1
            result = self._reproduce(candidate, requester=requester,
                                     baseline=baseline, probes=probes,
                                     marker=marker, param=param,
                                     method=method,
                                     input_location=input_location,
                                     body=body,
                                     payload_level=payload_level)
            if result.get("reproduced"):
                break
            if probes is not None:
                break
        score, signals = self._score(candidate, result, attempts)
        evidence = self._evidence(candidate, result, score, signals, attempts,
                                  screenshot)
        evidence_id = _sha(json.dumps(evidence, default=str, sort_keys=True))
        request_hash = _sha(json.dumps(
            [r.get("request_hash") for r in result.get("requests", [])],
            sort_keys=True))
        response_hash = _sha(json.dumps(
            [r.get("response") for r in result.get("requests", [])],
            default=str, sort_keys=True))
        self.db.record_validation_run(validation_id, request_hash,
                                      response_hash, result)
        promoted = (result.get("reproduced") and score >= threshold
                    and (not require_negative
                         or not result.get("negative_triggered")))
        if promoted:
            status = CONFIRMED
        elif result.get("negative_triggered"):
            status = NEEDS_MANUAL
        else:
            status = CANDIDATE
        self.db.update_validation(validation_id, status=status,
                                  attempts=attempts, confidence=score)
        finding_id: int | None = None
        if status == CONFIRMED:
            finding_id = self.db.record_validation_finding(
                self.program_id, candidate, evidence_id, score)
            self.db.link_finding(int(candidate_id), finding_id)
            self.db.update_candidate_status(int(candidate_id), CONFIRMED)
        elif status == NEEDS_MANUAL:
            self.db.update_candidate_status(int(candidate_id), NEEDS_MANUAL)
        self.db.add_history(self.program_id, "validation_finished", "cli",
                            {"candidate_id": int(candidate_id),
                             "validation_id": validation_id,
                             "status": status, "confidence": score})
        self._audit().write("validation_finished",
                            program_id=self.program_id,
                            candidate_id=int(candidate_id),
                            validation_id=validation_id, status=status,
                            confidence=score, finding_id=finding_id)
        return {"candidate_id": int(candidate_id),
                "validation_id": validation_id, "status": status,
                "confidence": score, "score": score, "threshold": threshold,
                "attempts": attempts, "reproduced": result.get("reproduced"),
                "negative_triggered": result.get("negative_triggered"),
                "context": result.get("context"), "signals": signals,
                "evidence_id": evidence_id, "finding_id": finding_id,
                "duplicate": False}

    def validate_run(self, program_id: int | None = None,
                     status: str | None = None) -> dict:
        pid = self.program_id if program_id is None else int(program_id)
        validations = self.db.list_validations(pid, status=status)
        out = []
        for v in validations:
            runs = self.db.list_validation_runs(v["id"])
            out.append({**v, "runs": runs,
                        "finding_links": self.db.list_finding_links(
                            pid, candidate_id=v["candidate_id"])})
        return {"program_id": pid, "validations": out,
                "count": len(out)}


__all__ = [
    "CANDIDATE",
    "CONFIRMED",
    "NEEDS_MANUAL",
    "ScopeError",
    "ValidationEngine",
]