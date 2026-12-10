"""OpenAPI contract drift: declared spec vs observed traffic.

Declared operations come from imported specs (``api_endpoints`` rows with a
``spec_id``). Observed operations come from crawl/browser/JS discovery
(``api_endpoints`` rows without a spec, the ``endpoints`` table, and
``js_endpoints``). Comparing the two surfaces what contracts hide:

- undocumented endpoints (observed, never declared) — often admin/internal;
- declared endpoints never observed (dead or gated surface);
- parameter drift on matched operations (observed params the spec does not
  declare, declared params never observed);
- method drift (same path template, different verbs);
- auth drift (declared ``auth_type`` contradicted by an observed one).

Paths are matched on templates: concrete ids (numeric, UUID, ``${id}``,
``{id}``, ``:id``) collapse to ``{}`` so ``/users/41`` matches ``/users/{id}``.
Pure comparison over stored rows; sends no requests.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                      r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_INTERESTING = re.compile(r"(?i)(admin|internal|debug|actuator|metrics|"
                         r"impersonate|sudo|backoffice|manage)")


def normalize_path(raw: str) -> str:
    path = (raw or "").strip()
    if "://" in path:
        path = urlsplit(path).path
    path = path.split("?", 1)[0].split("#", 1)[0]
    if len(path) > 1:
        path = path.rstrip("/")
    return path or "/"


def _is_param_segment(segment: str) -> bool:
    return bool(
        re.fullmatch(r"\{[^}]*\}", segment)
        or re.fullmatch(r":[^/]+", segment)
        or "${" in segment
        or segment.isdigit()
        or _UUID_RE.match(segment)
        or _HEX_RE.match(segment))


def path_template(raw: str) -> str:
    parts = []
    for segment in normalize_path(raw).split("/"):
        if not segment:
            continue
        parts.append("{}" if _is_param_segment(segment) else segment)
    return "/" + "/".join(parts)


def _param_names(params) -> set[str]:
    names: set[str] = set()
    for param in params or []:
        if isinstance(param, dict):
            name = param.get("name")
        else:
            name = param
        if name:
            names.add(str(name))
    return names


def _row(method, path, params, source, auth="unknown") -> dict:
    return {"method": str(method or "GET").upper(), "path": normalize_path(path),
            "template": path_template(path), "params": sorted(_param_names(params)),
            "source": source, "auth": str(auth or "unknown")}


def compare(declared: list[dict], observed: list[dict]) -> dict:
    """Compare declared spec rows against observed rows (pure)."""
    declared_by_key: dict[tuple[str, str], dict] = {}
    for row in declared:
        declared_by_key.setdefault((row["method"], row["template"]), row)
    observed_by_key: dict[tuple[str, str], list[dict]] = {}
    for row in observed:
        observed_by_key.setdefault((row["method"], row["template"]), []).append(row)

    matched: list[dict] = []
    undocumented: list[dict] = []
    for (method, template), rows in sorted(observed_by_key.items()):
        declared_row = declared_by_key.get((method, template))
        observed_params: set[str] = set()
        for row in rows:
            observed_params.update(row["params"])
        if declared_row is None:
            for row in rows:
                undocumented.append({"method": method, "path": row["path"],
                                     "template": template,
                                     "source": row["source"],
                                     "params": row["params"]})
            continue
        declared_params = set(declared_row["params"])
        auth_mismatch = (
            declared_row["auth"] not in ("", "unknown", "none")
            and any(r["auth"] not in ("", "unknown")
                    and r["auth"] != declared_row["auth"] for r in rows))
        matched.append({
            "method": method, "template": template,
            "declared_path": declared_row["path"],
            "observed_paths": sorted({r["path"] for r in rows}),
            "undocumented_params": sorted(observed_params - declared_params),
            "declared_not_observed_params": sorted(
                declared_params - observed_params),
            "auth_declared": declared_row["auth"],
            "auth_mismatch": auth_mismatch,
        })

    declared_not_observed = [
        {"method": method, "path": row["path"], "template": template}
        for (method, template), row in sorted(declared_by_key.items())
        if (method, template) not in observed_by_key]

    declared_methods: dict[str, set[str]] = {}
    for (method, template) in declared_by_key:
        declared_methods.setdefault(template, set()).add(method)
    observed_methods: dict[str, set[str]] = {}
    for (method, template) in observed_by_key:
        observed_methods.setdefault(template, set()).add(method)
    method_drift = [
        {"template": template, "declared_methods": sorted(d),
         "observed_methods": sorted(observed_methods.get(template, set()))}
        for template, d in sorted(declared_methods.items())
        if template in observed_methods and d != observed_methods[template]]

    return {
        "declared": len(declared_by_key),
        "observed": len(observed_by_key),
        "matched": matched,
        "undocumented": undocumented,
        "declared_not_observed": declared_not_observed,
        "method_drift": method_drift,
        "counts": {
            "matched": len(matched),
            "undocumented": len(undocumented),
            "declared_not_observed": len(declared_not_observed),
            "param_drift": sum(1 for m in matched
                               if m["undocumented_params"]
                               or m["declared_not_observed_params"]),
            "method_drift": len(method_drift),
            "auth_mismatch": sum(1 for m in matched if m["auth_mismatch"]),
        },
    }


@dataclass
class ApiDriftEngine:
    db: object
    program_id: int
    cfg: dict = field(default_factory=dict)

    @classmethod
    def for_program(cls, db, program_id: int, cfg: dict | None = None):
        return cls(db=db, program_id=program_id, cfg=cfg or {})

    def gather(self) -> tuple[list[dict], list[dict]]:
        declared: list[dict] = []
        observed: list[dict] = []
        for row in self.db.list_api_endpoints(self.program_id, limit=5000):
            item = _row(row.get("method"), row.get("path"), row.get("params"),
                        row.get("source") or "api", row.get("auth_type"))
            if row.get("spec_id") is not None:
                declared.append(item)
            else:
                observed.append(item)
        for row in self.db.list_endpoints(self.program_id, limit=5000):
            observed.append(_row(row.get("method"), row.get("path"),
                                 row.get("params"), row.get("source") or "endpoints",
                                 row.get("auth")))
        for row in self.db.list_js_endpoints(self.program_id, limit=5000):
            observed.append(_row(row.get("method"), row.get("url"),
                                 row.get("params"), "js"))
        return declared, observed

    def report(self, record: bool = False) -> dict:
        declared, observed = self.gather()
        out = compare(declared, observed)
        out["program_id"] = self.program_id
        if record:
            recorded = 0
            for row in out["undocumented"]:
                priority = 85 if _INTERESTING.search(row["template"]) else 65
                self.db.add_recommendation(
                    self.program_id, "endpoint",
                    f'{row["method"]} {row["path"]}',
                    "Undocumented endpoint observed but absent from the API "
                    "spec; probe authorization and parameter handling.",
                    rationale=f'source={row["source"]} '
                              f'params={",".join(row["params"])}',
                    priority=priority)
                recorded += 1
            for row in out["matched"]:
                if row["undocumented_params"]:
                    self.db.add_recommendation(
                        self.program_id, "endpoint",
                        f'{row["method"]} {row["template"]}',
                        "Observed parameters absent from the API spec "
                        f'({", ".join(row["undocumented_params"])}); '
                        "test for mass-assignment / hidden-parameter abuse.",
                        rationale="openapi-drift", priority=70)
                    recorded += 1
            out["recommendations_recorded"] = recorded
            self.db.add_history(self.program_id, "api_drift_report", "engine",
                                {"counts": out["counts"],
                                 "recommendations": recorded})
        return out


__all__ = ["ApiDriftEngine", "compare", "normalize_path", "path_template"]
