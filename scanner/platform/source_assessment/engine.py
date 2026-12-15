"""Source-code-assisted assessment engine.

Ingests a local source tree, runs the static analysers, correlates
code routes with stored endpoint profiles, and persists correlated
sinks as planner hypotheses (plus a decision ledger entry per sink).
Offline and read-only with respect to both the source tree and the
target application: validation of every lead stays with the existing
authorized executor engines.
"""

from __future__ import annotations

import os
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

from .analyzers import (
    GenericLineAnalyzer,
    PythonAnalyzer,
    SourceSink,
    discover_semgrep_config,
    run_semgrep,
)
from .rules import (
    AST_LANGUAGES,
    EXTENSION_LANGUAGE,
    GENERIC_LANGUAGES,
    SINK_LABEL,
    SOURCE_CATEGORIES,
    SUGGESTED_VALIDATION,
    priority_for,
)

SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "__pycache__",
    "dist", "build", "target", "out", ".idea", ".tox", "coverage",
    ".mypy_cache", ".pytest_cache", "vendor",
})

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def normalize_route(path: str) -> str:
    """Normalise a code route or profile URL path for correlation."""
    text = str(path or "").strip()
    if "://" in text:
        text = urlparse(text).path or ""
    text = text.split("?", 1)[0].split("#", 1)[0]
    if "{" in text:
        text = re.sub(r"\{[^}]+\}", "{}", text)
    if "<" in text:
        text = re.sub(r"<[^>]+>", "{}", text)
    segments: list[str] = []
    for seg in text.split("/"):
        if not seg:
            continue
        if seg.startswith(":") or seg.isdigit() or _UUID_RE.match(seg):
            seg = "{}"
        segments.append(seg)
    return "/" + "/".join(segments)


class SourceAssessmentEngine:
    """Static source analysis feeding the existing planner."""

    def __init__(self, db=None, program_id: int | None = None,
                 cfg: dict | None = None) -> None:
        self.db = db
        self.program_id = program_id
        self.cfg = cfg or {}

    @classmethod
    def for_program(cls, db, program_id: int,
                    cfg: dict | None = None) -> SourceAssessmentEngine:
        return cls(db=db, program_id=program_id, cfg=cfg)

    # -- ingestion ---------------------------------------------------------
    def _cfg_int(self, key: str, default: int) -> int:
        try:
            value = int(self.cfg.get(key, default))
        except (TypeError, ValueError):
            return default
        return value if value > 0 else default

    def _ingest(self, root: Path) -> dict:
        max_files = self._cfg_int("source_max_files", 5000)
        max_bytes = self._cfg_int("source_max_file_bytes", 1_000_000)
        files: list[tuple[str, Path, str]] = []  # rel, path, language
        skipped = 0
        skipped_dirs = 0
        truncated = False
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(
                d for d in dirnames
                if d not in SKIP_DIRS and not d.startswith("."))
            skipped_dirs += len(dirnames)
            for name in sorted(filenames):
                lang = EXTENSION_LANGUAGE.get(Path(name).suffix.lower())
                if lang is None:
                    continue
                fpath = Path(dirpath) / name
                if fpath.is_symlink():
                    skipped += 1
                    continue
                try:
                    if fpath.stat().st_size > max_bytes:
                        skipped += 1
                        continue
                except OSError:
                    skipped += 1
                    continue
                rel = fpath.relative_to(root).as_posix()
                files.append((rel, fpath, lang))
                if len(files) >= max_files:
                    truncated = True
                    break
            if truncated:
                break
        return {"files": files, "skipped": skipped,
                "skipped_dirs": skipped_dirs, "truncated": truncated,
                "max_files": max_files}

    @staticmethod
    def _read(path: Path) -> str | None:
        try:
            raw = path.read_bytes()
        except OSError:
            return None
        if b"\x00" in raw[:4096]:
            return None
        return raw.decode("utf-8", errors="replace")

    # -- analysis ----------------------------------------------------------
    def analyse(self, root: str | Path, record: bool = False) -> dict:
        root_path = Path(root).expanduser().resolve()
        if not root_path.is_dir():
            raise ValueError(
                f"source path is not a directory: {root_path}")
        ingest = self._ingest(root_path)
        py_analyzer = PythonAnalyzer()
        generic = GenericLineAnalyzer()
        sinks: list[SourceSink] = []
        routes: list[dict] = []
        by_language: Counter[str] = Counter()
        parse_fallbacks = 0
        unreadable = 0
        for rel, fpath, lang in ingest["files"]:
            text = self._read(fpath)
            if text is None:
                unreadable += 1
                continue
            by_language[lang] += 1
            file_sinks = []
            file_routes = []
            if lang in AST_LANGUAGES:
                found, found_routes, failed = py_analyzer.analyse(rel, text)
                if failed:
                    parse_fallbacks += 1
                    rules = GENERIC_LANGUAGES[lang]
                    found, found_routes = generic.analyse(
                        rel, text, rules)
                else:
                    for sink in found:
                        sink.file = rel
                file_sinks, file_routes = found, found_routes
            else:
                grules = GENERIC_LANGUAGES.get(lang)
                if grules is not None:
                    file_sinks, file_routes = generic.analyse(
                        rel, text, grules)
            sinks.extend(file_sinks)
            routes.extend(
                {"file": rel, **r.to_dict()} for r in file_routes)

        semgrep_status: dict = {"available": False, "ran": False,
                                "config": None, "findings": 0,
                                "reason": "not run"}
        if self.cfg.get("semgrep", True):
            config = discover_semgrep_config(root_path, self.cfg)
            semgrep_status, semgrep_sinks = run_semgrep(root_path, config)
            sinks.extend(semgrep_sinks)

        sinks = self._dedupe(sinks)
        sinks.sort(key=lambda s: (-s.confidence, s.file, s.line))

        correlated = 0
        hypotheses_recorded = 0
        decisions_recorded = 0
        decisions_existing = 0
        profile_index: dict[str, list[dict]] = {}
        if self.program_id is not None and self.db is not None:
            profile_index = self._profile_index()
        for sink in sinks:
            profile = self._correlate(sink, profile_index)
            if profile is not None:
                sink_dict = sink.to_dict()
                sink_dict["profile_id"] = profile.get("id")
                sink_dict["url"] = profile.get("url")
                sink_dict["method"] = profile.get("method")
                sink_dict["correlated"] = True
                correlated += 1
            else:
                sink_dict = sink.to_dict()
                sink_dict["profile_id"] = None
                sink_dict["url"] = None
                sink_dict["method"] = None
                sink_dict["correlated"] = False
            sink._dict = sink_dict  # type: ignore[attr-defined]

        if record and self.program_id is not None and self.db is not None:
            hypotheses_recorded, decisions_recorded, decisions_existing = \
                self._record(sinks)

        sink_dicts = [getattr(s, "_dict", s.to_dict()) for s in sinks]
        return {
            "root": str(root_path),
            "files_scanned": sum(by_language.values()),
            "files_by_language": dict(sorted(by_language.items())),
            "files_skipped": ingest["skipped"] + unreadable,
            "parse_fallbacks": parse_fallbacks,
            "files_truncated": ingest["truncated"],
            "routes_found": len(routes),
            "routes": routes[:500],
            "sinks_found": len(sinks),
            "sinks_tainted": sum(1 for s in sinks if s.tainted),
            "correlated_sinks": correlated,
            "by_category": dict(Counter(s.category for s in sinks)),
            "by_sink_kind": dict(Counter(s.sink_kind for s in sinks)),
            "by_language_sinks": dict(
                Counter(s.language for s in sinks)),
            "hypotheses_recorded": hypotheses_recorded,
            "decisions_recorded": decisions_recorded,
            "decisions_existing": decisions_existing,
            "semgrep": semgrep_status,
            "sinks": sink_dicts[:500],
            "sinks_truncated": len(sink_dicts) > 500,
            "top_sinks": sink_dicts[:20],
        }

    @staticmethod
    def _dedupe(sinks: list[SourceSink]) -> list[SourceSink]:
        seen: set[tuple[str, int, str, str]] = set()
        out: list[SourceSink] = []
        for sink in sinks:
            key = (sink.file, sink.line, sink.rule, sink.sink_kind)
            if key in seen:
                continue
            seen.add(key)
            out.append(sink)
        return out

    # -- correlation ---------------------------------------------------------
    def _all_profiles(self) -> list[dict]:
        if self.db is None or self.program_id is None:
            return []
        profiles: list[dict] = []
        offset = 0
        while True:
            try:
                chunk = self.db.list_endpoint_profiles(
                    self.program_id, limit=500, offset=offset)
            except TypeError:
                return self.db.list_endpoint_profiles(
                    self.program_id, limit=100000)
            if not chunk:
                break
            profiles.extend(chunk)
            offset += len(chunk)
            if len(chunk) < 500:
                break
        return profiles

    def _profile_index(self) -> dict[str, list[dict]]:
        index: dict[str, list[dict]] = {}
        for profile in self._all_profiles():
            key = normalize_route(str(profile.get("url") or ""))
            if key and key != "/":
                index.setdefault(key, []).append(profile)
        return index

    @staticmethod
    def _correlate(sink: SourceSink,
                   index: dict[str, list[dict]]) -> dict | None:
        if not sink.route or not index:
            return None
        candidates = index.get(normalize_route(sink.route)) or []
        if not candidates:
            return None
        if sink.route_method:
            for profile in candidates:
                if str(profile.get("method") or "GET").upper() \
                        == sink.route_method.upper():
                    return profile
        return candidates[0]

    # -- persistence ---------------------------------------------------------
    def _record(self, sinks: list[SourceSink]) -> tuple[int, int, int]:
        hypotheses = 0
        decisions = 0
        existing = 0
        groups: dict[tuple, list[SourceSink]] = {}
        for sink in sinks:
            data = getattr(sink, "_dict", {})
            if data.get("correlated") and data.get("profile_id") is not None:
                key = (data["profile_id"], data.get("url") or "",
                       sink.category)
                groups.setdefault(key, []).append(sink)
        for (profile_id, url, category), members in groups.items():
            members_sorted = sorted(members, key=lambda s: -s.confidence)
            first = members_sorted[0]
            priority = max(priority_for(s.sink_kind, s.tainted)
                           for s in members)
            label = SINK_LABEL.get(first.sink_kind, first.sink_kind)
            statement = (
                f"Source analysis: {len(members)} {label} sink(s) on "
                f"this endpoint; strongest at {first.file}:{first.line} "
                f"({first.rule})"
                + (f", tainted by {first.source} (line "
                   f"{first.source_line})" if first.tainted else
                   ", no taint flow proven"))
            rationale_bits = [
                f"{s.file}:{s.line} {s.rule} "
                f"[{s.analyzer}, confidence {s.confidence}"
                + (f", source: {s.source} @ line {s.source_line}]"
                   if s.tainted else "]")
                for s in members_sorted[:3]]
            self.db.add_hypothesis(
                self.program_id, url, category, statement,
                rationale="; ".join(rationale_bits),
                suggested_validation=SUGGESTED_VALIDATION.get(category, ""),
                priority=priority,
                signals=[s.to_dict() for s in members_sorted[:20]],
                profile_id=int(profile_id))
            hypotheses += 1
        for sink in sinks:
            decision = f"{sink.file}:{sink.line}:{sink.rule}"
            prior = self.db.list_reasoning_decisions(
                self.program_id, kind="source_analysis",
                subject_ref=decision, limit=5)
            if any(d.get("decision") == decision for d in prior):
                existing += 1
                continue
            rationale = (
                f"{SINK_LABEL.get(sink.sink_kind, sink.sink_kind)} sink "
                f"'{sink.rule}' at {sink.file}:{sink.line} "
                f"({sink.analyzer}, confidence {sink.confidence})"
                + (f"; user input via {sink.source} at line "
                   f"{sink.source_line}" if sink.tainted else
                   "; no proven taint flow"))
            if sink.route:
                rationale += f"; route {sink.route_method or ''} {sink.route}"
            self.db.record_reasoning_decision(
                self.program_id, "source_analysis", "source_sink", decision,
                decision, confidence=sink.confidence, rationale=rationale,
                evidence_refs=[f"{sink.file}:{sink.line}"])
            decisions += 1
        return hypotheses, decisions, existing

    # -- summary (stored + optional fresh analysis) --------------------------
    def summary(self, root: str | Path | None = None,
                record: bool = False) -> dict:
        if root:
            out = self.analyse(root, record=record)
        else:
            out = {
                "root": None, "files_scanned": 0, "files_by_language": {},
                "files_skipped": 0, "parse_fallbacks": 0,
                "files_truncated": False, "routes_found": 0, "routes": [],
                "sinks_found": 0, "sinks_tainted": 0, "correlated_sinks": 0,
                "by_category": {}, "by_sink_kind": {}, "by_language_sinks": {},
                "hypotheses_recorded": 0, "decisions_recorded": 0,
                "decisions_existing": 0,
                "semgrep": {"available": False, "ran": False,
                            "config": None, "findings": 0,
                            "reason": "no source path supplied"},
                "sinks": [], "sinks_truncated": False, "top_sinks": [],
            }
        stored: list[dict] = []
        hypotheses_detail: list[dict] = []
        if self.db is not None and self.program_id is not None:
            if hasattr(self.db, "list_source_sinks"):
                try:
                    stored = self.db.list_source_sinks(
                        self.program_id, limit=500)
                except Exception:
                    stored = []
            try:
                hypotheses_detail = [
                    h for h in self.db.list_hypotheses(
                        self.program_id, limit=500)
                    if h.get("category") in SOURCE_CATEGORIES]
            except Exception:
                hypotheses_detail = []
        out["source_sinks"] = stored
        out["hypotheses_detail"] = hypotheses_detail
        out["counts"] = {
            "stored_sinks": len(stored),
            "stored_tainted": sum(1 for s in stored if s.get("tainted")),
            "stored_correlated": sum(
                1 for s in stored if s.get("profile_id") is not None),
            "source_hypotheses": len(hypotheses_detail),
        }
        return out
