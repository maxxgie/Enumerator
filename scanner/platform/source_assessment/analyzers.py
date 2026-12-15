"""Source analyzers: Python AST taint tracking, generic line analysis
for other languages, and an optional Semgrep pass.

All analyzers are purely static and offline: they read the supplied
source tree and return sink leads with taint evidence. Nothing here
executes target code (Semgrep, when used, is a static scanner invoked
with an explicit argument list and timeout).
"""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .rules import (
    SECRET_RE,
    LanguageRules,
    category_for,
    is_placeholder_secret,
)


@dataclass
class SourceSink:
    file: str
    line: int
    rule: str
    sink_kind: str
    category: str
    tainted: bool
    source: str | None
    source_line: int | None
    language: str
    confidence: int
    route: str | None = None
    route_method: str | None = None
    analyzer: str = "generic"
    snippet: str = ""

    def to_dict(self) -> dict:
        return {
            "file": self.file, "line": self.line, "rule": self.rule,
            "sink_kind": self.sink_kind, "category": self.category,
            "tainted": self.tainted, "source": self.source,
            "source_line": self.source_line, "language": self.language,
            "confidence": self.confidence, "route": self.route,
            "route_method": self.route_method, "analyzer": self.analyzer,
            "snippet": self.snippet[:200],
        }


@dataclass
class RouteRef:
    path: str
    method: str | None
    line: int
    end_line: int | None = None

    def to_dict(self) -> dict:
        return {"path": self.path, "method": self.method,
                "line": self.line, "end_line": self.end_line}


def _snippet(lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()
    return ""


# ---------------------------------------------------------------------------
# Python AST analyser
# ---------------------------------------------------------------------------

_SANITIZER_NAMES = frozenset({
    "escape", "html_escape", "quote", "quote_plus", "urlencode",
    "int", "float", "bool", "len", "sanitize", "sanitise", "clean",
    "encode", "hexdigest", "quoteattr",
})
_SOURCE_SEGMENTS = frozenset({
    "args", "form", "values", "cookies", "headers", "json", "data",
    "files", "query_params", "path_params", "params", "GET", "POST",
    "REQUEST", "FILES", "COOKIES", "META", "body", "query_string",
})
_ROUTE_METHOD_NAMES = frozenset({
    "route", "get", "post", "put", "patch", "delete", "head", "options",
})
_SECRET_NAME_RE = re.compile(
    r"(?i)password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret")


def _dotted(node: ast.AST) -> str:
    parts: list[str] = []
    current: ast.AST | None = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
    elif isinstance(current, ast.Call):
        parts.append(_dotted(current.func))
    parts.reverse()
    return ".".join(p for p in parts if p)


class PythonAnalyzer:
    """Intra-procedural taint tracking over the ``ast`` tree.

    Route-decorated handler parameters count as sources (frameworks
    inject them from the request). Assignments, augmented assignments,
    loop targets and ``with`` bindings propagate taint; sanitizer
    calls (``int()``, ``escape()``, ...) clear it for their result.
    """

    analyzer_name = "python_ast"

    def __init__(self) -> None:
        self._lines: list[str] = []
        self._routes: list[RouteRef] = []
        self._ranges: list[tuple[int, int, RouteRef]] = []
        self._sinks: list[SourceSink] = []

    def analyse(self, rel_path: str, text: str,
                ) -> tuple[list[SourceSink], list[RouteRef], bool]:
        """Return (sinks, routes, parse_failed)."""
        self._lines = text.splitlines()
        self._routes = []
        self._ranges = []
        self._sinks = []
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return [], [], True
        self._collect_routes(tree)
        self._process_body(tree.body, {})
        return self._sinks, self._routes, False

    # -- routes ------------------------------------------------------------
    def _collect_routes(self, tree: ast.AST) -> None:
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for deco in node.decorator_list:
                if not isinstance(deco, ast.Call):
                    continue
                dotted = _dotted(deco.func)
                last = dotted.rsplit(".", 1)[-1] if dotted else ""
                if last not in _ROUTE_METHOD_NAMES or not deco.args:
                    continue
                first = deco.args[0]
                if not (isinstance(first, ast.Constant)
                        and isinstance(first.value, str)):
                    continue
                method = last.upper() if last != "route" else "GET"
                if last == "route":
                    for kw in deco.keywords:
                        if kw.arg == "methods" and isinstance(
                                kw.value, (ast.List, ast.Tuple)):
                            vals = [e.value for e in kw.value.elts
                                    if isinstance(e, ast.Constant)
                                    and isinstance(e.value, str)]
                            if vals:
                                method = str(vals[0]).upper()
                start = min([node.lineno]
                            + [d.lineno for d in node.decorator_list])
                end = node.end_lineno or node.lineno
                ref = RouteRef(path=first.value, method=method, line=start,
                               end_line=end)
                self._routes.append(ref)
                self._ranges.append((start, end, ref))

    def _route_at(self, line: int) -> RouteRef | None:
        for start, end, ref in self._ranges:
            if start <= line <= end:
                return ref
        return None

    # -- taint -------------------------------------------------------------
    def _expr_source(self, node: ast.AST | None,
                     scope: dict[str, tuple[str, int]],
                     ) -> tuple[str, int] | None:
        if node is None:
            return None
        if isinstance(node, ast.Call):
            dotted = _dotted(node.func)
            last = dotted.rsplit(".", 1)[-1] if dotted else ""
            if last in _SANITIZER_NAMES:
                return None
            if dotted in ("input", "raw_input"):
                return ("input()", node.lineno)
            src = self._source_from_dotted(dotted, node.lineno)
            if src:
                return src
        if isinstance(node, ast.Name):
            return scope.get(node.id)
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            dotted = _dotted(node)
            src = self._source_from_dotted(dotted,
                                           getattr(node, "lineno", 0))
            if src:
                return src
        for child in ast.iter_child_nodes(node):
            found = self._expr_source(child, scope)
            if found:
                return found
        return None

    @staticmethod
    def _source_from_dotted(dotted: str,
                            lineno: int) -> tuple[str, int] | None:
        if not dotted:
            return None
        segments = dotted.split(".")
        if ("environ" in segments or segments[:2] == ["os", "getenv"]
                or segments[:2] == ["sys", "argv"]):
            return (dotted[:60], lineno)
        if "request" in segments or segments[0] in ("request", "req"):
            if any(seg in _SOURCE_SEGMENTS for seg in segments):
                return (dotted[:60], lineno)
        return None

    # -- sinks -------------------------------------------------------------
    def _sink_kind(self, dotted: str) -> str | None:
        last = dotted.rsplit(".", 1)[-1] if dotted else ""
        if last in ("execute", "executemany", "executescript"):
            return "sql_injection"
        if last == "text" and dotted in ("text", "sqlalchemy.text"):
            return "sql_injection"
        if dotted.startswith(("os.system", "os.popen", "subprocess.")):
            return "command_execution"
        if dotted in ("eval", "exec"):
            return "code_execution"
        if last in ("send_file", "send_from_directory"):
            return "path_traversal"
        if last == "open":
            return "path_traversal"
        if last == "redirect":
            return "open_redirect"
        if last in ("render_template_string", "Markup"):
            return "reflected_xss"
        if dotted.startswith(("requests.", "httpx.", "aiohttp.")) \
                or last == "urlopen":
            return "ssrf"
        if dotted.startswith(("pickle.", "dill.", "marshal.", "yaml.load")) \
                or (last == "loads" and dotted.startswith(
                        ("pickle.", "dill.", "marshal.", "jsonpickle."))):
            return "unsafe_deserialization"
        return None

    def _visit_expr_sinks(self, node: ast.AST,
                          scope: dict[str, tuple[str, int]]) -> None:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                self._check_sink(sub, scope)

    def _check_sink(self, call: ast.Call,
                    scope: dict[str, tuple[str, int]]) -> None:
        dotted = _dotted(call.func)
        kind = self._sink_kind(dotted)
        if kind is None:
            return
        source: tuple[str, int] | None = None
        args_to_check: list[ast.expr] = list(call.args)
        if kind == "sql_injection" and len(call.args) >= 2 \
                and isinstance(call.args[0], ast.Constant) \
                and isinstance(call.args[0].value, str) \
                and ("%s" in call.args[0].value
                     or "%d" in call.args[0].value
                     or "?" in call.args[0].value):
            # Parameterised query: bound values in later arguments are
            # not string-concatenated into the SQL text.
            args_to_check = [call.args[0]]
        for arg in args_to_check + [kw.value for kw in call.keywords]:
            source = self._expr_source(arg, scope)
            if source:
                break
        route = self._route_at(call.lineno)
        self._sinks.append(SourceSink(
            file="", line=call.lineno, rule=dotted[:80] or kind,
            sink_kind=kind, category=category_for(kind),
            tainted=source is not None,
            source=source[0] if source else None,
            source_line=source[1] if source else None,
            language="python",
            confidence=80 if source else 50,
            route=route.path if route else None,
            route_method=route.method if route else None,
            analyzer=self.analyzer_name,
            snippet=_snippet(self._lines, call.lineno)))

    def _check_secret(self, target: ast.AST, value: ast.AST,
                      lineno: int) -> None:
        if not isinstance(target, ast.Name) \
                or not _SECRET_NAME_RE.search(target.id):
            return
        if isinstance(value, ast.Constant) and isinstance(value.value, str) \
                and len(value.value) >= 8 \
                and not is_placeholder_secret(value.value):
            route = self._route_at(lineno)
            self._sinks.append(SourceSink(
                file="", line=lineno,
                rule=f"hard-coded credential '{target.id}'",
                sink_kind="credential_literal",
                category=category_for("credential_literal"), tainted=False,
                source=None, source_line=None, language="python",
                confidence=55,
                route=route.path if route else None,
                route_method=route.method if route else None,
                analyzer=self.analyzer_name,
                snippet=_snippet(self._lines, lineno)))

    # -- bindings / statements ---------------------------------------------
    @staticmethod
    def _bind(target: ast.AST, source: tuple[str, int] | None,
              scope: dict[str, tuple[str, int]]) -> None:
        if isinstance(target, ast.Name):
            if source:
                scope[target.id] = source
            else:
                scope.pop(target.id, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                PythonAnalyzer._bind(elt, source, scope)

    def _process_body(self, stmts: list[ast.stmt],
                      scope: dict[str, tuple[str, int]]) -> None:
        for stmt in stmts:
            self._process_stmt(stmt, scope)

    def _process_stmt(self, stmt: ast.stmt,
                      scope: dict[str, tuple[str, int]]) -> None:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            inner: dict[str, tuple[str, int]] = {}
            if self._route_at(stmt.lineno) is not None or any(
                    self._route_at(d.lineno) is not None
                    for d in stmt.decorator_list):
                args = stmt.args
                names = [a.arg for a in (*args.posonlyargs, *args.args,
                                         *args.kwonlyargs)]
                if args.vararg:
                    names.append(args.vararg.arg)
                if args.kwarg:
                    names.append(args.kwarg.arg)
                for name in names:
                    if name not in ("request", "req", "self"):
                        inner[name] = (f"route parameter '{name}'",
                                       stmt.lineno)
            self._process_body(stmt.body, inner)
            return
        if isinstance(stmt, ast.ClassDef):
            self._process_body(stmt.body, dict(scope))
            return
        if isinstance(stmt, ast.Assign):
            self._visit_expr_sinks(stmt.value, scope)
            src = self._expr_source(stmt.value, scope)
            for target in stmt.targets:
                self._check_secret(target, stmt.value, stmt.lineno)
                self._bind(target, src, scope)
            return
        if isinstance(stmt, ast.AnnAssign):
            if stmt.value is not None:
                self._visit_expr_sinks(stmt.value, scope)
                self._check_secret(stmt.target, stmt.value, stmt.lineno)
                self._bind(stmt.target,
                           self._expr_source(stmt.value, scope), scope)
            return
        if isinstance(stmt, ast.AugAssign):
            self._visit_expr_sinks(stmt.value, scope)
            src = self._expr_source(stmt.value, scope)
            if src:
                self._bind(stmt.target, src, scope)
            return
        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            self._visit_expr_sinks(stmt.iter, scope)
            self._bind(stmt.target, self._expr_source(stmt.iter, scope),
                       scope)
            self._process_body(stmt.body, scope)
            self._process_body(stmt.orelse, scope)
            return
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                self._visit_expr_sinks(item.context_expr, scope)
                if item.optional_vars is not None:
                    self._bind(item.optional_vars,
                               self._expr_source(item.context_expr, scope),
                               scope)
            self._process_body(stmt.body, scope)
            return
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            for alias in stmt.names:
                scope.pop((alias.asname or alias.name).split(".")[0], None)
            return
        if isinstance(stmt, ast.If):
            self._visit_expr_sinks(stmt.test, scope)
            self._process_body(stmt.body, scope)
            self._process_body(stmt.orelse, scope)
            return
        if isinstance(stmt, ast.While):
            self._visit_expr_sinks(stmt.test, scope)
            self._process_body(stmt.body, scope)
            self._process_body(stmt.orelse, scope)
            return
        if isinstance(stmt, (ast.Try,)) or type(stmt).__name__ == "TryStar":
            self._process_body(stmt.body, scope)  # type: ignore[attr-defined]
            for handler in stmt.handlers:  # type: ignore[attr-defined]
                if handler.name:
                    scope.pop(handler.name, None)
                self._process_body(handler.body, scope)
            self._process_body(stmt.orelse, scope)  # type: ignore[attr-defined]
            self._process_body(stmt.finalbody, scope)  # type: ignore[attr-defined]
            return
        # Fallback: visit child expressions for sinks, recurse statements.
        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.expr):
                self._visit_expr_sinks(child, scope)
            elif isinstance(child, ast.stmt):
                self._process_stmt(child, scope)


# ---------------------------------------------------------------------------
# Generic line analyser
# ---------------------------------------------------------------------------

_ASSIGN_RE = re.compile(
    r"(?:^|[;{\s])(?:(?:var|let|const|final|val|auto|String|int|long|"
    r"boolean|bool|float|double)\s+)?\$?([A-Za-z_]\w*)\s*(:=|\+=|=)\s*(.+?)\s*$")
_DESTRUCTURE_RE = re.compile(r"\{([^}]+)\}\s*=\s*(.+?)\s*;?\s*$")
_JAVA_PARAM_RE = re.compile(
    r"@(?:RequestParam|PathVariable)(?:\([^)]*\))?\s*"
    r"(?:[\w<>\[\],\s]+?)\s+([A-Za-z_]\w*)\s*[,)]")
_GO_PARAM_RE = re.compile(r"^\s*func\b")


class GenericLineAnalyzer:
    """Line-oriented taint tracking for non-Python languages.

    Tracks simple assignments (including ``:=`` and destructuring) and
    flags sink calls whose argument text mentions a tainted variable
    or a source expression directly. Multi-line calls and inter-file
    flows are out of scope and reported as untainted sink leads.
    """

    analyzer_name = "generic"

    def analyse(self, rel_path: str, text: str, rules: LanguageRules,
                ) -> tuple[list[SourceSink], list[RouteRef]]:
        lines = text.splitlines()
        source_res = [re.compile(p) for p in rules.source_patterns]
        sanitizer_res = [re.compile(p) for p in rules.sanitizer_patterns]
        sink_res = [(k, re.compile(p)) for k, p in rules.sink_patterns]
        route_res = [(m, re.compile(p)) for m, p in rules.route_patterns]
        tainted: dict[str, tuple[str, int]] = {}
        sinks: list[SourceSink] = []
        routes: list[RouteRef] = []
        seen: set[tuple[int, str]] = set()

        def source_in(expr: str, lineno: int) -> tuple[str, int] | None:
            for rx in source_res:
                m = rx.search(expr)
                if m:
                    return (m.group(0)[:60], lineno)
            for var, info in tainted.items():
                if re.search(rf"\b{re.escape(var)}\b", expr):
                    return info
            return None

        for idx, raw in enumerate(lines, start=1):
            line = raw.strip()
            for method, rx in route_res:
                m = rx.search(line)
                if m:
                    routes.append(RouteRef(path=m.group(1), method=method,
                                           line=idx))
            secret = SECRET_RE.search(line)
            if secret and not is_placeholder_secret(secret.group(2)):
                key = (idx, "credential_literal")
                if key not in seen:
                    seen.add(key)
                    sinks.append(SourceSink(
                        file=rel_path, line=idx,
                        rule=f"hard-coded credential '{secret.group(1)}'",
                        sink_kind="credential_literal",
                        category=category_for("credential_literal"),
                        tainted=False, source=None, source_line=None,
                        language=rules.language, confidence=55,
                        analyzer=self.analyzer_name,
                        snippet=line[:200]))
            if rules.language == "java":
                pm = _JAVA_PARAM_RE.search(line)
                if pm:
                    tainted[pm.group(1)] = (
                        f"@RequestParam/@PathVariable '{pm.group(1)}'", idx)
            destr = _DESTRUCTURE_RE.search(line)
            if destr:
                src = source_in(destr.group(2), idx)
                if src:
                    for chunk in destr.group(1).split(","):
                        name = chunk.split(":")[-1].strip().split("=")[0].strip()
                        if re.fullmatch(r"[A-Za-z_]\w*", name):
                            tainted[name] = src
            assign = _ASSIGN_RE.search(line)
            if assign:
                var, op, rhs = assign.group(1), assign.group(2), assign.group(3)
                if any(rx.search(rhs) for rx in sanitizer_res):
                    if op != "+=":
                        tainted.pop(var, None)
                else:
                    src = source_in(rhs, idx)
                    if src:
                        tainted[var] = src
                    elif op != "+=":
                        tainted.pop(var, None)
            for kind, rx in sink_res:
                key = (idx, kind)
                if key in seen:
                    continue
                m = rx.search(line)
                if not m:
                    continue
                seen.add(key)
                args_text = line[m.start():]
                src = source_in(args_text, idx)
                sinks.append(SourceSink(
                    file=rel_path, line=idx, rule=m.group(0)[:60],
                    sink_kind=kind, category=category_for(kind),
                    tainted=src is not None,
                    source=src[0] if src else None,
                    source_line=src[1] if src else None,
                    language=rules.language,
                    confidence=65 if src else 40,
                    analyzer=self.analyzer_name,
                    snippet=line[:200]))

        for sink in sinks:
            if sink.route is None and routes:
                nearest = min(routes,
                              key=lambda r: (abs(r.line - sink.line),
                                             0 if r.line <= sink.line else 1))
                sink.route = nearest.path
                sink.route_method = nearest.method
        return sinks, routes


# ---------------------------------------------------------------------------
# Semgrep pass (optional, static-only)
# ---------------------------------------------------------------------------

_SEMGREP_KINDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("sql_injection", ("sql", "query-injection", "injection-sql")),
    ("reflected_xss", ("xss", "cross-site")),
    ("open_redirect", ("redirect", "open-redirect")),
    ("ssrf", ("ssrf", "server-side request", "request-forgery")),
    ("command_execution", ("command", "shell", "os-command")),
    ("code_execution", ("eval", "code injection")),
    ("path_traversal", ("traversal", "path")),
    ("unsafe_deserialization", ("deserial", "pickle", "marshal")),
)


def semgrep_binary(which: object = shutil.which) -> str | None:
    found = which("semgrep")  # type: ignore[operator]
    return str(found) if found else None


def discover_semgrep_config(root: Path, cfg: dict) -> str | None:
    configured = cfg.get("semgrep_config")
    if configured:
        return str(configured)
    for name in (".semgrep.yml", ".semgrep.yaml", ".semgrep-rule.yaml"):
        candidate = root / name
        if candidate.is_file():
            return str(candidate)
    return None


def parse_semgrep_results(payload: dict, root: Path) -> list[SourceSink]:
    sinks: list[SourceSink] = []
    root_resolved = str(root.resolve())
    for item in payload.get("results") or []:
        if not isinstance(item, dict):
            continue
        check_id = str(item.get("check_id") or "semgrep")
        raw_extra = item.get("extra")
        extra: dict = raw_extra if isinstance(raw_extra, dict) else {}
        lang_raw = extra.get("language") or item.get("language") or "semgrep"
        if isinstance(lang_raw, list):
            lang_raw = lang_raw[0] if lang_raw else "semgrep"
        message = str(extra.get("message") or "")
        raw_path = str(item.get("path") or "")
        try:
            rel = str(Path(raw_path).resolve().relative_to(root_resolved))
        except Exception:
            rel = Path(raw_path).name
        start = item.get("start") or {}
        line_no = int(start.get("line") or 0)
        haystack = f"{check_id} {message}".lower()
        kind = "code_execution"
        for candidate, needles in _SEMGREP_KINDS:
            if any(n in haystack for n in needles):
                kind = candidate
                break
        sinks.append(SourceSink(
            file=rel.replace("\\", "/"), line=line_no,
            rule=check_id[:80], sink_kind=kind,
            category=category_for(kind), tainted=False, source=None,
            source_line=None,
            language=str(lang_raw),
            confidence=62, analyzer="semgrep",
            snippet=message[:200]))
    return sinks


def run_semgrep(root: Path, config: str | None,
                timeout: int = 180) -> tuple[dict, list[SourceSink]]:
    binary = semgrep_binary()
    status: dict = {"available": binary is not None, "ran": False,
                    "config": config, "findings": 0, "reason": ""}
    if binary is None:
        status["reason"] = "semgrep binary not found on PATH"
        return status, []
    if not config:
        status["reason"] = ("no semgrep config supplied and no "
                            ".semgrep.yml in the source root; built-in "
                            "analysers only")
        return status, []
    cmd = [binary, "--json", "--metrics=off", "--disable-version-check",
           "--timeout", "60", "--config", config, str(root)]
    try:
        proc = subprocess.run(cmd, cwd=str(root), capture_output=True,
                              text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        status["reason"] = f"semgrep invocation failed: {exc}"
        return status, []
    status["ran"] = True
    try:
        payload = json.loads(proc.stdout or "{}")
    except (ValueError, TypeError):
        status["reason"] = ("semgrep output was not JSON (exit "
                            f"{proc.returncode}): "
                            f"{(proc.stderr or '')[:300]}")
        return status, []
    sinks = parse_semgrep_results(payload, root)
    status["findings"] = len(sinks)
    if proc.returncode not in (0, 1):
        status["reason"] = f"semgrep exited {proc.returncode}"
    return status, sinks
