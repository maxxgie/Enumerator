"""Rule tables for source-code-assisted assessment.

Sink kinds discovered in source code are mapped onto the hypothesis
categories the existing ``TestPlanner`` already knows how to execute
(see ``scanner/platform/vuln/hypotheses.py``), so a code-level lead
becomes a normal, authorization-gated validation plan instead of a
parallel reporting silo. Source findings are leads, not confirmed
vulnerabilities: nothing here produces a finding on its own.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Hypothesis categories emitted for source sinks (all planner-known).
SOURCE_CATEGORIES: tuple[str, ...] = (
    "injection_surface",
    "reflected_xss_surface",
    "stored_xss_surface",
    "path_traversal",
    "open_redirect",
    "ssrf_surface",
    "information_disclosure",
)

# Sink kind -> planner hypothesis category.
SINK_CATEGORY: dict[str, str] = {
    "sql_injection": "injection_surface",
    "command_execution": "injection_surface",
    "code_execution": "injection_surface",
    "unsafe_deserialization": "injection_surface",
    "reflected_xss": "reflected_xss_surface",
    "stored_xss": "stored_xss_surface",
    "path_traversal": "path_traversal",
    "open_redirect": "open_redirect",
    "ssrf": "ssrf_surface",
    "credential_literal": "information_disclosure",
}

# Human-readable sink labels for statements/rationales.
SINK_LABEL: dict[str, str] = {
    "sql_injection": "SQL execution",
    "command_execution": "OS command execution",
    "code_execution": "dynamic code execution",
    "unsafe_deserialization": "unsafe deserialisation",
    "reflected_xss": "reflected HTML output",
    "stored_xss": "persisted HTML output",
    "path_traversal": "filesystem path use",
    "open_redirect": "redirect target",
    "ssrf": "outbound request URL",
    "credential_literal": "hard-coded credential",
}

SUGGESTED_VALIDATION: dict[str, str] = {
    "injection_surface":
        "Run the authorized injection differential probe against the "
        "correlated endpoint parameter(s); confirm with a benign oracle "
        "value before any state-changing payload.",
    "reflected_xss_surface":
        "Run the reflected-XSS probe with a canary marker and confirm "
        "unencoded reflection in the response context.",
    "stored_xss_surface":
        "With an authorized test identity, store a canary marker and "
        "read it back in a rendering context to confirm encoding.",
    "path_traversal":
        "Probe the correlated parameter with traversal sequences that "
        "stay inside the authorized test scope and read back oracle "
        "content.",
    "open_redirect":
        "Confirm with an authorized probe using an external canary "
        "URL value for the redirect parameter.",
    "ssrf_surface":
        "Run the authorized SSRF differential probe against an "
        "in-scope canary listener only.",
    "information_disclosure":
        "Manually review the flagged literal: rotate if it is a live "
        "credential and confirm it is not reachable in responses.",
}

# Base hypothesis priority per sink kind: (tainted input reaches sink,
# sink present without visible taint flow).
BASE_PRIORITY: dict[str, tuple[int, int]] = {
    "sql_injection": (72, 46),
    "command_execution": (78, 52),
    "code_execution": (78, 52),
    "unsafe_deserialization": (70, 44),
    "reflected_xss": (66, 40),
    "stored_xss": (70, 44),
    "path_traversal": (66, 42),
    "open_redirect": (56, 36),
    "ssrf": (66, 42),
    "credential_literal": (44, 44),
}


def priority_for(sink_kind: str, tainted: bool) -> int:
    hi, lo = BASE_PRIORITY.get(sink_kind, (55, 35))
    return hi if tainted else lo


def category_for(sink_kind: str) -> str:
    return SINK_CATEGORY.get(sink_kind, "injection_surface")


# ---------------------------------------------------------------------------
# Generic (line-based) language rules
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LanguageRules:
    language: str
    extensions: frozenset[str]
    # Regexes matching a user-input *source expression* on a line.
    source_patterns: tuple[str, ...]
    # Regexes matching a call/expression that neutralises taint on RHS.
    sanitizer_patterns: tuple[str, ...]
    # (sink_kind, regex) pairs.
    sink_patterns: tuple[tuple[str, str], ...]
    # (method or None, regex with group 1 = path) route declarations.
    route_patterns: tuple[tuple[str | None, str], ...]


def _js_rules() -> LanguageRules:
    return LanguageRules(
        language="javascript",
        extensions=frozenset({".js", ".mjs", ".cjs", ".ts", ".tsx",
                              ".jsx"}),
        source_patterns=(
            r"\breq\.(?:query|params|body|headers|cookies|files)\b",
            r"\blocation\.(?:search|hash|href)\b",
            r"\bdocument\.(?:URL|location|referrer)\b",
            r"\bprompt\s*\(",
            r"\bprocess\.argv\b",
        ),
        sanitizer_patterns=(
            r"\bDOMPurify\.sanitize\b",
            r"\bescapeHtml\b",
            r"\bencodeURIComponent\b",
            r"\bencodeURI\b",
            r"\bNumber\s*\(",
            r"\bparseInt\s*\(",
            r"\bparseFloat\s*\(",
            r"\bString\s*\(",
        ),
        sink_patterns=(
            ("sql_injection",
             r"\.(?:query|execute|raw)\s*\("),
            ("command_execution",
             r"\b(?:exec|execSync|spawn|spawnSync|execFile)\s*\("),
            ("code_execution", r"\b(?:eval|Function)\s*\("),
            ("path_traversal",
             (r"\bfs\.(?:readFile|writeFile|createReadStream|"
             r"createWriteStream|readFileSync|writeFileSync|existsSync|"
             r"stat|statSync|unlink|unlinkSync|readdir|readdirSync)\s*\(")),
            ("path_traversal", r"\bpath\.join\s*\("),
            ("open_redirect", r"\bres\.redirect\s*\("),
            ("reflected_xss", r"\bres\.send\s*\("),
            ("reflected_xss", r"\.innerHTML\s*="),
            ("reflected_xss", r"dangerouslySetInnerHTML"),
            ("reflected_xss", r"\bdocument\.write\s*\("),
            ("ssrf", r"\bfetch\s*\("),
            ("ssrf", r"\baxios\s*\("),
            ("ssrf", r"\baxios\.(?:get|post|put|request)\s*\("),
            ("ssrf", r"\bhttps?\.(?:get|request)\s*\("),
        ),
        route_patterns=(
            (None, (r"\b(?:app|router|server|fastify)\.(?:use)\s*\(\s*"
                   r"['\"`](/[^'\"`]*)['\"`]")),
            ("GET", (r"\b(?:app|router|server|fastify)\.get\s*\(\s*"
                    r"['\"`](/[^'\"`]*)['\"`]")),
            ("POST", (r"\b(?:app|router|server|fastify)\.post\s*\(\s*"
                     r"['\"`](/[^'\"`]*)['\"`]")),
            ("PUT", (r"\b(?:app|router|server|fastify)\.put\s*\(\s*"
                    r"['\"`](/[^'\"`]*)['\"`]")),
            ("PATCH", (r"\b(?:app|router|server|fastify)\.patch\s*\(\s*"
                      r"['\"`](/[^'\"`]*)['\"`]")),
            ("DELETE", (r"\b(?:app|router|server|fastify)\.delete\s*\(\s*"
                       r"['\"`](/[^'\"`]*)['\"`]")),
        ),
    )


def _java_rules() -> LanguageRules:
    return LanguageRules(
        language="java",
        extensions=frozenset({".java"}),
        source_patterns=(
            r"\.getParameter\s*\(",
            r"\.getHeader\s*\(",
            r"\.getHeaders\s*\(",
            r"getRequestURI\s*\(",
            r"\.getQueryString\s*\(",
            r"readAllBytes\s*\(",
        ),
        sanitizer_patterns=(
            r"\bInteger\.parseInt\s*\(",
            r"\bLong\.parseLong\s*\(",
            r"\bDouble\.parseDouble\s*\(",
            r"\bBoolean\.parseBoolean\s*\(",
            r"\bESAPI\.encoder\(\)",
            r"\blongValue\s*\(",
        ),
        sink_patterns=(
            ("sql_injection",
             (r"\.(?:executeQuery|execute|executeUpdate|prepareStatement|"
             r"createQuery|createNativeQuery)\s*\(")),
            ("command_execution", r"\bRuntime\.getRuntime\(\)\.exec\s*\("),
            ("command_execution", r"\bnew\s+ProcessBuilder\s*\("),
            ("path_traversal", r"\bnew\s+File\s*\("),
            ("path_traversal", (r"\bFiles\.(?:readAllBytes|readString|"
                               r"write|copy|delete)\s*\(")),
            ("open_redirect", r"\.sendRedirect\s*\("),
            ("reflected_xss",
             r"\.getWriter\(\)\.(?:write|print|println)\s*\("),
            ("ssrf", r"\bnew\s+URL\s*\("),
            ("ssrf", r"\.openConnection\s*\("),
            ("unsafe_deserialization", r"\.readObject\s*\("),
        ),
        route_patterns=(
            ("GET", r"@GetMapping\s*\(\s*(?:value\s*=\s*)?['\"]([^'\"]+)['\"]"),
            ("POST", r"@PostMapping\s*\(\s*(?:value\s*=\s*)?['\"]([^'\"]+)['\"]"),
            ("PUT", r"@PutMapping\s*\(\s*(?:value\s*=\s*)?['\"]([^'\"]+)['\"]"),
            ("PATCH", r"@PatchMapping\s*\(\s*(?:value\s*=\s*)?['\"]([^'\"]+)['\"]"),
            ("DELETE", r"@DeleteMapping\s*\(\s*(?:value\s*=\s*)?['\"]([^'\"]+)['\"]"),
            (None, r"@RequestMapping\s*\(\s*(?:value\s*=\s*)?['\"]([^'\"]+)['\"]"),
        ),
    )


def _php_rules() -> LanguageRules:
    return LanguageRules(
        language="php",
        extensions=frozenset({".php", ".phtml"}),
        source_patterns=(
            r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER|ENV)\b",
            r"php://input",
            r"file_get_contents\s*\(\s*['\"]php://input['\"]",
        ),
        sanitizer_patterns=(
            r"\bintval\s*\(", r"\bfloatval\s*\(", r"\babs\s*\(",
            r"\bhtmlspecialchars\s*\(", r"\bhtmlentities\s*\(",
            r"\bmysqli_real_escape_string\s*\(", r"\bint\s*\)\s*\(",
        ),
        sink_patterns=(
            ("sql_injection",
             r"\b(?:mysqli_query|mysql_query|pg_query)\s*\("),
            ("sql_injection", r"->\s*(?:query|exec)\s*\("),
            ("command_execution",
             r"\b(?:exec|shell_exec|system|passthru|popen|proc_open)\s*\("),
            ("code_execution", r"\b(?:eval|create_function)\s*\("),
            ("path_traversal",
             r"\b(?:include|require|include_once|require_once)\b"),
            ("path_traversal",
             (r"\b(?:file_get_contents|file_put_contents|fopen|readfile|"
             r"unlink)\s*\(")),
            ("open_redirect", r"\bheader\s*\(\s*['\"]Location:"),
            ("reflected_xss", r"\b(?:echo|print)\b"),
            ("ssrf", r"\bcurl_init\s*\("),
            ("ssrf", r"\bfile_get_contents\s*\(\s*\$"),
            ("unsafe_deserialization", r"\bunserialize\s*\("),
        ),
        route_patterns=(),
    )


def _go_rules() -> LanguageRules:
    return LanguageRules(
        language="go",
        extensions=frozenset({".go"}),
        source_patterns=(
            r"\.URL\.Query\s*\(",
            r"\.FormValue\s*\(",
            r"\.PostFormValue\s*\(",
            r"\.Header\.Get\s*\(",
            r"\.Cookie\s*\(",
            r"io\.ReadAll\s*\(\s*r\.Body\s*\)",
            r"\bmux\.Vars\s*\(",
            r"\br\.PathValue\s*\(",
        ),
        sanitizer_patterns=(
            r"\bstrconv\.Atoi\s*\(", r"\bstrconv\.ParseInt\s*\(",
            r"\bstrconv\.ParseFloat\s*\(", r"\bstrconv\.ParseBool\s*\(",
            r"\bhtml\.EscapeString\s*\(",
        ),
        sink_patterns=(
            ("sql_injection", r"\.(?:Query|QueryRow|Exec|ExecContext)\s*\("),
            ("command_execution", r"\bexec\.Command\s*\("),
            ("path_traversal",
             r"\bos\.(?:Open|OpenFile|ReadFile|WriteFile|Create)\s*\("),
            ("path_traversal", r"\bhttp\.ServeFile\s*\("),
            ("open_redirect", r"\bhttp\.Redirect\s*\("),
            ("reflected_xss",
             r"\bfmt\.Fprintf\s*\(\s*w\b"),
            ("reflected_xss", r"\bw\.Write\s*\("),
            ("ssrf", r"\bhttp\.(?:Get|Post|Head)\s*\("),
        ),
        route_patterns=(
            (None, r"\bHandleFunc\s*\(\s*['\"]([^'\"]+)['\"]"),
            (None, r"\bHandle\s*\(\s*['\"]([^'\"]+)['\"]"),
            ("GET", r"\.(?:Get|Handle)\s*\(\s*['\"]([^'\"]+)['\"]"),
        ),
    )


def _ruby_rules() -> LanguageRules:
    return LanguageRules(
        language="ruby",
        extensions=frozenset({".rb"}),
        source_patterns=(
            r"\bparams\s*\[",
            r"\brequest\.(?:params|query_parameters|headers|cookies|env)\b",
        ),
        sanitizer_patterns=(
            r"\.to_i\b", r"\.to_f\b", r"\bCGI\.escapeHTML\b",
            r"\bERB::Util\.html_escape\b",
        ),
        sink_patterns=(
            ("sql_injection", r"\.(?:where|find_by_sql|execute)\s*\("),
            ("command_execution", r"\b(?:system|exec|spawn|Open3\.capture3)\b\s*\("),
            ("code_execution", r"\beval\s*\("),
            ("path_traversal", r"\bFile\.(?:read|open|write)\s*\("),
            ("open_redirect", r"\bredirect_to\s+"),
            ("reflected_xss", r"\bhtml_safe\b"),
            ("ssrf", r"\bURI\.open\s*\("),
            ("ssrf", r"\bNet::HTTP\.(?:get|post)\b"),
        ),
        route_patterns=(
            ("GET", r"\bget\s+['\"]([^'\"]+)['\"]"),
            ("POST", r"\bpost\s+['\"]([^'\"]+)['\"]"),
        ),
    )


def _csharp_rules() -> LanguageRules:
    return LanguageRules(
        language="csharp",
        extensions=frozenset({".cs"}),
        source_patterns=(
            r"\bRequest\.(?:Query|Form|Params|Headers|Cookies)\b",
            r"\bHttpContext\.Request\b",
            r"\bConsole\.ReadLine\s*\(",
        ),
        sanitizer_patterns=(
            r"\bint\.Parse\s*\(", r"\blong\.Parse\s*\(",
            r"\bHttpUtility\.HtmlEncode\s*\(", r"\bWebUtility\.HtmlEncode\s*\(",
        ),
        sink_patterns=(
            ("sql_injection", r"\bnew\s+SqlCommand\s*\("),
            ("sql_injection", r"\.(?:ExecuteSqlRaw|FromSqlRaw)\s*\("),
            ("command_execution", r"\bProcess\.Start\s*\("),
            ("path_traversal", r"\bFile\.(?:ReadAllText|ReadAllBytes|Open|WriteAllText)\s*\("),
            ("path_traversal", r"\bPath\.Combine\s*\("),
            ("open_redirect", r"\bRedirect\s*\("),
            ("reflected_xss", r"\bResponse\.Write\s*\("),
            ("ssrf", r"\bnew\s+HttpClient\s*\("),
            ("ssrf", r"\.(?:GetStringAsync|GetAsync|PostAsync)\s*\("),
            ("unsafe_deserialization", r"\bBinaryFormatter\b"),
        ),
        route_patterns=(
            (None, r"\[(?:HttpGet|HttpPost|HttpPut|HttpPatch|HttpDelete|Route)\s*\(\s*\"([^\"]+)\""),
        ),
    )


def _python_generic_rules() -> LanguageRules:
    """Line-based fallback used only when ``ast.parse`` fails."""
    return LanguageRules(
        language="python",
        extensions=frozenset({".py"}),
        source_patterns=(
            r"\brequest\.(?:args|form|values|cookies|headers|json|data|files)\b",
            r"\binput\s*\(",
        ),
        sanitizer_patterns=(
            r"\bint\s*\(", r"\bfloat\s*\(", r"\bbool\s*\(",
            r"\bescape\s*\(", r"\bquote\s*\(",
        ),
        sink_patterns=(
            ("sql_injection", r"\.(?:execute|executemany|executescript)\s*\("),
            ("command_execution", r"\b(?:os\.system|os\.popen|subprocess\.)"),
            ("path_traversal", r"\bopen\s*\("),
            ("open_redirect", r"\bredirect\s*\("),
            ("reflected_xss", r"\brender_template_string\s*\("),
            ("ssrf", r"\brequests\.(?:get|post|put|request)\s*\("),
        ),
        route_patterns=(
            (None, r"\.(?:route|get|post|put|delete|patch)\s*\(\s*['\"]([^'\"]+)['\"]"),
            (None, r"\bpath\s*\(\s*['\"]([^'\"]+)['\"]"),
        ),
    )


GENERIC_LANGUAGES: dict[str, LanguageRules] = {
    rules.language: rules
    for rules in (_js_rules(), _java_rules(), _php_rules(), _go_rules(),
                  _ruby_rules(), _csharp_rules(), _python_generic_rules())
}

EXTENSION_LANGUAGE: dict[str, str] = {
    ext: rules.language
    for rules in GENERIC_LANGUAGES.values() for ext in rules.extensions
}

# Languages analysed by the Python AST analyser instead of line rules.
AST_LANGUAGES: frozenset[str] = frozenset({"python"})

# Hard-coded credential assignment (any language).
SECRET_RE: re.Pattern[str] = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|"
    r"client[_-]?secret)\b\s*[:=]\s*[\"']([^\"']{8,})[\"']")

_SECRET_PLACEHOLDERS = ("example", "test", "changeme", "your-", "your_",
                        "xxxx", "placeholder", "dummy", "redacted", "todo",
                        "none", "null", "password123")


def is_placeholder_secret(value: str) -> bool:
    text = value.strip().lower()
    return (not text or text.startswith(("<", "${", "{{")) or any(p in text for p in _SECRET_PLACEHOLDERS))
