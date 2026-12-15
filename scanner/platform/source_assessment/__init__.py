"""Source-code-assisted assessment: static sink leads correlated to
observed endpoints and fed into the existing hypothesis planner."""

from .analyzers import (
    GenericLineAnalyzer,
    PythonAnalyzer,
    RouteRef,
    SourceSink,
    semgrep_binary,
)
from .engine import SourceAssessmentEngine, normalize_route
from .rules import (
    EXTENSION_LANGUAGE,
    SOURCE_CATEGORIES,
    category_for,
    priority_for,
)

__all__ = [
    "EXTENSION_LANGUAGE",
    "SOURCE_CATEGORIES",
    "GenericLineAnalyzer",
    "PythonAnalyzer",
    "RouteRef",
    "SourceAssessmentEngine",
    "SourceSink",
    "category_for",
    "normalize_route",
    "priority_for",
    "semgrep_binary",
]
