"""Plugin and extension support (Phase 12).

A plugin module declares itself with the same contract schema as a
builtin — it only needs to define capabilities, inputs, outputs,
events and services. Discovery is directory based: every ``*.py``
file in the directory (skipping ``_*`` modules) may expose either

- ``CONTRACT``: a :class:`ModuleContract`, or
- ``register_contracts(registry)`` / ``register(registry)``: a hook
  that registers one or more contracts.

Loading never raises for a bad plugin: failures are collected in the
returned report so one broken extension cannot take down the
platform. Loaded plugins are immediately visible to the planner,
health reporting, CLI and GUI through the registry.
"""

from __future__ import annotations

import importlib
import importlib.util
import sys
import traceback
from pathlib import Path
from typing import Any

from .model import ModuleContract
from .registry import ModuleRegistry


def load_plugin_file(registry: ModuleRegistry, path: str | Path) -> dict:
    """Load one plugin file into ``registry``; returns a report row."""
    path = Path(path)
    row: dict[str, Any] = {"file": str(path), "loaded": [], "error": ""}
    try:
        module_name = f"enumerator_plugin_{path.stem}_{abs(hash(str(path))) % 10**8}"
        spec = importlib.util.spec_from_file_location(module_name, path)
        if spec is None or spec.loader is None:
            raise ImportError(f"cannot build import spec for {path}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        spec.loader.exec_module(module)
        contract = getattr(module, "CONTRACT", None)
        if isinstance(contract, ModuleContract):
            registry.register(contract, replace=True)
            row["loaded"].append(contract.name)
        hook = (getattr(module, "register_contracts", None)
                or getattr(module, "register", None))
        if callable(hook):
            before = set(registry.names())
            hook(registry)
            row["loaded"].extend(sorted(set(registry.names()) - before))
        if not row["loaded"]:
            row["error"] = "no CONTRACT or register hook found"
    except Exception:
        row["error"] = traceback.format_exc(limit=3).strip().splitlines()[-1]
    return row


def load_plugins(registry: ModuleRegistry, directory: str | Path) -> dict:
    """Load every plugin in ``directory``; returns a load report."""
    directory = Path(directory)
    report: dict[str, Any] = {"directory": str(directory), "loaded": [], "errors": []}
    if not directory.is_dir():
        report["errors"].append(
            {"file": str(directory), "error": "not a directory"})
        return report
    for path in sorted(directory.glob("*.py")):
        if path.name.startswith("_"):
            continue
        row = load_plugin_file(registry, path)
        report["loaded"].extend(row["loaded"])
        if row["error"]:
            report["errors"].append({"file": row["file"],
                                      "error": row["error"]})
    return report


def load_plugin_module(registry: ModuleRegistry, dotted_path: str) -> dict:
    """Load an importable plugin module by dotted path."""
    row: dict[str, Any] = {"module": dotted_path, "loaded": [], "error": ""}
    try:
        module = importlib.import_module(dotted_path)
        contract = getattr(module, "CONTRACT", None)
        if isinstance(contract, ModuleContract):
            registry.register(contract, replace=True)
            row["loaded"].append(contract.name)
        hook = (getattr(module, "register_contracts", None)
                or getattr(module, "register", None))
        if callable(hook):
            before = set(registry.names())
            hook(registry)
            row["loaded"].extend(sorted(set(registry.names()) - before))
        if not row["loaded"]:
            row["error"] = "no CONTRACT or register hook found"
    except Exception:
        row["error"] = traceback.format_exc(limit=3).strip().splitlines()[-1]
    return row
