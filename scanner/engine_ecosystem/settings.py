"""Shared per-engine settings helpers for the CLI and GUI.

Both interfaces read and write the same ``engines.<engine_id>`` section of
``config.yaml`` and validate keys against the engine catalog. Keeping the
logic here guarantees that an engine setting saved from the GUI is visible
from the CLI (and the other way around).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from ..core.config import validate_config
from .catalog import EngineCatalogEntry


def engine_config_keys(entry: EngineCatalogEntry) -> list[str]:
    """Every config key accepted for an engine, defaults first."""
    keys = set(entry.default_config) | set(entry.optional_config_keys)
    return sorted(keys)


def _field_type(default: Any) -> str:
    if isinstance(default, bool):
        return "boolean"
    if isinstance(default, (int, float)):
        return "number"
    if isinstance(default, (list, dict)):
        return "json"
    return "text"


def _load_raw(config_path: str | Path) -> dict:
    try:
        raw = yaml.safe_load(Path(config_path).read_text(encoding="utf-8")) or {}
    except Exception:
        raw = {}
    return raw if isinstance(raw, dict) else {}


def engine_settings(entry: EngineCatalogEntry,
                    config_path: str | Path) -> dict[str, Any]:
    """Return effective values and form fields for one engine."""
    raw = _load_raw(config_path)
    engines = raw.get("engines") if isinstance(raw.get("engines"), dict) else {}
    overrides = engines.get(entry.engine_id) if isinstance(
        engines.get(entry.engine_id), dict) else {}
    values = {**entry.default_config, **overrides}
    keys = engine_config_keys(entry)
    fields = []
    for key in keys:
        default = entry.default_config.get(key)
        fields.append({
            "key": key,
            "label": key.replace("_", " ").title(),
            "type": _field_type(default),
            "value": values.get(key),
            "default": default,
        })
    return {"values": values, "fields": fields, "config_keys": keys}


def update_engine_settings(entry: EngineCatalogEntry,
                           config_path: str | Path,
                           values: dict[str, Any] | None = None,
                           unset: tuple[str, ...] | list[str] = ()) -> dict[str, Any]:
    """Merge updates into ``engines.<id>``, validate and write config.yaml."""
    values = dict(values or {})
    unset = list(unset or ())
    allowed = set(engine_config_keys(entry))
    unknown = sorted(k for k in list(values) + unset if k not in allowed)
    if unknown:
        raise ValueError(f"unknown config keys: {', '.join(unknown)}")
    raw = _load_raw(config_path)
    engines = raw.get("engines") if isinstance(raw.get("engines"), dict) else {}
    prior = engines.get(entry.engine_id) if isinstance(
        engines.get(entry.engine_id), dict) else {}
    merged_values = {**prior, **values}
    for key in unset:
        merged_values.pop(key, None)
    engines = {**engines, entry.engine_id: merged_values}
    raw["engines"] = engines
    full = validate_config(raw)
    Path(config_path).parent.mkdir(parents=True, exist_ok=True)
    Path(config_path).write_text(
        yaml.safe_dump(full.model_dump(), sort_keys=False), encoding="utf-8")
    return {
        "values": {**entry.default_config, **merged_values},
        "config": full,
        "config_keys": engine_config_keys(entry),
    }


def parse_engine_setting(entry: EngineCatalogEntry, key: str,
                         raw_value: str) -> Any:
    """Parse a CLI ``KEY=VALUE`` string using the catalog default type."""
    if key not in set(engine_config_keys(entry)):
        raise ValueError(f"unknown config key: {key}")
    default = entry.default_config.get(key)
    text = raw_value.strip()
    if isinstance(default, bool):
        lowered = text.lower()
        if lowered in ("true", "1", "yes", "on"):
            return True
        if lowered in ("false", "0", "no", "off"):
            return False
        raise ValueError(f"{key} expects true or false")
    if isinstance(default, int):
        try:
            return int(text)
        except ValueError as exc:
            raise ValueError(f"{key} expects an integer") from exc
    if isinstance(default, float):
        try:
            return float(text)
        except ValueError as exc:
            raise ValueError(f"{key} expects a number") from exc
    if isinstance(default, (list, dict)):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{key} expects JSON") from exc
        if not isinstance(parsed, type(default)):
            raise ValueError(f"{key} expects JSON {type(default).__name__}")
        return parsed
    if default is None:
        lowered = text.lower()
        if lowered in ("null", "none", "~", ""):
            return None
        if lowered in ("true", "false"):
            return lowered == "true"
        if text[:1] in ("[", "{", '"'):
            try:
                return json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{key} expects JSON or text") from exc
        return raw_value
    return raw_value
