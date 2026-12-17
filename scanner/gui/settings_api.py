"""GUI settings schema derivation and secret handling.

Extracted from scanner/gui_server.py; imported back there so the
public names (including SECRET_NOTIFY_KEYS used by tests) are unchanged.
"""

from __future__ import annotations

import types
import typing
from pathlib import Path
from typing import Any, cast

import yaml

from ..core.config import Settings


# Settings constants
class SettingsField:
    def __init__(self, key: str, label: str, type: str, section: str, defaultValue: Any, options: list | None = None, placeholder: str = "", help: str = ""):
        self.key = key
        self.label = label
        self.type = type
        self.section = section
        self.defaultValue = defaultValue
        self.options = options
        self.placeholder = placeholder
        self.help = help


def _field_default(field):
    try:
        return field.get_default(call_default_factory=True)
    except Exception:
        return None


def _field_type(annotation, default):
    origin = typing.get_origin(annotation)
    if origin is typing.Union or origin is types.UnionType:
        args = [a for a in typing.get_args(annotation) if a is not type(None)]
        annotation = args[0] if args else annotation
        origin = typing.get_origin(annotation)
    if origin is typing.Literal:
        return 'select'
    if annotation is bool:
        return 'boolean'
    if annotation in (int, float):
        return 'number'
    if origin in (list, tuple, set, dict):
        return 'textarea'
    return 'text'


def _field_options(annotation):
    origin = typing.get_origin(annotation)
    if origin is typing.Union or origin is types.UnionType:
        for a in typing.get_args(annotation):
            if typing.get_origin(a) is typing.Literal:
                return [{'value': v, 'label': str(v)} for v in typing.get_args(a)]
    if origin is typing.Literal:
        return [{'value': v, 'label': str(v)} for v in typing.get_args(annotation)]
    return None


def _settings_fields(settings_obj) -> list[dict]:
    """Derive the settings UI schema from the pydantic Settings model."""
    fields = []
    for name, field in Settings.model_fields.items():
        default = _field_default(field)
        fields.append({
            'key': name,
            'label': name.replace('_', ' ').title(),
            'type': _field_type(field.annotation, default),
            'section': 'settings',
            'defaultValue': default,
            'value': getattr(settings_obj, name, default),
            'options': _field_options(field.annotation),
            'placeholder': '',
            'help': field.description or '',
        })
    return fields

SECTIONS = [{'id': 'settings', 'label': 'Settings', 'icon': '\u2699'}]

def _load_gui_settings(config_path: str) -> dict:
    """Read the free-form ``gui`` settings mapping persisted by the GUI."""
    try:
        data = yaml.safe_load(Path(config_path).read_text(encoding="utf-8")) or {}
    except Exception:
        return {}
    gui = data.get("gui") if isinstance(data, dict) else None
    return dict(gui) if isinstance(gui, dict) else {}


def _save_gui_settings(config_path: str, settings: dict) -> None:
    """Persist the free-form ``gui`` settings mapping back to config.yaml."""
    path = Path(config_path)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception:
        data = {}
    if not isinstance(data, dict):
        data = {}
    data["gui"] = settings
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


# Provider credentials persisted in settings. GET /gui/config never returns
# their values (only a configured flag); POST preserves the stored value when
# the client sends an empty/missing field, and clears it only on the sentinel.
SECRET_SETTINGS_KEYS = frozenset({
    "securitytrails_key", "censys_id", "censys_secret", "farsight_key",
    "dnsdb_key", "virustotal_key", "passivetotal_key", "passivetotal_user",
    "urlscan_api_key", "ai_api_key",
    "aws_access_key", "aws_secret_key", "gcp_credentials",
    "azure_subscription_id", "azure_tenant_id", "azure_client_id",
    "azure_client_secret",
})
SECRET_NOTIFY_KEYS = ("slack_webhook", "discord_webhook", "webhook_url")
SECRET_CLEAR_SENTINEL = "__enumerator_clear__"


def _mask_config_secrets(dump: dict) -> dict:
    """Replace secret values in a config dump with None; return configured flags."""
    configured: dict = {}
    settings = dump.get("settings") or {}
    for key in SECRET_SETTINGS_KEYS:
        configured[key] = bool(settings.get(key))
        if configured[key]:
            settings[key] = None
    notify = settings.get("notify")
    if isinstance(notify, dict):
        for sub in SECRET_NOTIFY_KEYS:
            name = f"notify.{sub}"
            configured[name] = bool(notify.get(sub))
            if configured[name]:
                notify[sub] = None
    return configured


def _preserve_config_secrets(body: dict, raw_settings: dict) -> dict:
    """Apply preserve/clear semantics for secret fields before validation.

    Empty or missing secret in ``body`` keeps the value already on disk;
    the SECRET_CLEAR_SENTINEL value clears it; anything else replaces it.
    """
    body = dict(body)
    for key in SECRET_SETTINGS_KEYS:
        value = body.get(key)
        if value == SECRET_CLEAR_SENTINEL:
            body[key] = None
        elif value in (None, "") and key in raw_settings:
            body[key] = raw_settings[key]
    if isinstance(body.get("notify"), dict) or "notify" in body:
        notify = dict(body.get("notify") or {})
        raw_notify = raw_settings.get("notify") \
            if isinstance(raw_settings.get("notify"), dict) else {}
        for sub in SECRET_NOTIFY_KEYS:
            value = notify.get(sub)
            if value == SECRET_CLEAR_SENTINEL:
                notify[sub] = None
            elif value in (None, "") and sub in cast(dict, raw_notify):
                notify[sub] = cast(dict, raw_notify)[sub]
        body["notify"] = notify
    return body

