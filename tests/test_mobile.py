"""Mobile Security Assessment tests: binary AXML parsing, APK
inspection, security rules, DB persistence, and platform integration
(knowledge contributions, finding lifecycle, workflow/GUI-CLI seams)."""

from __future__ import annotations

import struct
import tempfile
import zipfile
from pathlib import Path

import pytest

from scanner.core.db import Database
from scanner.platform.mobile import MobileEngine, analyze, inspect_apk
from scanner.platform.mobile.apk import app_from_manifest_events
from scanner.platform.mobile.axml import parse_binary_manifest, parse_manifest

# --------------------------------------------------------------------------
# Hand-built binary AndroidManifest (AXML) fixture
# --------------------------------------------------------------------------

_STRINGS = [
    "manifest",
    "com.example.app",
    "package",
    "versionCode",
    "versionName",
    "name",
    "1.2.3",
    "uses-sdk",
    "minSdkVersion",
    "targetSdkVersion",
    "application",
    "debuggable",
    "usesCleartextTraffic",
    "provider",
    ".MyProvider",
    "authorities",
    "com.example.app.provider",
    "exported",
    "uses-permission",
    "android.permission.CAMERA",
    "android.permission.INTERNET",
    "activity",
    ".MainActivity",
    "intent-filter",
    "action",
    "android.intent.action.VIEW",
    "category",
    "android.intent.category.BROWSABLE",
    "data",
    "scheme",
    "https",
    "host",
    "api.example.com",
    "pathPrefix",
    "/v1/users",
]
_IDX = {s: i for i, s in enumerate(_STRINGS)}


def _string_pool(strings: list[str]) -> bytes:
    encoded = []
    offsets = []
    blob = b""
    for s in strings:
        offsets.append(len(blob))
        raw = s.encode("utf-16-le")
        blob += struct.pack("<H", len(s)) + raw + b"\x00\x00"
        if len(blob) % 2:
            blob += b"\x00"
    header_size = 28
    strings_start = header_size + 4 * len(strings)
    size = strings_start + len(blob)
    out = struct.pack("<HHIIIIII", 0x0001, header_size, size, len(strings), 0, 0, strings_start, 0)
    out += b"".join(struct.pack("<I", o) for o in offsets)
    out += blob
    return out


def _attr(name: str, raw_idx: int, dtype: int, data: int) -> bytes:
    return struct.pack("<IIIHBBI", 0xFFFFFFFF, _IDX[name], raw_idx, 8, 0, dtype, data)


def _start_element(name: str, attrs: list[bytes]) -> bytes:
    body = struct.pack(
        "<IIIIHHHHHH", 0, 0xFFFFFFFF, 0xFFFFFFFF, _IDX[name], 20, 20, len(attrs), 0, 0, 0
    )
    payload = body + b"".join(attrs)
    size = 8 + len(payload)
    return struct.pack("<HHI", 0x0102, 16, size) + payload


def _end_element(name: str) -> bytes:
    payload = struct.pack("<IIII", 0, 0xFFFFFFFF, 0xFFFFFFFF, _IDX[name])
    return struct.pack("<HHI", 0x0103, 16, 8 + len(payload)) + payload


def _bool_attr(name: str, value: bool) -> bytes:
    return _attr(name, 0xFFFFFFFF, 0x12, 1 if value else 0)


def _int_attr(name: str, value: int) -> bytes:
    return _attr(name, 0xFFFFFFFF, 0x10, value)


def _str_attr(name: str, value: str) -> bytes:
    return _attr(name, _IDX[value], 0x03, _IDX[value])


def _binary_manifest() -> bytes:
    chunks = [_string_pool(_STRINGS)]
    chunks.append(
        _start_element(
            "manifest",
            [
                _str_attr("package", "com.example.app"),
                _int_attr("versionCode", 42),
                _str_attr("versionName", "1.2.3"),
            ],
        )
    )
    chunks.append(
        _start_element(
            "uses-sdk",
            [
                _int_attr("minSdkVersion", 21),
                _int_attr("targetSdkVersion", 28),
            ],
        )
    )
    chunks.append(_end_element("uses-sdk"))
    chunks.append(
        _start_element(
            "uses-permission",
            [
                _str_attr("name", "android.permission.CAMERA"),
            ],
        )
    )
    chunks.append(_end_element("uses-permission"))
    chunks.append(
        _start_element(
            "uses-permission",
            [
                _str_attr("name", "android.permission.INTERNET"),
            ],
        )
    )
    chunks.append(_end_element("uses-permission"))
    chunks.append(
        _start_element(
            "application",
            [
                _bool_attr("debuggable", True),
                _bool_attr("usesCleartextTraffic", True),
            ],
        )
    )
    chunks.append(
        _start_element(
            "provider",
            [
                _str_attr("name", ".MyProvider"),
                _str_attr("authorities", "com.example.app.provider"),
                _bool_attr("exported", True),
            ],
        )
    )
    chunks.append(_end_element("provider"))
    chunks.append(
        _start_element(
            "activity",
            [
                _str_attr("name", ".MainActivity"),
                _bool_attr("exported", True),
            ],
        )
    )
    chunks.append(_start_element("intent-filter", []))
    chunks.append(
        _start_element(
            "action",
            [
                _str_attr("name", "android.intent.action.VIEW"),
            ],
        )
    )
    chunks.append(_end_element("action"))
    chunks.append(
        _start_element(
            "category",
            [
                _str_attr("name", "android.intent.category.BROWSABLE"),
            ],
        )
    )
    chunks.append(_end_element("category"))
    chunks.append(
        _start_element(
            "data",
            [
                _str_attr("scheme", "https"),
                _str_attr("host", "api.example.com"),
                _str_attr("pathPrefix", "/v1/users"),
            ],
        )
    )
    chunks.append(_end_element("data"))
    chunks.append(_end_element("intent-filter"))
    chunks.append(_end_element("activity"))
    chunks.append(_end_element("application"))
    chunks.append(_end_element("manifest"))
    body = b"".join(chunks)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


_PLAIN_MANIFEST = b"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.plain" android:versionCode="7"
    android:versionName="0.9">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>
    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION"/>
    <application android:label="PlainApp" android:allowBackup="true">
        <service android:name=".SyncService" android:exported="true"/>
    </application>
</manifest>"""


def _dex_bytes() -> bytes:
    strings = [
        "https://api.example.com/v1/orders",
        "http://legacy.example.com/ping",
        "AKIAIOSFODNN7EXAMPLE",
        "okhttp3/OkHttpClient",
        "retrofit2/Retrofit",
        "setJavaScriptEnabled",
        "DES/ECB/PKCS5Padding",
        "coolapp://open/dashboard",
    ]
    return b"\x00".join(s.encode() for s in strings) + b"\x00"


def _apk(tmp_path: Path, manifest: bytes, name: str = "app.apk") -> Path:
    path = tmp_path / name
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", _dex_bytes())
        zf.writestr("assets/config.json", '{"endpoint": "https://cdn.example.net/config"}')
        zf.writestr("lib/arm64-v8a/libnative.so", b"\x7fELF fake")
    return path


# --------------------------------------------------------------------------
# AXML parsing
# --------------------------------------------------------------------------


def test_binary_manifest_events():
    events = parse_binary_manifest(_binary_manifest())
    assert events is not None
    starts = [e for e in events if e[0] == "start"]
    manifest_ev = next(e for e in starts if e[1] == "manifest")
    assert manifest_ev[2]["package"] == "com.example.app"
    assert manifest_ev[2]["versionCode"] == 42
    sdk_ev = next(e for e in starts if e[1] == "uses-sdk")
    assert sdk_ev[2]["minSdkVersion"] == 21
    provider_ev = next(e for e in starts if e[1] == "provider")
    assert provider_ev[2]["exported"] is True
    assert provider_ev[2]["authorities"] == "com.example.app.provider"


def test_plain_manifest_events():
    events = parse_manifest(_PLAIN_MANIFEST)
    starts = [e for e in events if e[0] == "start"]
    assert any(e[1] == "service" for e in starts)
    manifest_ev = next(e for e in starts if e[1] == "manifest")
    assert manifest_ev[2]["package"] == "com.example.plain"


# --------------------------------------------------------------------------
# APK inspection + app model
# --------------------------------------------------------------------------


def test_inspect_apk_binary(tmp_path):
    apk = _apk(tmp_path, _binary_manifest())
    app = inspect_apk(apk)
    assert app.package_name == "com.example.app"
    assert app.version_name == "1.2.3"
    assert app.version_code == 42
    assert app.min_sdk == 21 and app.target_sdk == 28
    assert app.debuggable is True
    assert app.uses_cleartext_traffic is True
    names = {p.name for p in app.permissions}
    assert names == {"android.permission.CAMERA", "android.permission.INTERNET"}
    providers = [c for c in app.components if c.kind == "provider"]
    assert len(providers) == 1 and providers[0].exported is True
    assert providers[0].name == "com.example.app.MyProvider"
    assert any("api.example.com" in link for link in app.deep_links)
    hosts = {ep.host for ep in app.endpoints}
    assert "api.example.com" in hosts
    assert "cdn.example.net" in hosts
    assert any(s.kind == "aws-access-key" for s in app.secrets)
    sdk_names = {s.name for s in app.sdks}
    assert "OkHttp" in sdk_names and "Retrofit" in sdk_names
    assert "lib/arm64-v8a/libnative.so" in app.native_libraries
    assert app.sha256 and len(app.sha256) == 64


def test_inspect_apk_plain_manifest(tmp_path):
    apk = _apk(tmp_path, _PLAIN_MANIFEST)
    app = inspect_apk(apk)
    assert app.package_name == "com.example.plain"
    assert app.allow_backup is True
    services = [c for c in app.components if c.kind == "service"]
    assert services and services[0].exported is True
    assert services[0].name == "com.example.plain.SyncService"


def test_exported_inference_target31():
    events = [
        ("start", "manifest", {"package": "com.example.infer"}),
        ("start", "uses-sdk", {"targetSdkVersion": "31"}),
        ("start", "activity", {"name": ".A"}),
        ("start", "intent-filter", {}),
        ("end", "intent-filter", {}),
        ("end", "activity", {}),
        ("start", "provider", {"name": ".P", "authorities": "x.y"}),
        ("end", "provider", {}),
        ("end", "manifest", {}),
    ]
    app = app_from_manifest_events(events, "test")
    by_kind = {c.kind: c for c in app.components}
    # targetSdk>=31 without explicit exported -> not exported
    assert by_kind["activity"].exported is False
    # provider default: exported=true only for targetSdk < 17
    assert by_kind["provider"].exported is False
    legacy = [
        ("start", "manifest", {"package": "com.example.old"}),
        ("start", "uses-sdk", {"targetSdkVersion": "16"}),
        ("start", "provider", {"name": ".P", "authorities": "x.y"}),
        ("end", "provider", {}),
        ("end", "manifest", {}),
    ]
    old_app = app_from_manifest_events(legacy, "test")
    assert old_app.components[0].exported is True


# --------------------------------------------------------------------------
# Security analysis rules
# --------------------------------------------------------------------------


def test_analysis_rules(tmp_path):
    app = inspect_apk(_apk(tmp_path, _binary_manifest()))
    obs = analyze(app)
    classes = {o.vuln_class for o in obs}
    assert "mobile-debuggable" in classes
    assert "mobile-cleartext-traffic" in classes
    assert "mobile-exported-provider" in classes
    assert "mobile-dangerous-permission" in classes
    assert "mobile-hardcoded-secret" in classes
    assert "mobile-insecure-webview" in classes
    assert "mobile-weak-cryptography" in classes
    assert "mobile-cleartext-endpoint" in classes
    provider_obs = next(o for o in obs if o.vuln_class == "mobile-exported-provider")
    assert provider_obs.promote is True
    assert provider_obs.severity == "high"


# --------------------------------------------------------------------------
# DB persistence + engine integration
# --------------------------------------------------------------------------


@pytest.fixture()
def program():
    db = Database(tempfile.mkdtemp() + "/mobile.db")
    pid = db.create_program("mobile-test")
    yield db, pid
    db.close()


def test_db_round_trip(program, tmp_path):
    db, pid = program
    app = inspect_apk(_apk(tmp_path, _binary_manifest()))
    app_id = db.record_mobile_app(pid, app.to_dict())
    assert app_id
    rows = db.list_mobile_apps(pid)
    assert len(rows) == 1
    assert rows[0]["package_name"] == "com.example.app"
    detail = db.get_mobile_app(app_id)
    assert detail["package_name"] == "com.example.app"
    assert any(c["kind"] == "provider" and c["exported"] for c in detail["components"])
    exported = db.list_mobile_components(pid, exported_only=True)
    assert exported and all(c["exported"] for c in exported)
    # idempotent re-record (same pid+package+sha256) updates in place
    again = db.record_mobile_app(pid, app.to_dict())
    assert again == app_id
    assert len(db.list_mobile_apps(pid)) == 1


def test_engine_integration(program, tmp_path):
    from scanner.platform.contracts.events import PlatformEventBus
    from scanner.platform.contracts.knowledge import KnowledgeService

    db, pid = program
    bus = PlatformEventBus()
    engine = MobileEngine(db, pid, bus)
    result = engine.analyze_apk(_apk(tmp_path, _binary_manifest()))
    assert result["package_name"] == "com.example.app"
    assert result["db_app_id"]
    assert result["counts"]["endpoints"] >= 2
    assert result["submitted"]
    assert result["promoted"], "exported provider/debuggable must promote"

    knowledge = KnowledgeService(db, bus)
    apps = knowledge.query(pid, "mobile_app")
    assert any(r.get("asset_value") == "com.example.app" for r in apps)
    comps = knowledge.query(pid, "mobile_component")
    assert comps
    techs = knowledge.query(pid, "technology", asset="com.example.app")
    assert any("OkHttp" in str(r.get("name") or "") for r in techs)
    eps = knowledge.query(pid, "endpoint")
    assert any("cdn.example.net" in str(r.get("path") or r.get("url") or "") for r in eps)
    api_eps = knowledge.query(pid, "api")
    assert any("api.example.com" in str(r.get("path") or r.get("url") or "") for r in api_eps)
    hosts = knowledge.query(pid, "mobile_app")
    assert hosts

    candidates = db.list_vuln_candidates(pid, limit=500)
    classes = {c.get("vuln_class") or c.get("class") for c in candidates}
    assert "mobile-exported-provider" in classes
    # hosts discovered in binary strings become scoped targets
    targets = db.list_targets(pid, limit=500)
    values = {t.get("value") for t in targets}
    assert "api.example.com" in values
    # evidence recorded for the APK
    evidence = db.list_evidence_records(pid, kind="mobile_apk")
    assert evidence

    # Knowledge snapshot exposes the new kinds
    snap = knowledge.snapshot(pid)
    assert snap["kinds"]["mobile_app"]["count"] >= 1
    assert snap["kinds"]["mobile_component"]["count"] >= 1


def test_engine_dedupes_findings(program, tmp_path):
    db, pid = program
    engine = MobileEngine(db, pid)
    apk = _apk(tmp_path, _binary_manifest())
    first = engine.analyze_apk(apk)
    second = engine.analyze_apk(apk)
    n_first = db.list_vuln_candidates(pid, limit=500)
    n_second = db.list_vuln_candidates(pid, limit=500)
    assert len(n_first) == len(n_second)
    assert all(not s["created"] for s in second["submitted"])


# --------------------------------------------------------------------------
# Platform seams: workflow, GUI registry, CLI group, capabilities
# --------------------------------------------------------------------------


def test_workflow_and_gui_seams(program, tmp_path):
    import asyncio

    from scanner.gui.workspace import MODULE_BY_ID
    from scanner.workflow.engine import WorkflowContext
    from scanner.workflow.workflows import MODULES

    names = {m.name for m in MODULES}
    assert "mobile" in names
    assert "mobile" in MODULE_BY_ID
    assert MODULE_BY_ID["mobile"]["start"]["modules"] == ["mobile"]

    db, pid = program
    apk = _apk(tmp_path, _binary_manifest())
    spec = next(m for m in MODULES if m.name == "mobile")

    def _ctx(cfg):
        return WorkflowContext(
            db=db,
            program_id=pid,
            root="example.com",
            cfg_dict=cfg,
            scope=None,
            audit=None,
            metrics=None,
            fpdb=None,
        )

    # no paths configured -> skipped, not an error
    out = asyncio.run(spec.runner(_ctx({})))
    assert out.get("skipped") is True
    out = asyncio.run(spec.runner(_ctx({"mobile_apk_paths": [str(apk)]})))
    assert out["analyzed"] == 1
    assert out["packages"] == ["com.example.app"]
    assert out["endpoints"] >= 2


def test_cli_group_registered():
    from scanner.cli.operations import mobile
    from scanner.main import cli

    assert "mobile" in cli.commands
    assert {"analyze", "inspect", "apps", "components"} <= set(mobile.commands)


def test_capabilities_include_mobile():
    from scanner.platform.contracts.model import KNOWLEDGE_KINDS

    assert "mobile_app" in KNOWLEDGE_KINDS
    assert "mobile_component" in KNOWLEDGE_KINDS


def test_mobile_report(program, tmp_path):
    from scanner.reporting.report import Report

    db, pid = program
    engine = MobileEngine(db, pid)
    engine.analyze_apk(_apk(tmp_path, _binary_manifest()))
    report = Report(tempfile.mkdtemp())
    paths = report.save_mobile_report(db, pid)
    assert Path(paths["json"]).exists()
    import json as _json

    rows = _json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    assert any(r.get("section") == "mobile_app" for r in rows)
    assert any(r.get("section") == "mobile_component" for r in rows)
    unified = report.save_unified_report(db, pid)
    urows = _json.loads(Path(unified["json"]).read_text(encoding="utf-8"))
    assert any(r.get("section") == "mobile_app" for r in urows)


# --------------------------------------------------------------------------
# Upgrades: DEX/native/netsec structure, AAB/bundles, iOS, MASVS/diff/exports
# --------------------------------------------------------------------------


def _uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _structured_dex() -> bytes:
    strings = [
        "Lcom/example/MainActivity;",
        "Lcom/example/NativeBridge;",
        "Landroid/os/Binder;",
        "MainActivity.kt",
        "nativeInit",
        "https://api.example.com/v1/orders",
    ]
    types = [0, 1, 2]  # string indices for the three classes
    # one method: NativeBridge.nativeInit (name_idx=4), class_idx=1
    blob = bytearray()
    string_offsets = []
    base = 0x70 + 4 * len(strings) + 4 * len(types) + 8 + 32 * 2
    for s in strings:
        string_offsets.append(base + len(blob))
        blob += _uleb(len(s)) + s.encode() + b"\x00"
    # class_data for NativeBridge: 0 fields, 1 direct native method (idx 0)
    class_data_off = base + len(blob)
    blob += _uleb(0) + _uleb(0) + _uleb(1) + _uleb(0)  # sf, if, direct, virtual
    blob += _uleb(0) + _uleb(0x0100) + _uleb(0)  # diff, access=NATIVE, code_off
    header = bytearray(0x70)
    header[:8] = b"dex\n035\x00"

    def put32(off, val):
        struct.pack_into("<I", header, off, val)

    put32(0x38, len(strings))
    put32(0x3C, 0x70)
    put32(0x40, len(types))
    put32(0x44, 0x70 + 4 * len(strings))
    put32(0x58, 1)
    put32(0x5C, 0x70 + 4 * len(strings) + 4 * len(types))
    put32(0x60, 2)
    put32(0x64, 0x70 + 4 * len(strings) + 4 * len(types) + 8)
    out = bytearray(header)
    out += b"".join(struct.pack("<I", o) for o in string_offsets)
    out += b"".join(struct.pack("<I", t) for t in types)
    out += struct.pack("<HHI", 1, 0, 4)  # method_ids[0]
    # class_defs: MainActivity(super=Binder, source=3), NativeBridge(super=Object-ish idx2)
    out += struct.pack("<IIIIIIII", 0, 1, 2, 0, 3, 0, 0, 0)
    out += struct.pack("<IIIIIIII", 1, 1, 2, 0, 0xFFFFFFFF, 0, class_data_off, 0)
    out += blob
    return bytes(out)


def _elf64_with_jni() -> bytes:
    names = [b"", b"Java_com_example_NativeBridge_nativeInit", b"JNI_OnLoad", b"plain_func"]
    dynstr = b""
    offsets = []
    for n in names:
        offsets.append(len(dynstr))
        dynstr += n + b"\x00"
    ehdr_size = 64
    dynstr_off = ehdr_size
    dynsym_off = dynstr_off + len(dynstr)
    dynsym = bytearray(24)  # null symbol
    for name_off in offsets[1:]:
        dynsym += struct.pack("<IBBHQQ", name_off, 0x12, 0, 0, 0x1000, 16)
    shoff = dynsym_off + len(dynsym)

    # 3 section headers: null, .dynsym (type 11, link 2), .dynstr (type 3)
    def shdr(name, typ, off, size, link, entsize):
        return struct.pack("<IIQQQQIIQQ", name, typ, 0, off, off, size, link, 0, 8, entsize)

    shdrs = b"\x00" * 64
    shdrs += shdr(0, 11, dynsym_off, len(dynsym), 2, 24)
    shdrs += shdr(0, 3, dynstr_off, len(dynstr), 0, 0)
    ehdr = bytearray(64)
    ehdr[:4] = b"\x7fELF"
    ehdr[4] = 2
    ehdr[5] = 1
    ehdr[6] = 1
    struct.pack_into("<HHI", ehdr, 16, 3, 183, 1)  # ET_DYN, AArch64
    struct.pack_into("<Q", ehdr, 0x28, shoff)
    struct.pack_into("<HHHHHH", ehdr, 0x34, 64, 0, 0, 64, 3, 0)
    return bytes(ehdr) + dynstr + bytes(dynsym) + shdrs


def test_parse_structured_dex():
    from scanner.platform.mobile import parse_dex

    info = parse_dex(_structured_dex())
    assert info is not None
    assert "Lcom/example/MainActivity;" in info.classes
    assert info.superclasses["Lcom/example/MainActivity;"] == "Landroid/os/Binder;"
    assert "MainActivity.kt" in info.source_files
    assert info.method_count == 1 and info.type_count == 3
    assert any("nativeInit" in m for m in info.native_methods)
    assert parse_dex(b"not a dex") is None


def test_inspect_native_elf_jni():
    from scanner.platform.mobile import inspect_native

    info = inspect_native("libnative.so", _elf64_with_jni())
    assert info.arch == "AArch64" and info.bits == 64
    assert "JNI_OnLoad" in info.jni_exports
    assert any(s.startswith("Java_") for s in info.jni_exports)
    assert "plain_func" in info.exports_sample
    fake = inspect_native("libx.so", b"\x7fELF fake printable strings here")
    assert fake.format == "elf"


def test_network_security_config_rules(tmp_path):
    netsec_xml = b"""<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <domain-config cleartextTrafficPermitted="true">
    <domain includeSubdomains="true">legacy.example.com</domain>
  </domain-config>
  <base-config cleartextTrafficPermitted="false">
    <trust-anchors><certificates src="user"/></trust-anchors>
  </base-config>
</network-security-config>"""
    path = tmp_path / "netsec.apk"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", _PLAIN_MANIFEST)
        zf.writestr("classes.dex", _dex_bytes())
        zf.writestr("res/xml/network_security_config.xml", netsec_xml)
    app = inspect_apk(path)
    assert "legacy.example.com" in (app.network_security.get("cleartext_domains") or [])
    classes = {o.vuln_class for o in analyze(app)}
    assert "mobile-cleartext-domain" in classes
    assert "mobile-user-trust-anchors" in classes


def test_masvs_and_permission_guards():
    from scanner.platform.mobile import protection_level
    from scanner.platform.mobile.models import Component, MobileApp

    assert protection_level("android.permission.INTERNET") == "normal"
    assert protection_level("android.permission.BIND_DEVICE_ADMIN") == "signature"
    assert protection_level("com.example.CUSTOM") == "unknown"

    app = MobileApp(package_name="com.example.guard", target_sdk=34)
    app.components.append(
        Component(
            kind="service",
            name="StrongSvc",
            exported=True,
            permission="android.permission.BIND_DEVICE_ADMIN",
        )
    )
    app.components.append(
        Component(
            kind="service", name="WeakSvc", exported=True, permission="android.permission.INTERNET"
        )
    )
    obs = analyze(app)
    weak = [o for o in obs if o.vuln_class == "mobile-exported-component-weak-permission"]
    assert len(weak) == 1 and "WeakSvc" in weak[0].location
    assert weak[0].masvs == ("MASVS-PLATFORM-1",)
    assert weak[0].to_dict()["masvs"] == ["MASVS-PLATFORM-1"]


def test_aab_and_bundle_inspect(tmp_path):
    from scanner.platform.mobile import inspect_app

    aab = tmp_path / "app.aab"
    with zipfile.ZipFile(aab, "w") as zf:
        zf.writestr("base/manifest/AndroidManifest.xml", _PLAIN_MANIFEST)
        zf.writestr("base/dex/classes.dex", _dex_bytes())
        zf.writestr("base/assets/config.json", b'{"e": "https://cdn.example.net/x"}')
    app = inspect_app(aab)
    assert app.package_name == "com.example.plain"
    assert any("cdn.example.net" in ep.host for ep in app.endpoints)

    apk1 = _apk(tmp_path, _PLAIN_MANIFEST, "base.apk")
    split = tmp_path / "split_inner.apk"
    with zipfile.ZipFile(split, "w") as zf:
        zf.writestr("AndroidManifest.xml", _binary_manifest())
        zf.writestr("classes2.dex", _dex_bytes())
    bundle = tmp_path / "app.apks"
    with zipfile.ZipFile(bundle, "w") as zf:
        zf.write(apk1, "base.apk")
        zf.write(split, "split_config.apk")
    merged = inspect_app(bundle)
    assert merged.package_name == "com.example.plain"
    kinds = {c.kind for c in merged.components}
    assert "provider" in kinds  # contributed by the split


def test_ipa_inspect(tmp_path):
    import plistlib

    from scanner.platform.mobile import inspect_app

    info = {
        "CFBundleIdentifier": "com.example.iosapp",
        "CFBundleDisplayName": "iOS App",
        "CFBundleShortVersionString": "2.0",
        "CFBundleVersion": "20",
        "MinimumOSVersion": "15.0",
        "CFBundleExecutable": "IosApp",
        "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
        "CFBundleURLTypes": [{"CFBundleURLSchemes": ["exampleapp"]}],
        "NSCameraUsageDescription": "camera needed",
    }
    ipa = tmp_path / "app.ipa"
    with zipfile.ZipFile(ipa, "w") as zf:
        zf.writestr("Payload/IosApp.app/Info.plist", plistlib.dumps(info))
        zf.writestr("Payload/IosApp.app/IosApp", b"\xcf\xfa\xed\xfe fake")
    app = inspect_app(ipa)
    assert app.platform == "ios"
    assert app.package_name == "com.example.iosapp"
    assert app.uses_cleartext_traffic is True
    assert any(c.kind == "url_scheme" for c in app.components)
    classes = {o.vuln_class for o in analyze(app)}
    assert "mobile-cleartext-traffic" in classes


def test_diff_scoring_and_exports():
    from scanner.platform.mobile import (
        diff_apps,
        score_app,
        to_cyclonedx,
        to_sarif,
    )
    from scanner.platform.mobile.models import (
        Component,
        MobileApp,
        Permission,
        SdkInfo,
    )

    old = MobileApp(package_name="com.example.app", version_name="1.0", sha256="a" * 64)
    old.components.append(Component(kind="activity", name=".Main", exported=False))
    old.permissions.append(Permission(name="android.permission.INTERNET"))
    old.sdks.append(SdkInfo(name="OkHttp", version="3.12.0"))
    new = MobileApp(
        package_name="com.example.app", version_name="2.0", sha256="b" * 64, debuggable=True
    )
    new.components.append(Component(kind="activity", name=".Main", exported=True))
    new.permissions.append(Permission(name="android.permission.CAMERA"))
    new.sdks.append(SdkInfo(name="OkHttp", version="4.12.0"))

    result = diff_apps(old.to_dict(), new.to_dict())
    assert result["newly_exported_components"] == [{"kind": "activity", "name": ".Main"}]
    assert result["permissions_added"] == ["android.permission.CAMERA"]
    assert result["sdk_version_changes"]["OkHttp"] == {"from": "3.12.0", "to": "4.12.0"}
    assert result["has_security_relevant_change"] is True

    obs = analyze(new)
    score = score_app(new, obs)
    assert 0 <= score.score <= 100 and score.band in {"none", "low", "medium", "high", "critical"}
    assert any("mobile-debuggable" in f for f in score.factors)

    bom = to_cyclonedx(new)
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    assert any(c["name"] == "OkHttp" for c in bom["components"])
    sarif = to_sarif(new, analyze(new))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"]
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    assert all(isinstance(r["id"], str) for r in rules)


def test_assetlinks_and_dynamic_dry_run():
    import json as _json

    from scanner.platform.mobile import (
        FRIDA_SCRIPTS,
        check_assetlinks,
        pull_apk,
        run_frida,
        verify_deep_link_hosts,
    )

    doc = [
        {
            "relation": ["delegate_permission/common.handle_all_urls"],
            "target": {
                "namespace": "android_app",
                "package_name": "com.example.app",
                "sha256_cert_fingerprints": ["AA:BB"],
            },
        }
    ]
    fetch = lambda url: _json.dumps(doc).encode()  # noqa: E731
    result = check_assetlinks("api.example.com", "com.example.app", "aabb", fetch=fetch)
    assert result["claimed"] is True and result["matching_cert"] is True
    results = verify_deep_link_hosts(["api.example.com"], "com.example.other", fetch=fetch)
    assert results and results[0]["claimed"] is False

    assert "ssl-pinning-bypass" in FRIDA_SCRIPTS
    dry = run_frida("com.example.app", "ssl-pinning-bypass", dry_run=True)
    assert dry["dry_run"] is True and dry["command"]
    pulled = pull_apk("com.example.app", "nowhere", dry_run=True)
    assert pulled["dry_run"] is True and pulled["pulled"] == []


def test_sha_cache_risk_and_previous_version(program, tmp_path):
    db, pid = program
    engine = MobileEngine(db, pid)
    apk = _apk(tmp_path, _binary_manifest())
    first = engine.analyze_apk(apk)
    assert first["cached"] is False
    assert isinstance(first["risk_score"], int)
    assert first["risk_band"]
    second = engine.analyze_apk(apk)
    assert second["cached"] is True
    assert all(not s["created"] for s in second["submitted"])

    by_sha = db.get_mobile_app_by_sha256(pid, first["sha256"])
    assert by_sha is not None
    assert by_sha["risk_score"] == first["risk_score"]
    prev = db.get_previous_mobile_app(pid, "com.example.app", exclude_sha256=first["sha256"])
    assert prev is None  # only one build recorded so far

    # a second build of the same package diffs against the first
    apk2 = _apk(tmp_path, _PLAIN_MANIFEST, "v2.apk")
    engine2 = MobileEngine(db, pid)
    result2 = engine2.analyze_apk(apk2)
    assert result2["package_name"] == "com.example.plain"
    listed = db.list_mobile_apps(pid, "com.example.app")
    assert len(listed) == 1 and listed[0]["risk_score"] == first["risk_score"]


def test_engine_dynamic_result_integration(program):
    db, pid = program
    engine = MobileEngine(db, pid)
    quiet = engine.record_dynamic_result("com.example.app", "crypto-observe", "")
    assert quiet["observed"] is False and quiet["submitted"] is None
    hit = engine.record_dynamic_result(
        "com.example.app", "ssl-pinning-bypass", "[enum] Cipher.getInstance(DES/ECB/PKCS5Padding)"
    )
    assert hit["observed"] is True and hit["submitted"]
    classes = {
        c.get("vuln_class") or c.get("class") for c in db.list_vuln_candidates(pid, limit=100)
    }
    assert "mobile-dynamic-probe" in classes
    evidence = db.list_evidence_records(pid, kind="mobile_dynamic")
    assert evidence


def test_workflow_pull_and_verify_cfg(program, tmp_path, monkeypatch):
    import asyncio

    from scanner.workflow.engine import WorkflowContext
    from scanner.workflow.workflows import MODULES

    db, pid = program
    apk = _apk(tmp_path, _binary_manifest())
    spec = next(m for m in MODULES if m.name == "mobile")

    def _ctx(cfg):
        return WorkflowContext(
            db=db,
            program_id=pid,
            root="example.com",
            cfg_dict=cfg,
            scope=None,
            audit=None,
            metrics=None,
            fpdb=None,
        )

    # newline-string paths (as the GUI textarea sends) + explicit verify flag
    out = asyncio.run(
        spec.runner(
            _ctx(
                {
                    "mobile_apk_paths": str(apk) + "\n",
                    "mobile_verify_hosts": False,
                }
            )
        )
    )
    assert out["analyzed"] == 1 and out["verify_hosts"] is False

    # ADB pull plumbing: fake the pull, runner must analyze the pulled file
    import scanner.platform.mobile as mobile_pkg

    monkeypatch.setattr(
        mobile_pkg,
        "pull_apk",
        lambda pkg, out_dir, serial="": {"available": True, "pulled": [str(apk)], "error": ""},
    )
    out = asyncio.run(
        spec.runner(
            _ctx(
                {
                    "mobile_pull_packages": ["com.example.app"],
                }
            )
        )
    )
    assert out["pulled"] == [str(apk)]
    assert out["packages"] == ["com.example.app"]


def test_cli_verify_pull_frida_flags(program, tmp_path, monkeypatch):
    from click.testing import CliRunner

    import scanner.platform.mobile.verify as verify_mod
    from scanner.main import cli

    db, pid = program
    db_path = db.path
    db.close()
    monkeypatch.setattr(verify_mod, "_default_fetch", lambda url, timeout=6.0: None)
    apk = _apk(tmp_path, _binary_manifest())
    runner = CliRunner()
    result = runner.invoke(
        cli,
        [
            "mobile",
            "analyze",
            str(apk),
            "--db",
            db_path,
            "--program",
            str(pid),
            "--no-submit-findings",
            "--verify-hosts",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "com.example.app" in result.output

    result = runner.invoke(cli, ["mobile", "frida", "com.example.app", "--list-scripts"])
    assert result.exit_code == 0 and "ssl-pinning-bypass" in result.output

    result = runner.invoke(cli, ["mobile", "pull", "com.example.app", "--dry-run"])
    assert result.exit_code == 0 and "dry_run" in result.output


def test_gui_loader_risk_diff_sbom(program, tmp_path):
    from scanner.gui.workspace import MODULE_BY_ID, load
    from scanner.platform.mobile import inspect_app

    options = MODULE_BY_ID["mobile"]["options"]
    assert "mobile_verify_hosts" in options
    assert "mobile_pull_packages" in options

    db, pid = program
    app = inspect_app(_apk(tmp_path, _binary_manifest()))
    v1 = app.to_dict()
    for comp in v1["components"]:
        if comp["kind"] == "provider":
            comp["exported"] = False
    v1.update(
        {
            "sha256": "a" * 64,
            "version_name": "1.0",
            "risk_score": 80,
            "risk_band": "critical",
            "framework": "Flutter",
        }
    )
    db.record_mobile_app(pid, v1)
    v2 = app.to_dict()
    v2.update({"sha256": "b" * 64, "version_name": "2.0", "risk_score": 55, "risk_band": "high"})
    db.record_mobile_app(pid, v2)

    payload = load(db, pid, None, "mobile")
    cards = {c["label"]: c["value"] for c in payload["cards"]}
    assert cards["High Risk"] == 2
    subtabs = {t["id"]: t for t in payload["subtabs"]}
    app_cols = [c[0] for c in subtabs["apps"]["result"]["columns"]]
    assert "risk_band" in app_cols and "framework" in app_cols
    diff_rows = subtabs["diffs"]["result"]["rows"]
    assert any(r["change"] == "newly_exported" for r in diff_rows)
    sbom_rows = subtabs["sbom"]["result"]["rows"]
    assert any(r["component"] == "OkHttp" for r in sbom_rows)


# --------------------------------------------------------------------------
# Upgrade 1/10: backup rules + app-attribute hardening
# --------------------------------------------------------------------------


def test_backup_rules_and_app_attributes(tmp_path):
    manifest = b"""<manifest xmlns:android="http://schemas.android.com/apk/res/android"
        package="com.example.backup">
      <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="33"/>
      <application android:label="Backup" android:allowBackup="true"
          android:testOnly="true" android:hasCode="false"
          android:dataExtractionRules="@xml/data_extraction_rules"/>
    </manifest>"""
    rules = b"""<data-extraction-rules>
      <cloud-backup>
        <include domain="sharedpref" path="prefs.xml"/>
        <include domain="database" path="app.db"/>
        <exclude domain="file" path="cache/"/>
      </cloud-backup>
      <device-transfer><exclude domain="database"/></device-transfer>
    </data-extraction-rules>"""
    path = tmp_path / "backup.apk"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", _dex_bytes())
        zf.writestr("res/xml/data_extraction_rules.xml", rules)
    app = inspect_apk(path)
    assert app.test_only is True
    assert app.has_code is False
    backup = app.manifest["backup"]
    assert backup["has_rules"] is True
    assert backup["sensitive_included"] == ["database", "sharedpref"]
    assert backup["cloud_backup_rules"] is True
    assert backup["device_transfer_rules"] is True
    classes = {o.vuln_class for o in analyze(app)}
    assert "mobile-backup-sensitive-data" in classes
    assert "mobile-allow-backup" not in classes
    assert "mobile-test-only" in classes
    assert "mobile-no-code" in classes

    # allowBackup with no rules keeps the unrestricted finding.
    plain = _apk(tmp_path, _PLAIN_MANIFEST, "plain-backup.apk")
    plain_app = inspect_apk(plain)
    assert plain_app.manifest["backup"]["has_rules"] is False
    plain_classes = {o.vuln_class for o in analyze(plain_app)}
    assert "mobile-allow-backup" in plain_classes


# --------------------------------------------------------------------------
# Upgrade 2/10: binary AXML text events + network-security-config decoding
# --------------------------------------------------------------------------


def _binary_netsec_doc() -> bytes:
    strings = [
        "network-security-config",
        "domain-config",
        "cleartextTrafficPermitted",
        "domain",
        "includeSubdomains",
        "example.org",
        "pin-set",
        "digest",
        "SHA-256",
        "pin",
        "abc123pinvalue",
    ]
    idx = {s: i for i, s in enumerate(strings)}

    def attr(name, raw_idx, dtype, data):
        return struct.pack("<IIIHBBI", 0xFFFFFFFF, idx[name], raw_idx, 8, 0, dtype, data)

    def start(name, attrs):
        body = struct.pack(
            "<IIIIHHHHHH", 0, 0xFFFFFFFF, 0xFFFFFFFF, idx[name], 20, 20, len(attrs), 0, 0, 0
        ) + b"".join(attrs)
        return struct.pack("<HHI", 0x0102, 16, 8 + len(body)) + body

    def end(name):
        body = struct.pack("<IIII", 0, 0xFFFFFFFF, 0xFFFFFFFF, idx[name])
        return struct.pack("<HHI", 0x0103, 16, 8 + len(body)) + body

    def text(value):
        body = struct.pack("<III", 0, 0xFFFFFFFF, idx[value]) + b"\x00" * 12
        return struct.pack("<HHI", 0x0104, 16, 8 + len(body)) + body

    chunks = [_string_pool(strings)]
    chunks.append(start("network-security-config", []))
    chunks.append(
        start("domain-config", [attr("cleartextTrafficPermitted", 0xFFFFFFFF, 0x12, 1)])
    )
    chunks.append(start("domain", [attr("includeSubdomains", 0xFFFFFFFF, 0x12, 1)]))
    chunks.append(text("example.org"))
    chunks.append(end("domain"))
    chunks.append(start("pin-set", [attr("digest", idx["SHA-256"], 0x03, idx["SHA-256"])]))
    chunks.append(start("pin", []))
    chunks.append(text("abc123pinvalue"))
    chunks.append(end("pin"))
    chunks.append(end("pin-set"))
    chunks.append(end("domain-config"))
    chunks.append(end("network-security-config"))
    body = b"".join(chunks)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def test_netsec_text_events_and_binary_domains(tmp_path):
    from scanner.platform.mobile.netsec import scan_network_security

    # Binary document: domain + pin arrive as text chunks.
    bin_path = tmp_path / "bin.apk"
    with zipfile.ZipFile(bin_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", _PLAIN_MANIFEST)
        zf.writestr("classes.dex", _dex_bytes())
        zf.writestr("res/xml/network_security_config.xml", _binary_netsec_doc())
    with zipfile.ZipFile(bin_path) as zf:
        info = scan_network_security(zf)
    assert info.cleartext_domains == ["example.org"]
    assert info.pin_sets and info.pin_sets[0]["pins"] == ["abc123pinvalue"]
    assert info.pin_sets[0]["domains"] == ["example.org"]
    assert info.pin_sets[0]["digest"] == "SHA-256"

    # Plain document: explicit cleartextTrafficPermitted=false scopes out.
    plain_xml = b"""<network-security-config>
      <domain-config cleartextTrafficPermitted="false">
        <domain>blocked.example.com</domain>
      </domain-config>
      <domain-config cleartextTrafficPermitted="true">
        <domain>open.example.com</domain>
        <pin-set digest="SHA-256"><pin>plainpinvalue</pin></pin-set>
      </domain-config>
    </network-security-config>"""
    plain_path = tmp_path / "plain.apk"
    with zipfile.ZipFile(plain_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", _PLAIN_MANIFEST)
        zf.writestr("classes.dex", _dex_bytes())
        zf.writestr("res/xml/network_security_config.xml", plain_xml)
    with zipfile.ZipFile(plain_path) as zf:
        info2 = scan_network_security(zf)
    assert info2.cleartext_domains == ["open.example.com"]
    assert info2.pin_sets[0]["pins"] == ["plainpinvalue"]


# --------------------------------------------------------------------------
# Upgrade 3/10: DEX API-usage inventory
# --------------------------------------------------------------------------


def _api_dex() -> bytes:
    strings = [
        "Landroid/webkit/WebView;",
        "Ldalvik/system/DexClassLoader;",
        "Landroid/telephony/TelephonyManager;",
        "Ljavax/net/ssl/X509TrustManager;",
        "Landroid/view/WindowManager$LayoutParams;",
        "setJavaScriptEnabled",
        "<init>",
        "getDeviceId",
        "checkServerTrusted",
        "FLAG_SECURE",
    ]
    types = [0, 1, 2, 3, 4]
    # (class_type_idx, name_string_idx)
    methods = [(0, 5), (1, 6), (2, 7), (3, 8)]
    string_ids_off = 0x70
    type_ids_off = string_ids_off + 4 * len(strings)
    field_ids_off = type_ids_off + 4 * len(types)
    method_ids_off = field_ids_off + 8
    base = method_ids_off + 8 * len(methods)
    blob = bytearray()
    string_offsets = []
    for s in strings:
        string_offsets.append(base + len(blob))
        blob += _uleb(len(s)) + s.encode() + b"\x00"
    header = bytearray(0x70)
    header[:8] = b"dex\n035\x00"

    def put32(off, val):
        struct.pack_into("<I", header, off, val)

    put32(0x38, len(strings))
    put32(0x3C, string_ids_off)
    put32(0x40, len(types))
    put32(0x44, type_ids_off)
    put32(0x50, 1)
    put32(0x54, field_ids_off)
    put32(0x58, len(methods))
    put32(0x5C, method_ids_off)
    put32(0x60, 0)
    out = bytearray(header)
    out += b"".join(struct.pack("<I", o) for o in string_offsets)
    out += b"".join(struct.pack("<I", t) for t in types)
    out += struct.pack("<HHI", 4, 0, 9)  # field: LayoutParams.FLAG_SECURE
    for class_idx, name_idx in methods:
        out += struct.pack("<HHI", class_idx, 0, name_idx)
    out += blob
    return bytes(out)


def test_dex_api_usage_inventory(tmp_path):
    from scanner.platform.mobile import classify_api, parse_dex

    assert "webview" in classify_api("Landroid/webkit/WebView;", "setJavaScriptEnabled")
    assert "dynamic_loading" in classify_api("Ldalvik/system/DexClassLoader;", "<init>")
    assert "tls_bypass" in classify_api("Ljavax/net/ssl/X509TrustManager;", "checkServerTrusted")
    assert classify_api("Lcom/example/Foo;", "bar") == []

    info = parse_dex(_api_dex())
    assert info is not None
    usage = info.api_usage
    assert usage["webview"]["count"] == 1
    assert usage["dynamic_loading"]["count"] == 1
    assert usage["device_identity"]["count"] == 1
    assert usage["tls_bypass"]["count"] == 1
    assert usage["flag_secure"]["count"] == 1
    assert usage["webview"]["examples"] == ["Landroid/webkit/WebView;->setJavaScriptEnabled"]

    path = tmp_path / "api.apk"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", _PLAIN_MANIFEST)
        zf.writestr("classes.dex", _api_dex())
    app = inspect_apk(path)
    assert app.dex_api_usage["dynamic_loading"]["count"] == 1
    assert app.manifest["dex_api_usage"]["webview"]["count"] == 1
    classes = {o.vuln_class for o in analyze(app)}
    assert "mobile-dynamic-code-loading" in classes
    assert "mobile-dex-tls-bypass-api" in classes
    assert "mobile-device-identifier-access" in classes


# --------------------------------------------------------------------------
# Upgrade 4/10: provider read/write/path permission analysis
# --------------------------------------------------------------------------


def test_provider_read_write_permission_analysis():
    from scanner.platform.mobile.models import Component, MobileApp

    defined = {
        "com.example.READ": "1",
        "com.example.WRITE": "1",
        "com.example.WEAK": "0",
        "com.example.STRONG": "1",
    }

    def run(components):
        app = MobileApp(
            package_name="com.example.prov",
            target_sdk=34,
            manifest={"defined_permissions": defined, "indicators": []},
        )
        app.components.extend(components)
        return analyze(app)

    # Both operations signature-guarded by custom permissions -> clean.
    strong = Component(
        kind="provider",
        name="StrongProv",
        exported=True,
        read_permission="com.example.READ",
        write_permission="com.example.WRITE",
        authorities="com.example.prov.a",
    )
    obs = run([strong])
    assert not [o for o in obs if o.vuln_class.startswith("mobile-exported")]

    # Weak read guard (normal-level custom permission) -> weak finding.
    weak_read = Component(
        kind="provider",
        name="WeakReadProv",
        exported=True,
        read_permission="com.example.WEAK",
        write_permission="com.example.WRITE",
    )
    obs = run([weak_read])
    weak = [o for o in obs if o.vuln_class == "mobile-exported-component-weak-permission"]
    assert len(weak) == 1 and "com.example.WEAK" in weak[0].evidence
    assert not [o for o in obs if o.vuln_class == "mobile-exported-provider"]

    # Weak writePermission overrides a strong blanket permission.
    downgrade = Component(
        kind="provider",
        name="DowngradeProv",
        exported=True,
        permission="com.example.STRONG",
        write_permission="com.example.WEAK",
    )
    obs = run([downgrade])
    weak = [o for o in obs if o.vuln_class == "mobile-exported-component-weak-permission"]
    assert len(weak) == 1 and "com.example.WEAK" in weak[0].evidence

    # pathPermission alone leaves the rest of the provider exposed.
    path_only = Component(
        kind="provider",
        name="PathProv",
        exported=True,
        path_permissions="com.example.WEAK:/safe/.*",
    )
    obs = run([path_only])
    classes = {o.vuln_class for o in obs}
    assert "mobile-exported-provider" in classes
    assert "mobile-exported-provider-path-permission" in classes


# --------------------------------------------------------------------------
# Upgrade 5/10: sensitive service config parsing
# --------------------------------------------------------------------------


def test_sensitive_service_configs(tmp_path):
    manifest = b"""<manifest xmlns:android="http://schemas.android.com/apk/res/android"
        package="com.example.services">
      <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34"/>
      <application android:label="Svc">
        <service android:name=".MyAccessibility" android:exported="true"
            android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE">
          <intent-filter>
            <action android:name="android.accessibilityservice.BIND_ACCESSIBILITY_SERVICE"/>
          </intent-filter>
          <meta-data android:name="android.accessibilityservice"
              android:resource="@xml/accessibility_service"/>
        </service>
        <receiver android:name=".MyAdmin" android:exported="true"
            android:permission="android.permission.BIND_DEVICE_ADMIN">
          <meta-data android:name="android.app.device_admin"
              android:resource="@xml/device_admin"/>
          <intent-filter>
            <action android:name="android.app.action.DEVICE_ADMIN_ENABLED"/>
          </intent-filter>
        </receiver>
        <service android:name=".MyNotifications" android:exported="false"
            android:permission="android.permission.BIND_NOTIFICATION_LISTENER_SERVICE">
          <intent-filter>
            <action android:name="android.service.notification.NotificationListenerService"/>
          </intent-filter>
        </service>
      </application>
    </manifest>"""
    path = tmp_path / "services.apk"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", _dex_bytes())
        zf.writestr(
            "res/xml/accessibility_service.xml",
            b"""<accessibility-service xmlns:android="http://schemas.android.com/apk/res/android"
                android:accessibilityEventTypes="typeWindowContentChanged"
                android:canRetrieveWindowContent="true"
                android:canRequestFilterKeyEvents="true"/>""",
        )
        zf.writestr(
            "res/xml/device_admin.xml",
            b"""<device-admin><uses-policies>
              <limit-password/><wipe-data/><reset-password/>
            </uses-policies></device-admin>""",
        )
    app = inspect_apk(path)
    by_kind = {c["service_kind"]: c for c in app.service_configs}
    assert set(by_kind) == {"accessibility", "device_admin", "notification_listener"}
    assert by_kind["accessibility"]["attributes"]["canRetrieveWindowContent"] == "true"
    assert set(by_kind["device_admin"]["policies"]) == {
        "limit-password",
        "wipe-data",
        "reset-password",
    }
    obs = analyze(app)
    classes = {o.vuln_class for o in obs}
    assert "mobile-accessibility-service-content" in classes
    assert "mobile-device-admin-policies" in classes
    assert "mobile-sensitive-service" in classes
    admin_obs = next(o for o in obs if o.vuln_class == "mobile-device-admin-policies")
    assert admin_obs.severity == "medium" and admin_obs.promote is True
    assert app.manifest["service_configs"]


# --------------------------------------------------------------------------
# Upgrade 6/10: native library version fingerprinting
# --------------------------------------------------------------------------


def test_native_version_fingerprinting(tmp_path):
    from scanner.platform.mobile import fingerprint_versions, inspect_native

    found = fingerprint_versions(
        ["OpenSSL 1.0.2k  20 Jan 2017", "libcurl/7.50.0", "zlib version 1.2.8"]
    )
    by_lib = {v["library"]: v["version"] for v in found}
    assert by_lib["OpenSSL"].startswith("1.0.2")
    assert by_lib["libcurl"] == "7.50.0" and by_lib["zlib"] == "1.2.8"

    fake_lib = b"\x7fELF OpenSSL 1.0.2k 20 Jan 2017 and libcurl/7.50.0 bundled here"
    info = inspect_native("libcrypto.so", fake_lib)
    libs = {v["library"]: v["version"] for v in info.versions}
    assert libs.get("OpenSSL", "").startswith("1.0.2")
    assert info.to_dict()["versions"]

    path = tmp_path / "nativever.apk"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", _PLAIN_MANIFEST)
        zf.writestr("classes.dex", _dex_bytes())
        zf.writestr("lib/arm64-v8a/libcrypto.so", fake_lib)
    app = inspect_apk(path)
    detail = next(
        d for d in app.native_libraries_detail if "libcrypto" in d["name"]
    )
    assert any(v["library"] == "OpenSSL" for v in detail["versions"])
    outdated = [
        o for o in analyze(app) if o.vuln_class == "mobile-outdated-native-library"
    ]
    assert outdated and any("OpenSSL" in o.evidence for o in outdated)


# --------------------------------------------------------------------------
# Upgrade 7/10: hybrid framework configuration parsing
# --------------------------------------------------------------------------


def test_hybrid_framework_configs(tmp_path):
    path = tmp_path / "hybrid.apk"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", _PLAIN_MANIFEST)
        zf.writestr("classes.dex", _dex_bytes())
        zf.writestr(
            "assets/www/config.xml",
            b"""<widget id="com.example.hybrid" version="1.0">
              <access origin="*"/>
              <allow-navigation href="*"/>
              <preference name="usesCleartextTraffic" value="true"/>
              <preference name="KeyboardDisplayRequiresUserAction" value="false"/>
            </widget>""",
        )
        zf.writestr(
            "assets/capacitor.config.json",
            b'{"appId": "com.example.hybrid", "server": '
            b'{"url": "https://remote.example.com/app", "cleartext": true}}',
        )
        zf.writestr(
            "assets/flutter_assets/AssetManifest.json",
            b'{"assets/logo.png": [], "assets/data.json": []}',
        )
        zf.writestr(
            "assets/index.android.bundle",
            b"\xc6\x1b\x03\x1d" + b"hermes-bytecode-payload",
        )
    app = inspect_apk(path)
    hybrid = app.hybrid_config
    assert hybrid["cordova"]["access_wildcard"] is True
    assert hybrid["cordova"]["preferences"]["usesCleartextTraffic"] == "true"
    assert hybrid["capacitor"]["server"]["url"] == "https://remote.example.com/app"
    assert hybrid["capacitor"]["server"]["cleartext"] is True
    assert hybrid["flutter"]["asset_count"] == 2
    assert hybrid["react_native"]["kind"] == "hermes"
    assert app.manifest["hybrid"]["cordova"]["widget_id"] == "com.example.hybrid"
    classes = {o.vuln_class for o in analyze(app)}
    assert "mobile-cordova-allowlist-wildcard" in classes
    assert "mobile-hybrid-cleartext-config" in classes
    assert "mobile-remote-code-server" in classes


# --------------------------------------------------------------------------
# Upgrade 8/10: iOS PrivacyInfo + entitlements/code signature
# --------------------------------------------------------------------------


def _signed_macho() -> bytes:
    import plistlib

    entitlements_blob = plistlib.dumps(
        {"get-task-allow": True, "application-identifier": "TEAMID.com.example.app"}
    )
    ent_blob = struct.pack(">II", 0xFADE7171, 8 + len(entitlements_blob)) + entitlements_blob
    code_blob = struct.pack(">IIII", 0xFADE0C02, 32, 0x20400, 0x10000) + b"\x00" * 16
    header_len = 12 + 16
    off_code = header_len
    off_ent = off_code + len(code_blob)
    total = off_ent + len(ent_blob)
    superblob = struct.pack(">III", 0xFADE0CC0, total, 2)
    superblob += struct.pack(">II", 0, off_code)
    superblob += struct.pack(">II", 5, off_ent)
    superblob += code_blob + ent_blob
    # mach_header_64 (32 bytes) + LC_CODE_SIGNATURE (16 bytes)
    header = struct.pack(
        "<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 16, 0, 0
    )
    lc = struct.pack("<IIII", 0x1D, 16, 48, len(superblob))
    return header + lc + superblob


def test_ios_privacy_and_entitlements(tmp_path):
    import plistlib

    from scanner.platform.mobile import inspect_macho

    macho = inspect_macho(_signed_macho())
    assert macho["entitlements"]["get-task-allow"] is True
    assert macho["hardened_runtime"] is True
    assert macho["code_signature_flags"] == 0x10000

    info_plist = plistlib.dumps(
        {
            "CFBundleIdentifier": "com.example.iosapp",
            "CFBundleExecutive": "iosapp",
            "CFBundleExecutable": "iosapp",
            "MinimumOSVersion": "15.0",
        }
    )
    privacy = plistlib.dumps(
        {
            "NSPrivacyTracking": True,
            "NSPrivacyTrackingDomains": ["tracker.example.com"],
            "NSPrivacyCollectedDataTypes": [
                {
                    "NSPrivacyCollectedDataType": "NSPrivacyCollectedDataTypeEmailAddress",
                    "NSPrivacyCollectedDataTypePurposes": ["NSPrivacyCollectedDataTypePurposeAppFunctionality"],
                    "NSPrivacyDataTypeLinked": True,
                    "NSPrivacyDataTypeTracking": False,
                }
            ],
            "NSPrivacyAccessedAPITypes": [
                {"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryFileTimestamp", "NSPrivacyAccessedAPITypeReasons": []},
                {"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryUserDefaults", "NSPrivacyAccessedAPITypeReasons": ["CA92.1"]},
            ],
        }
    )
    provisioning_inner = plistlib.dumps(
        {"Entitlements": {"application-identifier": "TEAMID.com.example.app"}, "AppIDName": "Test"}
    )
    provisioning = b"CMSWRAPPER" + provisioning_inner + b"TRAILING"
    path = tmp_path / "app.ipa"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("Payload/Test.app/Info.plist", info_plist)
        zf.writestr("Payload/Test.app/iosapp", _signed_macho())
        zf.writestr("Payload/Test.app/PrivacyInfo.xcprivacy", privacy)
        zf.writestr("Payload/Test.app/embedded.mobileprovision", provisioning)
    from scanner.platform.mobile import inspect_app

    app = inspect_app(path)
    assert app.platform == "ios"
    entitlements = app.manifest["ios"]["entitlements"]
    assert entitlements["get-task-allow"] is True
    assert app.manifest["ios"]["hardened_runtime"] is True
    privacy_info = app.manifest["ios_privacy"]
    assert privacy_info["tracking"] is True
    assert privacy_info["tracking_domains"] == ["tracker.example.com"]
    assert privacy_info["collected_data_types"][0]["data_type"].endswith("EmailAddress")
    assert app.manifest["ios_provisioning"]["entitlements"]["application-identifier"]
    classes = {o.vuln_class for o in analyze(app)}
    assert "mobile-ios-get-task-allow" in classes
    assert "mobile-ios-tracking" in classes
    assert "mobile-ios-missing-api-reason" in classes


# --------------------------------------------------------------------------
# Upgrade 9/10: packer / obfuscation + dynamic-loading correlation
# --------------------------------------------------------------------------


def test_packer_and_obfuscation_detection(tmp_path):
    from scanner.platform.mobile.packer import detect_packer

    classes = [f"La/b{i % 10};" for i in range(120)] + ["Lcom/example/Real;"]
    info = detect_packer(
        ["lib/arm64-v8a/libjiagu.so", "classes.dex"],
        classes,
        ["libjiagu.so"],
        {"dynamic_loading": {"count": 3}},
    )
    assert info["packers"] and info["packers"][0]["packer"] == "Qihoo 360 Jiagu"
    assert info["obfuscation"]["obfuscated"] is True
    assert info["dynamic_loading_refs"] == 3

    clean = detect_packer(["classes.dex"], ["Lcom/example/Foo;"], [], {})
    assert clean["packers"] == []
    assert clean["obfuscation"]["obfuscated"] is False

    # APK-level: packer marker native lib propagates into the app + finding.
    path = tmp_path / "packed.apk"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", _PLAIN_MANIFEST)
        zf.writestr("classes.dex", _structured_dex())
        zf.writestr("lib/arm64-v8a/libjiagu.so", b"\x7fELFfake")
    app = inspect_apk(path)
    assert app.packer_info["packers"]
    assert app.manifest["packer"]["packers"]
    classes_found = {o.vuln_class for o in analyze(app)}
    assert "mobile-packed-app" in classes_found

    # Fabricated obfuscated app with dynamic loading hits the correlation rule.
    from scanner.platform.mobile.models import MobileApp

    fab = MobileApp(
        package_name="com.example.obf",
        version_name="1.0",
        platform="android",
        classes=classes,
        dex_api_usage={"dynamic_loading": {"count": 2}},
    )
    fab.packer_info = info
    vulns = {o.vuln_class for o in analyze(fab)}
    assert "mobile-packed-app" in vulns
    assert "mobile-obfuscated-dynamic-loading" in vulns


# --------------------------------------------------------------------------
# Upgrade 10/10: signing health + v1 signature verification
# --------------------------------------------------------------------------


def _make_cert(cn: str, key_size: int = 2048, hash_name: str = "sha256", days: int = 3650):
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    hash_alg = getattr(hashes, hash_name.upper())()
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Inc"),
        ]
    )
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=days))
        .sign(key, hash_alg)
    )
    return key, cert


def _b64_digest(data: bytes) -> str:
    import base64
    import hashlib

    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _v1_signed_apk(path: Path, files: dict, key, cert) -> None:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.serialization import Encoding, pkcs7

    sections = []
    sf_sections = []
    for name in sorted(files):
        sections.append(f"Name: {name}\r\nSHA-256-Digest: {_b64_digest(files[name])}\r\n")
    manifest = (
        "Manifest-Version: 1.0\r\nCreated-By: enumerator-test\r\n\r\n" + "\r\n".join(sections) + "\r\n"
    ).encode()
    for section in sections:
        sf_sections.append(
            section.rstrip("\r\n") + f"\r\nSHA-256-Digest: {_b64_digest((section + '\r\n').encode())}\r\n"
        )
    sf = (
        "Signature-Version: 1.0\r\n"
        "Created-By: enumerator-test\r\n"
        f"SHA-256-Digest-Manifest: {_b64_digest(manifest)}\r\n\r\n" + "\r\n".join(sf_sections) + "\r\n"
    ).encode()
    signature = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(sf)
        .add_signer(cert, key, hashes.SHA256())
        .sign(Encoding.DER, [pkcs7.PKCS7Options.Binary])
    )
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
        zf.writestr("META-INF/MANIFEST.MF", manifest)
        zf.writestr("META-INF/CERT.SF", sf)
        zf.writestr("META-INF/CERT.RSA", signature)


def test_signing_health_and_verification(tmp_path):
    files = {
        "AndroidManifest.xml": _PLAIN_MANIFEST,
        "classes.dex": _structured_dex(),
    }

    # Clean release-signed APK verifies end-to-end (manifest + PKCS#7).
    key, cert = _make_cert("Release Signing")
    good = tmp_path / "good.apk"
    _v1_signed_apk(good, files, key, cert)
    app = inspect_apk(good)
    health = app.signing_health
    assert health["verified"] is True
    assert health["pkcs7"]["verified"] is True
    assert health["v1"]["verified"] is True
    assert health["certificates"][0]["key_size"] == 2048
    assert health["issues"] == []
    vulns = {o.vuln_class for o in analyze(app)}
    assert "mobile-signature-verification-failed" not in vulns
    assert "mobile-debug-certificate" not in vulns

    # Tampered entry: same META-INF, modified dex -> digest mismatch.
    tampered_files = dict(files)
    tampered_files["classes.dex"] = _structured_dex() + b"TAMPERED"
    tampered = tmp_path / "tampered.apk"
    _v1_signed_apk(tampered, files, key, cert)
    with zipfile.ZipFile(tampered, "r") as zin:
        contents = {n: zin.read(n) for n in zin.namelist()}
    contents["classes.dex"] = tampered_files["classes.dex"]
    with zipfile.ZipFile(tampered, "w") as zout:
        for name, data in contents.items():
            zout.writestr(name, data)
    app2 = inspect_apk(tampered)
    assert app2.signing_health["verified"] is False
    assert "classes.dex" in app2.signing_health["v1"]["mismatched"]
    vulns2 = {o.vuln_class: o for o in analyze(app2)}
    assert "mobile-signature-verification-failed" in vulns2
    assert vulns2["mobile-signature-verification-failed"].promote is True

    # Debug certificate.
    dkey, dcert = _make_cert("Android Debug", days=365)
    debug_apk = tmp_path / "debug.apk"
    _v1_signed_apk(debug_apk, files, dkey, dcert)
    app3 = inspect_apk(debug_apk)
    assert app3.signing_health["certificates"][0]["is_debug"] is True
    assert "mobile-debug-certificate" in {o.vuln_class for o in analyze(app3)}

    # Weak small key (1024-bit RSA). SHA-1 cert signing is refused by
    # modern cryptography, so the weak-digest branch is covered below
    # with a fabricated CertificateInfo.
    wkey, wcert = _make_cert("Weak Signing", key_size=1024, hash_name="sha256")
    weak_apk = tmp_path / "weak.apk"
    _v1_signed_apk(weak_apk, files, wkey, wcert)
    app4 = inspect_apk(weak_apk)
    ch = app4.signing_health["certificates"][0]
    assert ch["key_size"] == 1024
    assert ch["small_key"] is True
    assert ch["weak_signature_algorithm"] is None
    assert "mobile-weak-signing" in {o.vuln_class for o in analyze(app4)}

    from scanner.platform.mobile.models import CertificateInfo
    from scanner.platform.mobile.signing import cert_health

    weak_info = CertificateInfo(
        sha256="ab" * 32,
        subject="CN=Old Signing",
        issuer="CN=Old Signing",
        signature_algorithm="1.2.840.113549.1.1.5",
        key_algorithm="RSA",
        key_size=1024,
    )
    wh = cert_health(weak_info)
    assert wh["weak_signature_algorithm"] == "sha1WithRSAEncryption"
    assert wh["small_key"] is True
    assert wh["self_signed"] is True

    # Unsigned APK.
    unsigned = _apk(tmp_path, _PLAIN_MANIFEST, "unsigned.apk")
    app5 = inspect_apk(unsigned)
    assert "unsigned" in app5.signing_health["issues"]
    assert "mobile-unsigned-app" in {o.vuln_class for o in analyze(app5)}
