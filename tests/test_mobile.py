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
