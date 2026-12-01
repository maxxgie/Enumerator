"""Phase 9 test suite — DNS depth, TLS SAN promotion, deep HTTP verification,
fingerprint expansion.

Offline: monkeypatched DNS, httpx MockTransport, locally generated certificates.
"""

from __future__ import annotations

import asyncio
import sys
import tempfile
from pathlib import Path

import httpx
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scanner.core.config import Settings
from scanner.discovery.resolver import Resolver
from scanner.verify.fingerprints import Fingerprint, FingerprintDB
from scanner.verify.tls import _parse_cert, cert_hosts
from scanner.verify.verifier import Verifier


def _cfg(**over):
    base = {"settings": {"report_dir": tempfile.mkdtemp(),
                         "concurrency": 5, "dns_timeout": 1, "dns_retries": 0}}
    base["settings"].update(over)
    return base


# --------------------------------------------------------------- DNS depth
def test_resolver_deep_records():
    r = Resolver(_cfg())

    async def fake(host, rdtype):
        table = {"A": ["1.2.3.4"], "AAAA": [], "CNAME": [],
                 "MX": ["mail.example.com"], "NS": ["ns1.example.com"],
                 "TXT": ["v=spf1 include:_spf.example.com ~all", "other"],
                 "SOA": ["ns1.example.com hostmaster.example.com"],
                 "CAA": ["0 issue \"letsencrypt.org\""],
                 "PTR": ["ptr.example.com"], "DNAME": ["d.example.com"],
                 "SRV": ["0 5 443 t.example.com"],
                 "_dmarc": ["v=DMARC1; p=none"]}
        if host.startswith("_dmarc."):
            return table["_dmarc"]
        return table.get(rdtype, [])

    r._query = fake  # type: ignore[assignment]
    rec = asyncio.run(r.resolve_record("www.example.com"))
    assert rec["spf_records"] == ["v=spf1 include:_spf.example.com ~all"]
    assert rec["dmarc_records"] == ["v=DMARC1; p=none"]
    assert rec["ptr_records"] == ["ptr.example.com"]
    assert rec["dname_records"] == ["d.example.com"]
    assert rec["srv_records"] == ["0 5 443 t.example.com"]
    assert rec["dangling"] is False


def test_resolver_zone_transfer_and_nsec_are_safe():
    r = Resolver(_cfg())

    async def no_ns(host, rdtype):
        return []

    r._query = no_ns  # type: ignore[assignment]
    assert asyncio.run(r.zone_transfer("example.com")) == []

    async def boom(*_a, **_k):
        raise RuntimeError("blocked")

    r._resolver.resolve = boom  # type: ignore[assignment]
    assert asyncio.run(r.nsec_walk("example.com")) == []


# ----------------------------------------------------------- TLS SAN parse
def _make_cert(sans):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    cert = (x509.CertificateBuilder()
            .subject_name(subject).issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(__import__("datetime").datetime(2020, 1, 1))
            .not_valid_after(__import__("datetime").datetime(2030, 1, 1))
            .add_extension(x509.SubjectAlternativeName(
                [x509.DNSName(s) for s in sans]), critical=False)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


def test_tls_parse_sans_and_cert_hosts_unreachable():
    der = _make_cert(["a.example.com", "*.wild.example.com"])
    info = _parse_cert(der)
    assert "a.example.com" in info["san"]
    assert cert_hosts("127.0.0.1", timeout=0.2) == []


# ------------------------------------------------- deep HTTP verification
def _fpdb():
    return FingerprintDB([Fingerprint(
        service="Heroku", cname_pattern="herokudns.com",
        fingerprint="No such app", http_status=404, confidence="high")])


def test_verifier_deep_paths_and_content_hash():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, text="No such app")

    v = Verifier(_cfg(verify_paths=["/", "/index.html"]),
                 _fpdb(), audit=_Audit(),
                 transport=httpx.MockTransport(handler))
    rec = {"host": "x.herokudns.com", "cname_chain": ["x.herokudns.com"],
           "final_target": "x.herokudns.com"}
    res = asyncio.run(v.run([rec]))[0]
    assert res["status"] == "vulnerable"
    assert len(res["content_hash"]) == 64
    assert "redirect_chain" in res


def test_verifier_http_fallback():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "https":
            raise httpx.ConnectError("tls blocked")
        return httpx.Response(404, text="No such app")

    v = Verifier(_cfg(verify_http_fallback=True),
                 _fpdb(), audit=_Audit(),
                 transport=httpx.MockTransport(handler))
    rec = {"host": "x.herokudns.com", "cname_chain": ["x.herokudns.com"],
           "final_target": "x.herokudns.com"}
    res = asyncio.run(v.run([rec]))[0]
    assert res["http_status"] == 404 and res["status"] == "vulnerable"


class _Audit:
    def write(self, *_a, **_k):
        return None


# ------------------------------------------------------ fingerprint DB
def test_fingerprint_merge_and_reload():
    base = FingerprintDB([Fingerprint("A", "a.example", "x", 404, "high")])
    other = FingerprintDB([Fingerprint("A", "a2.example", "y", 404, "low"),
                           Fingerprint("B", "b.example", "z", 404, "high")])
    merged = base.merge(other)
    assert {f.service for f in merged.fingerprints} == {"A", "B"}
    assert next(f for f in merged.fingerprints if f.service == "A").fingerprint == "y"

    d = tempfile.mkdtemp()
    p = Path(d) / "fp.yaml"
    p.write_text(yaml.safe_dump({"fingerprints": [
        {"service": "C", "cname_pattern": "c.example",
         "fingerprint": "c", "http_status": 404, "confidence": "high"}]}),
        encoding="utf-8")
    base.reload(p)
    assert [f.service for f in base.fingerprints] == ["C"]


def test_settings_defaults_and_real_config_parses():
    s = Settings()
    assert s.enable_dns_deep is False and s.enable_san_promotion is True
    assert s.verify_paths == ["/"] and s.verify_http_fallback is True
    from scanner.core.config import load_config
    cfg = load_config("scanner/config.yaml")
    services = {f["service"] for f in cfg.model_dump()["fingerprints"]}
    assert "Heroku" in services and "Azure Web Apps" in services