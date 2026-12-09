import asyncio
import tempfile

import httpx

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.core.scope import ScopeError
from scanner.platform.recon.domain_intel import DomainIntelEngine, RDAPClient
from scanner.platform.recon.email_intel import EmailIntelligenceEngine


def _db():
    db = Database(tempfile.mkdtemp() + "/email.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _rdap():
    payload = {
        "objectClassName": "domain",
        "ldhName": "example.com",
        "status": ["client transfer prohibited"],
        "entities": [
            {"roles": ["registrar"],
             "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]]},
            {"roles": ["registrant"],
             "vcardArray": ["vcard", [
                 ["fn", {}, "text", "Example Owner"],
                 ["org", {}, "text", "Example Org"],
                 ["adr", {}, "text", ["", "", "", "", "", "", "US"]],
             ]]},
        ],
        "nameservers": [{"ldhName": "NS1.Example.com"}],
        "events": [{"eventAction": "registration", "eventDate": "2020-01-01"}],
    }
    return httpx.MockTransport(lambda request: httpx.Response(200, json=payload))


class FakeDNS:
    def resolve(self, host, rtype):
        table = {
            ("example.com", "MX"): ["10 mx.google.com."],
            ("example.com", "TXT"): ['"v=spf1 include:_spf.google.com ~all"'],
            ("_dmarc.example.com", "TXT"): [
                '"v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"'],
            ("example.com", "A"): ["93.184.216.34"],
        }
        return table.get((host, rtype), [])


def _engine(db, pid):
    domain = DomainIntelEngine.for_program(db, pid, RDAPClient(transport=_rdap()))
    return EmailIntelligenceEngine.for_program(
        db, pid, {"email_dkim_selectors": ["google", "default"]},
        dns=FakeDNS(), domain=domain)


def test_schema_version_is_14():
    assert SCHEMA_VERSION == "35"


def test_email_collect_persists_infrastructure_findings_metadata_and_history():
    db, pid = _db()
    engine = _engine(db, pid)
    out = asyncio.run(engine.collect("example.com"))
    assert out["provider"] == "Google Workspace"
    assert out["policy"] == "quarantine"
    assert out["spf"] is True and out["dmarc"] is True
    assert out["findings"] == 3
    infra = db.list_email_infrastructure(pid, "example.com")[0]
    assert infra["mx"] == ["mx.google.com"]
    assert infra["dkim"] == []
    checks = {r["check"] for r in db.list_mail_security_findings(pid)}
    assert checks == {"weak_spf", "missing_dkim", "missing_bimi"}
    metadata = db.list_domain_metadata(pid, "example.com")[0]
    assert metadata["registrar"] == "Example Registrar"
    assert metadata["country"] == "US"
    assert metadata["asn"] == ""
    assert len(db.list_whois_history(pid, "example.com")) == 1
    asyncio.run(engine.collect("example.com"))
    assert len(db.list_whois_history(pid, "example.com")) == 1
    db.close()


def test_email_out_of_scope_rejected():
    db, pid = _db()
    engine = _engine(db, pid)
    try:
        asyncio.run(engine.collect("evil.org"))
        raise AssertionError("expected ScopeError")
    except ScopeError:
        pass
    db.close()


def test_email_api_routes():
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth

    db, pid = _db()
    db.record_email_infrastructure(pid, "example.com", mx=["mx.google.com"],
                                   provider="Google Workspace")
    db.record_mail_security_finding(pid, "example.com", "missing_dmarc",
                                    "high", 45)
    db.record_domain_metadata(pid, "example.com", registrar="Example Registrar")
    db.record_whois_history(pid, "example.com", registrar="Example Registrar")
    auth = Auth(db)
    auth.create_user("mail", "mail@example.com", "Str0ng!Passw0rd",
                     role="viewer")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "mail")).scalar_one()
    api = API(db, auth)
    for path, expected in (
        ("/api/email/infrastructure", "infrastructure"),
        ("/api/email/findings", "findings"),
        ("/api/email/metadata", "metadata"),
        ("/api/email/whois-history", "history"),
    ):
        code, payload = api.handle(
            "GET", path, {"X-API-Key": key}, None)
        assert code == 200 and expected in payload
    db.close()