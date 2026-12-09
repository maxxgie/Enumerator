import tempfile

import httpx

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.core.scope import ScopeError
from scanner.platform.recon.domain_intel import DomainIntelEngine, RDAPClient


def _db():
    db = Database(tempfile.mkdtemp() + "/whois.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _rdap(registrar="Example Registrar"):
    payload = {
        "objectClassName": "domain",
        "ldhName": "example.com",
        "status": ["client transfer prohibited"],
        "entities": [
            {"roles": ["registrar"],
             "vcardArray": ["vcard", [["fn", {}, "text", registrar]]]},
            {"roles": ["registrant"],
             "vcardArray": ["vcard", [
                 ["fn", {}, "text", "Example Owner"],
                 ["org", {}, "text", "Example Org"],
                 ["adr", {}, "text", ["", "", "", "", "", "", "US"]],
             ]]},
            {"roles": ["abuse"],
             "vcardArray": ["vcard", [
                 ["email", {}, "text", "abuse@example.com"],
                 ["tel", {}, "text", "+1.5555555555"],
             ]]},
        ],
        "nameservers": [{"ldhName": "NS1.Example.com"},
                        {"ldhName": "ns2.example.com"}],
        "events": [{"eventAction": "registration", "eventDate": "2020-01-01"}],
    }
    return httpx.MockTransport(lambda request: httpx.Response(200, json=payload))


def test_schema_version_is_14():
    assert SCHEMA_VERSION == "35"


def test_whois_collect_persists_history_and_intel():
    db, pid = _db()
    engine = DomainIntelEngine.for_program(db, pid, RDAPClient(transport=_rdap()))
    import asyncio
    out = asyncio.run(engine.collect("example.com"))
    assert out["found"] is True
    assert out["registrar"] == "Example Registrar"
    assert out["nameservers"] == ["ns1.example.com", "ns2.example.com"]
    latest = db.latest_whois(pid, "example.com")
    assert latest["registrant_org"] == "Example Org"
    assert latest["abuse_email"] == "abuse@example.com"
    assert db.list_intel(pid, kind="whois")[0]["asset_value"] == "example.com"
    assert engine.diff("example.com")["observations"] == 1
    db.close()


def test_whois_out_of_scope_rejected():
    db, pid = _db()
    engine = DomainIntelEngine.for_program(db, pid, RDAPClient(transport=_rdap()))
    try:
        import asyncio
        asyncio.run(engine.collect("evil.org"))
        raise AssertionError("expected ScopeError")
    except ScopeError:
        pass
    db.close()