import base64
import json

import httpx
import pytest

from scanner.platform.vuln.saml_oauth import (
    OAuthProbeEngine,
    SamlProbeEngine,
    analyze_discovery,
    analyze_id_token,
    analyze_saml_response,
    build_saml_variants,
)

LEGIT = """<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_resp1" Version="2.0">
<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">https://idp.example.test</saml:Issuer>
<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:Reference URI="#_legit1"><ds:DigestValue>abc</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>xyz</ds:SignatureValue></ds:Signature>
<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_legit1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">
<saml:Issuer>https://idp.example.test</saml:Issuer>
<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">victim@example.test</saml:NameID>
<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="https://sp.example.test/acs" NotOnOrAfter="2099-01-01T00:00:00Z"/></saml:SubjectConfirmation></saml:Subject>
<saml:Conditions NotBefore="2026-01-01T00:00:00Z" NotOnOrAfter="2099-01-01T00:00:00Z"><saml:AudienceRestriction><saml:Audience>https://sp.example.test</saml:Audience></saml:AudienceRestriction></saml:Conditions>
<saml:AuthnStatement AuthnInstant="2026-01-01T00:00:00Z"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>
</saml:Assertion>
</samlp:Response>"""


def _jwt(header, claims, sig="c2ln"):
    def b64(obj):
        return base64.urlsafe_b64encode(
            json.dumps(obj).encode()).decode().rstrip("=")
    return f"{b64(header)}.{b64(claims)}.{sig}"


def test_analyze_flags_xsw_precondition_and_unsigned():
    attacker = ('<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" '
                'ID="_evil1"><saml:Issuer>https://idp.example.test</saml:Issuer>'
                '<saml:Subject><saml:NameID>attacker@evil.test</saml:NameID></saml:Subject>'
                '<saml:Conditions NotOnOrAfter="2099-01-01T00:00:00Z">'
                '<saml:AudienceRestriction><saml:Audience>https://sp.example.test'
                '</saml:Audience></saml:AudienceRestriction></saml:Conditions>'
                '</saml:Assertion>')
    doc = LEGIT.replace("</samlp:Response>", attacker + "</samlp:Response>")
    out = analyze_saml_response(doc)
    types = {f["type"] for f in out["findings"]}
    assert "xsw_precondition" in types
    assert "unsigned_assertion" in types
    names = {a.get("nameid") for a in out["assertions"]}
    assert "victim@example.test" in names and "attacker@evil.test" in names


def test_analyze_legit_signed_assertion_clean():
    out = analyze_saml_response(LEGIT)
    assert out["assertions"][0]["signed"] is True
    assert not [f for f in out["findings"] if f["type"] == "unsigned_assertion"]


def test_build_variants_structure():
    variants = {v["name"]: v["xml"] for v in build_saml_variants(LEGIT)}
    xsw1 = variants["xsw1_legit_in_object"]
    assert "<ds:Object>" in xsw1 and 'ID="_legit1"' in xsw1
    assert "attacker@evil.test" in xsw1 and 'ID="_attacker0"' in xsw1
    excl = variants["signature_exclusion"]
    assert "SignatureValue" not in excl and "attacker@evil.test" in excl
    tamper = variants["nameid_tamper"]
    assert "attacker@evil.test" in tamper and "victim@example.test" not in tamper
    assert "https://attacker.example.test/sp" in variants["audience_tamper"]
    assert "2104-01-01" in variants["expiry_extension"]


@pytest.mark.asyncio
async def test_saml_probe_requires_authorized():
    calls = []

    def handler(request):
        calls.append(request.url.path)
        return httpx.Response(302, headers={"location": "/home",
                                            "set-cookie": "session=abc; HttpOnly"})

    engine = SamlProbeEngine(transport=httpx.MockTransport(handler))
    out = await engine.probe_variants("https://sp.example.test/acs", LEGIT,
                                      authorized=False)
    assert out["status"] == "skipped"
    assert calls == []


@pytest.mark.asyncio
async def test_saml_probe_candidate_only_on_session_signal():
    def handler(request):
        import urllib.parse
        body = request.read().decode()
        field = urllib.parse.unquote(body.split("SAMLResponse=")[1].split("&")[0])
        xml = base64.b64decode(field).decode()
        # Vulnerable ACS: accepts only XSW1 (signed legit assertion hidden
        # in ds:Object BEFORE the attacker assertion is read as identity).
        if ("<ds:Object>" in xml and 'ID="_attacker0"' in xml
                and xml.index("<ds:Object>") < xml.index('ID="_legit1"')):
            return httpx.Response(302, headers={
                "location": "/dashboard",
                "set-cookie": "session=evil; HttpOnly"})
        return httpx.Response(400, text="Invalid signature")

    engine = SamlProbeEngine(transport=httpx.MockTransport(handler))
    out = await engine.probe_variants("https://sp.example.test/acs", LEGIT,
                                      authorized=True)
    names = {r["variant"] for r in out["candidates"]}
    assert names == {"xsw1_legit_in_object"}, out["results"]


@pytest.mark.asyncio
async def test_oauth_redirect_bypass_and_pkce_oracles():
    def handler(request):
        q = request.url.params
        redirect_uri = q.get("redirect_uri", "")
        rt = q.get("response_type", "code")
        if rt == "token":
            return httpx.Response(302, headers={
                "location": f"{redirect_uri}#access_token=tok123"})
        if redirect_uri.startswith("https://evil.example.test"):
            return httpx.Response(302, headers={
                "location": f"{redirect_uri}?code=abc123"})
        if q.get("code_challenge_method") == "plain" or "code_challenge" not in q:
            if redirect_uri == "https://victim.example.test/callback":
                return httpx.Response(302, headers={
                    "location": f"{redirect_uri}?code=abc123&state=enumerator-state-1"})
            return httpx.Response(200, text="<form>login</form>")
        return httpx.Response(302, headers={
            "location": f"{redirect_uri}?error=invalid_request"})

    engine = OAuthProbeEngine(transport=httpx.MockTransport(handler))
    out = await engine.probe_authorize(
        "https://idp.example.test/authorize", "client1",
        "https://victim.example.test/callback", authorized=True,
        variants=["https://evil.example.test/callback",
                  "https://victim.example.test.evil.example.test/callback"])
    by_test = {}
    for r in out["results"]:
        by_test.setdefault(r["test"], []).append(r)
    assert by_test["redirect_uri_bypass"][0]["candidate"] is True
    assert by_test["pkce_plain"][0]["candidate"] is True
    assert by_test["state_missing"][0]["candidate"] is True
    assert by_test["implicit_flow"][0]["candidate"] is True


@pytest.mark.asyncio
async def test_oauth_login_page_is_inconclusive_not_candidate():
    def handler(request):
        return httpx.Response(200, text="<form>login page</form>")

    engine = OAuthProbeEngine(transport=httpx.MockTransport(handler))
    out = await engine.probe_authorize(
        "https://idp.example.test/authorize", "client1",
        "https://victim.example.test/callback", authorized=True,
        variants=["https://evil.example.test/callback"])
    assert out["candidates"] == []
    assert all(r["verdict"] == "inconclusive" for r in out["results"])


@pytest.mark.asyncio
async def test_oauth_probe_requires_authorized():
    engine = OAuthProbeEngine()
    out = await engine.probe_authorize(
        "https://idp.example.test/authorize", "c",
        "https://victim.example.test/cb", authorized=False)
    assert out["status"] == "skipped"


def test_analyze_discovery_flags_implicit_and_plain():
    findings = analyze_discovery({
        "response_types_supported": ["code", "token", "id_token token"],
        "code_challenge_methods_supported": ["plain"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_basic"],
        "grant_types_supported": ["authorization_code", "password"],
    })
    types = {f["type"] for f in findings}
    assert {"implicit_flow_supported", "pkce_plain_only",
            "public_client_auth", "ropc_enabled"} <= types


def test_analyze_id_token_flags():
    none_tok = _jwt({"alg": "none"}, {"sub": "1"})
    types = {f["type"] for f in analyze_id_token(none_tok)["findings"]}
    assert "alg_none" in types and "missing_exp" in types
    kid_tok = _jwt({"alg": "RS256", "kid": "../../etc/passwd"},
                   {"sub": "1", "iss": "i", "aud": "a", "exp": 4102444800})
    types = {f["type"] for f in analyze_id_token(kid_tok)["findings"]}
    assert "kid_injection" in types
    ok_tok = _jwt({"alg": "RS256", "kid": "abc"},
                  {"sub": "1", "iss": "i", "aud": "a", "exp": 4102444800})
    assert analyze_id_token(ok_tok)["findings"] == []
