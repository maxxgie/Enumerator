import asyncio
import base64
import json
import tempfile

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from scanner.core.config import validate_config
from scanner.platform.claim import ClaimStore, ClaimVerifier
from scanner.platform.playbooks import for_service
from scanner.platform.sso import OIDCConfig, OIDCProvider, SAMLConfig, SAMLProvider


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def test_fingerprint_coverage_and_playbooks():
    cfg = validate_config({"fingerprints": []})
    assert cfg.settings.per_scan_dirs is True
    assert for_service("AWS S3")["verify"] == ["http"]
    assert "steps" in for_service("Unknown Service")


def test_oidc_login_against_fake_idp():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = key.public_key().public_numbers()
    kid = "k1"
    token = jwt.encode({"sub": "u1", "email": "u1@example.com",
                        "nonce": "n1", "iss": "https://idp.test"},
                       key, algorithm="RS256", headers={"kid": kid})
    jwks = {"keys": [{"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
                      "n": _b64u(pub.n.to_bytes((pub.n.bit_length() + 7) // 8, "big")),
                      "e": _b64u(pub.e.to_bytes((pub.e.bit_length() + 7) // 8, "big"))}]}

    def handler(request: httpx.Request) -> httpx.Response:
        p = request.url.path
        if p.endswith("openid-configuration"):
            return httpx.Response(200, json={
                "issuer": "https://idp.test",
                "authorization_endpoint": "https://idp.test/auth",
                "token_endpoint": "https://idp.test/token",
                "jwks_uri": "https://idp.test/jwks"})
        if p == "/token":
            return httpx.Response(200, json={"id_token": token,
                                             "access_token": "a"})
        if p == "/jwks":
            return httpx.Response(200, json=jwks)
        return httpx.Response(404)

    provider = OIDCProvider(OIDCConfig(issuer="https://idp.test",
                                       client_id="cid"), transport=httpx.MockTransport(handler))
    meta = provider.discovery()
    assert meta["issuer"] == "https://idp.test"
    claims = provider.verify_id_token(token, nonce="n1")
    assert claims["sub"] == "u1"


def test_saml_parse_unsigned_assertion():
    xml = """<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">
      <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
        <saml:Subject><saml:NameID>u1@example.com</saml:NameID></saml:Subject>
        <saml:Conditions NotBefore="2000-01-01T00:00:00Z"
                         NotOnOrAfter="2999-01-01T00:00:00Z"/>
        <saml:AttributeStatement>
          <saml:Attribute Name="role"><saml:AttributeValue>operator</saml:AttributeValue></saml:Attribute>
        </saml:AttributeStatement>
      </saml:Assertion>
    </samlp:Response>"""
    p = SAMLProvider(SAMLConfig(entry_point="https://idp.test/sso",
                                issuer="sp", verify_signature=False))
    claims = p.parse_response(xml)
    assert claims["name_id"] == "u1@example.com"
    assert claims["attributes"]["role"] == "operator"
    assert claims["verified"] is False


def test_claim_uses_playbook():
    store = ClaimStore(tempfile.mkdtemp())
    v = ClaimVerifier(store)
    c = v.new_claim("x.example.com", "AWS S3")
    ins = v.instructions(c)
    assert ins["playbook"]["verify"] == ["http"]
    assert ins["token"] == c.token


def test_distributed_two_workers_cover_all():
    from scanner.platform.distributed import Coordinator
    hosts = [f"h{i}.example.com" for i in range(30)]
    c = Coordinator(shard_count=2)
    parts = c.plan(hosts)
    assert len(parts) == 2
    c.register("w0", 0, len(parts[0]))
    c.register("w1", 1, len(parts[1]))
    out = c.rebalance(hosts)
    assert set(out) == {"w0", "w1"}
    assert sum(len(v) for v in out.values()) == 30
    assert all(c.heartbeat(w) for w in out)
    assert len(c.live_workers()) == 2


def test_compose_wires_tls_and_redis():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    compose = (root / "deploy" / "docker-compose.yml").read_text(encoding="utf-8")
    assert "nginx" in compose and "redis" in compose
    assert "tls.conf" in compose and "certs" in compose
    assert (root / "deploy" / "nginx" / "tls.conf").exists()
    assert (root / "deploy" / ".env.example").exists()