"""Enterprise SSO — OIDC / OAuth2, SAML 2.0, SCIM provisioning, and WebAuthn.

Providers are opt-in and configured per tenant. Network calls use httpx and are
only made when a provider is configured; tests inject a transport. WebAuthn uses
the ``fido2`` library when installed and otherwise reports the feature as
unavailable rather than faking an authenticator.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import urllib.parse
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any

import httpx
import jwt

try:  # optional, real WebAuthn when present
    from fido2.client import Fido2Client  # type: ignore
    from fido2.server import Fido2Server  # type: ignore
    _FIDO2_AVAILABLE = True
except Exception:  # noqa: BLE001
    Fido2Client = None  # type: ignore
    Fido2Server = None  # type: ignore
    _FIDO2_AVAILABLE = False


class SSOError(Exception):
    """Raised for SSO configuration or verification failures."""


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


@dataclass
class OIDCConfig:
    issuer: str
    client_id: str
    client_secret: str = ""
    redirect_uri: str = ""
    scopes: str = "openid email profile"
    discovery_path: str = "/.well-known/openid-configuration"

    def discovery_url(self) -> str:
        return self.issuer.rstrip("/") + self.discovery_path


@dataclass
class SAMLConfig:
    entry_point: str
    issuer: str
    audience: str = ""
    verify_signature: bool = False
    idp_cert: str | None = None


class OIDCProvider:
    """OIDC / OAuth2 authorization-code flow with JWKS verification."""

    def __init__(self, config: OIDCConfig, transport: httpx.BaseTransport | None = None):
        self.cfg = config
        self._client = httpx.Client(transport=transport, timeout=15.0) if transport else httpx.Client(timeout=15.0)
        self._jwks_cache: dict[str, Any] = {"keys": [], "fetched": 0.0}

    def discovery(self) -> dict:
        r = self._client.get(self.cfg.discovery_url())
        r.raise_for_status()
        return r.json()

    def authorize_url(self, state: str | None = None, nonce: str | None = None) -> str:
        meta = self.discovery()
        params = {
            "response_type": "code",
            "client_id": self.cfg.client_id,
            "redirect_uri": self.cfg.redirect_uri,
            "scope": self.cfg.scopes,
            "state": state or secrets.token_urlsafe(16),
            "nonce": nonce or secrets.token_urlsafe(16),
        }
        return meta["authorization_endpoint"] + "?" + urllib.parse.urlencode(params)

    def exchange_code(self, code: str) -> dict:
        meta = self.discovery()
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.cfg.redirect_uri,
            "client_id": self.cfg.client_id,
        }
        if self.cfg.client_secret:
            data["client_secret"] = self.cfg.client_secret
        r = self._client.post(meta["token_endpoint"], data=data)
        r.raise_for_status()
        return r.json()

    def _jwks(self) -> list[dict]:
        meta = self.discovery()
        if time.time() - self._jwks_cache["fetched"] > 3600:
            r = self._client.get(meta["jwks_uri"])
            r.raise_for_status()
            self._jwks_cache = {"keys": r.json().get("keys", []),
                                "fetched": time.time()}
        return self._jwks_cache["keys"]

    def verify_id_token(self, id_token: str, nonce: str | None = None) -> dict:
        meta = self.discovery()
        key = None
        for jwk in self._jwks():
            try:
                key = jwt.PyJWK(jwk).key
                break
            except Exception:  # noqa: BLE001
                continue
        if key is None:
            raise SSOError("no usable JWKS key for id_token")
        options = {"verify_aud": bool(meta.get("client_id"))}
        claims = jwt.decode(id_token, key=key,
                            algorithms=["RS256", "ES256", "RS384", "RS512"],
                            audience=meta.get("client_id") or None,
                            options=options)
        if nonce and claims.get("nonce") != nonce:
            raise SSOError("nonce mismatch in id_token")
        return claims

    def close(self) -> None:
        self._client.close()


class SAMLProvider:
    """SAML 2.0 response parsing (signature verification optional)."""

    def __init__(self, config: SAMLConfig):
        self.cfg = config

    @staticmethod
    def _local(tag: str) -> str:
        return tag.split("}", 1)[-1]

    def parse_response(self, xml: str) -> dict:
        try:
            root = ET.fromstring(xml)
        except ET.ParseError as exc:
            raise SSOError(f"invalid SAML XML: {exc}") from exc
        name_id = None
        attributes: dict[str, Any] = {}
        for el in root.iter():
            local = self._local(el.tag)
            if local == "NameID" and name_id is None:
                name_id = (el.text or "").strip()
            elif local == "Attribute":
                name = el.attrib.get("Name")
                values = [(v.text or "").strip() for v in el
                          if self._local(v.tag) == "AttributeValue"]
                if name:
                    attributes[name] = values[0] if len(values) == 1 else values
        if not name_id:
            raise SSOError("SAML response missing NameID")
        verified = False
        if self.cfg.verify_signature:
            verified = self._verify(xml)
            if not verified:
                raise SSOError("SAML signature verification failed")
        return {"name_id": name_id, "attributes": attributes,
                "verified": verified}

    def _verify(self, xml: str) -> bool:
        try:
            from signxml import XMLVerifier  # type: ignore
        except Exception:  # noqa: BLE001
            return False
        try:
            cert = self.cfg.idp_cert or ""
            XMLVerifier().verify(xml, x509_cert=cert.encode() if cert else None)
            return True
        except Exception:  # noqa: BLE001
            return False


class SCIMClient:
    """SCIM 2.0 user provisioning against an identity provider."""

    def __init__(self, base_url: str, bearer_token: str,
                 transport: httpx.BaseTransport | None = None):
        self.base = base_url.rstrip("/")
        self.token = bearer_token
        self._client = httpx.Client(transport=transport, timeout=15.0) if transport else httpx.Client(timeout=15.0)

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self.token}",
                "Content-Type": "application/scim+json"}

    def provision_user(self, username: str, email: str,
                       display_name: str = "") -> dict:
        payload = {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "userName": username,
            "displayName": display_name or username,
            "emails": [{"value": email, "primary": True}],
        }
        r = self._client.post(f"{self.base}/Users", json=payload,
                              headers=self._headers())
        r.raise_for_status()
        return r.json()

    def deprovision_user(self, scim_id: str) -> None:
        r = self._client.delete(f"{self.base}/Users/{scim_id}",
                                headers=self._headers())
        r.raise_for_status()

    def close(self) -> None:
        self._client.close()


class WebAuthnManager:
    """WebAuthn / FIDO2 registration and assertion (requires ``fido2``)."""

    def __init__(self, rp_id: str, rp_name: str = "TakeoverScanner",
                 origin: str = "https://scanner.local"):
        self.rp_id = rp_id
        self.rp_name = rp_name
        self.origin = origin
        self.available = _FIDO2_AVAILABLE
        self._server = (Fido2Server({"id": rp_id, "name": rp_name}, origin)
                        if _FIDO2_AVAILABLE else None)

    def register_begin(self, username: str) -> dict:
        if not self.available:
            raise SSOError("WebAuthn requires the 'fido2' package")
        return self._server.register_begin(  # type: ignore[union-attr]
            {"id": username, "name": username},
            credentials=[])

    def register_complete(self, state: Any, response: dict) -> dict:
        if not self.available:
            raise SSOError("WebAuthn requires the 'fido2' package")
        auth_data = self._server.register_complete(  # type: ignore[union-attr]
            state, response)
        return {"credential_id": _b64url(auth_data.credential_data.credential_id),
                "public_key": _b64url(auth_data.credential_data.public_key),
                "counter": auth_data.authenticator_data.counter}

    def authenticate_begin(self, credentials: list[dict]) -> dict:
        if not self.available:
            raise SSOError("WebAuthn requires the 'fido2' package")
        creds = [{"id": c["credential_id"], "publicKey": c["public_key"]}
                 for c in credentials]
        return self._server.authenticate_begin(  # type: ignore[union-attr]
            creds)

    def authenticate_complete(self, state: Any, response: dict) -> bool:
        if not self.available:
            raise SSOError("WebAuthn requires the 'fido2' package")
        self._server.authenticate_complete(state, response)  # type: ignore[union-attr]
        return True


class SSO:
    """Registry and claim-mapping facade used by the API and Auth."""

    def __init__(self, db, auth=None):
        self.db = db
        self.auth = auth
        self._providers: dict[str, OIDCProvider | SAMLProvider] = {}

    def register_oidc(self, name: str, config: OIDCConfig,
                      transport: httpx.BaseTransport | None = None) -> None:
        self._providers[name] = OIDCProvider(config, transport)
        self.db.set_sso_config(name, "oidc", {
            "issuer": config.issuer, "client_id": config.client_id,
            "redirect_uri": config.redirect_uri, "scopes": config.scopes})

    def register_saml(self, name: str, config: SAMLConfig) -> None:
        self._providers[name] = SAMLProvider(config)
        self.db.set_sso_config(name, "saml", {
            "entry_point": config.entry_point, "issuer": config.issuer,
            "audience": config.audience,
            "verify_signature": config.verify_signature})

    def provider(self, name: str):
        p = self._providers.get(name)
        if p is None:
            raise SSOError(f"unknown SSO provider: {name}")
        return p

    def map_claims(self, claims: dict) -> dict:
        """Normalize provider claims to a local identity + role hint."""
        email = (claims.get("email") or claims.get("mail")
                 or claims.get("preferred_username") or "")
        username = (claims.get("preferred_username")
                    or claims.get("sub") or email.split("@")[0])
        groups = claims.get("groups") or claims.get("roles") or []
        if isinstance(groups, str):
            groups = [groups]
        role = "viewer"
        if isinstance(groups, (list, tuple)):
            joined = {str(g).lower() for g in groups}
            if "admin" in joined or "security-admin" in joined:
                role = "admin"
            elif "analyst" in joined or "security" in joined:
                role = "analyst"
        return {"username": username, "email": email, "role": role,
                "subject": claims.get("sub")}

    def login_oidc(self, name: str, code: str, nonce: str | None = None) -> dict:
        provider = self.provider(name)
        tokens = provider.exchange_code(code)  # type: ignore[union-attr]
        claims = provider.verify_id_token(tokens["id_token"], nonce)  # type: ignore[union-attr]
        identity = self.map_claims(claims)
        if self.auth is not None and not self._user_exists(identity["username"]):
            self.auth.provision_user(identity["username"], identity["email"], role=identity["role"])
        return identity

    def login_saml(self, name: str, xml: str) -> dict:
        parsed = self.provider(name).parse_response(xml)  # type: ignore[union-attr]
        claims = {"sub": parsed["name_id"],
                  "email": parsed["attributes"].get("email", ""),
                  "preferred_username": parsed["attributes"].get(
                      "username", parsed["name_id"]),
                  "groups": parsed["attributes"].get("groups", [])}
        identity = self.map_claims(claims)
        if self.auth is not None and not self._user_exists(identity["username"]):
            self.auth.provision_user(identity["username"], identity["email"], role=identity["role"])
        return identity

    def _user_exists(self, username: str) -> bool:
        try:
            return self.auth.get_user(username) is not None  # type: ignore[union-attr]
        except Exception:  # noqa: BLE001
            return False