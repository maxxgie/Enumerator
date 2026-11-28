"""Live SSO integration check against a real IdP (Okta/Entra/Google).

Configure via environment and run:
  OIDC_ISSUER=https://your-idp OIDC_CLIENT_ID=... OIDC_CLIENT_SECRET=... \
  OIDC_REDIRECT_URI=https://scanner.example.com/auth/callback \
  python scripts/sso_live_check.py

Verifies discovery, JWKS availability, and builds a valid authorize URL.
Does not complete a browser login (no user interaction).
"""
import os
import sys

from scanner.platform.sso import OIDCConfig, OIDCProvider, SSOError


def main() -> int:
    issuer = os.environ.get("OIDC_ISSUER")
    cid = os.environ.get("OIDC_CLIENT_ID")
    secret = os.environ.get("OIDC_CLIENT_SECRET", "")
    redirect = os.environ.get("OIDC_REDIRECT_URI", "")
    if not issuer or not cid:
        print("Set OIDC_ISSUER and OIDC_CLIENT_ID (and OIDC_CLIENT_SECRET).")
        return 2
    p = OIDCProvider(OIDCConfig(issuer=issuer, client_id=cid,
                                client_secret=secret, redirect_uri=redirect))
    try:
        meta = p.discovery()
        print(f"issuer={meta.get('issuer')}")
        print(f"authorization_endpoint={meta.get('authorization_endpoint')}")
        print(f"jwks_uri={meta.get('jwks_uri')}")
        jwks = p._jwks()  # noqa: SLF001
        print(f"jwks_keys={len(jwks)}")
        url = p.authorize_url(state="live-check", nonce="live-nonce")
        print(f"authorize_url={url}")
    except (SSOError, Exception) as exc:  # noqa: BLE001
        print(f"FAILED: {exc}")
        return 1
    finally:
        p.close()
    print("OK: discovery + JWKS + authorize URL")
    return 0


if __name__ == "__main__":
    sys.exit(main())