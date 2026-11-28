"""Automated takeover registration (opt-in, credentialed).

Registration is provider-specific and only runs when the operator supplies
credentials via environment. Without credentials the provider reports
``available=False`` and the claim stays manual. Nothing is registered on a
third party without explicit authorization.
"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass
class RegistrationResult:
    provider: str
    available: bool
    registered: bool
    detail: str


class Provider:
    name = "generic"

    def available(self) -> bool:
        return False

    def register(self, claim) -> RegistrationResult:
        return RegistrationResult(self.name, self.available(), False,
                                  "manual registration required")


class S3Provider(Provider):
    name = "aws-s3"

    def available(self) -> bool:
        return bool(os.environ.get("AWS_ACCESS_KEY_ID")) and _has_boto3()

    def register(self, claim) -> RegistrationResult:
        if not self.available():
            return RegistrationResult(self.name, False, False,
                                      "boto3/AWS creds missing")
        import boto3  # type: ignore
        bucket = claim.host.split(".")[0]
        s3 = boto3.client("s3")
        try:
            s3.create_bucket(Bucket=bucket)
            s3.put_object(Bucket=bucket, Key=".well-known/takeover-claim.txt",
                          Body=claim.token.encode())
            return RegistrationResult(self.name, True, True, f"bucket {bucket}")
        except Exception as exc:  # noqa: BLE001
            return RegistrationResult(self.name, True, False, str(exc))


class GitHubPagesProvider(Provider):
    name = "github-pages"

    def available(self) -> bool:
        return bool(os.environ.get("GITHUB_TOKEN"))

    def register(self, claim) -> RegistrationResult:
        if not self.available():
            return RegistrationResult(self.name, False, False,
                                      "GITHUB_TOKEN missing")
        import httpx
        repo = os.environ.get("GITHUB_PAGES_REPO")
        if not repo:
            return RegistrationResult(self.name, True, False,
                                      "GITHUB_PAGES_REPO not set")
        token = os.environ["GITHUB_TOKEN"]
        url = f"https://api.github.com/repos/{repo}/contents/.well-known/takeover-claim.txt"
        try:
            r = httpx.put(url, headers={"Authorization": f"Bearer {token}"},
                          json={"message": "takeover claim",
                                "content": _b64(claim.token)})
            ok = r.status_code in (200, 201)
            return RegistrationResult(self.name, True, ok, f"http {r.status_code}")
        except Exception as exc:  # noqa: BLE001
            return RegistrationResult(self.name, True, False, str(exc))


def _has_boto3() -> bool:
    try:
        import boto3  # noqa: F401
        return True
    except Exception:  # noqa: BLE001
        return False


def _b64(text: str) -> str:
    import base64
    return base64.b64encode(text.encode()).decode()


_PROVIDERS = [S3Provider(), GitHubPagesProvider()]


def register(claim, service: str | None = None) -> RegistrationResult:
    for p in _PROVIDERS:
        if service and p.name not in service.lower() and p.name.split("-")[0] not in service.lower():
            continue
        if p.available():
            return p.register(claim)
    return RegistrationResult("generic", False, False,
                              "no credentialed provider; manual registration")