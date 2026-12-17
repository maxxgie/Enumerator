"""Checksum and signature verification for downloaded updates.

Integrity rules enforced here:

* artifact SHA-256 digests are always verified after download;
* when a trusted Ed25519 public key is configured (config value, PEM
  path, ``ENUMERATOR_UPDATE_PUBLIC_KEY``, or a bundled
  ``update_public_key.pem``), the detached manifest signature is
  verified and a missing signature is rejected;
* with no trusted key configured the manifest is accepted on
  checksum/HTTPS grounds and the absence of a key is reported by the
  caller — production releases should ship/embed a trusted key.
"""

from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

from ...core.paths import resource_root
from .models import VerificationError

CHUNK_SIZE = 1024 * 1024


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_checksum(path: str | Path, expected_sha256: str, expected_size: int | None = None) -> None:
    """Raise :class:`VerificationError` unless size and SHA-256 match."""
    path = Path(path)
    if expected_size is not None:
        actual_size = path.stat().st_size
        if actual_size != expected_size:
            raise VerificationError(
                f"size mismatch for {path.name}: expected {expected_size}, got {actual_size}")
    actual = sha256_file(path)
    if actual.lower() != expected_sha256.lower():
        raise VerificationError(
            f"sha256 mismatch for {path.name}: expected {expected_sha256}, got {actual}")


def _load_public_key_pem(material: str) -> object:
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    return load_pem_public_key(material.encode("utf-8"))


def resolve_trusted_public_key(config_value: str | None = None):
    """Resolve the trusted manifest-signing key, or ``None`` if unset.

    Order: explicit config value (PEM text or a path to a PEM file),
    ``ENUMERATOR_UPDATE_PUBLIC_KEY`` (same forms), then a bundled
    ``update_public_key.pem`` next to the resources / in this package.
    """
    candidates: list[str] = []
    if config_value:
        candidates.append(config_value)
    env_value = os.environ.get("ENUMERATOR_UPDATE_PUBLIC_KEY")
    if env_value:
        candidates.append(env_value)
    bundled = [
        resource_root() / "update_public_key.pem",
        Path(__file__).with_name("trusted_public_key.pem"),
    ]
    for candidate in candidates:
        material = candidate
        if "-----BEGIN" not in material:
            path = Path(material).expanduser()
            if path.is_file():
                material = path.read_text(encoding="utf-8")
            else:
                continue
        try:
            return _load_public_key_pem(material)
        except Exception as exc:  # malformed key material is a hard error
            raise VerificationError(f"invalid trusted public key: {exc}") from exc
    for path in bundled:
        if path.is_file():
            try:
                return _load_public_key_pem(path.read_text(encoding="utf-8"))
            except Exception as exc:
                raise VerificationError(f"invalid bundled public key {path}: {exc}") from exc
    return None


def verify_manifest_signature(manifest_bytes: bytes, signature_b64: str | None,
                              public_key, *, require: bool = True) -> None:
    """Verify the detached Ed25519 signature over the exact manifest bytes."""
    if public_key is None:
        return
    if not signature_b64:
        if require:
            raise VerificationError(
                "release manifest is unsigned but a trusted public key is configured")
        return
    from cryptography.exceptions import InvalidSignature

    try:
        signature = base64.b64decode(signature_b64.strip(), validate=True)
    except Exception as exc:
        raise VerificationError(f"manifest signature is not valid base64: {exc}") from exc
    try:
        public_key.verify(signature, manifest_bytes)
    except InvalidSignature as exc:
        raise VerificationError("manifest signature verification failed") from exc
    except Exception as exc:
        raise VerificationError(f"manifest signature verification failed: {exc}") from exc


def sign_manifest(manifest_bytes: bytes, private_key_pem: str) -> str:
    """Sign manifest bytes with a PEM Ed25519 private key (release tooling)."""
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    key = load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("manifest signing requires an Ed25519 private key")
    return base64.b64encode(key.sign(manifest_bytes)).decode("ascii")


__all__ = [
    "resolve_trusted_public_key",
    "sha256_bytes",
    "sha256_file",
    "sign_manifest",
    "verify_checksum",
    "verify_manifest_signature",
]
