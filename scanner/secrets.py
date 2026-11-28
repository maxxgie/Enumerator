"""Encrypted secret management (Phase 7).

Uses ``cryptography`` Fernet (AES-128-CBC + HMAC) with PBKDF2 key derivation.
Secrets are stored encrypted at rest (file-backed vault) and can be read back
only with the correct key. Also supports encrypting/decrypting whole config
files so credentials are never stored in plaintext.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def generate_key() -> bytes:
    """Generate a fresh Fernet key (urlsafe base64, 32 bytes)."""
    return Fernet.generate_key()


def derive_key(passphrase: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    """Derive a Fernet key from a passphrase. Returns (key, salt)."""
    salt = salt or os.urandom(16)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                     iterations=390000)
    key = base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))
    return key, salt


class SecretManager:
    """File-backed encrypted secret vault."""

    def __init__(self, vault_path: str | Path, key: bytes | None = None):
        self.path = Path(vault_path)
        self.key = key or generate_key()
        self._fernet = Fernet(self.key)
        if not self.path.exists():
            self.path.write_text("{}", encoding="utf-8")

    def _load(self) -> dict:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return {}

    def _save(self, data: dict) -> None:
        self.path.write_text(json.dumps(data), encoding="utf-8")

    def set_secret(self, name: str, value: str) -> None:
        data = self._load()
        data[name] = self._fernet.encrypt(value.encode("utf-8")).decode("ascii")
        self._save(data)

    def get_secret(self, name: str) -> str | None:
        data = self._load()
        token = data.get(name)
        if token is None:
            return None
        try:
            return self._fernet.decrypt(token.encode("ascii")).decode("utf-8")
        except InvalidToken:
            return None

    def delete_secret(self, name: str) -> None:
        data = self._load()
        if name in data:
            del data[name]
            self._save(data)

    def list_keys(self) -> list[str]:
        return sorted(self._load().keys())


def encrypt_file(src: str | Path, dst: str | Path, key: bytes) -> str:
    """Encrypt a file's bytes into ``dst``; returns dst path."""
    f = Fernet(key)
    data = Path(src).read_bytes()
    Path(dst).write_bytes(f.encrypt(data))
    return str(dst)


def decrypt_file(src: str | Path, dst: str | Path, key: bytes) -> str:
    """Decrypt a Fernet-encrypted file into ``dst``; returns dst path."""
    f = Fernet(key)
    data = Path(src).read_bytes()
    Path(dst).write_bytes(f.decrypt(data))
    return str(dst)