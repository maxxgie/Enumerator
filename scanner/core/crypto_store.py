"""Encryption at rest for scan artifacts (Fernet/AES128-CBC+HMAC).

Key is read from an environment variable (default SCANNER_ENCRYPTION_KEY) or
derived from a passphrase. Never hard-code keys.
"""

from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

ENV_KEY = "SCANNER_ENCRYPTION_KEY"


def load_key(env: str = ENV_KEY) -> bytes:
    raw = os.environ.get(env)
    if not raw:
        raise RuntimeError(f"{env} is not set")
    if raw.startswith("passphrase:"):
        digest = hashlib.sha256(raw.encode("utf-8")).digest()
        return base64.urlsafe_b64encode(digest)
    try:
        decoded = base64.urlsafe_b64decode(raw.encode("utf-8"))
        if len(decoded) == 32:
            return raw.encode("utf-8")
    except Exception:  # noqa: BLE001
        pass
    digest = hashlib.sha256(raw.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def encrypt_file(src: str | Path, dst: str | Path,
                 key: bytes | None = None) -> str:
    key = key or load_key()
    data = Path(src).read_bytes()
    token = Fernet(key).encrypt(data)
    Path(dst).write_bytes(token)
    return str(dst)


def decrypt_file(src: str | Path, dst: str | Path,
                 key: bytes | None = None) -> str:
    key = key or load_key()
    try:
        data = Fernet(key).decrypt(Path(src).read_bytes())
    except InvalidToken as exc:
        raise RuntimeError("invalid key or corrupted ciphertext") from exc
    Path(dst).write_bytes(data)
    return str(dst)


def is_encrypted(path: str | Path) -> bool:
    try:
        Fernet(load_key()).decrypt(Path(path).read_bytes())
        return True
    except Exception:  # noqa: BLE001
        return False