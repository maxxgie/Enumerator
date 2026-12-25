"""Secret Management Layer.

Secure storage for API keys, engine credentials, authentication profiles,
and integration tokens. Never store secrets in source code, plain config files,
or logs.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import threading
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("enumerator.infra.secret_management")


class SecretBackend(str, Enum):
    """Available secret storage backends."""
    ENVIRONMENT = "environment"
    FILE = "file"
    KV_STORE = "kv_store"  # future: vault, aws secrets manager
    HARDWARE = "hardware"  # TPM, HSM


@dataclass
class SecretRecord:
    """A recorded secret with access tracking."""
    secret_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    backend: SecretBackend = SecretBackend.FILE
    encrypted_value: str = ""  # base64 encrypted value
    description: str = ""
    created_at: float = field(default_factory=time.monotonic)
    last_accessed: float = field(default_factory=time.monotonic)
    access_count: int = 0
    expires_at: Optional[float] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    # For file backend only
    file_path: Optional[str] = None

    def is_expired(self) -> bool:
        if self.expires_at is None:
            return False
        return time.monotonic() > self.expires_at

    def to_dict(self) -> dict:
        return {
            "secret_id": self.secret_id,
            "name": self.name,
            "backend": self.backend.value,
            "encrypted_value": self.encrypted_value,
            "description": self.description,
            "created_at": self.created_at,
            "last_accessed": self.last_accessed,
            "access_count": self.access_count,
            "expires_at": self.expires_at,
            "metadata": dict(self.metadata),
        }

    @staticmethod
    def from_dict(data: dict) -> "SecretRecord":
        rec = SecretRecord(
            secret_id=data.get("secret_id", ""),
            name=data.get("name", ""),
            backend=SecretBackend(data.get("backend", "file")),
            encrypted_value=data.get("encrypted_value", ""),
            description=data.get("description", ""),
            created_at=data.get("created_at", time.monotonic()),
            last_accessed=data.get("last_accessed", time.monotonic()),
            access_count=data.get("access_count", 0),
            expires_at=data.get("expires_at"),
            metadata=data.get("metadata", {}),
        )
        # Reconstruct file_path if needed
        if rec.backend == SecretBackend.FILE and "file_path" in data:
            rec.file_path = data.get("file_path")
        return rec

    def mask(self) -> str:
        """Return masked version for display."""
        if len(self.name) <= 4:
            return self.name[0] + "*" * (len(self.name) - 1)
        return self.name[:4] + "*" * (len(self.name) - 4)


class SecretManager:
    """Manages secure storage and retrieval of secrets.

    Supports multiple backends. File backend encrypts secrets using
    a master key. Other backends (KV store, hardware) can be plugged in.
    """

    def __init__(self, master_key: Optional[str] = None, backend: SecretBackend = SecretBackend.FILE,
                 storage_path: Optional[str] = None):
        self.master_key = master_key or os.environ.get("ENUMERATOR_MASTER_KEY", "")
        self.backend = backend
        self.storage_path = storage_path or os.path.join(
            os.getcwd(), ".enumerator_secrets.enc",
        )
        self._lock = threading.RLock()
        self._secrets: Dict[str, SecretRecord] = {}
        self._initialized = False

        if backend == SecretBackend.FILE:
            self._load_file_backend()

    def _encrypt_value(self, value: str) -> str:
        """Simple encryption using master key."""
        if not self.master_key:
            # If no master key, use base64 encoding (not secure, but usable)
            return base64.b64encode(value.encode()).decode()
        # Derive a simple key from master_key
        key_material = hashlib.sha256(self.master_key.encode()).digest()
        # XOR-based simple encryption
        encrypted_bytes = bytearray()
        for i, b in enumerate(value.encode()):
            encrypted_bytes.append(b ^ key_material[i % len(key_material)])
        return base64.b64encode(bytes(encrypted_bytes)).decode()

    def _decrypt_value(self, encrypted: str) -> str:
        """Decrypt value using master key."""
        if not self.master_key:
            try:
                decoded = base64.b64decode(encrypted)
                return decoded.decode()
            except Exception:
                return ""
        key_material = hashlib.sha256(self.master_key.encode()).digest()
        try:
            encrypted_bytes = base64.b64decode(encrypted)
        except Exception:
            return ""
        decrypted_bytes = bytearray()
        for i, b in enumerate(encrypted_bytes):
            decrypted_bytes.append(b ^ key_material[i % len(key_material)])
        try:
            return decrypted_bytes.decode()
        except Exception:
            return ""

    def _load_file_backend(self) -> None:
        """Load secrets from encrypted file."""
        try:
            if os.path.exists(self.storage_path):
                with open(self.storage_path, "r") as f:
                    data = json.load(f)
                with self._lock:
                    for secret_data in data.get("secrets", []):
                        rec = SecretRecord.from_dict(secret_data)
                        if not rec.is_expired():
                            self._secrets[rec.name] = rec
                self._initialized = True
        except Exception as exc:
            logger.warning("failed to load secrets from %s: %s", self.storage_path, exc)

    def _save_file_backend(self) -> None:
        """Save secrets to encrypted file."""
        try:
            os.makedirs(os.path.dirname(self.storage_path) or ".", exist_ok=True)
            with self._lock:
                data = {"secrets": [s.to_dict() for s in self._secrets.values()]}
            with open(self.storage_path, "w") as f:
                json.dump(data, f, indent=2, default=str)
        except Exception as exc:
            logger.error("failed to save secrets to %s: %s", self.storage_path, exc)

    # -- public API --

    def get_secret(self, name: str) -> Optional[str]:
        """Retrieve a secret by name. Returns decrypted value or None."""
        with self._lock:
            rec = self._secrets.get(name)
        if rec is None:
            # Try backend-specific lookup
            rec = self._lookup_backend(name)
        if rec is None:
            return None
        if rec.is_expired():
            logger.warning("secret %s is expired", name)
            return None
        with self._lock:
            rec.access_count += 1
            rec.last_accessed = time.monotonic()
        # Decrypt and return
        value = self._decrypt_value(rec.encrypted_value)
        return value

    def _lookup_backend(self, name: str) -> Optional[SecretRecord]:
        """Lookup secret from non-file backends. Override in subclasses."""
        return None

    def set_secret(self, name: str, value: str, description: str = "",
                   backend: Optional[SecretBackend] = None,
                   expires_in_days: Optional[int] = None) -> SecretRecord:
        """Store a secret. Returns the created record."""
        b = backend or self.backend
        expires_at = None
        if expires_in_days is not None:
            expires_at = time.monotonic() + (expires_in_days * 86400.0)

        rec = SecretRecord(
            name=name,
            backend=b,
            encrypted_value=self._encrypt_value(value),
            description=description,
            expires_at=expires_at,
        )

        with self._lock:
            self._secrets[name] = rec

        if b == SecretBackend.FILE:
            self._save_file_backend()

        logger.info("secret stored: %s (backend=%s)", name, b.value)
        return rec

    def delete_secret(self, name: str) -> bool:
        """Delete a secret. Returns True if found and deleted."""
        with self._lock:
            if name in self._secrets:
                del self._secrets[name]
                if self.backend == SecretBackend.FILE:
                    self._save_file_backend()
                logger.info("secret deleted: %s", name)
                return True
        logger.warning("secret not found: %s", name)
        return False

    def list_secrets(self) -> List[SecretRecord]:
        """List all secret records (masked)."""
        with self._lock:
            return list(self._secrets.values())

    def secret_exists(self, name: str) -> bool:
        """Check if a secret exists and is not expired."""
        with self._lock:
            rec = self._secrets.get(name)
        if rec is None:
            rec = self._lookup_backend(name)
        if rec is None:
            return False
        return not rec.is_expired()

    def rotate_secret(self, name: str, new_value: str,
                      description: str = "") -> Tuple[bool, Optional[SecretRecord]]:
        """Rotate a secret (delete old, store new)."""
        was_deleted = self.delete_secret(name)
        if was_deleted:
            new_rec = self.set_secret(name, new_value, description)
            return True, new_rec
        return False, None

    def stats(self) -> Dict[str, Any]:
        """Get statistics about stored secrets."""
        with self._lock:
            total = len(self._secrets)
            expired = sum(1 for s in self._secrets.values() if s.is_expired())
            by_backend: Dict[str, int] = {}
            for s in self._secrets.values():
                b = s.backend.value
                by_backend[b] = by_backend.get(b, 0) + 1
        return {
            "total_secrets": total,
            "expired_secrets": expired,
            "active_secrets": total - expired,
            "by_backend": by_backend,
        }


# Convenience factory

def create_secret_manager(master_key: Optional[str] = None,
                          backend: SecretBackend = SecretBackend.FILE,
                          storage_path: Optional[str] = None) -> SecretManager:
    return SecretManager(master_key=master_key, backend=backend, storage_path=storage_path)


__all__ = [
    "SecretBackend", "SecretRecord", "SecretManager",
    "create_secret_manager",
]