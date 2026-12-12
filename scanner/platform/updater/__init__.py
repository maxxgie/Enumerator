"""Secure manual updater for Enumerator.

Updates are always explicit user actions (``check-update`` / ``update``
CLI commands): manifests are parsed strictly, signatures verified when
a trusted key is configured, artifacts verified by size + SHA-256,
the current install backed up, and replacement handed to the isolated
Updater helper process.
"""

from .installer import backup_install, installer_command, restore_backup
from .models import (
    Artifact,
    DownloadError,
    ManifestError,
    ReleaseFetch,
    ReleaseManifest,
    UpdateError,
    UpdateInfo,
    VerificationError,
    parse_manifest,
)
from .providers import GitHubReleaseProvider, HttpReleaseProvider, build_provider
from .security import resolve_trusted_public_key, sha256_file, verify_checksum
from .service import UpdateService, check_for_update

__all__ = [
    "Artifact",
    "DownloadError",
    "GitHubReleaseProvider",
    "HttpReleaseProvider",
    "ManifestError",
    "ReleaseFetch",
    "ReleaseManifest",
    "UpdateError",
    "UpdateInfo",
    "UpdateService",
    "VerificationError",
    "backup_install",
    "build_provider",
    "check_for_update",
    "installer_command",
    "parse_manifest",
    "resolve_trusted_public_key",
    "restore_backup",
    "sha256_file",
    "verify_checksum",
]
