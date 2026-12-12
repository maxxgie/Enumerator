# Updating Enumerator

Updates are **manual, verified, and reversible**. `check-update` only
reports; `update` asks for confirmation (unless `--yes`), downloads to a
staging directory, verifies size + SHA-256 (and the manifest signature when
a trusted key is configured), backs up the current install tree, and hands
off to the isolated `Updater.exe` helper, which waits for Enumerator to
exit, runs the installer silently, and relaunches the app.

```bat
enumerator check-update            :: report only
enumerator check-update --json     :: machine-readable
enumerator update                  :: download + verify + install
enumerator update --download-only  :: verify only; launch nothing
enumerator rollback                :: restore the latest pre-update backup
```

User data is preserved: the database, config, reports, logs, and update
backups live outside the install tree (or in installer-preserved locations)
and installer runs never overwrite an existing `config\config.yaml`.

## Configuration

Under `update:` in `config.yaml` (defaults shown):

```yaml
update:
  enabled: true            # master switch for check/update/rollback
  auto_check: false        # true: startup notice only, never downloads
  provider: github         # github | http
  channel: stable          # stable | beta (or any custom channel name)
  repository: maxxgie/Enumerator
  manifest_url: null       # set => direct-URL (self-hosted) provider
  manifest_public_key: null  # PEM text or path to PEM; env fallback below
  timeout_seconds: 30.0
  retries: 2
  allow_downgrade: false
  require_signature: true  # reject unsigned manifests when a key is set
```

CLI flags `--channel`, `--repository`, `--artifact`, and `--allow-downgrade`
override config for one run. A GitHub token may be supplied via
`ENUMERATOR_GITHUB_TOKEN` (or `GITHUB_TOKEN`) for private repositories; it
is only sent to the GitHub API host.

Trust anchors for manifest signatures, in order: `update.manifest_public_key`,
the `ENUMERATOR_UPDATE_PUBLIC_KEY` environment variable (PEM text or a path),
then a bundled `update_public_key.pem`. With no trusted key configured the
manifest is accepted on HTTPS + artifact-checksum grounds and the absence
of a key is logged — production releases should ship/embed a key and keep
`require_signature: true`.

## Manifests and signing

Releases publish `manifest.json` next to the artifacts:

```json
{
  "product": "Enumerator",
  "version": "1.0.0",
  "channel": "stable",
  "released_at": "2026-01-01T00:00:00+00:00",
  "artifacts": [
    {"name": "Enumerator-Setup-1.0.0.exe", "kind": "installer",
     "sha256": "<64 hex>", "size": 123456}
  ]
}
```

Validation is strict: product must match, version must be semver, artifact
names must be bare filenames (no paths/traversal), digests must be 64-char
hex, sizes positive, duplicates rejected. The detached Ed25519 signature
(`manifest.json.sig`, base64 over the exact manifest bytes) is verified
when a trusted public key is present.

Generate a manifest (+ optional signature) from built artifacts:

```powershell
python packaging\make_manifest.py --version 1.0.0 --channel stable `
    --output-dir release --sign-key release-private.pem
```

The GitHub Actions release workflow signs with the
`ENUMERATOR_RELEASE_PRIVATE_KEY_PEM` repository secret when set and
publishes `manifest.json` / `manifest.json.sig` as release assets; the
GitHub provider picks the latest stable release (or the newest
non-draft release for other channels).

## Rollback

`enumerator rollback` restores the most recent timestamped install backup
from `<update_dir>/backups/install_*` via the same isolated helper. The
backup is taken immediately before every apply, excludes user-state
directories (`data`, `logs`, `cache`, `updates`, `reports`, `workspaces`,
`*.db`, `*.log`), and restoring copies binaries back over the install tree
without touching user data. Update history is logged to
`<update_dir>/updates.log`; the last attempt outcome is
`<update_dir>/last_result.json`.

Downgrades are refused (`update.allow_downgrade: false`) unless explicitly
allowed per-config or per-run (`enumerator update --allow-downgrade`).
