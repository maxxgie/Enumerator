# Enumerator

Enumerator is a database-backed security assessment platform: vulnerability
research engines, parameter/DOM intelligence, scoped workflows, evidence
handling, and reporting, driven from one persistent interactive console or
the full command-line interface. Results are stored in a central database
(SQLite by default) and survive across sessions.

```text
Enumerator Security Platform
Enumerator >
```

## Quick start

### Installed application (Windows)

1. Run `Enumerator-Setup-<version>.exe` (per-user install, no admin rights).
2. From any terminal:

```bat
enumerator
```

This opens the persistent console. In a repository checkout the equivalent
is `python -m scanner.main` with no arguments, and every command below also
works directly, e.g. `enumerator program list`.

### From source

```powershell
python -m venv venv
venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m scanner.main
```

Requires Python 3.12+. Optional extras: Node.js 20+ to rebuild the GUI
bundle (`gui/`), Inno Setup 6 to compile the Windows installer
(`scripts/build_installer.ps1`), PyInstaller for frozen builds
(`scripts/build_release.ps1`).

## The console

`enumerator` with no arguments (or `enumerator console`) loads the
configuration, connects to the database once, and keeps that session —
config, database handle, active program/user context, and command history —
until you type `exit`. Session builtins: `help`, `status`, `version`,
`history`, `clear`, `reload`, `use program|user|db|config ...`, `guide`
(numbered menu), `reference`, `tasks`, `exit`. Everything else is the real
CLI with the session's `--config`/`--db` (and `--program`/`--user-id` when
set) injected automatically:

```text
Enumerator > program list
Enumerator > scan full example.com --passive
Enumerator > use program 3
Enumerator[3] > findings list
Enumerator[3] > tasks stats
```

The engagement-scoped menu (`guide`, inside the console) and the typed
workflow terminals (`enumerator repl`, `enumerator shell`) remain available
unchanged. Run `enumerator reference` for the auto-generated command tree,
or `<command> --help` anywhere.

Useful groups: `scan` (full/modular scans), `workflow`, `program` (scope,
notes, members), `findings`, `research`/`endpoint`, `attack-paths`,
`evidence`, `vuln`, `recon`, `crawl`, `tasks`/`queue`/`schedule` (background
work), `db`, `config`, `report`/`dashboard`, `serve` (REST API), `gui`,
`worker`, `health`.

## Where things live

Development checkouts keep the historical layout (`scanner.db`,
`scanner/config.yaml`, `reports/`). Installed builds use per-user
directories, overridable via `ENUMERATOR_HOME`, `ENUMERATOR_CONFIG_DIR`,
`ENUMERATOR_DATA_DIR`, `ENUMERATOR_LOG_DIR`, `ENUMERATOR_CACHE_DIR`,
`ENUMERATOR_UPDATE_DIR`, `SCANNER_DB`, `SCANNER_CONFIG`:

| Data | Installed location |
| --- | --- |
| Config | `%APPDATA%\Enumerator\config.yaml` (seeded from the shipped template on first run; upgrades never overwrite it) |
| Database | `%LOCALAPPDATA%\Enumerator\scanner.db` |
| Logs | `%LOCALAPPDATA%\Enumerator\logs\` |
| Updates/backups | `%LOCALAPPDATA%\Enumerator\updates\` |

`enumerator version` prints the resolved layout for the current build.

## Updates and rollback

Updates are manual and verified — nothing installs unattended:

```bat
enumerator check-update
enumerator update
enumerator rollback
```

See [docs/updating.md](docs/updating.md) for manifest signing, channels,
providers, backup/rollback behaviour, and release signing.
Versioning is central: `scanner/version.py` is the single source of truth,
propagated to packaging by `packaging/check_version_sync.py`.

## Building releases

```powershell
# Full release (GUI build + PyInstaller + portable zip + installer + manifest)
powershell -ExecutionPolicy Bypass -File scripts\build_release.ps1

# Skip stages you do not need
powershell -ExecutionPolicy Bypass -File scripts\build_release.ps1 -SkipGuiBuild -SkipInstaller

# Installer only (needs Inno Setup 6)
powershell -ExecutionPolicy Bypass -File scripts\build_installer.ps1
```

Outputs land in `release/` (`Enumerator-<version>-win64.zip`,
`Enumerator-Setup-<version>.exe`, `manifest.json`, `SHA256SUMS.txt`).
Pushing a `vX.Y.Z` tag runs `.github/workflows/release.yml`, which builds
and publishes the same artifacts (signing with the
`ENUMERATOR_RELEASE_PRIVATE_KEY_PEM` repository secret when configured).

## Documentation

- Feature overview: [docs/FEATURES.md](docs/FEATURES.md)
- Command reference: `enumerator reference`
- Interactive CLI: [docs/INTERACTIVE_CLI.md](docs/INTERACTIVE_CLI.md)
- Updates/rollback: [docs/updating.md](docs/updating.md)
- Troubleshooting: [docs/troubleshooting.md](docs/troubleshooting.md)
- Vulnerability research engine: [docs/vulnerability_research_engine.md](docs/vulnerability_research_engine.md)
- Production/operations: [docs/PRODUCTION.md](docs/PRODUCTION.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

## Development

```powershell
python -m ruff check scanner tests
python -m pytest tests/test_console.py tests/test_updater.py -q
python packaging/check_version_sync.py
```

Bump a release by editing `VERSION` in `scanner/version.py` (and the synced
copies in `pyproject.toml` / `gui/package.json`; `packaging/version_info.txt`
is regenerated by the build), then tag `v<version>`.

Only run active checks against systems you are authorized to test.
Intrusive/destructive behaviours stay behind explicit opt-ins in
configuration and environment gates.
