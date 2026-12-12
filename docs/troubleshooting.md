# Troubleshooting

## `enumerator` does not start the console

- Bare `enumerator` (no arguments) opens the persistent console. With an
  argument it runs that command; a bare hostname runs a full scan.
  `python -m scanner` is not a module — use `python -m scanner.main` or the
  installed `enumerator` entry point.
- If the console exits immediately with a config error, validate the
  config: `enumerator config validate` (inside the console: `reload`
  after fixing the file; the previous config is kept on error).

## Which database/config is in use?

Run `enumerator version` (or `version` in the console): it prints the
resolved config, database, log, cache, and update paths for the current
build. Development checkouts use `scanner.db` + `scanner/config.yaml` in
the working directory; installed builds use the per-user directories in
the README table. `SCANNER_DB` / `SCANNER_CONFIG` override both modes;
inside the console, `use db <path>` and `use config <path>` switch the
session (`use program <id>` / `use user <id>` set injected context).

## Commands run in the console affect the wrong database

Passthrough commands receive the session `--db`/`--config` only when the
command declares those options and you did not pass them yourself —
explicit flags always win. Check `status` in the console for the active
paths, or pass `--db <path>` explicitly.

## Update check/install fails

- `updates are disabled` — set `update.enabled: true` in config.
- `manifest is unsigned but a trusted public key is configured` — the
  release was published without `manifest.json.sig`, or the configured
  key does not match the signing key. Publish the signature, fix
  `ENUMERATOR_UPDATE_PUBLIC_KEY`, or (not recommended for public
  releases) set `update.require_signature: false`.
- `manifest channel ... does not match` — align `update.channel` with the
  release channel, or pass `--channel`.
- Check `<update_dir>/updates.log` for the recorded attempt.
- Rollback after a bad install: `enumerator rollback`.

## Installer build says ISCC.exe not found

Install Inno Setup 6 (`https://jrsoftware.org/isinfo.php`); the build
script locates `ISCC.exe` on PATH or under `Program Files (x86)\Inno Setup 6`.
The portable zip and PyInstaller build work without it
(`-SkipInstaller`).

## Frozen build fails on a missing optional module

The PyInstaller spec excludes heavyweight packages the scanner never
imports (torch/tensorflow/pandas/Qt stacks) and force-collects `passlib`
handlers. If a genuinely used optional import is reported missing at
runtime, add it to `hiddenimports` in `packaging/Enumerator.spec` — do not
remove the exclusions wholesale.

## Tests

Run targeted suites during development; the full suite is long:

```powershell
python -m pytest tests/test_console.py tests/test_updater.py -q
python -m ruff check scanner tests
```
