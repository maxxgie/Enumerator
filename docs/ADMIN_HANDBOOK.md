# Administrator Handbook

## Install
```
pip install -r requirements.txt
playwright install chromium   # optional screenshots
```

## Configure
Edit `scanner/config.yaml`:
- `scope.allow` — your in-scope roots (required).
- `settings.report_dir`, `settings.audit_log`.
- `settings.notify` for Slack/Discord/email.

## Run a scan
```
python -m scanner.main scan example.com --passive
python -m scanner.main health
python -m scanner.main interactive
```

## Serve API + dashboard
```
python -m scanner.main serve            # REST API on :8000
python -m scanner.main report --dashboard reports/dashboard.html
```

## Distributed workers
```
python -m scanner.main worker --db scanner.db
```
Workers register/heartbeat via `WorkerRegistry`; coordinate with `ScanCoordinator`.

## Operations
- Health: `python -m scanner.main health`
- Diagnostics bundle: `OpsCenter.diagnostics_bundle(path)`
- Feature flags / maintenance: `OpsCenter.set_flag`, `set_maintenance`
- Backups: `python -m scanner.main db backup --out backup.db`
- Restore: `python -m scanner.main db restore --src backup.db`

## Security
- Rotate API keys: `Auth.rotate_api_key(username)`
- Encrypt secrets: `SecretManager(vault).set_secret("smtp", "...")`
- SBOM: `SBOM().generate("sbom.json")`