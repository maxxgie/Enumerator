# Disaster Recovery

## Backup
- Logical: `python -m scanner.main db backup --out backup.db`
- Encrypted: `SecretManager.encrypt_file(backup, out, key)`
- Scheduled: `OpsCenter.register_task("backup", fn, interval=86400)`

## Restore
1. Stop workers/API.
2. `python -m scanner.main db restore --src backup.db`
3. Verify: `python -m scanner.main health` (integrity_check).
4. Restart services.

## RPO/RTO
- RPO: last backup interval (default daily).
- RTO: < 15 min (restore + health check).

## Failure injection
- Kill a worker → `WorkerRegistry.discover()` marks it stale after 60s;
  `ScanCoordinator` reassigns via `load_balance()`.
- DB corruption → `integrity_check()` reports; restore from backup.