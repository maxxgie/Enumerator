import tempfile
from pathlib import Path

from scanner.core.config import load_config
from scanner.core.db import Database

ROOT = Path(__file__).resolve().parent.parent


def test_production_config_extends_and_fails_closed():
    cfg = load_config(ROOT / "deploy" / "config.prod.yaml")
    assert cfg.scope.allow == []
    assert cfg.authorization.roots == []
    assert cfg.settings.require_authorization is True
    assert cfg.settings.require_api_key is True
    assert cfg.settings.report_dir == "/data/reports"
    assert cfg.model_dump()["fingerprints"]


def test_sqlite_backup_restore_round_trip():
    with tempfile.TemporaryDirectory() as d:
        db = Database(str(Path(d) / "scanner.db"))
        pid = db.create_program("prod", "private", "", "")
        assert pid
        backup = db.backup(str(Path(d) / "backup.db"))
        db.close()

        restored = Database(str(Path(d) / "scanner.db"))
        restored.restore(backup)
        assert restored.list_programs()
        restored.close()


def test_production_compose_uses_postgres_not_sqlite():
    text = (ROOT / "deploy" / "docker-compose.prod.yml").read_text(
        encoding="utf-8")
    assert "postgres:16-alpine" in text
    assert "pg_isready" in text
    assert "/data/scanner.db" not in text
    assert "nginx.conf:/etc/nginx/nginx.conf" in text


def test_nginx_rate_limit_zone_is_declared():
    text = (ROOT / "deploy" / "nginx" / "nginx.conf").read_text(
        encoding="utf-8")
    assert "limit_req_zone" in text
    assert "zone=api" in text