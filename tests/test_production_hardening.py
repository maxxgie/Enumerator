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


def test_kubernetes_manifest_is_consistent():
    import yaml

    docs = [d for d in yaml.safe_load_all(
        (ROOT / "deploy" / "kubernetes.yaml").read_text(encoding="utf-8"))
        if d]
    by_kind = {d["kind"]: d for d in docs}
    assert {"PersistentVolumeClaim", "Deployment", "Service",
            "HorizontalPodAutoscaler"} <= set(by_kind)

    deployment = by_kind["Deployment"]
    pod_spec = deployment["spec"]["template"]["spec"]
    container = pod_spec["containers"][0]
    # PVC referenced by the pod exists in the manifest.
    claim = pod_spec["volumes"][0]["persistentVolumeClaim"]["claimName"]
    assert claim == by_kind["PersistentVolumeClaim"]["metadata"]["name"]
    # Selector/labels line up across Deployment and Service.
    labels = deployment["spec"]["template"]["metadata"]["labels"]
    assert deployment["spec"]["selector"]["matchLabels"] == labels
    assert by_kind["Service"]["spec"]["selector"] == labels
    # Service targetPort matches the container port and `serve --port`.
    assert by_kind["Service"]["spec"]["ports"][0]["targetPort"] == \
        container["ports"][0]["containerPort"]
    args = container["args"]
    assert args[0] == "serve"
    assert args[args.index("--port") + 1] == str(container["ports"][0]["containerPort"])
    # Readiness probe must hit a route the platform app actually serves.
    assert container["readinessProbe"]["httpGet"]["path"] == "/health"
    # HPA targets the Deployment in this manifest.
    ref = by_kind["HorizontalPodAutoscaler"]["spec"]["scaleTargetRef"]
    assert ref["name"] == deployment["metadata"]["name"]