from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEPLOY = ROOT / "deploy"


def _load_compose(name):
    import yaml
    text = (DEPLOY / name).read_text(encoding="utf-8")
    return yaml.safe_load(text)


def test_docker_compose_prod_services_reference_existing_services():
    compose = _load_compose("docker-compose.prod.yml")
    services = set(compose["services"])
    for name, svc in compose["services"].items():
        deps = svc.get("depends_on") or {}
        dep_names = deps if isinstance(deps, list) else list(deps.keys())
        for dep in dep_names:
            assert dep in services, f"{name} depends_on missing service {dep}"


def test_docker_compose_prod_scanner_has_healthcheck():
    compose = _load_compose("docker-compose.prod.yml")
    scanner = compose["services"]["scanner"]
    assert "healthcheck" in scanner
    assert scanner["healthcheck"]["test"][0] == "CMD"


def test_docker_compose_prod_scanner_exposes_8088():
    compose = _load_compose("docker-compose.prod.yml")
    scanner = compose["services"]["scanner"]
    assert "8088" in scanner.get("expose", [])


def test_docker_compose_ci_depends_on_healthy_services():
    compose = _load_compose("docker-compose.ci.yml")
    services = set(compose["services"])
    scanner = compose["services"]["scanner"]
    deps = scanner["depends_on"]
    for dep, cond in deps.items():
        assert dep in services
        cond_val = cond if isinstance(cond, str) else cond.get("condition")
        assert cond_val == "service_healthy", (dep, cond)


def test_dockerfile_healthcheck_references_scanner_db():
    text = (DEPLOY / "Dockerfile").read_text(encoding="utf-8")
    assert "HEALTHCHECK" in text
    assert "scanner.core.db" in text
    assert "health_check" in text
    assert "SCANNER_DB" in text


def test_docker_compose_ports_do_not_conflict_with_k8s():
    """Compose scanner port 8088 must match k8s containerPort and serve --port."""
    import yaml

    prod = _load_compose("docker-compose.prod.yml")
    compose_port = None
    for p in prod["services"]["scanner"].get("expose", []):
        compose_port = int(p)

    docs = [d for d in yaml.safe_load_all(
        (DEPLOY / "kubernetes.yaml").read_text(encoding="utf-8")) if d]
    by_kind = {d["kind"]: d for d in docs}
    container_port = by_kind["Deployment"]["spec"]["template"]["spec"]["containers"][0]["ports"][0]["containerPort"]

    assert compose_port == container_port == 8088


def test_nginx_tls_conf_referenced_by_compose():
    text = (DEPLOY / "docker-compose.prod.yml").read_text(encoding="utf-8")
    assert "./config.prod.yaml:/app/deploy/config.prod.yaml:ro" in text
    nginx_conf = (DEPLOY / "nginx" / "nginx.conf").read_text(encoding="utf-8")
    assert "limit_req_zone" in nginx_conf
