from scanner.platform.network import (
    NetworkRiskEngine,
    PortScanner,
    ServiceDetector,
    detect,
)


def test_protocol_detection_and_risk():
    fact = ServiceDetector().detect(
        22, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1")
    assert fact["service"] == "ssh"
    assert fact["version"].startswith("OpenSSH_8.9")
    risk = NetworkRiskEngine().evaluate(fact)
    assert risk["severity"] in ("high", "critical")
    assert "sensitive service" in risk["reasons"]


def test_http_and_tls_detection():
    fact = detect(443, "HTTP/1.1 200 OK\r\nServer: nginx",
                  {"subject": "CN=example.com"})
    assert fact["service"] == "https"
    assert "tls" in fact["hints"] and "http" in fact["hints"]


def test_port_scanner_uses_connector():
    calls = []

    def connector(ip, port, timeout):
        calls.append((ip, port))
        if port == 22:
            return {"banner": "SSH-2.0-OpenSSH_9.0", "tls": {},
                    "response_hash": "x", "error": ""}
        return {"banner": "", "tls": {}, "response_hash": "", "error": "closed"}

    scanner = PortScanner()
    scanner.grabber.connector = connector
    rows = scanner.scan("example.com", "93.184.216.34", [22, 80], 1.0)
    # Every probed port is reported with an explicit state now (the
    # scanner no longer silently drops error results).
    assert [(r["port"], r["state"]) for r in rows] == [
        (22, "open"), (80, "closed")]
    assert calls == [("93.184.216.34", 22), ("93.184.216.34", 80)]