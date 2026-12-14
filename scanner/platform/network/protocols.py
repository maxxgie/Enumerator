"""Protocol and service classification for network observations."""

from __future__ import annotations

import re

SERVICE_BY_PORT = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 123: "ntp", 135: "msrpc", 139: "netbios",
    143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb",
    465: "smtps", 587: "submission", 636: "ldaps", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 2049: "nfs",
    2375: "docker", 2376: "docker-tls", 3306: "mysql", 3389: "rdp",
    5432: "postgresql", 5601: "kibana", 5672: "amqp", 5900: "vnc",
    6379: "redis", 6443: "kubernetes", 8080: "http-alt", 8443: "https-alt",
    9042: "cassandra", 9200: "elasticsearch", 9300: "elasticsearch",
    10250: "kubelet", 27017: "mongodb",
}
CATEGORY_BY_SERVICE = {
    "ftp": "file-transfer", "ssh": "remote-access", "telnet": "remote-access",
    "smtp": "mail", "smtps": "mail", "submission": "mail", "imap": "mail",
    "imaps": "mail", "pop3": "mail", "pop3s": "mail", "dns": "name-service",
    "http": "web", "https": "web", "http-alt": "web", "https-alt": "web",
    "mysql": "database", "postgresql": "database", "mssql": "database",
    "oracle": "database", "mongodb": "database", "redis": "database",
    "elasticsearch": "search", "cassandra": "database", "amqp": "messaging",
    "smb": "file-sharing", "nfs": "file-sharing", "rdp": "remote-access",
    "vnc": "remote-access", "kubernetes": "orchestration",
    "kubelet": "orchestration", "docker": "orchestration",
    "docker-tls": "orchestration", "ldap": "directory", "ldaps": "directory",
    "snmp": "management", "ntp": "management", "msrpc": "rpc",
    "netbios": "file-sharing",
}
SENSITIVE_SERVICES = {
    "ftp", "ssh", "telnet", "smtp", "smb", "rdp", "mssql", "oracle",
    "mysql", "postgresql", "redis", "vnc", "mongodb", "elasticsearch",
    "cassandra", "kubernetes", "kubelet", "docker", "ldap",
}
VERSION_RE = re.compile(r"([A-Za-z][A-Za-z0-9_.-]*/[0-9][0-9A-Za-z_.-]*)")
NUMERIC_VERSION_RE = re.compile(r"\b([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b")


def detect(port: int, banner: str = "", tls: dict | None = None,
           protocol: str = "tcp") -> dict:
    banner = banner or ""
    first = banner.splitlines()[0] if banner else ""
    lowered = first.lower()
    service = SERVICE_BY_PORT.get(port, "")
    if not service:
        if "http/" in lowered:
            service = "http"
        elif "ssh-" in lowered:
            service = "ssh"
        elif "smtp" in lowered:
            service = "smtp"
        elif "ftp" in lowered:
            service = "ftp"
        elif "redis" in lowered:
            service = "redis"
    version = ""
    if service == "ssh":
        match = re.search(r"SSH-[0-9.]+-([A-Za-z0-9_.-]+)", first)
        if match:
            version = match.group(1)
    if not version:
        match = VERSION_RE.search(first)
        if match:
            version = match.group(1)
    if not version:
        match = NUMERIC_VERSION_RE.search(first)
        if match:
            version = match.group(1)
    hints = []
    if tls and (tls.get("subject") or tls.get("issuer")):
        hints.append("tls")
    if "http/" in lowered:
        hints.append("http")
    if service in ("kubernetes", "kubelet"):
        hints.append("kubernetes")
    if service in ("elasticsearch", "kibana"):
        hints.append("elasticsearch")
    return {
        "service": service or "unknown",
        "category": CATEGORY_BY_SERVICE.get(service, "other"),
        "version": version,
        "protocol": protocol,
        "confidence": 80 if first else 40,
        "hints": hints,
        "sensitive": service in SENSITIVE_SERVICES,
        "tls": bool(tls and (tls.get("subject") or tls.get("issuer")
                             or tls.get("version"))),
    }