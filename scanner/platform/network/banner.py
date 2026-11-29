"""Banner grabbing and response fingerprinting."""

from __future__ import annotations

import hashlib
import socket
import ssl
from dataclasses import dataclass
from typing import Callable

TLS_PORTS = {443, 465, 587, 636, 993, 995, 2376, 6443, 8443, 10250}
HTTP_PORTS = {80, 443, 8080, 8443}


def _flatten_name(name: object) -> str:
    if isinstance(name, (list, tuple)):
        return ", ".join(str(part) for pair in name for part in pair)
    return str(name or "")


@dataclass
class BannerGrabber:
    connector: Callable[[str, int, float], dict] | None = None

    def grab(self, asset: str, ip: str, port: int, timeout: float,
             tls_required: bool = False) -> dict:
        if self.connector is not None:
            result = dict(self.connector(ip, port, timeout))
            result.setdefault("tls", {})
            result.setdefault("banner", "")
            result.setdefault("response_hash", "")
            result.setdefault("error", "")
            return result
        result = {"banner": "", "tls": {}, "response_hash": "", "error": ""}
        sock = None
        try:
            sock = socket.create_connection((ip, port), timeout=timeout)
            if tls_required or port in TLS_PORTS:
                context = ssl._create_unverified_context()
                sock = context.wrap_socket(sock, server_hostname=asset)
                cert = sock.getpeercert() or {}
                cipher = sock.cipher()
                result["tls"] = {
                    "subject": _flatten_name(cert.get("subject")),
                    "issuer": _flatten_name(cert.get("issuer")),
                    "version": sock.version() or "",
                    "cipher": cipher[0] if cipher else "",
                }
            if port in HTTP_PORTS:
                host = asset if ":" not in asset else f"[{asset}]"
                sock.sendall((f"HEAD / HTTP/1.0\r\nHost: {host}\r\n"
                              "User-Agent: scanner-network-intel/1.0\r\n\r\n")
                             .encode("ascii", "ignore"))
                data = sock.recv(4096)
            else:
                sock.settimeout(min(timeout, 1.5))
                data = sock.recv(4096)
            result["banner"] = (data or b"").decode("utf-8", "replace")
            result["response_hash"] = hashlib.sha256(data or b"").hexdigest()
        except OSError as exc:
            result["error"] = str(exc)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        return result