"""Banner grabbing and response fingerprinting."""

from __future__ import annotations

import contextlib
import hashlib
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass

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
            result.setdefault("connected", False)
            result.setdefault("state_hint", "")
            return result
        result = {"banner": "", "tls": {}, "response_hash": "", "error": "",
                  "connected": False, "state_hint": ""}
        sock = None
        try:
            sock = socket.create_connection((ip, port), timeout=timeout)
            result["connected"] = True
            if tls_required or port in TLS_PORTS:
                context = ssl._create_unverified_context()
                sock = context.wrap_socket(sock, server_hostname=asset)
                cert = sock.getpeercert() or {}
                cipher = sock.cipher()
                sans = cert.get("subjectAltName") or ()
                sans_list = [str(v) for _t, v in (sans if isinstance(sans, (list, tuple)) else [])]
                result["tls"] = {
                    "subject": _flatten_name(cert.get("subject")),
                    "issuer": _flatten_name(cert.get("issuer")),
                    "version": sock.version() or "",
                    "cipher": cipher[0] if cipher else "",
                    "subject_alt_name": ", ".join(sans_list),
                    "not_valid_after": str(cert.get("notValidAfter") or ""),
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
        except ConnectionRefusedError as exc:
            result["state_hint"] = "closed"
            result["error"] = str(exc)
        except TimeoutError as exc:
            result["state_hint"] = "filtered"
            result["error"] = str(exc)
        except OSError as exc:
            result["error"] = str(exc)
        finally:
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.close()
        return result