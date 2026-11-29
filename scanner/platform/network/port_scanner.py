"""TCP and optional UDP port discovery."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import Callable

from .banner import BannerGrabber
from .protocols import SERVICE_BY_PORT


def _dns_query(name: str = "example.com") -> bytes:
    parts = name.split(".")
    q = b"".join(bytes([len(p)]) + p.encode("ascii") for p in parts) + b"\x00"
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", 1, 1)


def _udp_payload(port: int) -> bytes:
    if port == 53:
        return _dns_query()
    if port == 123:
        return b"\x1b" + 47 * b"\x00"
    if port == 161:
        return b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04\x00\x00\x00\x00\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00"
    return b""


@dataclass
class PortScanner:
    grabber: BannerGrabber = field(default_factory=BannerGrabber)
    udp_enabled: bool = False

    def _udp_probe(self, ip: str, port: int, timeout: float) -> dict:
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            payload = _udp_payload(port)
            if payload:
                sock.sendto(payload, (ip, port))
            data, _ = sock.recvfrom(4096)
            return {"banner": data.decode("utf-8", "replace"),
                    "tls": {}, "response_hash": "", "error": ""}
        except OSError as exc:
            return {"banner": "", "tls": {}, "response_hash": "",
                    "error": str(exc)}
        finally:
            if sock is not None:
                sock.close()

    def scan(self, asset: str, ip: str, ports: list[int],
             timeout: float = 3.0, protocol: str = "tcp") -> list[dict]:
        results = []
        for port in ports:
            if protocol.lower() == "udp":
                if not self.udp_enabled:
                    continue
                result = self._udp_probe(ip, port, timeout)
                if result.get("error") and not result.get("banner"):
                    continue
            else:
                result = self.grabber.grab(
                    asset, ip, port, timeout,
                    tls_required=port in (443, 465, 587, 636, 993, 995,
                                          2376, 6443, 8443, 10250))
                if result.get("error") and not result.get("banner"):
                    continue
            result["port"] = port
            result["protocol"] = protocol.lower()
            result["service"] = SERVICE_BY_PORT.get(port, "")
            results.append(result)
        return results