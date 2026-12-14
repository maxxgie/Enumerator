"""TCP and UDP port discovery with explicit per-port states.

Every probed port yields a result with ``state`` in
``{"open", "closed", "filtered"}``:

- TCP: banner/connected socket -> ``open`` (including silent-open ports
  whose connection succeeded but no banner arrived); connection refused
  -> ``closed``; timeout/no response -> ``filtered``.
- UDP: response -> ``open``; ICMP unreachable surfaced by a connected
  UDP socket -> ``closed``; timeout -> ``filtered``.

``scan`` is synchronous (callers offload with ``asyncio.to_thread``) and
supports bounded concurrency, a per-port rate-limit ``wait`` callback,
progress reporting, cooperative cancellation, and resume via ``skip``.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from ..network.banner import BannerGrabber
from ..network.protocols import SERVICE_BY_PORT

TLS_PORTS = {443, 465, 587, 636, 993, 995, 2376, 6443, 8443, 10250}

FAST_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995,
              3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017]
COMMON_PORTS = sorted(SERVICE_BY_PORT)
EXTENDED_PORTS = sorted(set([*COMMON_PORTS,
                             69, 79, 88, 113, 119, 123, 137, 138, 179, 199, 427, 548, 554, 631,
    873, 993, 1080, 1099, 1158, 1433, 1521, 1723, 1900, 2049, 2181,
    2375, 3000, 3128, 4369, 4443, 4848, 5000, 5060, 5432, 5555, 5601,
    5900, 5985, 6000, 6379, 6789, 7001, 7002, 7070, 7199, 7474, 7687,
    8000, 8009, 8080, 8086, 8088, 8161, 8443, 8888, 8983, 9000, 9001,
    9042, 9090, 9092, 9200, 9300, 9418, 10000, 10250, 11211, 15672,
    27017, 27018, 28017, 37777, 49152, 49153, 49154, 50000, 50070,
                             61613, 61614, 61616, 64800,
                             ]))
PORT_PROFILES = {
    "fast": FAST_PORTS,
    "common": COMMON_PORTS,
    "extended": EXTENDED_PORTS,
    "full": list(range(1, 65536)),
}


def parse_port_spec(spec: str | None) -> list[int]:
    """Parse ``"22,80,8000-8003"`` into a sorted unique port list."""
    ports: set[int] = set()
    for part in (spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, _, hi_s = part.partition("-")
            try:
                lo, hi = int(lo_s), int(hi_s)
            except ValueError:
                continue
            lo, hi = max(1, lo), min(65535, hi)
            if lo <= hi:
                ports.update(range(lo, hi + 1))
        else:
            try:
                value = int(part)
            except ValueError:
                continue
            if 1 <= value <= 65535:
                ports.add(value)
    return sorted(ports)


def resolve_port_profile(profile: str | None,
                         cfg_ports: list[int] | None = None) -> list[int]:
    """Resolve a scan profile name to a port list.

    ``None``/``"common"`` uses the configured ports when given, else the
    common service-port set. Unknown names fall back to common.
    """
    name = (profile or "common").strip().lower()
    if name in ("full", "extended", "fast"):
        return list(PORT_PROFILES[name])
    if cfg_ports:
        return [int(p) for p in cfg_ports]
    return list(COMMON_PORTS)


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


def _tcp_state(result: dict) -> str:
    if result.get("banner") or result.get("connected"):
        return "open"
    hint = result.get("state_hint") or ""
    if hint in ("closed", "filtered"):
        return hint
    error = (result.get("error") or "").lower()
    if "refused" in error or error.strip() == "closed":
        return "closed"
    return "filtered"


@dataclass
class PortScanner:
    grabber: BannerGrabber = field(default_factory=BannerGrabber)
    udp_enabled: bool = False
    concurrency: int = 1
    wait: Callable[[str], None] | None = None

    def _tcp_probe(self, asset: str, ip: str, port: int,
                   timeout: float) -> dict:
        if self.wait is not None:
            self.wait(ip)
        result = self.grabber.grab(asset, ip, port, timeout,
                                   tls_required=port in TLS_PORTS)
        result["state"] = _tcp_state(result)
        return result

    def _udp_probe(self, ip: str, port: int, timeout: float) -> dict:
        try:
            version = ipaddress.ip_address(ip).version
        except ValueError:
            version = 4
        family = socket.AF_INET6 if version == 6 else socket.AF_INET
        sock = None
        try:
            sock = socket.socket(family, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            sock.connect((ip, port))
            sock.send(_udp_payload(port))
            data = sock.recv(4096)
            return {"banner": data.decode("utf-8", "replace"),
                    "tls": {}, "response_hash": "", "error": "",
                    "state": "open"}
        except ConnectionRefusedError as exc:
            return {"banner": "", "tls": {}, "response_hash": "",
                    "error": str(exc), "state": "closed"}
        except ConnectionResetError as exc:
            # Windows connected-UDP recv after ICMP port-unreachable.
            return {"banner": "", "tls": {}, "response_hash": "",
                    "error": str(exc), "state": "closed"}
        except TimeoutError as exc:
            return {"banner": "", "tls": {}, "response_hash": "",
                    "error": str(exc), "state": "filtered"}
        except OSError as exc:
            return {"banner": "", "tls": {}, "response_hash": "",
                    "error": str(exc), "state": "filtered"}
        finally:
            if sock is not None:
                sock.close()

    def scan(self, asset: str, ip: str, ports: list[int],
             timeout: float = 3.0, protocol: str = "tcp",
             progress: Callable[[dict], None] | None = None,
             cancel: threading.Event | None = None,
             skip: set[int] | None = None) -> list[dict]:
        proto = (protocol or "tcp").lower()
        if proto == "udp" and not self.udp_enabled:
            return []
        todo = [int(p) for p in ports if not skip or int(p) not in skip]
        total = len(todo)
        lock = threading.Lock()
        counter = {"done": 0}

        def probe(port: int) -> dict | None:
            if cancel is not None and cancel.is_set():
                return None
            if proto == "udp":
                if self.wait is not None:
                    self.wait(ip)
                result = self._udp_probe(ip, port, timeout)
            else:
                result = self._tcp_probe(asset, ip, port, timeout)
            result["port"] = port
            result["protocol"] = proto
            result["service"] = SERVICE_BY_PORT.get(port, "")
            with lock:
                counter["done"] += 1
                done = counter["done"]
            if progress is not None:
                progress({"asset": asset, "ip": ip, "port": port,
                          "protocol": proto,
                          "state": result.get("state", "open"),
                          "done": done, "total": total})
            return result

        workers = max(1, int(self.concurrency or 1))
        if workers > 1 and total > 1:
            with ThreadPoolExecutor(
                    max_workers=min(workers, total)) as pool:
                results = list(pool.map(probe, todo))
        else:
            results = [probe(p) for p in todo]
        return [r for r in results if r is not None]
