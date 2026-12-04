"""Service fingerprinting from port observations."""

from __future__ import annotations

from ..network.protocols import detect


class ServiceDetector:
    def detect(self, port: int, banner: str = "", tls: dict | None = None,
               protocol: str = "tcp") -> dict:
        fact = detect(port, banner, tls, protocol)
        fact["fingerprint"] = (banner or "")[:500]
        fact["product"] = fact["service"]
        return fact