"""Network intelligence package."""

from .banner import BannerGrabber
from .events import (
    DEFAULT_BUS,
    NetworkEvent,
    NetworkEventBus,
    TimelineSink,
    attach_timeline_sink,
    detach_timeline_sink,
)
from .network_risk import NetworkRiskEngine
from .port_scanner import (
    PORT_PROFILES,
    PortScanner,
    parse_port_spec,
    resolve_port_profile,
)
from .protocols import detect
from .scanner import NetworkScanner
from .service_detector import ServiceDetector

NetworkEngine = NetworkScanner

__all__ = [
    "DEFAULT_BUS",
    "PORT_PROFILES",
    "BannerGrabber",
    "NetworkEngine",
    "NetworkEvent",
    "NetworkEventBus",
    "NetworkRiskEngine",
    "NetworkScanner",
    "PortScanner",
    "ServiceDetector",
    "TimelineSink",
    "attach_timeline_sink",
    "detach_timeline_sink",
    "detect",
    "parse_port_spec",
    "resolve_port_profile",
]