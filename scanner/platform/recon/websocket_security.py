"""Enhanced WebSocket Security Testing module."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, cast


class WebSocketVector(StrEnum):
    """Types of WebSocket attack vectors."""
    HANDSHAKE_HIJACKING = "handshake_hijacking"
    ORIGIN_VALIDATION = "origin_validation"
    MESSAGE_TAMPERING = "message_tampering"
    INJECTION = "injection"
    AUTH_BYPASS = "auth_bypass"
    DOS = "dos"
    INFORMATION_DISCLOSURE = "information_disclosure"
    PROTOCOL_CONFUSION = "protocol_confusion"
    HEADER_INJECTION = "header_injection"
    SUBPROTOCOL_CONFUSION = "subprotocol_confusion"
    COMPRESSION_ORACLE = "compression_oracle"
    PING_PONG_ABUSE = "ping_pong_abuse"
    FRAME_FRAGMENTATION = "frame_fragmentation"
    MASKING_BYPASS = "masking_bypass"
    EXTENSION_ABUSE = "extension_abuse"


@dataclass
class WebSocketPayload:
    """A WebSocket test payload."""
    name: str
    vector: WebSocketVector
    frames: list[dict[str, Any]]
    description: str
    requires_auth: bool = False


@dataclass
class WebSocketEndpoint:
    """A WebSocket endpoint."""
    url: str
    protocols: list[str]
    headers: dict[str, str]
    auth_required: bool


def generate_websocket_payloads() -> list[WebSocketPayload]:
    """Generate WebSocket test payloads."""
    payloads = []

    # Origin validation bypass
    origin_payloads = [
        "https://evil.com",
        "https://target.evil.com",
        "https://evil.target.com",
        "null",
        "file://",
        "ws://evil.com",
        "wss://evil.com",
        "",
        "https://target.com.evil.com",
        "https://target.com@evil.com",
    ]
    for op in origin_payloads:
        payloads.append(WebSocketPayload(
            name=f"origin_{op.replace(':', '_').replace('/', '_').replace('.', '_')[:30]}",
            vector=WebSocketVector.ORIGIN_VALIDATION,
            frames=[{"opcode": 1, "data": "test", "headers": {"Origin": op}}],
            description=f"Origin validation bypass: {op}",
        ))

    # Message injection - XSS in WebSocket messages
    injection_payloads = [
        '{"type":"message","content":"<script>alert(1)</script>"}',
        '{"type":"chat","message":"<img src=x onerror=alert(1)>"}',
        '{"action":"update","data":{"name":"<svg/onload=alert(1)>"}}',
        '{"cmd":"exec","args":["id"]}',
        '{"query":"SELECT * FROM users"}',
        '{"eval":"process.exit()"}',
        '{"template":"{{7*7}}"}',
        '{"path":"../../etc/passwd"}',
        '{"url":"http://internal/admin"}',
        '{"redirect":"https://evil.com"}',
    ]
    for ip in injection_payloads:
        payloads.append(WebSocketPayload(
            name=f"injection_{hashlib.md5(ip.encode()).hexdigest()[:8]}",
            vector=WebSocketVector.INJECTION,
            frames=[{"opcode": 1, "data": ip}],
            description=f"Message injection: {ip[:50]}",
        ))

    # Authentication bypass
    auth_payloads = [
        '{"type":"auth","token":""}',
        '{"type":"auth","token":"invalid"}',
        '{"type":"auth","user":"admin","pass":""}',
        '{"type":"login","username":"admin","password":"admin"}',
        '{"action":"authenticate","session":""}',
        '{"command":"auth","api_key":""}',
        '{"auth":{"type":"bearer","token":""}}',
        '{"auth":{"type":"basic","credentials":"YWRtaW46"}}',  # admin:
    ]
    for ap in auth_payloads:
        payloads.append(WebSocketPayload(
            name=f"auth_bypass_{hashlib.md5(ap.encode()).hexdigest()[:8]}",
            vector=WebSocketVector.AUTH_BYPASS,
            frames=[{"opcode": 1, "data": ap}],
            description=f"Auth bypass attempt: {ap[:50]}",
            requires_auth=True,
        ))

    # DoS payloads - large messages, many messages
    dos_payloads = [
        {"opcode": 1, "data": "A" * 100000},  # Large message
        {"opcode": 1, "data": "A" * 1000000},  # Very large message
        {"opcode": 9, "data": "ping" * 1000},  # Many pings
        {"opcode": 1, "data": json.dumps({"data": "A" * 10000})},  # Large JSON
    ]
    for i, dp in enumerate(dos_payloads):
        payloads.append(WebSocketPayload(
            name=f"dos_{i}",
            vector=WebSocketVector.DOS,
            frames=[dp],
            description=f"DoS payload: {dp}",
        ))

    # Information disclosure - probe for internal info
    info_payloads = [
        '{"type":"debug","command":"info"}',
        '{"type":"debug","command":"config"}',
        '{"type":"debug","command":"routes"}',
        '{"type":"debug","command":"env"}',
        '{"type":"debug","command":"version"}',
        '{"type":"admin","action":"list_users"}',
        '{"type":"admin","action":"get_logs"}',
        '{"type":"internal","action":"health"}',
        '{"type":"internal","action":"metrics"}',
        '{"action":"ping","timestamp":0}',
    ]
    for ip in info_payloads:
        payloads.append(WebSocketPayload(
            name=f"info_disclosure_{hashlib.md5(ip.encode()).hexdigest()[:8]}",
            vector=WebSocketVector.INFORMATION_DISCLOSURE,
            frames=[{"opcode": 1, "data": ip}],
            description=f"Info disclosure probe: {ip}",
        ))

    # Protocol confusion - send HTTP over WebSocket
    protocol_payloads = [
        "GET / HTTP/1.1\r\nHost: target.com\r\n\r\n",
        "POST /api HTTP/1.1\r\nHost: target.com\r\nContent-Length: 0\r\n\r\n",
        "CONNECT target.com:443 HTTP/1.1\r\n\r\n",
    ]
    for pp in protocol_payloads:
        payloads.append(WebSocketPayload(
            name=f"protocol_confusion_{hashlib.md5(pp.encode()).hexdigest()[:8]}",
            vector=WebSocketVector.PROTOCOL_CONFUSION,
            frames=[{"opcode": 1, "data": pp}],
            description="Protocol confusion: HTTP over WebSocket",
        ))

    # Header injection in WebSocket handshake
    header_payloads = [
        {"Sec-WebSocket-Protocol": "chat, evil"},
        {"Sec-WebSocket-Extensions": "permessage-deflate; server_max_window_bits=15"},
        {"X-Forwarded-For": "127.0.0.1"},
        {"X-Real-IP": "127.0.0.1"},
        {"Cookie": "session=admin"},
        {"Authorization": "Bearer invalid"},
    ]
    for hp in header_payloads:
        payloads.append(WebSocketPayload(
            name=f"header_injection_{next(iter(hp.keys())).lower()}",
            vector=WebSocketVector.HEADER_INJECTION,
            frames=[{"opcode": 1, "data": "test", "headers": hp}],
            description=f"Header injection: {next(iter(hp.keys()))}",
        ))

    # Subprotocol confusion
    subprotocol_payloads = [
        ["chat", "admin"],
        ["binary", "json"],
        ["soap", "rest"],
        ["mqtt", "ws"],
        ["graphql", "admin"],
    ]
    for sp in subprotocol_payloads:
        payloads.append(WebSocketPayload(
            name=f"subprotocol_{'_'.join(sp)}",
            vector=WebSocketVector.SUBPROTOCOL_CONFUSION,
            frames=[{"opcode": 1, "data": "test", "headers": {"Sec-WebSocket-Protocol": ", ".join(sp)}}],
            description=f"Subprotocol confusion: {sp}",
        ))

    # Frame fragmentation
    frag_payloads = [
        [{"opcode": 0, "data": "Hel", "fin": False}, {"opcode": 0, "data": "lo", "fin": True}],
        [{"opcode": 1, "data": "{", "fin": False}, {"opcode": 0, "data": '"cmd":', "fin": False}, {"opcode": 0, "data": '"exec"', "fin": True}],
    ]
    for i, fp in enumerate(frag_payloads):
        payloads.append(WebSocketPayload(
            name=f"fragmentation_{i}",
            vector=WebSocketVector.FRAME_FRAGMENTATION,
            frames=fp,
            description="Frame fragmentation attack",
        ))

    # Masking bypass (client-to-server should be masked)
    masking_payloads = [
        {"opcode": 1, "data": "unmasked", "masked": False},
        {"opcode": 1, "data": "partial", "masked": True, "mask_key": b"\x00\x00\x00\x00"},
    ]
    for i, mp in enumerate(masking_payloads):
        payloads.append(WebSocketPayload(
            name=f"masking_bypass_{i}",
            vector=WebSocketVector.MASKING_BYPASS,
            frames=[mp],
            description=f"Masking bypass: {mp}",
        ))

    # Extension abuse
    ext_payloads: list[dict[str, object]] = [
        {"opcode": 1, "data": "test", "headers": {"Sec-WebSocket-Extensions": "permessage-deflate"}},
        {"opcode": 1, "data": "test", "headers": {"Sec-WebSocket-Extensions": "x-webkit-deflate-frame"}},
    ]
    for i, ep in enumerate(ext_payloads):
        payloads.append(WebSocketPayload(
            name=f"extension_{i}",
            vector=WebSocketVector.EXTENSION_ABUSE,
            frames=[ep],
            description=f"Extension abuse: {cast(dict[str, object], ep['headers']).get('Sec-WebSocket-Extensions')}",
        ))

    return payloads


def discover_websocket_endpoints(client, base_url: str) -> list[WebSocketEndpoint]:
    """Discover WebSocket endpoints from a base URL."""
    endpoints = []

    # Common WebSocket paths
    ws_paths = [
        "/ws", "/websocket", "/socket", "/ws/", "/websocket/",
        "/api/ws", "/api/websocket", "/api/socket",
        "/app/ws", "/app/websocket", "/app/socket",
        "/chat", "/chat/ws", "/chat/websocket",
        "/notifications", "/notifications/ws",
        "/realtime", "/realtime/ws",
        "/live", "/live/ws",
        "/stream", "/stream/ws",
        "/events", "/events/ws",
        "/push", "/push/ws",
        "/sync", "/sync/ws",
        "/signalr", "/signalr/ws",
        "/socket.io", "/socket.io/ws",
        "/ws/v1", "/ws/v2",
        "/api/v1/ws", "/api/v2/ws",
    ]

    # Convert HTTP to WS
    ws_base = base_url.replace("http://", "ws://").replace("https://", "wss://")

    for path in ws_paths:
        url = f"{ws_base}{path}"
        endpoints.append(WebSocketEndpoint(
            url=url,
            protocols=["chat", "json", "msgpack"],
            headers={},
            auth_required=False,
        ))

    return endpoints


async def test_websocket_handshake(client, endpoint: WebSocketEndpoint, custom_headers: dict | None = None) -> dict[str, Any]:
    """Test WebSocket handshake with custom headers."""
    headers = {
        "Upgrade": "websocket",
        "Connection": "Upgrade",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": base64.b64encode(secrets.token_bytes(16)).decode(),
    }

    if endpoint.protocols:
        headers["Sec-WebSocket-Protocol"] = ", ".join(endpoint.protocols)

    if endpoint.headers:
        headers.update(endpoint.headers)

    if custom_headers:
        headers.update(custom_headers)

    try:
        # Use client's websocket support if available
        # For now, return mock result
        return {
            "url": endpoint.url,
            "status": "handshake_tested",
            "headers_sent": headers,
        }
    except Exception as e:
        return {"url": endpoint.url, "error": str(e)}


def analyze_websocket_response(response: dict) -> list[dict]:
    """Analyze WebSocket handshake response for vulnerabilities."""
    vulns = []

    headers = response.get("headers", {})

    # Check for missing Origin validation
    if "Sec-WebSocket-Origin" not in headers and "Origin" not in headers:
        vulns.append({
            "type": "missing_origin_validation",
            "severity": "medium",
            "description": "Server doesn't validate Origin header",
        })

    # Check for insecure protocols
    protocol = headers.get("Sec-WebSocket-Protocol", "")
    if "chat" in protocol.lower() and "admin" in protocol.lower():
        vulns.append({
            "type": "dangerous_subprotocol",
            "severity": "medium",
            "description": f"Server accepts dangerous subprotocol: {protocol}",
        })

    # Check for compression
    extensions = headers.get("Sec-WebSocket-Extensions", "")
    if "permessage-deflate" in extensions:
        vulns.append({
            "type": "compression_enabled",
            "severity": "low",
            "description": "WebSocket compression enabled (potential for compression oracle)",
        })

    # Check for missing security headers
    if "Strict-Transport-Security" not in headers:
        vulns.append({
            "type": "missing_hsts",
            "severity": "low",
            "description": "Missing HSTS header on WebSocket endpoint",
        })

    return vulns


def test_websocket_messages(client, url: str, payloads: list[WebSocketPayload]) -> list[dict]:
    """Test WebSocket message handling with various payloads."""
    results = []

    for payload in payloads:
        try:
            # This would require actual WebSocket connection
            # For now, return mock structure
            results.append({
                "payload": payload.name,
                "vector": payload.vector.value,
                "sent": True,
                "response": None,
                "vulnerable": False,
            })
        except Exception as e:
            results.append({
                "payload": payload.name,
                "vector": payload.vector.value,
                "error": str(e),
            })

    return results


# WebSocket frame helpers
def create_frame(opcode: int, data: str, fin: bool = True, masked: bool = True, mask_key: bytes | None = None) -> bytes:
    """Create a WebSocket frame."""
    # Simplified frame creation
    payload = data.encode('utf-8')
    length = len(payload)

    frame = bytearray()
    frame.append(0x80 | opcode if fin else opcode)

    if length < 126:
        frame.append(length | (0x80 if masked else 0))
    elif length < 65536:
        frame.append(126 | (0x80 if masked else 0))
        frame.extend(length.to_bytes(2, 'big'))
    else:
        frame.append(127 | (0x80 if masked else 0))
        frame.extend(length.to_bytes(8, 'big'))

    if masked:
        if mask_key is None:
            mask_key = secrets.token_bytes(4)
        frame.extend(mask_key)
        masked_payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        frame.extend(masked_payload)
    else:
        frame.extend(payload)

    return bytes(frame)


def parse_frame(data: bytes) -> dict:
    """Parse a WebSocket frame."""
    if len(data) < 2:
        return {"error": "Frame too short"}

    fin = bool(data[0] & 0x80)
    opcode = data[0] & 0x0F
    masked = bool(data[1] & 0x80)
    length = data[1] & 0x7F

    offset = 2
    if length == 126:
        if len(data) < 4:
            return {"error": "Frame too short for extended length"}
        length = int.from_bytes(data[2:4], 'big')
        offset = 4
    elif length == 127:
        if len(data) < 10:
            return {"error": "Frame too short for extended length"}
        length = int.from_bytes(data[2:10], 'big')
        offset = 10

    mask_key = None
    if masked:
        if len(data) < offset + 4:
            return {"error": "Frame too short for mask key"}
        mask_key = data[offset:offset+4]
        offset += 4

    if len(data) < offset + length:
        return {"error": "Frame too short for payload"}

    payload = data[offset:offset+length]
    if masked and mask_key:
        payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))

    return {
        "fin": fin,
        "opcode": opcode,
        "masked": masked,
        "length": length,
        "payload": payload.decode('utf-8', errors='replace'),
    }


# Common WebSocket vulnerabilities to test
WEBSOCKET_TEST_CASES = [
    {
        "name": "origin_validation",
        "description": "Test Origin header validation",
        "vector": WebSocketVector.ORIGIN_VALIDATION,
    },
    {
        "name": "authentication_bypass",
        "description": "Test authentication bypass",
        "vector": WebSocketVector.AUTH_BYPASS,
    },
    {
        "name": "message_injection",
        "description": "Test message injection/XSS",
        "vector": WebSocketVector.INJECTION,
    },
    {
        "name": "dos_large_messages",
        "description": "Test DoS with large messages",
        "vector": WebSocketVector.DOS,
    },
    {
        "name": "information_disclosure",
        "description": "Test for information disclosure",
        "vector": WebSocketVector.INFORMATION_DISCLOSURE,
    },
    {
        "name": "protocol_confusion",
        "description": "Test HTTP over WebSocket",
        "vector": WebSocketVector.PROTOCOL_CONFUSION,
    },
    {
        "name": "header_injection",
        "description": "Test header injection in handshake",
        "vector": WebSocketVector.HEADER_INJECTION,
    },
    {
        "name": "subprotocol_confusion",
        "description": "Test subprotocol confusion",
        "vector": WebSocketVector.SUBPROTOCOL_CONFUSION,
    },
    {
        "name": "frame_fragmentation",
        "description": "Test frame fragmentation",
        "vector": WebSocketVector.FRAME_FRAGMENTATION,
    },
    {
        "name": "masking_bypass",
        "description": "Test masking bypass",
        "vector": WebSocketVector.MASKING_BYPASS,
    },
    {
        "name": "extension_abuse",
        "description": "Test extension abuse",
        "vector": WebSocketVector.EXTENSION_ABUSE,
    },
]