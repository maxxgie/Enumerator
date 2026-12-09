import socket
import struct
import time
import urllib.request

from scanner.platform.oob.engine import (
    BlindPayloadGenerator,
    OOBManager,
    OOBServer,
    oob_doctor,
)


def _get(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def test_http_query_and_path_tokens_recorded():
    server = OOBServer(host="127.0.0.1", port=0)
    server.start()
    try:
        _get(f"http://127.0.0.1:{server.port}/cb?id=querytoken1")
        _get(f"http://127.0.0.1:{server.port}/pathtoken1/extra")
        ids = {i.payload_id for i in server.get_interactions()
               if i.interaction_type == "http"}
        assert "querytoken1" in ids
        assert "pathtoken1" in ids
    finally:
        server.stop()


def test_dns_listener_captures_first_label():
    server = OOBServer(host="127.0.0.1", port=0, dns_port=0)
    server.start()
    try:
        qname = "dnstoken123.oob.test"
        labels = b"".join(bytes([len(p)]) + p.encode()
                          for p in qname.split(".")) + b"\x00"
        query = struct.pack(">HHHHHH", 0x2222, 0x0100, 1, 0, 0, 0) + labels \
            + struct.pack(">HH", 1, 1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(3)
            udp.sendto(query, ("127.0.0.1", server.dns_port))
            data, _ = udp.recvfrom(4096)
        assert len(data) > 12
        time.sleep(0.2)
        dns_hits = [i for i in server.get_interactions()
                    if i.interaction_type == "dns"]
        assert dns_hits and dns_hits[-1].payload_id == "dnstoken123"
    finally:
        server.stop()


def test_smtp_listener_captures_rcpt_token():
    server = OOBServer(host="127.0.0.1", port=0, smtp_port=0)
    server.start()
    try:
        with socket.create_connection(("127.0.0.1", server.smtp_port),
                                      timeout=3) as s:
            f = s.makefile("rb")
            f.readline()
            for cmd in (b"HELO t\r\n", b"MAIL FROM:<a@b.test>\r\n",
                        b"RCPT TO:<smtptoken9@oob.test>\r\n", b"DATA\r\n",
                        b"Subject: x\r\n\r\nhello\r\n.\r\n", b"QUIT\r\n"):
                s.sendall(cmd)
                if not cmd.startswith(b"Subject"):
                    f.readline()
        time.sleep(0.2)
        hits = [i for i in server.get_interactions()
                if i.interaction_type == "smtp"]
        assert hits and hits[-1].payload_id == "smtptoken9"
    finally:
        server.stop()


def test_oob_doctor_all_channels_ok():
    result = oob_doctor()
    assert result["ok"] is True
    assert {c["channel"] for c in result["checks"]} == {
        "http_query", "http_path", "dns", "smtp"}


def test_dns_payload_names_and_manager_promotion():
    gen = BlindPayloadGenerator("oob.test")
    assert gen.dns_name("abc123", "lbl") == "lbl.abc123.oob.test"
    payloads = gen.generate_dns_payloads("abc123")
    assert payloads and "abc123.oob.test" in payloads[0]["payload"]

    class FakeDB:
        def __init__(self):
            self.evidence = []
            self.findings = []

        def create_evidence(self, *a, **kw):
            self.evidence.append((a, kw))
            return 1

        def create_finding_from_candidate(self, pid, data, evidence_id=None):
            self.findings.append(data)
            return 99

    fake = FakeDB()
    mgr = OOBManager(fake, 1, "127.0.0.1")
    mgr.start_server(host="127.0.0.1", port=0, dns_port=0)
    try:
        payload = mgr.inject_payload(
            "http://target.test/search", "q", "sql",
            "' UNION SELECT LOAD_FILE('x')--")
        _get(f"http://127.0.0.1:{mgr.server.port}/cb?id={payload.id}")
        time.sleep(0.2)
        out = mgr.promote_matches()
        assert out["count"] == 1
        assert fake.findings and fake.findings[0]["class"] == "blind_sql"
        # Idempotent: second call promotes nothing new.
        assert mgr.promote_matches()["count"] == 0
    finally:
        mgr.stop_server()
