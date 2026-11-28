"""Local mock server simulating unclaimed third-party service responses."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # silence
        pass

    def do_GET(self):
        host = self.headers.get("Host", "")
        routes = [
            ("github.io", 404, "There isn't a GitHub Pages site here"),
            ("s3.amazonaws.com", 404, "<Error><Code>NoSuchBucket</Code></Error>"),
            ("herokuapp.com", 404, "No such app"),
            ("myshopify.com", 404, "Sorry, this shop is currently unavailable"),
        ]
        for suffix, status, body in routes:
            if host.endswith(suffix):
                self.send_response(status)
                self.end_headers()
                self.wfile.write(body.encode())
                return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"OK")


def start_mock_server(port: int = 0) -> tuple[HTTPServer, threading.Thread, int]:
    server = HTTPServer(("127.0.0.1", port), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, server.server_address[1]