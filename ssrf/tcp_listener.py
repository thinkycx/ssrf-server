"""Configurable raw TCP receiver for gopher and other line-oriented SSRF callbacks."""

from __future__ import annotations

import socket
import socketserver
import time
from typing import Optional

from . import util

# Idle windows are intentionally short: an OAST callback usually sends one
# gopher selector (or a small payload) and then waits for a response or closes.
NO_DATA_TIMEOUT_SECONDS = 2.0
IDLE_TIMEOUT_SECONDS = 1.0
TOTAL_TIMEOUT_SECONDS = 15.0


class TCPCaptureHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        app = self.server.app  # type: ignore[attr-defined]
        connection: socket.socket = self.request
        remote_ip = str(self.client_address[0])
        source_port = int(self.client_address[1])
        target_port = int(self.server.server_address[1])  # type: ignore[attr-defined]
        created_at = util.now_ms()
        max_bytes = int(app.max_body_bytes)
        received = bytearray()
        truncated = False
        connection.settimeout(0.5)
        started = time.monotonic()
        last_data = started

        while True:
            now = time.monotonic()
            if now - started > TOTAL_TIMEOUT_SECONDS:
                break
            if not received and now - last_data > NO_DATA_TIMEOUT_SECONDS:
                break
            if received and now - last_data > IDLE_TIMEOUT_SECONDS:
                break
            try:
                chunk = connection.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if not chunk:
                break
            last_data = time.monotonic()
            remaining = max_bytes - len(received)
            if remaining <= 0:
                truncated = True
                break
            if len(chunk) > remaining:
                received.extend(chunk[:remaining])
                truncated = True
                break
            received.extend(chunk)
            if len(received) >= max_bytes:
                # We may or may not have more data; mark as truncated because
                # the connection cannot be read to EOF safely beyond the cap.
                truncated = True
                break

        raw = bytes(received)
        # A bare connect/close (for example a TCP health check) has no payload
        # and should not create a log entry.
        if not raw:
            return
        tag, path, query_string = util.extract_tcp_fields(raw)
        body, body_encoding = util.decode_body(raw, truncated)
        record = {
            "created_at": created_at,
            "remote_ip": remote_ip,
            "client_ip": remote_ip,
            "forwarded_for": None,
            "source_port": source_port,
            "target_port": target_port,
            "method": "TCP",
            "host": "",
            "path": path,
            "query_string": query_string,
            "body": body,
            "body_encoding": body_encoding,
            "body_truncated": 1 if truncated else 0,
            "headers_json": "[]",
            "headers_truncated": 0,
            "user_agent": "",
            "tag": tag,
            "protocol": "tcp",
            "transport": "tcp",
            "status": "new",
            "note": "",
        }
        try:
            request_id = app.db.record_request(record)
            app.logger.debug(
                "captured tcp stream",
                extra={
                    "request_id": request_id,
                    "remote_ip": remote_ip,
                    "source_port": source_port,
                    "target_port": target_port,
                    "bytes": len(raw),
                    "tag": tag,
                },
            )
        except Exception:
            app.logger.exception("failed to record tcp capture")


class TCPCaptureServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, app):
        self.app = app
        super().__init__(server_address, TCPCaptureHandler)


def create_tcp_server(app, bind_port: Optional[int] = None):
    """Create the raw TCP listener.

    ``bind_port=None`` uses ``SSRF_TCP_PORT``.  Tests may pass ``0`` to bind an
    ephemeral port.  A configured TCP port of ``0`` disables the listener.
    """
    if bind_port is None:
        port = int(app.config.tcp_port)
        if port == 0:
            return None
    else:
        port = int(bind_port)
    return TCPCaptureServer((app.config.host, port), app)
