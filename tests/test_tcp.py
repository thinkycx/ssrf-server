from __future__ import annotations

import socket
import threading
import time
import unittest

from ssrf.tcp_listener import create_tcp_server
from tests.helpers import Client, ServerCase


class TCPCaptureTests(ServerCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tcp_server = create_tcp_server(cls.app, bind_port=0)
        cls.tcp_port = cls.tcp_server.server_address[1]
        cls.tcp_thread = threading.Thread(target=cls.tcp_server.serve_forever, daemon=True)
        cls.tcp_thread.start()
        time.sleep(0.05)

    @classmethod
    def tearDownClass(cls):
        cls.tcp_server.shutdown()
        cls.tcp_server.server_close()
        cls.tcp_thread.join(timeout=2)
        super().tearDownClass()

    def send_tcp(self, data: bytes) -> None:
        with socket.create_connection(("127.0.0.1", self.tcp_port), timeout=5) as sock:
            sock.sendall(data)

    def wait_for_record(self, tag: str, timeout: float = 5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            items, total = self.app.db.search_requests(
                {"tag": tag, "transport": "tcp"}, limit=1
            )
            if total:
                return self.app.db.get_request(items[0]["id"])
            time.sleep(0.05)
        self.fail(f"TCP record for tag {tag!r} was not recorded")

    def test_tcp_payload_tag_path_and_details(self):
        self.send_tcp(b"/t/tcp-tag/selector?x=1\r\n")
        request = self.wait_for_record("tcp-tag")
        self.assertEqual(request["transport"], "tcp")
        self.assertEqual(request["method"], "TCP")
        self.assertEqual(request["protocol"], "tcp")
        self.assertEqual(request["path"], "/t/tcp-tag/selector")
        self.assertEqual(request["query_string"], "x=1")
        self.assertEqual(request["body"], "/t/tcp-tag/selector?x=1\r\n")
        self.assertEqual(request["body_encoding"], "text")
        self.assertEqual(request["client_ip"], "127.0.0.1")
        self.assertEqual(request["target_port"], self.tcp_port)

        status, _, data = self.admin.json(
            "GET", "/__ssrf/api/v1/requests?transport=tcp&tag=tcp-tag"
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["items"][0]["transport"], "tcp")

        status, _, detail = self.admin.json(
            "GET", f"/__ssrf/api/v1/requests/{request['id']}"
        )
        self.assertEqual(status, 200)
        self.assertEqual(detail["request"]["transport"], "tcp")
        self.assertEqual(detail["request"]["body"], "/t/tcp-tag/selector?x=1\r\n")

    def test_empty_connection_is_not_recorded(self):
        _, before = self.app.db.search_requests({"transport": "tcp"}, limit=100)
        with socket.create_connection(("127.0.0.1", self.tcp_port), timeout=5):
            pass
        time.sleep(0.4)
        _, after = self.app.db.search_requests({"transport": "tcp"}, limit=100)
        self.assertEqual(after, before)

    def test_tcp_query_tag_and_binary_body(self):
        self.send_tcp(b"/plain-selector?tag=tcp-query-tag\r\n")
        request = self.wait_for_record("tcp-query-tag")
        self.assertEqual(request["path"], "/plain-selector")
        self.assertEqual(request["tag"], "tcp-query-tag")

        self.send_tcp(b"\x00\x01\x02\xff")
        deadline = time.time() + 5
        binary = None
        while time.time() < deadline:
            items, total = self.app.db.search_requests({"transport": "tcp"}, limit=20)
            for item in items:
                row = self.app.db.get_request(item["id"])
                if row and row["body_encoding"] == "base64":
                    binary = row
                    break
            if binary:
                break
            time.sleep(0.05)
        self.assertIsNotNone(binary)
        self.assertEqual(binary["body_encoding"], "base64")
        self.assertIsNone(binary["tag"])


if __name__ == "__main__":
    unittest.main()
