from __future__ import annotations

import socket
import unittest

from tests.helpers import Client, ServerCase


class CaptureTests(ServerCase):
    def test_response_contract_keeps_marker_and_message_first(self):
        status, headers, payload, raw = self.capture(
            "/anything?tag=contract-tag",
            headers={"User-Agent": "contract-agent/1.0"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(list(payload.keys())[0:2], ["response-marker", "message"])
        self.assertEqual(payload["response-marker"], "ssrf-response-marker")
        self.assertEqual(payload["message"], "SSRF test received")
        self.assertEqual(payload["status"], "success")
        self.assertEqual(payload["request_tag"], "contract-tag")
        self.assertNotIn("tag", payload)
        self.assertNotIn("x-ssrf-tag", headers)
        self.assertIn("client_info", payload)
        self.assertIn("request_info", payload)
        self.assertEqual(headers.get("x-ssrf-response-marker"), "ssrf-response-marker")
        self.assertEqual(headers.get("x-ssrf-message"), "SSRF test received")
        self.assertEqual(headers.get("connection"), "close")
        self.assertTrue(raw.startswith(b"{\n  \"response-marker\""))

    def test_tag_sources_and_client_ip(self):
        _, _, payload, _ = self.capture(
            "/t/path-tag/hello",
            headers={"X-Forwarded-For": "203.0.113.9", "X-Real-IP": "198.51.100.7"},
        )
        self.assertEqual(payload["request_tag"], "path-tag")
        self.assertEqual(payload["client_info"]["client_ip"], "203.0.113.9")
        self.assertNotEqual(payload["client_info"]["ip"], "203.0.113.9")

        _, _, payload, _ = self.capture(
            "/plain?tag=query-tag",
            headers={"X-SSRF-Tag": "header-tag"},
        )
        self.assertEqual(payload["request_tag"], "query-tag")

        _, _, payload, _ = self.capture(
            "/plain",
            headers={"X-Tag": "header-only"},
        )
        self.assertEqual(payload["request_tag"], "header-only")

    def test_post_body_and_detail(self):
        body = '{"hello": "world"}'
        _, _, payload, _ = self.capture(
            "/t/body-tag/ingest",
            method="POST",
            headers={"Content-Type": "application/json", "User-Agent": "body-agent/2.0"},
            body=body.encode("utf-8"),
        )
        request_id = payload["id"]
        status, _, detail = self.admin.json("GET", f"/__ssrf/api/v1/requests/{request_id}")
        self.assertEqual(status, 200)
        request = detail["request"]
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["path"], "/t/body-tag/ingest")
        self.assertEqual(request["tag"], "body-tag")
        self.assertEqual(request["body"], body)
        self.assertEqual(request["body_encoding"], "text")
        self.assertEqual(request["user_agent"], "body-agent/2.0")
        self.assertEqual(request["status"], "new")
        self.assertTrue(any(pair[0].lower() == "content-type" for pair in request["headers"]))

    def test_body_is_truncated_at_configured_limit(self):
        _, _, payload, _ = self.capture(
            "/t/trunc-tag/large",
            method="POST",
            body=b"A" * (self.config.max_body_bytes + 1000),
        )
        status, _, detail = self.admin.json("GET", f"/__ssrf/api/v1/requests/{payload['id']}")
        self.assertEqual(status, 200)
        request = detail["request"]
        self.assertTrue(request["body_truncated"])
        self.assertEqual(request["body_length"], self.config.max_body_bytes)

    def test_reserved_prefix_is_not_captured(self):
        before = self.app.db.count_requests()
        stale_client = self.admin.__class__(self.port)
        status, _, payload = stale_client.json("GET", "/__ssrf/health")
        self.assertEqual(status, 200)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(self.app.db.count_requests(), before)

    def test_head_response_has_no_body_but_carries_contract_headers(self):
        status, headers, data = self.admin.__class__(self.port).request(
            "HEAD", "/t/head-tag/hello"
        )
        self.assertEqual(status, 200)
        self.assertEqual(data, b"")
        self.assertEqual(headers.get("x-ssrf-response-marker"), "ssrf-response-marker")
        self.assertEqual(headers.get("x-ssrf-message"), "SSRF test received")

    def test_chunked_request_body_is_captured(self):
        raw_request = (
            "POST /t/chunked-tag/hello HTTP/1.1\r\n"
            "Host: ssrf.example\r\n"
            "Transfer-Encoding: chunked\r\n"
            "User-Agent: chunk-agent/1.0\r\n"
            "\r\n"
            "5\r\nhello\r\n"
            "6\r\n world\r\n"
            "0\r\n\r\n"
        ).encode("utf-8")
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            sock.sendall(raw_request)
            response = b""
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                response += chunk
        finally:
            sock.close()
        self.assertIn(b"SSRF test received", response)
        items, total = self.app.db.search_requests({"tag": "chunked-tag"}, limit=1)
        self.assertEqual(total, 1)
        request = self.app.db.get_request(items[0]["id"])
        self.assertEqual(request["body"], "hello world")
        self.assertEqual(request["path"], "/t/chunked-tag/hello")

    def test_index_assets_and_redirect(self):
        client = Client(self.port)
        status, headers, data = client.request("GET", "/__ssrf")
        self.assertEqual(status, 308)
        self.assertEqual(headers.get("location"), "/__ssrf/")
        status, headers, data = client.request("GET", "/__ssrf/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers.get("content-type", ""))
        self.assertIn(b"SSRF Signal", data)
        self.assertIn(b"./assets/app.js", data)
        self.assertIn("default-src 'none'", headers.get("content-security-policy", ""))
        status, headers, data = client.request("GET", "/__ssrf/assets/app.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", headers.get("content-type", ""))
        self.assertGreater(len(data), 1000)


if __name__ == "__main__":
    unittest.main()
