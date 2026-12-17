from __future__ import annotations

import json
import unittest

from tests.helpers import Client, ServerCase


class CorsTests(ServerCase):
    def reset_settings(self):
        status, _, _ = self.admin.json("POST", "/__ssrf/api/admin/settings/reset")
        self.assertEqual(status, 200)

    def patch_cors(self, **cors):
        status, _, payload = self.admin.json(
            "PATCH",
            "/__ssrf/api/admin/settings",
            body={"cors": cors},
        )
        return status, payload

    def test_default_capture_keeps_wildcard_origin(self):
        self.reset_settings()
        status, headers, _, _ = self.capture("/t/cors-default/catch")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("access-control-allow-origin"), "*")
        self.assertNotIn("access-control-allow-credentials", headers)

    def test_preflight_echo_headers_and_skip_record(self):
        self.reset_settings()
        status, _ = self.patch_cors(
            origin_mode="echo",
            preflight_enabled=True,
            record_preflight=False,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["*"],
            allow_credentials=False,
        )
        self.assertEqual(status, 200)
        client = Client(self.port)
        before = self.app.db.count_requests()
        status, headers, data = client.request(
            "OPTIONS",
            "/t/cors-tag/catch-01",
            headers={
                "Origin": "https://xm-web.it.test.sankuai.com",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "ai,dx-sso,ck",
            },
        )
        self.assertEqual(status, 204)
        self.assertEqual(data, b"")
        self.assertEqual(
            headers.get("access-control-allow-origin"),
            "https://xm-web.it.test.sankuai.com",
        )
        self.assertIn("POST", headers.get("access-control-allow-methods", ""))
        self.assertEqual(headers.get("access-control-allow-headers"), "ai,dx-sso,ck")
        self.assertNotIn("access-control-allow-credentials", headers)
        self.assertEqual(self.app.db.count_requests(), before)

        status, headers, _, _ = self.capture(
            "/t/cors-tag/catch-01",
            method="POST",
            headers={
                "Origin": "https://xm-web.it.test.sankuai.com",
                "Content-Type": "application/json",
                "dx-sso": "demo-value",
            },
            body=b"{}",
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            headers.get("access-control-allow-origin"),
            "https://xm-web.it.test.sankuai.com",
        )
        self.assertEqual(self.app.db.count_requests(), before + 1)

    def test_credentials_require_echo_or_allowlist(self):
        self.reset_settings()
        status, _ = self.patch_cors(
            origin_mode="wildcard",
            allow_credentials=True,
        )
        self.assertEqual(status, 400)

        status, _ = self.patch_cors(
            origin_mode="allowlist",
            allow_origins=["https://xm-web.it.test.sankuai.com"],
            allow_credentials=True,
            preflight_enabled=True,
            record_preflight=False,
        )
        self.assertEqual(status, 200)
        client = Client(self.port)
        status, headers, _ = client.request(
            "OPTIONS",
            "/t/cors-tag/catch-02",
            headers={
                "Origin": "https://xm-web.it.test.sankuai.com",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "dx-sso",
            },
        )
        self.assertEqual(status, 204)
        self.assertEqual(
            headers.get("access-control-allow-origin"),
            "https://xm-web.it.test.sankuai.com",
        )
        self.assertEqual(headers.get("access-control-allow-credentials"), "true")

        status, headers, _ = client.request(
            "OPTIONS",
            "/t/cors-tag/catch-02",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "POST",
            },
        )
        self.assertEqual(status, 204)
        self.assertNotIn("access-control-allow-origin", headers)

    def test_admin_and_query_api_do_not_get_cors(self):
        self.reset_settings()
        client = Client(self.port)
        status, headers, _ = client.request(
            "OPTIONS",
            "/__ssrf/api/v1/requests",
            headers={
                "Origin": "https://xm-web.it.test.sankuai.com",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "authorization",
            },
        )
        self.assertEqual(status, 401)
        self.assertNotIn("access-control-allow-origin", headers)

        status, headers, _ = client.request(
            "OPTIONS",
            "/__ssrf/health",
            headers={
                "Origin": "https://xm-web.it.test.sankuai.com",
                "Access-Control-Request-Method": "GET",
            },
        )
        self.assertEqual(status, 404)
        self.assertNotIn("access-control-allow-origin", headers)

    def test_record_preflight_switch_and_echo_headers_switch(self):
        self.reset_settings()
        status, _ = self.patch_cors(
            origin_mode="echo",
            preflight_enabled=True,
            record_preflight=True,
            echo_request_headers=False,
        )
        self.assertEqual(status, 200)
        client = Client(self.port)
        before = self.app.db.count_requests()
        status, _, _ = client.request(
            "OPTIONS",
            "/t/cors-tag/catch-03",
            headers={
                "Origin": "https://xm-web.it.test.sankuai.com",
                "Access-Control-Request-Method": "POST",
            },
        )
        self.assertEqual(status, 204)
        self.assertEqual(self.app.db.count_requests(), before + 1)

        status, _, payload, _ = self.capture(
            "/t/cors-tag/catch-03",
            method="POST",
            headers={
                "Origin": "https://xm-web.it.test.sankuai.com",
                "dx-sso": "secret-value",
            },
            body=b"body",
        )
        self.assertEqual(status, 200)
        self.assertEqual(set(payload["request_info"]), {"method", "path", "server_port"})
        detail = self.app.db.get_request(payload["id"])
        stored_headers = json.loads(detail["headers_json"])
        self.assertTrue(any(pair[0].lower() == "dx-sso" for pair in stored_headers))


if __name__ == "__main__":
    unittest.main()
