from __future__ import annotations

import json
import time
import unittest

from ssrf import util
from tests.helpers import Client, ServerCase


class SearchAndExportTests(ServerCase):
    def insert(self, *, tag, ts, method="GET", path="/probe", ua="test-agent/1.0", client_ip="203.0.113.1", remote_ip="10.0.0.1", status="new", body="", query=""):
        return self.app.db.record_request(
            {
                "created_at": ts,
                "remote_ip": remote_ip,
                "client_ip": client_ip,
                "forwarded_for": client_ip,
                "source_port": 40000,
                "target_port": 8879,
                "method": method,
                "host": "ssrf.example",
                "path": path,
                "query_string": query,
                "body": body,
                "body_encoding": "text",
                "body_truncated": 0,
                "headers_json": json.dumps([["User-Agent", ua], ["X-Test", tag]]),
                "headers_truncated": 0,
                "user_agent": ua,
                "tag": tag,
                "protocol": "HTTP/1.1",
                "status": status,
                "note": "",
            }
        )

    def test_filters_tag_ua_ip_method_path_and_q(self):
        now = util.now_ms()
        self.insert(tag="s-filter", ts=now - 3000, method="GET", path="/alpha/first", ua="Chrome-Test/1.0", client_ip="203.0.113.10", remote_ip="10.0.0.1")
        self.insert(tag="s-filter", ts=now - 2000, method="POST", path="/beta/second", ua="curl/8.5.0", client_ip="203.0.113.20", remote_ip="10.0.0.2", body="needle-body")
        self.insert(tag="s-filter", ts=now - 1000, method="GET", path="/gamma/third", ua="Chrome-Test/1.0", client_ip="203.0.113.30", remote_ip="10.0.0.3", query="x=needle-query")

        status, _, data = self.admin.json("GET", "/__ssrf/api/v1/requests?tag=s-filter&ua=chrome-test")
        self.assertEqual(status, 200)
        self.assertEqual(data["total"], 2)

        status, _, data = self.admin.json("GET", "/__ssrf/api/v1/requests?tag=s-filter&ip=203.0.113.20")
        self.assertEqual(status, 200)
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["items"][0]["method"], "POST")

        status, _, data = self.admin.json("GET", "/__ssrf/api/v1/requests?tag=s-filter&ip=203.0.113.0/24")
        self.assertEqual(status, 200)
        self.assertEqual(data["total"], 3)

        status, _, data = self.admin.json("GET", "/__ssrf/api/v1/requests?tag=s-filter&ip=10.0.0.2&ip_scope=remote")
        self.assertEqual(status, 200)
        self.assertEqual(data["total"], 1)

        status, _, data = self.admin.json("GET", "/__ssrf/api/v1/requests?tag=s-filter&method=post")
        self.assertEqual(status, 200)
        self.assertEqual(data["total"], 1)

        status, _, data = self.admin.json("GET", "/__ssrf/api/v1/requests?tag=s-filter&path=beta")
        self.assertEqual(status, 200)
        self.assertEqual(data["total"], 1)

        status, _, data = self.admin.json("GET", "/__ssrf/api/v1/requests?tag=s-filter&q=needle-query")
        self.assertEqual(status, 200)
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["items"][0]["path"], "/gamma/third")

    def test_time_range(self):
        now = util.now_ms()
        day = 24 * 3600 * 1000
        self.insert(tag="s-time", ts=now - 3 * day)
        self.insert(tag="s-time", ts=now - day)
        self.insert(tag="s-time", ts=now - 1000)
        query = f"/__ssrf/api/v1/requests?tag=s-time&from={now - 2 * day}&to={now}"
        status, _, data = self.admin.json("GET", query)
        self.assertEqual(status, 200)
        self.assertEqual(data["total"], 2)

    def test_pagination(self):
        now = util.now_ms()
        for index in range(3):
            self.insert(tag="s-page", ts=now - index * 1000)
        status, _, data = self.admin.json("GET", "/__ssrf/api/v1/requests?tag=s-page&limit=2&offset=0")
        self.assertEqual(status, 200)
        self.assertEqual(len(data["items"]), 2)
        self.assertTrue(data["has_more"])
        status, _, data = self.admin.json("GET", "/__ssrf/api/v1/requests?tag=s-page&limit=2&offset=2")
        self.assertEqual(len(data["items"]), 1)
        self.assertFalse(data["has_more"])

    def test_invalid_filters(self):
        for query in (
            "/__ssrf/api/v1/requests?limit=0",
            "/__ssrf/api/v1/requests?limit=201",
            "/__ssrf/api/v1/requests?ip=not-an-ip",
            "/__ssrf/api/v1/requests?from=200&to=100",
            "/__ssrf/api/v1/requests?sort=sideways",
            "/__ssrf/api/v1/requests?tag=bad%20tag",
            "/__ssrf/api/v1/requests?status=unknown",
        ):
            status, _, payload = self.admin.json("GET", query)
            self.assertEqual(status, 400, query)
            self.assertIn("error", payload)

    def test_stats_and_chart_window(self):
        now = util.now_ms()
        self.insert(tag="s-stats", ts=now - 2000, status="confirmed")
        self.insert(tag="s-stats", ts=now - 1000, status="new")
        status, _, stats = self.admin.json("GET", "/__ssrf/api/v1/stats?tag=s-stats")
        self.assertEqual(status, 200)
        self.assertEqual(stats["total"], 2)
        self.assertEqual(stats["status_counts"]["confirmed"], 1)
        self.assertEqual(stats["unique_tags"], 1)
        self.assertEqual(stats["top_tags"][0]["value"], "s-stats")

        self.insert(tag="s-series", ts=now)
        status, _, stats = self.admin.json("GET", "/__ssrf/api/v1/stats?tag=s-series")
        self.assertEqual(status, 200)
        self.assertEqual(stats["total"], 1)
        self.assertEqual(stats["bucket_ms"], 3600 * 1000)
        self.assertGreaterEqual(len(stats["series"]), 24)

    def test_export_csv_and_json(self):
        now = util.now_ms()
        self.insert(tag="s-export", ts=now - 1000, path="/export/one", body='{"k": 1}')
        self.insert(tag="s-export", ts=now, path="/export/two")

        status, headers, data = self.admin.request(
            "GET", "/__ssrf/api/v1/requests/export?tag=s-export&format=csv"
        )
        self.assertEqual(status, 200)
        self.assertIn("text/csv", headers.get("content-type", ""))
        self.assertIn("attachment", headers.get("content-disposition", ""))
        text = data.decode("utf-8-sig")
        self.assertIn("created_at_ms", text)
        self.assertIn("s-export", text)
        self.assertIn("/export/one", text)
        self.assertEqual(headers.get("x-export-truncated"), "false")

        status, headers, data = self.admin.json(
            "GET", "/__ssrf/api/v1/requests/export?tag=s-export&format=json"
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["count"], 2)
        self.assertFalse(data["truncated"])
        self.assertEqual(data["items"][0]["tag"], "s-export")

    def test_export_respects_token_tag_scope(self):
        now = util.now_ms()
        self.insert(tag="s-export-scope", ts=now - 1000)
        self.insert(tag="s-other-scope", ts=now)
        status, payload = self.create_token("export-scope", ["read"], tag_scope="s-export-scope")
        self.assertEqual(status, 201)
        token = payload["token"]["token"]
        client = Client(self.port)
        status, headers, data = client.request(
            "GET", "/__ssrf/api/v1/requests/export?format=json", token=token
        )
        self.assertEqual(status, 200)
        parsed = json.loads(data.decode("utf-8"))
        self.assertEqual(parsed["count"], 1)
        self.assertEqual(parsed["items"][0]["tag"], "s-export-scope")

    def test_logs_audit_and_system_admin_endpoints(self):
        status, _, logs = self.admin.json("GET", "/__ssrf/api/admin/logs")
        self.assertEqual(status, 200)
        self.assertIn("entries", logs)
        self.assertIn("files", logs)

        status, _, audit = self.admin.json("GET", "/__ssrf/api/admin/audit")
        self.assertEqual(status, 200)
        self.assertTrue(any(item["action"] == "auth.login" for item in audit["items"]))

        status, _, system = self.admin.json("GET", "/__ssrf/api/admin/system")
        self.assertEqual(status, 200)
        self.assertEqual(system["config"]["response_tag"], "ssrf-response-marker")
        self.assertEqual(system["config"]["response_message"], "SSRF test received")
        self.assertIn("requests", system["counts"])

    def test_admin_endpoints_reject_api_tokens(self):
        status, payload = self.create_token("admin-scope-test", ["read"])
        self.assertEqual(status, 201)
        client = Client(self.port)
        for path in (
            "/__ssrf/api/admin/logs",
            "/__ssrf/api/admin/audit",
            "/__ssrf/api/admin/system",
            "/__ssrf/api/admin/tokens",
        ):
            status, _, _ = client.json("GET", path, token=payload["token"]["token"])
            self.assertEqual(status, 403, path)


if __name__ == "__main__":
    unittest.main()
