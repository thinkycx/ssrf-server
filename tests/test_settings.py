from __future__ import annotations

import unittest

from ssrf import util
from tests.helpers import Client, ServerCase


class SettingsTests(ServerCase):
    def test_update_contract_and_reset(self):
        _, _, payload, _ = self.capture("/settings/default")
        self.assertEqual(payload["response-marker"], "ssrf-response-marker")
        self.assertEqual(payload["message"], "SSRF test received")

        status, _, settings = self.admin.json(
            "PATCH",
            "/__ssrf/api/admin/settings",
            body={"response_tag": "custom-ssrf-tag", "response_message": "Custom capture received"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(settings["response_tag"], "custom-ssrf-tag")
        self.assertTrue(settings["response_tag_custom"])
        self.assertEqual(settings["defaults"]["response_tag"], "ssrf-response-marker")

        status, headers, payload, raw = self.capture("/settings/custom")
        self.assertEqual(status, 200)
        self.assertEqual(list(payload.keys())[0:2], ["response-marker", "message"])
        self.assertEqual(payload["response-marker"], "custom-ssrf-tag")
        self.assertEqual(payload["message"], "Custom capture received")
        self.assertEqual(headers.get("x-ssrf-response-marker"), "custom-ssrf-tag")
        self.assertEqual(headers.get("x-ssrf-message"), "Custom capture received")
        self.assertTrue(raw.startswith(b'{\n  "response-marker": "custom-ssrf-tag"'))

        status, _, system = self.admin.json("GET", "/__ssrf/api/admin/system")
        self.assertEqual(status, 200)
        self.assertEqual(system["response"]["tag"], "custom-ssrf-tag")
        self.assertEqual(system["response"]["message"], "Custom capture received")
        self.assertTrue(system["response"]["tag_custom"])

        status, _, settings = self.admin.json("POST", "/__ssrf/api/admin/settings/reset")
        self.assertEqual(status, 200)
        self.assertFalse(settings["response_tag_custom"])
        status, _, payload, _ = self.capture("/settings/reset")
        self.assertEqual(payload["response-marker"], "ssrf-response-marker")
        self.assertEqual(payload["message"], "SSRF test received")

    def test_settings_require_session_csrf_and_valid_values(self):
        status, _, _ = self.admin.json(
            "PATCH",
            "/__ssrf/api/admin/settings",
            body={"response_tag": "no-csrf"},
            include_csrf=False,
        )
        self.assertEqual(status, 403)

        status, payload = self.create_token("settings-token", ["read"])
        self.assertEqual(status, 201)
        token_client = Client(self.port)
        status, _, _ = token_client.json(
            "GET", "/__ssrf/api/admin/settings", token=payload["token"]["token"]
        )
        self.assertEqual(status, 403)

        unauthenticated = Client(self.port)
        status, _, _ = unauthenticated.json("GET", "/__ssrf/api/admin/settings")
        self.assertEqual(status, 401)

        for body in (
            {"response_tag": ""},
            {"response_tag": "bad\ntag"},
            {"response_tag": "标签"},
            {"response_tag": "x" * 129},
            {"response_message": ""},
            {"response_message": "x" * 257},
            {},
        ):
            status, _, response = self.admin.json(
                "PATCH", "/__ssrf/api/admin/settings", body=body
            )
            self.assertEqual(status, 400, body)
            self.assertIn("error", response)

        # A failed update must not have changed the effective contract.
        status, _, settings = self.admin.json("GET", "/__ssrf/api/admin/settings")
        self.assertEqual(status, 200)
        self.assertEqual(settings["response_tag"], "ssrf-response-marker")
        self.assertEqual(settings["response_message"], "SSRF test received")

    def test_runtime_retention_and_capture_limits(self):
        # Runtime overrides are persisted in the settings table.
        status, _, settings = self.admin.json(
            "PATCH",
            "/__ssrf/api/admin/settings",
            body={
                "retention_days": 1,
                "max_body_bytes": 1024,
                "max_headers_bytes": 2048,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(settings["retention_days"], 1)
        self.assertEqual(settings["max_body_bytes"], 1024)
        self.assertEqual(settings["max_headers_bytes"], 2048)
        self.assertEqual(self.app.db.get_setting("retention_days"), "1")
        self.assertEqual(self.app.db.get_setting("max_body_bytes"), "1024")

        # The new body limit is enforced immediately by the capture path.
        _, _, payload, _ = self.capture(
            "/t/limit-tag/body",
            method="POST",
            body=b"B" * 2048,
        )
        request = self.app.db.get_request(payload["id"])
        self.assertEqual(len(request["body"]), 1024)
        self.assertTrue(request["body_truncated"])

        # The new retention window is enforced by the housekeeping pass.
        _, _, old_payload, _ = self.capture("/t/old-retention/record")
        old_id = old_payload["id"]
        old_timestamp = util.now_ms() - 3 * 24 * 3600 * 1000
        with self.app.db.connect() as conn:
            conn.execute("UPDATE requests SET created_at = ? WHERE id = ?", (old_timestamp, old_id))
        result = self.app.housekeeping_once()
        self.assertGreaterEqual(result["requests"], 1)
        self.assertIsNone(self.app.db.get_request(old_id))

        # Reset removes all overrides and restores defaults.
        status, _, settings = self.admin.json("POST", "/__ssrf/api/admin/settings/reset")
        self.assertEqual(status, 200)
        self.assertEqual(settings["retention_days"], 730)
        self.assertEqual(settings["max_body_bytes"], 65536)
        self.assertEqual(settings["max_headers_bytes"], 65536)
        self.assertEqual(self.app.db.get_setting("retention_days"), None)

    def test_invalid_retention_and_capture_limits(self):
        for body in (
            {"retention_days": -1},
            {"retention_days": 3651},
            {"retention_days": "abc"},
            {"max_body_bytes": 0},
            {"max_body_bytes": 10 * 1024 * 1024 + 1},
            {"max_headers_bytes": 512},
        ):
            status, _, response = self.admin.json(
                "PATCH", "/__ssrf/api/admin/settings", body=body
            )
            self.assertEqual(status, 400, body)
            self.assertIn("error", response)


class DefaultSettingsTests(ServerCase):
    def test_default_retention_is_730_days(self):
        status, _, settings = self.admin.json("GET", "/__ssrf/api/admin/settings")
        self.assertEqual(status, 200)
        self.assertEqual(settings["retention_days"], 730)
        self.assertEqual(settings["defaults"]["retention_days"], 730)
        self.assertEqual(settings["max_body_bytes"], 65536)
        self.assertEqual(settings["max_headers_bytes"], 65536)


if __name__ == "__main__":
    unittest.main()
