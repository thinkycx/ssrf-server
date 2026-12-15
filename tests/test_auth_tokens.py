from __future__ import annotations

import unittest

from tests.helpers import Client, ServerCase


class AuthAndTokenTests(ServerCase):
    def test_unauthenticated_api_is_rejected(self):
        client = Client(self.port)
        status, _, payload = client.json("GET", "/__ssrf/api/v1/requests")
        self.assertEqual(status, 401)
        self.assertEqual(payload["error"]["code"], "auth_required")

    def test_login_session_and_logout(self):
        client = Client(self.port)
        status, _, payload = client.json("GET", "/__ssrf/api/auth/me")
        self.assertEqual(status, 200)
        self.assertFalse(payload["authenticated"])

        bad = Client(self.port)
        status, _, _ = bad.json(
            "POST",
            "/__ssrf/api/auth/login",
            body={"username": "admin", "password": "wrong-password"},
        )
        self.assertEqual(status, 401)

        status, headers, payload = client.login()
        self.assertEqual(status, 200)
        self.assertEqual(payload["user"]["username"], "admin")
        cookie = headers.get("set-cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertIn("Path=/__ssrf", cookie)
        self.assertIn("Max-Age=", cookie)
        self.assertTrue(payload["csrf_token"])

        status, _, me = client.json("GET", "/__ssrf/api/auth/me")
        self.assertEqual(status, 200)
        self.assertTrue(me["authenticated"])
        self.assertEqual(me["user"]["username"], "admin")

        status, headers, payload = client.json("POST", "/__ssrf/api/auth/logout")
        self.assertEqual(status, 200)
        self.assertIn("Max-Age=0", headers.get("set-cookie", ""))
        status, _, me = client.json("GET", "/__ssrf/api/auth/me")
        self.assertFalse(me["authenticated"])

    def test_state_changing_session_request_requires_csrf(self):
        status, _, payload = self.admin.json(
            "POST",
            "/__ssrf/api/admin/tokens",
            body={"name": "no-csrf", "scopes": ["read"]},
            include_csrf=False,
        )
        self.assertEqual(status, 403)
        self.assertEqual(payload["error"]["code"], "csrf_failed")

    def test_token_lifecycle_scope_and_tag_isolation(self):
        self.capture("/t/token-tag/one")
        self.capture("/t/other-tag/two")

        status, payload = self.create_token("scope-read", ["read"], tag_scope="token-tag")
        self.assertEqual(status, 201)
        token = payload["token"]
        plaintext = token["token"]
        self.assertTrue(plaintext.startswith("ssrf_"))
        row = self.app.db.get_token(token["id"])
        self.assertNotEqual(row["token_hash"], plaintext)
        self.assertEqual(len(row["token_hash"]), 64)

        listed = self.admin.json("GET", "/__ssrf/api/admin/tokens")[2]
        self.assertNotIn("token", listed["items"][0])
        self.assertNotIn("token_hash", listed["items"][0])
        self.assertEqual(listed["items"][0]["token_prefix"], token["token_prefix"])

        read_client = Client(self.port)
        status, _, data = read_client.json(
            "GET", "/__ssrf/api/v1/requests?tag=token-tag", token=plaintext
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["items"][0]["tag"], "token-tag")

        # A tag-scoped token cannot see another tag, even if asked explicitly.
        status, _, data = read_client.json(
            "GET", "/__ssrf/api/v1/requests?tag=other-tag", token=plaintext
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["total"], 0)

        status, _, _ = read_client.json(
            "GET", "/__ssrf/api/admin/tokens", token=plaintext
        )
        self.assertEqual(status, 403)

        status, _, _ = read_client.json(
            "PATCH",
            "/__ssrf/api/v1/requests/1",
            body={"status": "confirmed"},
            token=plaintext,
        )
        self.assertEqual(status, 403)

        # Legacy header forms remain accepted.
        status, _, _ = read_client.json(
            "GET",
            "/__ssrf/api/v1/requests?tag=token-tag",
            headers={"Auth": plaintext},
        )
        self.assertEqual(status, 200)

        status, payload = self.create_token("scope-triage", ["read", "triage"], tag_scope="token-tag")
        self.assertEqual(status, 201)
        triage_token = payload["token"]["token"]
        triage_client = Client(self.port)
        target_id = data_id = self.app.db.search_requests({"tag": "token-tag"}, limit=1)[0][0]["id"]
        status, _, patched = triage_client.json(
            "PATCH",
            f"/__ssrf/api/v1/requests/{target_id}",
            body={"status": "confirmed", "note": "verified"},
            token=triage_token,
        )
        self.assertEqual(status, 200)
        self.assertEqual(patched["request"]["status"], "confirmed")
        self.assertEqual(patched["request"]["note"], "verified")

        status, _, revoked = self.admin.json("POST", f"/__ssrf/api/admin/tokens/{token['id']}/revoke")
        self.assertEqual(status, 200)
        self.assertEqual(revoked["token"]["status"], "revoked")
        status, _, _ = read_client.json(
            "GET", "/__ssrf/api/v1/requests", token=plaintext
        )
        self.assertEqual(status, 401)

    def test_expired_token_is_rejected(self):
        status, payload = self.create_token("short", ["read"], expires_in_days=1)
        self.assertEqual(status, 201)
        token = payload["token"]
        # Use a direct SQL update to simulate time passing.
        with self.app.db.connect() as conn:
            conn.execute(
                "UPDATE api_tokens SET expires_at = ? WHERE id = ?",
                (1, token["id"]),
            )
        client = Client(self.port)
        status, _, data = client.json(
            "GET", "/__ssrf/api/v1/requests", token=token["token"]
        )
        self.assertEqual(status, 401)
        self.assertEqual(data["error"]["code"], "expired_token")

    def test_bad_token_and_me_with_token(self):
        client = Client(self.port)
        status, _, data = client.json("GET", "/__ssrf/api/v1/requests", token="ssrf_not-a-real-token")
        self.assertEqual(status, 401)

    def test_request_management_via_session(self):
        _, _, payload, _ = self.capture("/t/manage-tag/first")
        request_id = payload["id"]
        status, _, data = self.admin.json(
            "PATCH",
            f"/__ssrf/api/v1/requests/{request_id}",
            body={"status": "interesting", "tag": "manage-tag-2", "note": "needs review"},
        )
        self.assertEqual(status, 200)
        request = data["request"]
        self.assertEqual(request["status"], "interesting")
        self.assertEqual(request["tag"], "manage-tag-2")
        self.assertEqual(request["note"], "needs review")
        self.assertEqual(request["triage_updated_by"], "admin:admin")

        status, _, data = self.admin.json("DELETE", f"/__ssrf/api/v1/requests/{request_id}")
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        status, _, _ = self.admin.json("GET", f"/__ssrf/api/v1/requests/{request_id}")
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
