from __future__ import annotations

import unittest

from tests.helpers import ADMIN_PASSWORD, Client, ServerCase


class AdminManagementTests(ServerCase):
    def test_admin_lifecycle_and_sessions(self):
        username = "ops-user"
        password = "ops-user-password-123"
        status, _, payload = self.admin.json(
            "POST",
            "/__ssrf/api/admin/admins",
            body={"username": username, "password": password},
        )
        self.assertEqual(status, 201)
        admin = payload["admin"]
        self.assertEqual(admin["username"], username)
        self.assertTrue(admin["is_active"])
        self.assertFalse(admin["is_current"])
        admin_id = admin["id"]

        # A second administrator can sign in and access the console.
        ops = Client(self.port)
        status, _, login_payload = ops.login(username, password)
        self.assertEqual(status, 200, login_payload)
        self.assertEqual(login_payload["user"]["username"], username)
        self.assertIsInstance(login_payload["user"]["id"], int)
        status, _, _ = ops.json("GET", "/__ssrf/api/v1/stats")
        self.assertEqual(status, 200)

        # Last login metadata is visible to other administrators.
        status, _, listed = self.admin.json("GET", "/__ssrf/api/admin/admins")
        self.assertEqual(status, 200)
        target = next(item for item in listed["items"] if item["id"] == admin_id)
        self.assertEqual(target["last_login_ip"], "127.0.0.1")
        self.assertEqual(target["last_login_remote_ip"], "127.0.0.1")

        # Disabling invalidates existing sessions and blocks new logins.
        status, _, payload = self.admin.json(
            "PATCH", f"/__ssrf/api/admin/admins/{admin_id}", body={"is_active": False}
        )
        self.assertEqual(status, 200)
        self.assertFalse(payload["admin"]["is_active"])
        status, _, _ = ops.json("GET", "/__ssrf/api/v1/stats")
        self.assertEqual(status, 401)
        blocked = Client(self.port)
        status, _, payload = blocked.login(username, password)
        self.assertEqual(status, 403)
        self.assertEqual(payload["error"]["code"], "account_disabled")

        # Enabling restores access.
        status, _, _ = self.admin.json(
            "PATCH", f"/__ssrf/api/admin/admins/{admin_id}", body={"is_active": True}
        )
        self.assertEqual(status, 200)
        ops2 = Client(self.port)
        status, _, _ = ops2.login(username, password)
        self.assertEqual(status, 200)

        # Password reset invalidates the existing session and changes the password.
        new_password = "ops-user-password-456"
        status, _, payload = self.admin.json(
            "PATCH",
            f"/__ssrf/api/admin/admins/{admin_id}",
            body={"password": new_password},
        )
        self.assertEqual(status, 200)
        self.assertFalse(payload["session_invalidated"])
        status, _, _ = ops2.json("GET", "/__ssrf/api/v1/stats")
        self.assertEqual(status, 401)
        old_login = Client(self.port)
        status, _, _ = old_login.login(username, password)
        self.assertEqual(status, 401)
        new_login = Client(self.port)
        status, _, _ = new_login.login(username, new_password)
        self.assertEqual(status, 200)

        # Deleting removes the account and its sessions.
        status, _, payload = self.admin.json(
            "DELETE", f"/__ssrf/api/admin/admins/{admin_id}"
        )
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])
        status, _, _ = new_login.json("GET", "/__ssrf/api/v1/stats")
        self.assertEqual(status, 401)

        # The console audit trail contains the administrative operations.
        status, _, audit = self.admin.json("GET", "/__ssrf/api/admin/audit?limit=100")
        self.assertEqual(status, 200)
        actions = {item["action"] for item in audit["items"]}
        for action in (
            "admin.create",
            "admin.disabled",
            "admin.enabled",
            "admin.password_updated",
            "admin.delete",
        ):
            self.assertIn(action, actions)

    def test_admin_self_protection_and_authorization(self):
        status, _, me = self.admin.json("GET", "/__ssrf/api/auth/me")
        self.assertEqual(status, 200)
        admin_id = me["user"]["id"]

        status, _, payload = self.admin.json(
            "PATCH", f"/__ssrf/api/admin/admins/{admin_id}", body={"is_active": False}
        )
        self.assertEqual(status, 400)
        self.assertEqual(payload["error"]["code"], "self_disable")

        status, _, payload = self.admin.json(
            "DELETE", f"/__ssrf/api/admin/admins/{admin_id}"
        )
        self.assertEqual(status, 400)
        self.assertEqual(payload["error"]["code"], "self_delete")

        # API tokens cannot manage administrator accounts.
        _, token_payload = self.create_token("admin-endpoint-denied", ["read"])
        token_client = Client(self.port)
        status, _, _ = token_client.json(
            "GET",
            "/__ssrf/api/admin/admins",
            token=token_payload["token"]["token"],
        )
        self.assertEqual(status, 403)

        # CSRF and validation.
        status, _, _ = self.admin.json(
            "POST",
            "/__ssrf/api/admin/admins",
            body={"username": "no-csrf-admin", "password": "another-password-123"},
            include_csrf=False,
        )
        self.assertEqual(status, 403)
        status, _, payload = self.admin.json(
            "POST",
            "/__ssrf/api/admin/admins",
            body={"username": "short", "password": "too-short"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(payload["error"]["code"], "invalid_password")
        status, _, payload = self.admin.json(
            "POST",
            "/__ssrf/api/admin/admins",
            body={"username": "bad name", "password": "another-password-123"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(payload["error"]["code"], "invalid_username")


    def test_admin_can_reset_own_password_and_is_logged_out(self):
        username = "self-reset-user"
        password = "self-reset-password-123"
        new_password = "self-reset-password-456"
        status, _, payload = self.admin.json(
            "POST",
            "/__ssrf/api/admin/admins",
            body={"username": username, "password": password},
        )
        self.assertEqual(status, 201)
        admin_id = payload["admin"]["id"]

        own = Client(self.port)
        status, _, login_payload = own.login(username, password)
        self.assertEqual(status, 200, login_payload)
        status, _, me = own.json("GET", "/__ssrf/api/auth/me")
        self.assertEqual(status, 200)
        self.assertEqual(me["user"]["id"], admin_id)

        status, _, payload = own.json(
            "PATCH",
            f"/__ssrf/api/admin/admins/{admin_id}",
            body={"password": new_password},
        )
        self.assertEqual(status, 200)
        self.assertTrue(payload["session_invalidated"])

        status, _, _ = own.json("GET", "/__ssrf/api/auth/me")
        self.assertEqual(status, 200)
        status, _, me = own.json("GET", "/__ssrf/api/auth/me")
        self.assertFalse(me["authenticated"])

        old_login = Client(self.port)
        status, _, _ = old_login.login(username, password)
        self.assertEqual(status, 401)
        new_login = Client(self.port)
        status, _, _ = new_login.login(username, new_password)
        self.assertEqual(status, 200)

        status, _, _ = self.admin.json(
            "DELETE", f"/__ssrf/api/admin/admins/{admin_id}"
        )
        self.assertEqual(status, 200)

    def test_login_audit_and_last_login_ips(self):
        client = Client(self.port)
        status, _, _ = client.json(
            "POST",
            "/__ssrf/api/auth/login",
            body={"username": "admin", "password": ADMIN_PASSWORD},
            headers={
                "X-Forwarded-For": "203.0.113.77",
                "User-Agent": "audit-ua/1.0",
            },
        )
        self.assertEqual(status, 200)

        status, _, audit = self.admin.json("GET", "/__ssrf/api/admin/audit?limit=100")
        self.assertEqual(status, 200)
        login_events = [
            item
            for item in audit["items"]
            if item["action"] == "auth.login" and item.get("ip") == "203.0.113.77"
        ]
        self.assertTrue(login_events)
        event = login_events[0]
        self.assertEqual(event["remote_ip"], "127.0.0.1")
        self.assertEqual(event["actor"], "admin:admin")
        self.assertEqual(event["detail"]["user_agent"], "audit-ua/1.0")

        status, _, listed = self.admin.json("GET", "/__ssrf/api/admin/admins")
        self.assertEqual(status, 200)
        current = next(item for item in listed["items"] if item["is_current"])
        self.assertEqual(current["last_login_ip"], "203.0.113.77")
        self.assertEqual(current["last_login_remote_ip"], "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
