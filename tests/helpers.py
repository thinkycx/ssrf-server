from __future__ import annotations

import http.client
import json
import os
import re
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from ssrf.app import Application, create_server
from ssrf.config import Config

ADMIN_PASSWORD = "test-admin-password-123"
COOKIE_RE = re.compile(r"ssrf_session=([^;]+)")


def make_config(data_dir: Path) -> Config:
    with mock.patch.dict(os.environ, {"SSRF_ADMIN_PASSWORD": ADMIN_PASSWORD}, clear=True):
        base = Config.from_env()
    return replace(
        base,
        host="127.0.0.1",
        port=0,
        data_dir=data_dir,
        admin_user="admin",
        admin_password=ADMIN_PASSWORD,
        log_level="ERROR",
        login_max_attempts=5,
        login_window_seconds=300,
    )


class Client:
    def __init__(self, port: int):
        self.port = port
        self.session_token = None
        self.csrf = None

    def request(self, method, path, body=None, headers=None, token=None, include_csrf=True):
        headers = dict(headers or {})
        headers.setdefault("Accept", "application/json")
        if self.session_token:
            headers.setdefault("Cookie", f"ssrf_session={self.session_token}")
        if token:
            headers["Authorization"] = "Bearer " + token
        if include_csrf and self.csrf and method not in {"GET", "HEAD", "OPTIONS"}:
            headers.setdefault("X-CSRF-Token", self.csrf)
        payload = None
        if body is not None:
            if isinstance(body, (dict, list)):
                payload = json.dumps(body).encode("utf-8")
                headers.setdefault("Content-Type", "application/json")
            elif isinstance(body, str):
                payload = body.encode("utf-8")
            else:
                payload = body
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, body=payload, headers=headers)
            response = conn.getresponse()
            data = response.read()
            response_headers = {k.lower(): v for k, v in response.getheaders()}
            return response.status, response_headers, data
        finally:
            conn.close()

    def json(self, method, path, body=None, headers=None, token=None, include_csrf=True):
        status, response_headers, data = self.request(
            method, path, body=body, headers=headers, token=token, include_csrf=include_csrf
        )
        try:
            payload = json.loads(data.decode("utf-8"))
        except Exception:
            payload = None
        return status, response_headers, payload

    def login(self, username="admin", password=ADMIN_PASSWORD):
        status, headers, payload = self.json(
            "POST",
            "/__ssrf/api/auth/login",
            body={"username": username, "password": password},
        )
        if status == 200:
            self.csrf = payload["csrf_token"]
            set_cookie = headers.get("set-cookie", "")
            match = COOKIE_RE.search(set_cookie)
            self.session_token = match.group(1) if match else None
            return status, headers, payload
        return status, headers, payload


class ServerCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tempdir = tempfile.TemporaryDirectory(prefix="ssrf-test-")
        cls.config = make_config(Path(cls.tempdir.name))
        cls.app = Application(cls.config)
        cls.server = create_server(cls.app)
        cls.port = cls.server.server_port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        time.sleep(0.05)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.app.stop()
        cls.tempdir.cleanup()

    def setUp(self):
        self.admin = Client(self.port)
        status, _, payload = self.admin.login()
        self.assertEqual(status, 200, payload)

    def capture(self, path, *, method="GET", headers=None, body=None, token=None):
        client = Client(self.port)
        status, response_headers, data = client.request(
            method,
            path,
            body=body,
            headers=headers,
            token=token,
        )
        try:
            payload = json.loads(data.decode("utf-8"))
        except Exception:
            payload = None
        return status, response_headers, payload, data

    def create_token(self, name, scopes=None, tag_scope=None, expires_in_days=None):
        body = {"name": name, "scopes": scopes or ["read"]}
        if tag_scope is not None:
            body["tag_scope"] = tag_scope
        if expires_in_days is not None:
            body["expires_in_days"] = expires_in_days
        status, _, payload = self.admin.json("POST", "/__ssrf/api/admin/tokens", body=body)
        return status, payload
