from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from ssrf import util
from ssrf.auth import LoginThrottle, extract_api_token, hash_password, hash_token, token_prefix, verify_password
from ssrf.logging_setup import read_log_entries
from tests.helpers import make_config


class UtilTests(unittest.TestCase):
    def test_tag_precedence_and_path(self):
        headers = [["X-SSRF-Tag", "header-tag"]]
        self.assertEqual(util.extract_request_tag("/t/path-tag/hello", "tag=query-tag", headers), "query-tag")
        self.assertEqual(util.extract_request_tag("/t/path-tag/hello", "", headers), "header-tag")
        self.assertEqual(util.extract_request_tag("/t/path-tag/hello", "", []), "path-tag")
        self.assertEqual(util.extract_request_tag("/hello", "", []), None)
        self.assertIsNone(util.clean_tag("bad tag"))
        self.assertEqual(util.clean_tag(" good-tag "), "good-tag")

    def test_client_ip_and_trust(self):
        headers = [
            ["X-Forwarded-For", "203.0.113.9, 10.0.0.1"],
            ["X-Real-IP", "198.51.100.7"],
        ]
        client, forwarded = util.resolve_client_ip(
            "10.0.0.5", headers, trust_forwarded=True, trusted_proxies=["10.0.0.0/8"]
        )
        self.assertEqual(client, "203.0.113.9")
        self.assertIn("203.0.113.9", forwarded)
        client, _ = util.resolve_client_ip(
            "192.0.2.50", headers, trust_forwarded=True, trusted_proxies=["10.0.0.0/8"]
        )
        self.assertEqual(client, "192.0.2.50")
        client, _ = util.resolve_client_ip(
            "10.0.0.5", headers, trust_forwarded=False, trusted_proxies=["10.0.0.0/8"]
        )
        self.assertEqual(client, "10.0.0.5")

    def test_time_parsing(self):
        self.assertEqual(util.parse_time_param("2026-12-15T00:00:00+08:00"), 1797264000000)
        self.assertEqual(util.parse_time_param("1797264000"), 1797264000000)
        self.assertEqual(util.parse_time_param("1797264000000"), 1797264000000)
        with self.assertRaises(ValueError):
            util.parse_time_param("not-a-time")

    def test_ip_cidr(self):
        self.assertEqual(util.ip_in_cidr("203.0.113.9", "203.0.113.0/24"), 1)
        self.assertEqual(util.ip_in_cidr("203.0.114.9", "203.0.113.0/24"), 0)
        self.assertEqual(util.ip_in_cidr("2001:db8::1", "2001:db8::/32"), 1)
        self.assertEqual(util.ip_in_cidr("not-an-ip", "10.0.0.0/8"), 0)
        self.assertEqual(util.validate_ip_or_cidr("203.0.113.0/24"), ("203.0.113.0/24", True))

    def test_body_and_headers(self):
        self.assertEqual(util.decode_body(b"hello"), ("hello", "text"))
        value, encoding = util.decode_body(b"\x00\x01")
        self.assertEqual(encoding, "base64")
        self.assertTrue(value)
        pairs, truncated = util.header_pairs_within_limit([["Host", "example"], ["User-Agent", "x"]], 1024)
        self.assertFalse(truncated)
        self.assertEqual(pairs[0], ["Host", "example"])
        self.assertEqual(util.header_first([["User-Agent", "abc"]], "user-agent"), "abc")

    def test_escaped_like(self):
        self.assertEqual(util.like_pattern("100%_x"), "%100\\%\\_x%")

    def test_hash_and_token_shape(self):
        encoded = hash_password("a-strong-password")
        self.assertTrue(verify_password("a-strong-password", encoded))
        self.assertFalse(verify_password("wrong", encoded))
        token = "ssrf_" + "x" * 30
        self.assertEqual(len(hash_token(token)), 64)
        self.assertEqual(token_prefix(token), token[:12])

    def test_api_token_extraction(self):
        self.assertEqual(extract_api_token([["Authorization", "Bearer abc"]]), "abc")
        self.assertEqual(extract_api_token([["X-API-Key", "xyz"]]), "xyz")
        self.assertEqual(extract_api_token([["Auth", "legacy"]]), "legacy")
        self.assertIsNone(extract_api_token([]))

    def test_login_throttle(self):
        throttle = LoginThrottle(2, 30)
        self.assertFalse(throttle.is_blocked("1.2.3.4"))
        throttle.record_failure("1.2.3.4")
        self.assertFalse(throttle.is_blocked("1.2.3.4"))
        throttle.record_failure("1.2.3.4")
        self.assertTrue(throttle.is_blocked("1.2.3.4"))
        throttle.reset("1.2.3.4")
        self.assertFalse(throttle.is_blocked("1.2.3.4"))

    def test_read_log_entries_filters(self):
        with tempfile.TemporaryDirectory(prefix="ssrf-log-test-") as tmp:
            config = make_config(Path(tmp))
            config.log_dir.mkdir(parents=True, exist_ok=True)
            log_path = config.log_dir / "app.log"
            lines = [
                {"ts": "2026-12-15T01:00:00.000Z", "level": "INFO", "logger": "ssrf", "message": "one", "request_id": 1},
                {"ts": "2026-12-15T02:00:00.000Z", "level": "WARNING", "logger": "ssrf", "message": "two", "request_id": 2},
                {"ts": "2026-12-15T03:00:00.000Z", "level": "ERROR", "logger": "ssrf", "message": "three", "request_id": 3},
            ]
            log_path.write_text("\n".join(json.dumps(line) for line in lines) + "\n", encoding="utf-8")
            result = read_log_entries(config, limit=1, min_level="WARNING")
            self.assertEqual(result["total"], 2)
            self.assertEqual(result["entries"][-1]["message"], "three")
            self.assertTrue(result["has_more"])
            filtered = read_log_entries(config, query="two", limit=10)
            self.assertEqual(filtered["total"], 1)
            self.assertEqual(filtered["entries"][0]["message"], "two")


if __name__ == "__main__":
    unittest.main()
