from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from ssrf.app import Application
from tests.helpers import make_config

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_JSON = PROJECT_ROOT / "data" / "ssrf_connections.json"


class MigrationTests(unittest.TestCase):
    def test_legacy_json_is_imported_once(self):
        with tempfile.TemporaryDirectory(prefix="ssrf-migrate-") as tmp:
            data_dir = Path(tmp)
            shutil.copy(SAMPLE_JSON, data_dir / "ssrf_connections.json")
            config = make_config(data_dir)
            app = Application(config)
            try:
                self.assertEqual(app.db.count_requests(), 12)
                self.assertEqual(app.db.get_meta("legacy_json_imported"), "1")
                first = app.db.get_request(1)
                self.assertIsNotNone(first)
                self.assertEqual(first["path"], "/")
                self.assertEqual(first["method"], "GET")
                self.assertEqual(first["client_ip"], "203.0.113.10")
                self.assertTrue(first["headers_json"].startswith("["))
                self.assertGreater(first["created_at"], 1_700_000_000_000)
            finally:
                app.stop()

            # A second process must not duplicate the imported rows.
            app2 = Application(config)
            try:
                self.assertEqual(app2.db.count_requests(), 12)
            finally:
                app2.stop()


if __name__ == "__main__":
    unittest.main()
