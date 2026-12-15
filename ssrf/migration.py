"""One-time import of the legacy JSON connection log."""

from __future__ import annotations

import json
import logging
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import Config
from .db import Database
from .util import (
    extract_request_tag,
    header_first,
    headers_as_pairs,
    legacy_iso_to_ms,
    now_ms,
    resolve_client_ip,
)


def _first_existing(paths) -> Optional[Path]:
    for path in paths:
        try:
            if Path(path).is_file():
                return Path(path)
        except OSError:
            continue
    return None


def _query_string(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        try:
            return urllib.parse.urlencode(value, doseq=True)
        except Exception:
            return ""
    return ""


def _convert(record: Dict[str, Any], config: Config) -> Optional[Dict[str, Any]]:
    try:
        request_data = record.get("request_data") or {}
        if isinstance(request_data, str):
            request_data = json.loads(request_data)
        if not isinstance(request_data, dict):
            request_data = {}

        headers = headers_as_pairs(record.get("headers"))
        remote_ip = str(record.get("source_ip") or "0.0.0.0")
        client_ip, forwarded_for = resolve_client_ip(
            remote_ip,
            headers,
            trust_forwarded=config.trust_forwarded,
            trusted_proxies=config.trusted_proxies,
        )
        method = str(record.get("method") or request_data.get("method") or "GET").upper()
        path = str(record.get("path") or request_data.get("path") or "/")
        query = _query_string(request_data.get("query"))
        body = request_data.get("body")
        if not isinstance(body, str):
            body = "" if body is None else str(body)
        tag = extract_request_tag(path, query, headers)
        timestamp = None
        if record.get("timestamp"):
            try:
                timestamp = legacy_iso_to_ms(str(record["timestamp"]))
            except (TypeError, ValueError):
                timestamp = None
        return {
            "created_at": timestamp or now_ms(),
            "remote_ip": remote_ip,
            "client_ip": client_ip,
            "forwarded_for": forwarded_for,
            "source_port": record.get("source_port"),
            "target_port": record.get("target_port"),
            "method": method,
            "host": header_first(headers, "host"),
            "path": path,
            "query_string": query,
            "body": body,
            "body_encoding": "text",
            "body_truncated": 0,
            "headers_json": json.dumps(headers, ensure_ascii=False),
            "headers_truncated": 0,
            "user_agent": str(
                record.get("user_agent")
                or header_first(headers, "user-agent")
                or ""
            ),
            "tag": tag,
            "protocol": "HTTP/1.0",
            "status": "new",
            "note": "",
        }
    except Exception as exc:  # malformed legacy record should not stop the import
        logging.getLogger("ssrf").warning(
            "legacy record skipped: %s", exc, exc_info=False
        )
        return None


def import_legacy_json(db: Database, config: Config) -> int:
    """Import connections from the old JSON store once.

    The original file is left untouched.  A marker in ``meta`` prevents a
    second import, and any existing requests in the database take precedence.
    """
    if db.get_meta("legacy_json_imported") == "1":
        return 0
    if db.count_requests() > 0:
        db.set_meta("legacy_json_imported", "1")
        return 0

    legacy_path = _first_existing(config.legacy_json_paths)
    if legacy_path is None:
        return 0

    try:
        raw = json.loads(legacy_path.read_text(encoding="utf-8"))
    except Exception as exc:
        logging.getLogger("ssrf").error("failed to read legacy JSON %s: %s", legacy_path, exc)
        return 0
    connections = raw.get("connections", []) if isinstance(raw, dict) else raw
    if not isinstance(connections, list):
        logging.getLogger("ssrf").warning("legacy JSON has no connection list: %s", legacy_path)
        return 0

    records: List[Dict[str, Any]] = []
    for item in connections:
        if not isinstance(item, dict):
            continue
        converted = _convert(item, config)
        if converted:
            records.append(converted)
    imported = db.import_requests(records)
    db.set_meta("legacy_json_imported", "1")
    logging.getLogger("ssrf").info(
        "imported %d legacy connections from %s", imported, legacy_path
    )
    return imported
