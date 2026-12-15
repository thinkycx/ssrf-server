"""SQLite persistence layer.

Every operation opens a short-lived connection in the calling thread.  The
database uses WAL mode so the capture path and the admin API can work
concurrently without a global Python lock.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .constants import DEFAULT_TRIAGE_STATUS
from .util import ip_in_cidr, like_pattern, now_ms

SCHEMA_VERSION = 3

REQUEST_INSERT_COLUMNS = (
    "created_at",
    "remote_ip",
    "client_ip",
    "forwarded_for",
    "source_port",
    "target_port",
    "method",
    "host",
    "path",
    "query_string",
    "body",
    "body_encoding",
    "body_truncated",
    "headers_json",
    "headers_truncated",
    "user_agent",
    "tag",
    "protocol",
    "transport",
    "status",
    "note",
)

REQUEST_INSERT_SQL = (
    "INSERT INTO requests ("
    + ", ".join(REQUEST_INSERT_COLUMNS)
    + ") VALUES ("
    + ", ".join("?" for _ in REQUEST_INSERT_COLUMNS)
    + ")"
)

REQUEST_SUMMARY_COLUMNS = """
    id, created_at, remote_ip, client_ip, forwarded_for, source_port,
    target_port, method, host, path, query_string, user_agent, tag, status,
    note, body_encoding, body_truncated, LENGTH(body) AS body_length,
    triage_updated_at, triage_updated_by, protocol, transport
"""

SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL,
    remote_ip TEXT NOT NULL,
    client_ip TEXT NOT NULL,
    forwarded_for TEXT,
    source_port INTEGER,
    target_port INTEGER,
    method TEXT NOT NULL,
    host TEXT,
    path TEXT NOT NULL,
    query_string TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL DEFAULT '',
    body_encoding TEXT NOT NULL DEFAULT 'text',
    body_truncated INTEGER NOT NULL DEFAULT 0,
    headers_json TEXT NOT NULL DEFAULT '[]',
    headers_truncated INTEGER NOT NULL DEFAULT 0,
    user_agent TEXT NOT NULL DEFAULT '',
    tag TEXT,
    protocol TEXT,
    transport TEXT NOT NULL DEFAULT 'http',
    status TEXT NOT NULL DEFAULT 'new',
    note TEXT NOT NULL DEFAULT '',
    triage_updated_at INTEGER,
    triage_updated_by TEXT
);

CREATE INDEX IF NOT EXISTS idx_requests_created ON requests(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_requests_tag ON requests(tag, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_requests_client_ip ON requests(client_ip, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_requests_remote_ip ON requests(remote_ip, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_requests_ua ON requests(user_agent, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_requests_status ON requests(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_requests_method ON requests(method, created_at DESC);

CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    last_login_at INTEGER,
    last_login_ip TEXT,
    last_login_remote_ip TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,
    admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_seen_at INTEGER,
    ip TEXT,
    user_agent TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS api_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    scopes TEXT NOT NULL DEFAULT 'read',
    tag_scope TEXT,
    expires_at INTEGER,
    revoked_at INTEGER,
    created_at INTEGER NOT NULL,
    created_by TEXT,
    last_used_at INTEGER,
    last_used_ip TEXT
);
CREATE INDEX IF NOT EXISTS idx_tokens_hash ON api_tokens(token_hash);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    detail TEXT,
    ip TEXT,
    remote_ip TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    updated_by TEXT
);
"""


class Database:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.path.parent.chmod(0o700)
        except OSError:
            pass
        self._init_schema()

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(str(self.path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=5000")
            conn.create_function("ip_in_cidr", 2, ip_in_cidr)
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.executescript(SCHEMA)
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(requests)")}
            if "transport" not in columns:
                conn.execute(
                    "ALTER TABLE requests ADD COLUMN transport TEXT NOT NULL DEFAULT 'http'"
                )
            admin_columns = {row["name"] for row in conn.execute("PRAGMA table_info(admins)")}
            if "is_active" not in admin_columns:
                conn.execute(
                    "ALTER TABLE admins ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1"
                )
            if "last_login_at" not in admin_columns:
                conn.execute("ALTER TABLE admins ADD COLUMN last_login_at INTEGER")
            if "last_login_ip" not in admin_columns:
                conn.execute("ALTER TABLE admins ADD COLUMN last_login_ip TEXT")
            if "last_login_remote_ip" not in admin_columns:
                conn.execute("ALTER TABLE admins ADD COLUMN last_login_remote_ip TEXT")
            audit_columns = {row["name"] for row in conn.execute("PRAGMA table_info(audit_logs)")}
            if "remote_ip" not in audit_columns:
                conn.execute("ALTER TABLE audit_logs ADD COLUMN remote_ip TEXT")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_requests_transport "
                "ON requests(transport, created_at DESC)"
            )
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version < SCHEMA_VERSION:
                conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        try:
            self.path.chmod(0o600)
        except OSError:
            pass

    # ------------------------------------------------------------------
    # Captured requests
    # ------------------------------------------------------------------
    @staticmethod
    def _row(record: Any) -> Dict[str, Any]:
        return dict(record) if record is not None else {}

    def count_requests(self) -> int:
        with self.connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS n FROM requests").fetchone()
            return int(row["n"])

    def record_request(self, record: Dict[str, Any]) -> int:
        values = [record.get(column) for column in REQUEST_INSERT_COLUMNS]
        # Ensure required fields have sane defaults.
        index = REQUEST_INSERT_COLUMNS.index
        values[index("created_at")] = values[index("created_at")] or now_ms()
        values[index("client_ip")] = values[index("client_ip")] or values[index("remote_ip")]
        values[index("transport")] = values[index("transport")] or "http"
        values[index("status")] = values[index("status")] or DEFAULT_TRIAGE_STATUS
        values[index("note")] = values[index("note")] or ""
        values[index("query_string")] = values[index("query_string")] or ""
        values[index("body")] = values[index("body")] or ""
        values[index("body_encoding")] = values[index("body_encoding")] or "text"
        values[index("headers_json")] = values[index("headers_json")] or "[]"
        values[index("user_agent")] = values[index("user_agent")] or ""
        values[index("method")] = values[index("method")] or "GET"
        values[index("path")] = values[index("path")] or "/"
        with self.connect() as conn:
            cursor = conn.execute(REQUEST_INSERT_SQL, values)
            return int(cursor.lastrowid)

    def import_requests(self, records: Iterable[Dict[str, Any]]) -> int:
        inserted = 0
        with self.connect() as conn:
            for record in records:
                values = [record.get(column) for column in REQUEST_INSERT_COLUMNS]
                idx = REQUEST_INSERT_COLUMNS.index
                values[idx("created_at")] = values[idx("created_at")] or now_ms()
                values[idx("client_ip")] = values[idx("client_ip")] or values[idx("remote_ip")]
                values[idx("transport")] = values[idx("transport")] or "http"
                values[idx("status")] = values[idx("status")] or DEFAULT_TRIAGE_STATUS
                values[idx("note")] = values[idx("note")] or ""
                values[idx("query_string")] = values[idx("query_string")] or ""
                values[idx("body")] = values[idx("body")] or ""
                values[idx("body_encoding")] = values[idx("body_encoding")] or "text"
                values[idx("headers_json")] = values[idx("headers_json")] or "[]"
                values[idx("user_agent")] = values[idx("user_agent")] or ""
                values[idx("method")] = values[idx("method")] or "GET"
                values[idx("path")] = values[idx("path")] or "/"
                conn.execute(REQUEST_INSERT_SQL, values)
                inserted += 1
        return inserted

    def _request_where(
        self, filters: Dict[str, Any], allowed_tag: Optional[str] = None
    ) -> Tuple[List[str], List[Any]]:
        clauses: List[str] = []
        params: List[Any] = []

        if allowed_tag is not None:
            clauses.append("tag = ?")
            params.append(allowed_tag)

        if filters.get("from_ms") is not None:
            clauses.append("created_at >= ?")
            params.append(int(filters["from_ms"]))
        if filters.get("to_ms") is not None:
            clauses.append("created_at <= ?")
            params.append(int(filters["to_ms"]))

        if filters.get("tag"):
            clauses.append("tag = ?")
            params.append(filters["tag"])
        if filters.get("method"):
            clauses.append("method = ?")
            params.append(filters["method"].upper())
        if filters.get("status"):
            clauses.append("status = ?")
            params.append(filters["status"])
        if filters.get("transport"):
            clauses.append("transport = ?")
            params.append(filters["transport"])
        if filters.get("path"):
            clauses.append("path LIKE ? ESCAPE '\\'")
            params.append(like_pattern(filters["path"]))
        if filters.get("host"):
            clauses.append("COALESCE(host, '') LIKE ? ESCAPE '\\'")
            params.append(like_pattern(filters["host"]))
        if filters.get("ua"):
            clauses.append("COALESCE(user_agent, '') LIKE ? ESCAPE '\\'")
            params.append(like_pattern(filters["ua"]))

        ip_value = filters.get("ip")
        if ip_value:
            scope = filters.get("ip_scope") or "client"
            if "/" in ip_value:
                if scope == "remote":
                    clauses.append("ip_in_cidr(remote_ip, ?) = 1")
                    params.append(ip_value)
                elif scope == "any":
                    clauses.append(
                        "(ip_in_cidr(client_ip, ?) = 1 OR ip_in_cidr(remote_ip, ?) = 1)"
                    )
                    params.extend([ip_value, ip_value])
                else:
                    clauses.append("ip_in_cidr(client_ip, ?) = 1")
                    params.append(ip_value)
            else:
                if scope == "remote":
                    clauses.append("remote_ip = ?")
                    params.append(ip_value)
                elif scope == "any":
                    clauses.append("(client_ip = ? OR remote_ip = ?)")
                    params.extend([ip_value, ip_value])
                else:
                    clauses.append("client_ip = ?")
                    params.append(ip_value)

        keyword = filters.get("q")
        if keyword:
            pattern = like_pattern(keyword)
            parts = [
                "path LIKE ? ESCAPE '\\'",
                "query_string LIKE ? ESCAPE '\\'",
                "body LIKE ? ESCAPE '\\'",
                "headers_json LIKE ? ESCAPE '\\'",
                "user_agent LIKE ? ESCAPE '\\'",
                "COALESCE(tag, '') LIKE ? ESCAPE '\\'",
                "client_ip LIKE ? ESCAPE '\\'",
                "remote_ip LIKE ? ESCAPE '\\'",
            ]
            clauses.append("(" + " OR ".join(parts) + ")")
            params.extend([pattern] * len(parts))

        return clauses, params

    @staticmethod
    def _where_sql(clauses: Sequence[str]) -> str:
        return (" WHERE " + " AND ".join(clauses)) if clauses else ""

    @staticmethod
    def _summary(row: Any) -> Dict[str, Any]:
        item = dict(row)
        item["body_truncated"] = bool(item.get("body_truncated"))
        return item

    def search_requests(
        self,
        filters: Dict[str, Any],
        *,
        limit: int = 50,
        offset: int = 0,
        sort: str = "newest",
        allowed_tag: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        clauses, params = self._request_where(filters, allowed_tag)
        where = self._where_sql(clauses)
        order = "created_at ASC, id ASC" if sort == "oldest" else "created_at DESC, id DESC"
        with self.connect() as conn:
            total = conn.execute(
                "SELECT COUNT(*) AS n FROM requests" + where, params
            ).fetchone()["n"]
            rows = conn.execute(
                f"SELECT {REQUEST_SUMMARY_COLUMNS} FROM requests {where} "
                f"ORDER BY {order} LIMIT ? OFFSET ?",
                list(params) + [limit, offset],
            ).fetchall()
        return [self._summary(row) for row in rows], int(total)

    def search_requests_full(
        self,
        filters: Dict[str, Any],
        *,
        limit: int = 50000,
        offset: int = 0,
        sort: str = "newest",
        allowed_tag: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clauses, params = self._request_where(filters, allowed_tag)
        where = self._where_sql(clauses)
        order = "created_at ASC, id ASC" if sort == "oldest" else "created_at DESC, id DESC"
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM requests {where} ORDER BY {order} LIMIT ? OFFSET ?",
                list(params) + [limit, offset],
            ).fetchall()
        return [dict(row) for row in rows]

    def get_request(self, request_id: int) -> Optional[Dict[str, Any]]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM requests WHERE id = ?", (request_id,)
            ).fetchone()
        return dict(row) if row else None

    def update_request(
        self,
        request_id: int,
        changes: Dict[str, Any],
        *,
        actor: str,
        allowed_tag: Optional[str] = None,
    ) -> bool:
        assignments = []
        params: List[Any] = []
        for field in ("status", "note", "tag"):
            if field in changes:
                assignments.append(f"{field} = ?")
                params.append(changes[field])
        if not assignments:
            return False
        assignments.extend(["triage_updated_at = ?", "triage_updated_by = ?"])
        params.extend([now_ms(), actor])
        params.append(request_id)
        where = "id = ?"
        if allowed_tag is not None:
            where += " AND tag = ?"
            params.append(allowed_tag)
        with self.connect() as conn:
            cursor = conn.execute(
                "UPDATE requests SET " + ", ".join(assignments) + " WHERE " + where,
                params,
            )
            return cursor.rowcount > 0

    def delete_request(self, request_id: int) -> bool:
        with self.connect() as conn:
            cursor = conn.execute("DELETE FROM requests WHERE id = ?", (request_id,))
            return cursor.rowcount > 0

    # ------------------------------------------------------------------
    # Statistics
    # ------------------------------------------------------------------
    def stats(
        self,
        filters: Dict[str, Any],
        *,
        allowed_tag: Optional[str] = None,
    ) -> Dict[str, Any]:
        clauses, params = self._request_where(filters, allowed_tag)
        base_where = self._where_sql(clauses)
        with self.connect() as conn:
            overall = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    COUNT(DISTINCT client_ip) AS unique_ips,
                    COUNT(DISTINCT CASE WHEN user_agent != '' THEN user_agent END) AS unique_uas,
                    COUNT(DISTINCT CASE WHEN tag IS NOT NULL AND tag != '' THEN tag END) AS unique_tags,
                    MIN(created_at) AS min_created,
                    MAX(created_at) AS max_created
                FROM requests
                """
                + base_where,
                params,
            ).fetchone()

            status_rows = conn.execute(
                "SELECT status, COUNT(*) AS n FROM requests"
                + base_where
                + " GROUP BY status ORDER BY n DESC",
                params,
            ).fetchall()
            method_rows = conn.execute(
                "SELECT method, COUNT(*) AS n FROM requests"
                + base_where
                + " GROUP BY method ORDER BY n DESC",
                params,
            ).fetchall()
            transport_rows = conn.execute(
                "SELECT transport, COUNT(*) AS n FROM requests"
                + base_where
                + " GROUP BY transport ORDER BY n DESC",
                params,
            ).fetchall()

            def grouped(column: str, extra: str = "", limit: int = 12):
                query = f"SELECT {column} AS value, COUNT(*) AS n FROM requests" + base_where
                if extra:
                    query += (" AND " if base_where else " WHERE ") + extra
                query += f" GROUP BY {column} ORDER BY n DESC, value ASC LIMIT ?"
                return conn.execute(query, params + [limit]).fetchall()

            tag_rows = grouped("tag", "tag IS NOT NULL AND tag != ''")
            ua_rows = grouped("user_agent", "user_agent != ''")
            path_rows = grouped("path", "", 12)
            ip_rows = grouped("client_ip", "", 12)

            # Choose a bucket size for the chart and fill quiet periods with 0.
            series_from = filters.get("from_ms")
            series_to = filters.get("to_ms")
            min_created = overall["min_created"]
            max_created = overall["max_created"]
            if series_from is None:
                series_from = min_created if min_created is not None else now_ms() - 24 * 3600 * 1000
            if series_to is None:
                series_to = max_created if max_created is not None else now_ms()
            series_from = int(series_from)
            series_to = int(series_to)
            if series_to < series_from:
                series_from, series_to = series_to, series_from
            # With no explicit range, keep a useful 24h context window even when
            # only one or two records exist.  This avoids a single full-width
            # bar on a fresh receiver.
            explicit_range = (
                filters.get("from_ms") is not None or filters.get("to_ms") is not None
            )
            if not explicit_range and (series_to - series_from) < 24 * 3600 * 1000:
                series_from = series_to - 24 * 3600 * 1000

            bucket_ms = self._bucket_ms(series_to - series_from)
            while bucket_ms and (series_to - series_from) // bucket_ms > 400:
                bucket_ms *= 2
            start = (series_from // bucket_ms) * bucket_ms

            series_clauses = list(clauses)
            series_params = list(params)
            series_clauses.extend(["created_at >= ?", "created_at <= ?"])
            series_params.extend([start, series_to])
            series_where = self._where_sql(series_clauses)
            buckets = conn.execute(
                f"SELECT (created_at / ?) * ? AS bucket, COUNT(*) AS n "
                f"FROM requests {series_where} GROUP BY bucket ORDER BY bucket",
                [bucket_ms, bucket_ms] + series_params,
            ).fetchall()
            counts = {int(row["bucket"]): int(row["n"]) for row in buckets}
            series = []
            cursor = start
            while cursor <= series_to:
                series.append({"ts": cursor, "count": counts.get(cursor, 0)})
                cursor += bucket_ms

        def rows_to_values(rows):
            return [{"value": row["value"], "count": int(row["n"])} for row in rows]

        return {
            "total": int(overall["total"] or 0),
            "unique_ips": int(overall["unique_ips"] or 0),
            "unique_uas": int(overall["unique_uas"] or 0),
            "unique_tags": int(overall["unique_tags"] or 0),
            "min_created": overall["min_created"],
            "max_created": overall["max_created"],
            "status_counts": {row["status"]: int(row["n"]) for row in status_rows},
            "method_counts": {row["method"]: int(row["n"]) for row in method_rows},
            "transport_counts": {row["transport"]: int(row["n"]) for row in transport_rows},
            "top_tags": rows_to_values(tag_rows),
            "top_uas": rows_to_values(ua_rows),
            "top_paths": rows_to_values(path_rows),
            "top_ips": rows_to_values(ip_rows),
            "series": series,
            "bucket_ms": bucket_ms,
        }

    @staticmethod
    def _bucket_ms(span_ms: int) -> int:
        if span_ms <= 2 * 3600 * 1000:
            return 5 * 60 * 1000
        if span_ms <= 48 * 3600 * 1000:
            return 3600 * 1000
        if span_ms <= 14 * 24 * 3600 * 1000:
            return 6 * 3600 * 1000
        if span_ms <= 60 * 24 * 3600 * 1000:
            return 24 * 3600 * 1000
        return 7 * 24 * 3600 * 1000

    # ------------------------------------------------------------------
    # Admin accounts and sessions
    # ------------------------------------------------------------------
    def count_admins(self) -> int:
        with self.connect() as conn:
            return int(conn.execute("SELECT COUNT(*) AS n FROM admins").fetchone()["n"])

    def get_admin_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM admins WHERE username = ?", (username,)
            ).fetchone()
        return dict(row) if row else None

    def get_admin_by_id(self, admin_id: int) -> Optional[Dict[str, Any]]:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM admins WHERE id = ?", (admin_id,)).fetchone()
        return dict(row) if row else None

    def create_admin(self, username: str, password_hash: str) -> int:
        stamp = now_ms()
        with self.connect() as conn:
            cursor = conn.execute(
                "INSERT INTO admins (username, password_hash, created_at, updated_at) "
                "VALUES (?, ?, ?, ?)",
                (username, password_hash, stamp, stamp),
            )
            return int(cursor.lastrowid)

    def update_admin_password(self, admin_id: int, password_hash: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE admins SET password_hash = ?, updated_at = ? WHERE id = ?",
                (password_hash, now_ms(), admin_id),
            )

    def list_admins(self) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT id, username, is_active, created_at, updated_at, "
                "last_login_at, last_login_ip, last_login_remote_ip "
                "FROM admins ORDER BY id ASC"
            ).fetchall()
        return [dict(row) for row in rows]

    def count_active_admins(self) -> int:
        with self.connect() as conn:
            return int(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM admins WHERE is_active = 1"
                ).fetchone()["n"]
            )

    def set_admin_active(self, admin_id: int, active: bool) -> str:
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT is_active FROM admins WHERE id = ?", (admin_id,)
            ).fetchone()
            if not row:
                return "not_found"
            if bool(row["is_active"]) == bool(active):
                return "unchanged"
            if not active:
                active_count = conn.execute(
                    "SELECT COUNT(*) AS n FROM admins WHERE is_active = 1"
                ).fetchone()["n"]
                if active_count <= 1:
                    return "last_active"
            conn.execute(
                "UPDATE admins SET is_active = ?, updated_at = ? WHERE id = ?",
                (1 if active else 0, now_ms(), admin_id),
            )
            if not active:
                conn.execute("DELETE FROM sessions WHERE admin_id = ?", (admin_id,))
            return "ok"

    def delete_admin(self, admin_id: int) -> str:
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT is_active FROM admins WHERE id = ?", (admin_id,)
            ).fetchone()
            if not row:
                return "not_found"
            if row["is_active"]:
                active_count = conn.execute(
                    "SELECT COUNT(*) AS n FROM admins WHERE is_active = 1"
                ).fetchone()["n"]
                if active_count <= 1:
                    return "last_active"
            conn.execute("DELETE FROM sessions WHERE admin_id = ?", (admin_id,))
            conn.execute("DELETE FROM admins WHERE id = ?", (admin_id,))
            return "ok"

    def update_admin_login(
        self, admin_id: int, client_ip: str, remote_ip: str
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE admins SET last_login_at = ?, last_login_ip = ?, "
                "last_login_remote_ip = ? WHERE id = ?",
                (now_ms(), client_ip, remote_ip, admin_id),
            )

    def create_session(
        self,
        *,
        token_hash: str,
        admin_id: int,
        expires_at: int,
        ip: str,
        user_agent: str,
    ) -> int:
        with self.connect() as conn:
            cursor = conn.execute(
                "INSERT INTO sessions "
                "(token_hash, admin_id, created_at, expires_at, last_seen_at, ip, user_agent) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (token_hash, admin_id, now_ms(), expires_at, now_ms(), ip, user_agent),
            )
            return int(cursor.lastrowid)

    def get_session(self, token_hash: str) -> Optional[Dict[str, Any]]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT s.*, a.username AS username, a.password_hash AS password_hash, "
                "a.is_active AS admin_is_active "
                "FROM sessions s JOIN admins a ON a.id = s.admin_id "
                "WHERE s.token_hash = ?",
                (token_hash,),
            ).fetchone()
        return dict(row) if row else None

    def touch_session(self, session_id: int) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE sessions SET last_seen_at = ? WHERE id = ?",
                (now_ms(), session_id),
            )

    def delete_session(self, token_hash: str) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))

    def cleanup_sessions(self, cutoff_ms: int) -> int:
        with self.connect() as conn:
            cursor = conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (cutoff_ms,))
            return cursor.rowcount

    def delete_sessions_for_admin(self, admin_id: int) -> int:
        with self.connect() as conn:
            cursor = conn.execute("DELETE FROM sessions WHERE admin_id = ?", (admin_id,))
            return cursor.rowcount

    # ------------------------------------------------------------------
    # API tokens
    # ------------------------------------------------------------------
    TOKEN_PUBLIC_COLUMNS = (
        "id, name, token_prefix, scopes, tag_scope, expires_at, revoked_at, "
        "created_at, created_by, last_used_at, last_used_ip"
    )

    def create_token(
        self,
        *,
        name: str,
        token_prefix: str,
        token_hash: str,
        scopes: Sequence[str],
        tag_scope: Optional[str],
        expires_at: Optional[int],
        created_by: str,
    ) -> int:
        with self.connect() as conn:
            cursor = conn.execute(
                "INSERT INTO api_tokens "
                "(name, token_prefix, token_hash, scopes, tag_scope, expires_at, created_at, created_by) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    name,
                    token_prefix,
                    token_hash,
                    ",".join(scopes),
                    tag_scope,
                    expires_at,
                    now_ms(),
                    created_by,
                ),
            )
            return int(cursor.lastrowid)

    def list_tokens(self) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT " + self.TOKEN_PUBLIC_COLUMNS + " FROM api_tokens "
                "ORDER BY created_at DESC, id DESC"
            ).fetchall()
        return [dict(row) for row in rows]

    def get_token(self, token_id: int) -> Optional[Dict[str, Any]]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM api_tokens WHERE id = ?", (token_id,)
            ).fetchone()
        return dict(row) if row else None

    def find_token_by_hash(self, token_hash: str) -> Optional[Dict[str, Any]]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM api_tokens WHERE token_hash = ?", (token_hash,)
            ).fetchone()
        return dict(row) if row else None

    def touch_token(self, token_id: int, ip: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE api_tokens SET last_used_at = ?, last_used_ip = ? WHERE id = ?",
                (now_ms(), ip, token_id),
            )

    def revoke_token(self, token_id: int) -> bool:
        with self.connect() as conn:
            cursor = conn.execute(
                "UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                (now_ms(), token_id),
            )
            return cursor.rowcount > 0

    # ------------------------------------------------------------------
    # Audit log
    # ------------------------------------------------------------------
    def add_audit(
        self,
        *,
        actor: str,
        action: str,
        target: str = "",
        detail: Any = None,
        ip: str = "",
        remote_ip: str = "",
    ) -> int:
        if detail is not None and not isinstance(detail, str):
            detail = json.dumps(detail, ensure_ascii=False)
        with self.connect() as conn:
            cursor = conn.execute(
                "INSERT INTO audit_logs (created_at, actor, action, target, detail, ip, remote_ip) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (now_ms(), actor, action, target, detail, ip, remote_ip),
            )
            return int(cursor.lastrowid)

    def list_audit(
        self, *, limit: int = 100, offset: int = 0
    ) -> Tuple[List[Dict[str, Any]], int]:
        with self.connect() as conn:
            total = conn.execute("SELECT COUNT(*) AS n FROM audit_logs").fetchone()["n"]
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [dict(row) for row in rows], int(total)

    # ------------------------------------------------------------------
    # Retention / housekeeping
    # ------------------------------------------------------------------
    def purge_requests(self, cutoff_ms: int) -> int:
        with self.connect() as conn:
            cursor = conn.execute("DELETE FROM requests WHERE created_at < ?", (cutoff_ms,))
            return cursor.rowcount

    # ------------------------------------------------------------------
    # Settings
    # ------------------------------------------------------------------
    def get_setting(self, key: str) -> Optional[str]:
        with self.connect() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None

    def set_setting(self, key: str, value: str, updated_by: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO settings (key, value, updated_at, updated_by) "
                "VALUES (?, ?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET "
                "value = excluded.value, updated_at = excluded.updated_at, "
                "updated_by = excluded.updated_by",
                (key, value, now_ms(), updated_by),
            )

    def clear_setting(self, key: str) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM settings WHERE key = ?", (key,))

    def list_settings(self) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT key, value, updated_at, updated_by FROM settings ORDER BY key"
            ).fetchall()
        return [dict(row) for row in rows]

    # ------------------------------------------------------------------
    # Meta
    # ------------------------------------------------------------------
    def get_meta(self, key: str) -> Optional[str]:
        with self.connect() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None

    def set_meta(self, key: str, value: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )
