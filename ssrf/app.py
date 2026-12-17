"""HTTP application: request capture, console API and static admin UI."""

from __future__ import annotations

import copy
import csv
import hmac
import io
import json
import logging
import mimetypes
import os
import re
import secrets
import sqlite3
import threading
import time
import urllib.parse
from dataclasses import dataclass
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import auth, util
from .config import Config, ConfigError
from .constants import (
    APP_VERSION,
    MAX_NOTE_LENGTH,
    MAX_TAG_LENGTH,
    MAX_TOKEN_LIFETIME_DAYS,
    MAX_TOKEN_NAME_LENGTH,
    TOKEN_SCOPES,
    TRIAGE_STATUSES,
)
from .db import Database
from .logging_setup import list_log_files, read_log_entries, setup_logging
from .migration import import_legacy_json
from .tcp_listener import create_tcp_server

SESSION_COOKIE = "ssrf_session"
MAX_ADMIN_JSON_BYTES = 1024 * 1024
EXPORT_LIMIT = 50000
MAX_RETENTION_DAYS = 3650
MAX_CAPTURE_BYTES = 10 * 1024 * 1024
DEFAULT_CORS_SETTINGS = {
    "enabled": True,
    "origin_mode": "wildcard",
    "allow_origins": [],
    "allow_credentials": False,
    "preflight_enabled": False,
    "allow_methods": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    "allow_headers": ["*"],
    "expose_headers": ["X-SSRF-Response-Marker", "X-SSRF-Message"],
    "max_age": 600,
    "record_preflight": False,
    "allow_private_network": False,
    "echo_request_headers": True,
}
CORS_ORIGIN_MODES = ("wildcard", "echo", "allowlist")
CORS_METHOD_PATTERN = re.compile(r"^[A-Za-z!#$%&'*+.^_`|~-]+$")
CORS_HEADER_PATTERN = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
SETTING_KEYS = (
    "response_tag",
    "response_message",
    "retention_days",
    "max_body_bytes",
    "max_headers_bytes",
    "cors",
)
ID_PATTERN = re.compile(r"^\d+$")
TOKEN_ID_PATTERN = re.compile(r"^/api/admin/tokens/(\d+)(?:/revoke)?$")
ADMIN_ID_PATTERN = re.compile(r"^/api/admin/admins/(\d+)$")
ADMIN_USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$")
REQUEST_ID_PATTERN = re.compile(r"^/api/v1/requests/(\d+)$")

ASSET_TYPES = {
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml; charset=utf-8",
    ".woff2": "font/woff2",
    ".ttf": "font/ttf",
    ".otf": "font/otf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".ico": "image/x-icon",
    ".txt": "text/plain; charset=utf-8",
}

CSP = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


class ApiError(Exception):
    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        headers: Optional[List[Tuple[str, str]]] = None,
    ):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.headers = headers or []


@dataclass
class AuthContext:
    kind: str
    name: str
    scopes: Tuple[str, ...]
    tag_scope: Optional[str] = None
    admin_id: Optional[int] = None
    token_id: Optional[int] = None
    csrf_token: Optional[str] = None
    expires_at: Optional[int] = None

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes


# ---------------------------------------------------------------------------
# Response serialization helpers
# ---------------------------------------------------------------------------
def _iso_fields(item: Dict[str, Any], *fields: str) -> Dict[str, Any]:
    for field in fields:
        value = item.get(field)
        if value is not None:
            item[field + "_iso"] = util.ms_to_iso(int(value))
    return item


def serialize_summary(row: Dict[str, Any]) -> Dict[str, Any]:
    item = dict(row)
    item["body_truncated"] = bool(item.get("body_truncated"))
    _iso_fields(item, "created_at", "triage_updated_at")
    return item


def serialize_detail(row: Dict[str, Any]) -> Dict[str, Any]:
    item = dict(row)
    headers = util.json_loads_or(item.pop("headers_json", "[]"), [])
    if not isinstance(headers, list):
        headers = []
    item["headers"] = headers
    item["query_params"] = util.parse_query_pairs(item.get("query_string") or "")
    item["body_truncated"] = bool(item.get("body_truncated"))
    item["headers_truncated"] = bool(item.get("headers_truncated"))
    item["body_length"] = len(item.get("body") or "")
    _iso_fields(item, "created_at", "triage_updated_at")
    return item


def serialize_admin(row: Dict[str, Any], current_admin_id: Optional[int] = None) -> Dict[str, Any]:
    item = {
        "id": row["id"],
        "username": row["username"],
        "is_active": bool(row.get("is_active", 1)),
        "created_at": row.get("created_at"),
        "updated_at": row.get("updated_at"),
        "last_login_at": row.get("last_login_at"),
        "last_login_ip": row.get("last_login_ip"),
        "last_login_remote_ip": row.get("last_login_remote_ip"),
    }
    _iso_fields(item, "created_at", "updated_at", "last_login_at")
    if current_admin_id is not None:
        item["is_current"] = int(row["id"]) == int(current_admin_id)
    return item


def _token_public(row: Dict[str, Any]) -> Dict[str, Any]:
    scopes = [part for part in str(row.get("scopes") or "").split(",") if part]
    now = util.now_ms()
    if row.get("revoked_at"):
        status = "revoked"
    elif row.get("expires_at") is not None and int(row["expires_at"]) <= now:
        status = "expired"
    else:
        status = "active"
    item = {
        "id": row["id"],
        "name": row["name"],
        "token_prefix": row["token_prefix"],
        "scopes": scopes,
        "tag_scope": row.get("tag_scope"),
        "status": status,
        "expires_at": row.get("expires_at"),
        "revoked_at": row.get("revoked_at"),
        "created_at": row.get("created_at"),
        "created_by": row.get("created_by"),
        "last_used_at": row.get("last_used_at"),
        "last_used_ip": row.get("last_used_ip"),
    }
    _iso_fields(item, "expires_at", "revoked_at", "created_at", "last_used_at")
    return item


class Application:
    def __init__(self, config: Config):
        self.config = config
        self.logger = setup_logging(config)
        config.data_dir.mkdir(parents=True, exist_ok=True)
        try:
            config.data_dir.chmod(0o700)
        except OSError:
            pass
        self.db = Database(config.db_path)
        try:
            self._default_response_contract = (
                util.validate_response_text(config.response_tag, "response_tag", 128),
                util.validate_response_text(config.response_message, "response_message", 256),
            )
        except ValueError as exc:
            raise ConfigError(f"invalid response settings: {exc}") from exc
        self._response_contract = self._load_response_contract()
        self.retention_days = self._load_int_setting(
            "retention_days", config.retention_days, 0, MAX_RETENTION_DAYS
        )
        self.max_body_bytes = self._load_int_setting(
            "max_body_bytes", config.max_body_bytes, 1, MAX_CAPTURE_BYTES
        )
        self.max_headers_bytes = self._load_int_setting(
            "max_headers_bytes", config.max_headers_bytes, 1024, MAX_CAPTURE_BYTES
        )
        self._cors = self._load_cors_settings()
        self.secret = auth.load_or_create_secret(config.secret_path, config.secret_key)
        self.throttle = auth.LoginThrottle(
            config.login_max_attempts, config.login_window_seconds
        )
        self.started_at = util.now_ms()
        self._stop = threading.Event()
        self._housekeeping_thread: Optional[threading.Thread] = None

        imported = 0
        try:
            imported = import_legacy_json(self.db, config)
        except Exception:
            self.logger.exception("legacy JSON import failed")
        self.ensure_admin()
        self.logger.info(
            "application initialized",
            extra={
                "version": APP_VERSION,
                "port": config.port,
                "admin_prefix": config.admin_prefix,
                "legacy_imported": imported,
                "retention_days": self.retention_days,
            },
        )

    # ------------------------------------------------------------------
    # Response contract settings
    # ------------------------------------------------------------------
    def _load_response_contract(self) -> Tuple[str, str]:
        stored_tag = self.db.get_setting("response_tag")
        stored_message = self.db.get_setting("response_message")
        try:
            tag = util.validate_response_text(
                stored_tag if stored_tag is not None else self.config.response_tag,
                "response_tag",
                128,
            )
            message = util.validate_response_text(
                stored_message if stored_message is not None else self.config.response_message,
                "response_message",
                256,
            )
        except ValueError as exc:
            self.logger.warning(
                "stored response settings are invalid, falling back to defaults",
                extra={"error": str(exc)},
            )
            return self._default_response_contract
        return tag, message

    def response_contract(self) -> Tuple[str, str]:
        return self._response_contract

    def _load_int_setting(
        self, key: str, default: int, minimum: int, maximum: int
    ) -> int:
        stored = self.db.get_setting(key)
        candidate = stored if stored is not None else default
        try:
            value = int(candidate)
            if value < minimum or value > maximum:
                raise ValueError("out of range")
        except (TypeError, ValueError):
            self.logger.warning(
                "stored setting is invalid, falling back to default",
                extra={"key": key, "value": candidate},
            )
            return int(default)
        return value

    @staticmethod
    def _validate_int_setting(value: object, name: str, minimum: int, maximum: int) -> int:
        if isinstance(value, bool):
            raise ValueError(f"{name} must be an integer")
        try:
            number = int(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{name} must be an integer") from exc
        if number < minimum or number > maximum:
            raise ValueError(f"{name} must be between {minimum} and {maximum}")
        return number

    @staticmethod
    def _normalize_origin(value: str) -> str:
        return str(value or "").strip().rstrip("/")

    @classmethod
    def _validate_origin(cls, value: str) -> str:
        origin = cls._normalize_origin(value)
        parsed = urllib.parse.urlsplit(origin)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.netloc
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(f"invalid CORS origin: {value!r}")
        return origin

    def _validate_cors_settings(
        self, value: object, *, base: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        if not isinstance(value, dict):
            raise ValueError("cors must be an object")
        candidate = copy.deepcopy(base if base is not None else DEFAULT_CORS_SETTINGS)
        unknown = set(value) - set(DEFAULT_CORS_SETTINGS)
        if unknown:
            raise ValueError("unknown cors setting: " + ", ".join(sorted(unknown)))
        candidate.update(value)
        for key in (
            "enabled",
            "allow_credentials",
            "preflight_enabled",
            "record_preflight",
            "allow_private_network",
            "echo_request_headers",
        ):
            if not isinstance(candidate.get(key), bool):
                raise ValueError(f"cors.{key} must be a boolean")
        mode = candidate.get("origin_mode")
        if mode not in CORS_ORIGIN_MODES:
            raise ValueError("cors.origin_mode must be wildcard, echo or allowlist")
        if candidate["allow_credentials"] and mode == "wildcard":
            raise ValueError("cors.allow_credentials cannot be used with origin_mode=wildcard")
        origins = candidate.get("allow_origins")
        if not isinstance(origins, list):
            raise ValueError("cors.allow_origins must be a list")
        candidate["allow_origins"] = [self._validate_origin(origin) for origin in origins]
        if mode == "allowlist" and not candidate["allow_origins"]:
            raise ValueError("cors.allowlist mode requires allow_origins")
        methods = candidate.get("allow_methods")
        if not isinstance(methods, list) or not methods:
            raise ValueError("cors.allow_methods must be a non-empty list")
        normalized_methods = []
        for method in methods:
            token = str(method).strip().upper()
            if not token or not CORS_METHOD_PATTERN.fullmatch(token):
                raise ValueError(f"invalid CORS method: {method!r}")
            if token not in normalized_methods:
                normalized_methods.append(token)
        candidate["allow_methods"] = normalized_methods
        headers = candidate.get("allow_headers")
        if not isinstance(headers, list) or not headers:
            raise ValueError("cors.allow_headers must be a non-empty list")
        normalized_headers = []
        for header in headers:
            name = str(header).strip()
            if name == "*":
                normalized_headers.append("*")
            elif CORS_HEADER_PATTERN.fullmatch(name):
                normalized_headers.append(name)
            else:
                raise ValueError(f"invalid CORS header: {header!r}")
        candidate["allow_headers"] = normalized_headers
        expose = candidate.get("expose_headers")
        if not isinstance(expose, list):
            raise ValueError("cors.expose_headers must be a list")
        normalized_expose = []
        for header in expose:
            name = str(header).strip()
            if not CORS_HEADER_PATTERN.fullmatch(name):
                raise ValueError(f"invalid CORS expose header: {header!r}")
            normalized_expose.append(name)
        candidate["expose_headers"] = normalized_expose
        try:
            max_age = int(candidate.get("max_age"))
        except (TypeError, ValueError) as exc:
            raise ValueError("cors.max_age must be an integer") from exc
        if max_age < 0 or max_age > 86400:
            raise ValueError("cors.max_age must be between 0 and 86400")
        candidate["max_age"] = max_age
        return candidate

    def _load_cors_settings(self) -> Dict[str, Any]:
        stored = self.db.get_setting("cors")
        if stored is None:
            return copy.deepcopy(DEFAULT_CORS_SETTINGS)
        try:
            return self._validate_cors_settings(json.loads(stored))
        except Exception as exc:
            self.logger.warning(
                "stored cors settings are invalid, falling back to defaults",
                extra={"error": str(exc)},
            )
            return copy.deepcopy(DEFAULT_CORS_SETTINGS)

    def cors_settings(self) -> Dict[str, Any]:
        return copy.deepcopy(self._cors)

    def cors_headers_for(
        self,
        origin: Optional[str],
        headers: Sequence[Sequence[str]],
        *,
        preflight: bool,
    ) -> List[Tuple[str, str]]:
        config = self._cors
        if not config.get("enabled"):
            return []
        origin = self._normalize_origin(origin or "")
        mode = config.get("origin_mode")
        allow_origin: Optional[str] = None
        if mode == "wildcard" and not config.get("allow_credentials"):
            allow_origin = "*"
        elif origin:
            if mode == "echo":
                allow_origin = origin
            elif mode == "allowlist" and origin in config.get("allow_origins", []):
                allow_origin = origin
        if not allow_origin:
            return []
        result: List[Tuple[str, str]] = [("Access-Control-Allow-Origin", allow_origin)]
        if config.get("allow_credentials"):
            result.append(("Access-Control-Allow-Credentials", "true"))
        if config.get("expose_headers"):
            result.append(
                ("Access-Control-Expose-Headers", ", ".join(config["expose_headers"]))
            )
        vary_values = []
        if mode != "wildcard":
            vary_values.append("Origin")
        if preflight:
            result.append(
                ("Access-Control-Allow-Methods", ", ".join(config["allow_methods"]))
            )
            requested_headers = util.header_first(headers, "access-control-request-headers")
            allowed_headers = config.get("allow_headers", [])
            if "*" in allowed_headers:
                if requested_headers:
                    result.append(("Access-Control-Allow-Headers", requested_headers))
                    vary_values.append("Access-Control-Request-Headers")
            else:
                result.append(("Access-Control-Allow-Headers", ", ".join(allowed_headers)))
            result.append(("Access-Control-Max-Age", str(config.get("max_age", 0))))
            vary_values.append("Access-Control-Request-Method")
            if config.get("allow_private_network") and util.header_first(
                headers, "access-control-request-private-network"
            ):
                result.append(("Access-Control-Allow-Private-Network", "true"))
        if vary_values:
            result.append(("Vary", ", ".join(dict.fromkeys(vary_values))))
        return result

    def settings_snapshot(self) -> Dict[str, Any]:
        values = {
            "response_tag": self._response_contract[0],
            "response_message": self._response_contract[1],
            "retention_days": self.retention_days,
            "max_body_bytes": self.max_body_bytes,
            "max_headers_bytes": self.max_headers_bytes,
            "cors": copy.deepcopy(self._cors),
        }
        defaults = {
            "response_tag": self._default_response_contract[0],
            "response_message": self._default_response_contract[1],
            "retention_days": self.config.retention_days,
            "max_body_bytes": self.config.max_body_bytes,
            "max_headers_bytes": self.config.max_headers_bytes,
            "cors": copy.deepcopy(DEFAULT_CORS_SETTINGS),
        }
        custom = {key: self.db.get_setting(key) is not None for key in SETTING_KEYS}
        return {
            **values,
            "defaults": defaults,
            "custom": custom,
            "response_tag_custom": custom["response_tag"],
            "response_message_custom": custom["response_message"],
        }

    def update_settings(
        self,
        *,
        actor: str = "system",
        response_tag: Optional[str] = None,
        response_message: Optional[str] = None,
        retention_days: Optional[object] = None,
        max_body_bytes: Optional[object] = None,
        max_headers_bytes: Optional[object] = None,
        cors: Optional[object] = None,
    ) -> Dict[str, Any]:
        current_tag, current_message = self._response_contract
        tag = (
            current_tag
            if response_tag is None
            else util.validate_response_text(response_tag, "response_tag", 128)
        )
        message = (
            current_message
            if response_message is None
            else util.validate_response_text(response_message, "response_message", 256)
        )
        retention = (
            self.retention_days
            if retention_days is None
            else self._validate_int_setting(
                retention_days, "retention_days", 0, MAX_RETENTION_DAYS
            )
        )
        body_limit = (
            self.max_body_bytes
            if max_body_bytes is None
            else self._validate_int_setting(
                max_body_bytes, "max_body_bytes", 1, MAX_CAPTURE_BYTES
            )
        )
        header_limit = (
            self.max_headers_bytes
            if max_headers_bytes is None
            else self._validate_int_setting(
                max_headers_bytes, "max_headers_bytes", 1024, MAX_CAPTURE_BYTES
            )
        )
        if response_tag is not None:
            self.db.set_setting("response_tag", tag, actor)
        if response_message is not None:
            self.db.set_setting("response_message", message, actor)
        if retention_days is not None:
            self.db.set_setting("retention_days", str(retention), actor)
        if max_body_bytes is not None:
            self.db.set_setting("max_body_bytes", str(body_limit), actor)
        if max_headers_bytes is not None:
            self.db.set_setting("max_headers_bytes", str(header_limit), actor)
        cors_value = (
            copy.deepcopy(self._cors)
            if cors is None
            else self._validate_cors_settings(cors, base=self._cors)
        )
        if cors is not None:
            self.db.set_setting("cors", json.dumps(cors_value, ensure_ascii=False), actor)
        self._response_contract = (tag, message)
        self.retention_days = retention
        self.max_body_bytes = body_limit
        self.max_headers_bytes = header_limit
        self._cors = cors_value
        return self.settings_snapshot()

    def reset_settings(self, actor: str = "system") -> Dict[str, Any]:
        for key in SETTING_KEYS:
            self.db.clear_setting(key)
        self._response_contract = self._default_response_contract
        self.retention_days = self.config.retention_days
        self.max_body_bytes = self.config.max_body_bytes
        self.max_headers_bytes = self.config.max_headers_bytes
        self._cors = copy.deepcopy(DEFAULT_CORS_SETTINGS)
        return self.settings_snapshot()

    # ------------------------------------------------------------------
    # Bootstrap / lifecycle
    # ------------------------------------------------------------------
    def ensure_admin(self) -> None:
        env_password = self.config.admin_password
        username = self.config.admin_user
        if env_password is not None:
            try:
                auth.validate_password_strength(env_password)
            except ValueError as exc:
                raise ConfigError(f"SSRF_ADMIN_PASSWORD: {exc}") from exc

        count = self.db.count_admins()
        if count == 0:
            if env_password is not None:
                self.db.create_admin(username, auth.hash_password(env_password))
                self.logger.info("admin account created from environment", extra={"username": username})
            else:
                generated = secrets.token_urlsafe(18)
                self.db.create_admin(username, auth.hash_password(generated))
                print(
                    "\n"
                    "========================================================================\n"
                    "SSRF/SIGNAL initial admin account\n"
                    f"  username: {username}\n"
                    f"  password: {generated}\n"
                    "Store this password now; it will not be shown again.\n"
                    "Set SSRF_ADMIN_PASSWORD to set a repeatable password on startup.\n"
                    "========================================================================",
                    flush=True,
                )
                self.logger.info("admin account created with generated password", extra={"username": username})
            return

        if env_password is None:
            return
        admin = self.db.get_admin_by_username(username)
        if admin is None:
            self.db.create_admin(username, auth.hash_password(env_password))
            self.db.add_audit(
                actor="system",
                action="admin.created",
                target=username,
                detail={"source": "environment"},
            )
            self.logger.info("additional admin account created from environment", extra={"username": username})
            return
        if not auth.verify_password(env_password, admin["password_hash"]):
            self.db.update_admin_password(admin["id"], auth.hash_password(env_password))
            self.db.delete_sessions_for_admin(admin["id"])
            self.db.add_audit(
                actor="system",
                action="admin.password_updated",
                target=username,
                detail={"source": "environment"},
            )
            self.logger.info("admin password updated from environment", extra={"username": username})

    def start_housekeeping(self) -> None:
        if self._housekeeping_thread and self._housekeeping_thread.is_alive():
            return
        self._stop.clear()
        self._housekeeping_thread = threading.Thread(
            target=self._housekeeping_loop, name="ssrf-housekeeping", daemon=True
        )
        self._housekeeping_thread.start()

    def _housekeeping_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.housekeeping_once()
            except Exception:
                self.logger.exception("housekeeping failed")
            self._stop.wait(3600)

    def housekeeping_once(self) -> Dict[str, int]:
        now = util.now_ms()
        deleted_requests = 0
        if self.retention_days > 0:
            cutoff = now - self.retention_days * 24 * 3600 * 1000
            deleted_requests = self.db.purge_requests(cutoff)
            if deleted_requests:
                self.logger.info(
                    "retention cleanup removed requests",
                    extra={"count": deleted_requests, "cutoff_ms": cutoff},
                )
        deleted_sessions = self.db.cleanup_sessions(now)
        return {"requests": deleted_requests, "sessions": deleted_sessions}

    def stop(self) -> None:
        self._stop.set()
        if self._housekeeping_thread and self._housekeeping_thread.is_alive():
            self._housekeeping_thread.join(timeout=2.0)

    # ------------------------------------------------------------------
    # Authentication helpers
    # ------------------------------------------------------------------
    @staticmethod
    def parse_cookies(headers: Sequence[Sequence[str]]) -> Dict[str, str]:
        values = util.header_values(headers, "cookie")
        if not values:
            return {}
        cookie = SimpleCookie()
        for value in values:
            try:
                cookie.load(value)
            except Exception:
                continue
        return {key: morsel.value for key, morsel in cookie.items()}

    def session_cookie(self, token: str, max_age_seconds: int) -> str:
        cookie = SimpleCookie()
        cookie[SESSION_COOKIE] = token
        morsel = cookie[SESSION_COOKIE]
        morsel["path"] = self.config.admin_prefix or "/"
        morsel["max-age"] = str(max_age_seconds)
        morsel["httponly"] = True
        morsel["samesite"] = "Lax"
        if self.config.cookie_secure == "always":
            morsel["secure"] = True
        return "Set-Cookie: " + morsel.OutputString()

    def clear_session_cookie(self) -> str:
        cookie = SimpleCookie()
        cookie[SESSION_COOKIE] = ""
        morsel = cookie[SESSION_COOKIE]
        morsel["path"] = self.config.admin_prefix or "/"
        morsel["max-age"] = "0"
        morsel["expires"] = "Thu, 01 Jan 1970 00:00:00 GMT"
        morsel["httponly"] = True
        morsel["samesite"] = "Lax"
        if self.config.cookie_secure == "always":
            morsel["secure"] = True
        return "Set-Cookie: " + morsel.OutputString()

    def _secure_cookie(self, headers: Sequence[Sequence[str]], is_https: bool) -> bool:
        mode = self.config.cookie_secure
        if mode == "always":
            return True
        if mode == "never":
            return False
        return bool(is_https)

    def resolve_session(
        self, headers: Sequence[Sequence[str]], *, is_https: bool = False
    ) -> Optional[AuthContext]:
        raw_token = self.parse_cookies(headers).get(SESSION_COOKIE)
        if not raw_token:
            return None
        token_hash = auth.hash_token(raw_token)
        session = self.db.get_session(token_hash)
        if not session:
            return None
        now = util.now_ms()
        if int(session["expires_at"]) <= now:
            self.db.delete_session(token_hash)
            return None
        if not int(session.get("admin_is_active") or 0):
            self.db.delete_session(token_hash)
            return None
        self.db.touch_session(int(session["id"]))
        return AuthContext(
            kind="session",
            name=session["username"],
            scopes=("read", "triage"),
            tag_scope=None,
            admin_id=int(session["admin_id"]),
            csrf_token=auth.csrf_token(self.secret, raw_token),
            expires_at=int(session["expires_at"]),
        )

    def resolve_auth(
        self, headers: Sequence[Sequence[str]], remote_ip: str
    ) -> Optional[AuthContext]:
        raw_token = auth.extract_api_token(headers)
        if raw_token:
            row = self.db.find_token_by_hash(auth.hash_token(raw_token))
            if not row:
                raise ApiError(401, "invalid_token", "Invalid API token")
            now = util.now_ms()
            if row.get("revoked_at"):
                raise ApiError(401, "invalid_token", "API token has been revoked")
            if row.get("expires_at") is not None and int(row["expires_at"]) <= now:
                raise ApiError(401, "expired_token", "API token has expired")
            scopes = tuple(
                scope for scope in str(row.get("scopes") or "").split(",") if scope
            )
            self.db.touch_token(int(row["id"]), remote_ip)
            return AuthContext(
                kind="token",
                name=row["name"],
                scopes=scopes,
                tag_scope=row.get("tag_scope"),
                token_id=int(row["id"]),
            )
        return self.resolve_session(headers)

    def require_csrf(self, ctx: AuthContext, method: str, headers: Sequence[Sequence[str]]) -> None:
        if method not in {"POST", "PUT", "PATCH", "DELETE"}:
            return
        if ctx.kind != "session":
            return
        supplied = util.header_first(headers, "x-csrf-token") or ""
        expected = ctx.csrf_token or ""
        if not supplied or not expected or not hmac.compare_digest(supplied, expected):
            raise ApiError(403, "csrf_failed", "Invalid or missing CSRF token")

    # ------------------------------------------------------------------
    # Filter parsing
    # ------------------------------------------------------------------
    @staticmethod
    def _param(params: Dict[str, List[str]], name: str) -> Optional[str]:
        values = params.get(name)
        if not values:
            return None
        value = values[0]
        if value is None:
            return None
        value = str(value).strip()
        return value if value != "" else None

    def parse_filters(
        self, params: Dict[str, List[str]]
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        def text(name: str, max_length: int) -> Optional[str]:
            value = self._param(params, name)
            if value is None:
                return None
            if len(value) > max_length:
                raise ApiError(400, "invalid_params", f"{name} is too long")
            return value

        filters: Dict[str, Any] = {}
        for key, remote_name in (("from", "from_ms"), ("to", "to_ms")):
            value = self._param(params, key)
            if value is not None:
                try:
                    filters[remote_name] = util.parse_time_param(value)
                except ValueError as exc:
                    raise ApiError(400, "invalid_params", f"invalid '{key}' time: {exc}") from exc
        if filters.get("from_ms") is not None and filters.get("to_ms") is not None:
            if filters["from_ms"] > filters["to_ms"]:
                raise ApiError(400, "invalid_params", "'from' must be <= 'to'")

        tag = self._param(params, "tag")
        if tag is not None:
            clean = util.clean_tag(tag)
            if not clean:
                raise ApiError(400, "invalid_params", "tag contains unsupported characters")
            filters["tag"] = clean

        for key, max_length in (("ua", 512), ("path", 512), ("q", 512), ("host", 256)):
            value = text(key, max_length)
            if value is not None:
                filters[key] = value

        method = self._param(params, "method")
        if method is not None:
            if not re.match(r"^[A-Za-z0-9_-]{1,32}$", method):
                raise ApiError(400, "invalid_params", "invalid method")
            filters["method"] = method.upper()

        status = self._param(params, "status")
        if status is not None:
            if status not in TRIAGE_STATUSES:
                raise ApiError(400, "invalid_params", "invalid status")
            filters["status"] = status

        transport = self._param(params, "transport")
        if transport is not None:
            transport = transport.lower()
            if transport not in {"http", "tcp"}:
                raise ApiError(400, "invalid_params", "transport must be http or tcp")
            filters["transport"] = transport

        ip = self._param(params, "ip")
        if ip is not None:
            try:
                normalized, _is_cidr = util.validate_ip_or_cidr(ip)
            except ValueError as exc:
                raise ApiError(400, "invalid_params", f"invalid IP/CIDR: {exc}") from exc
            filters["ip"] = normalized

        ip_scope = self._param(params, "ip_scope") or "client"
        if ip_scope not in {"client", "remote", "any"}:
            raise ApiError(400, "invalid_params", "ip_scope must be client, remote or any")
        filters["ip_scope"] = ip_scope

        limit = 50
        offset = 0
        sort = self._param(params, "sort") or "newest"
        if sort not in {"newest", "oldest"}:
            raise ApiError(400, "invalid_params", "sort must be newest or oldest")
        if self._param(params, "limit") is not None:
            raw_limit = self._param(params, "limit") or ""
            try:
                limit = int(raw_limit, 10)
            except ValueError as exc:
                raise ApiError(400, "invalid_params", "limit must be an integer") from exc
            if limit < 1 or limit > 200:
                raise ApiError(400, "invalid_params", "limit must be between 1 and 200")
        if self._param(params, "offset") is not None:
            raw_offset = self._param(params, "offset") or ""
            try:
                offset = int(raw_offset, 10)
            except ValueError as exc:
                raise ApiError(400, "invalid_params", "offset must be an integer") from exc
            if offset < 0:
                raise ApiError(400, "invalid_params", "offset must be >= 0")
        return filters, {"limit": limit, "offset": offset, "sort": sort}

    # ------------------------------------------------------------------
    # Static files
    # ------------------------------------------------------------------
    def read_index(self) -> bytes:
        return (self.config.web_dir / "index.html").read_bytes()

    def read_asset(self, name: str) -> Optional[Tuple[bytes, str]]:
        decoded = urllib.parse.unquote(name)
        if not re.match(r"^[A-Za-z0-9._/-]+$", decoded):
            return None
        path = (self.config.assets_dir / decoded).resolve()
        try:
            path.relative_to(self.config.assets_dir.resolve())
        except ValueError:
            return None
        if not path.is_file():
            return None
        content_type = ASSET_TYPES.get(path.suffix.lower())
        if not content_type:
            guessed, _ = mimetypes.guess_type(path.name)
            content_type = guessed or "application/octet-stream"
        return path.read_bytes(), content_type

    # ------------------------------------------------------------------
    # Logs / system
    # ------------------------------------------------------------------
    def system_info(self, ctx: AuthContext) -> Dict[str, Any]:
        tokens = self.db.list_tokens()
        now = util.now_ms()
        active_tokens = sum(
            1
            for token in tokens
            if not token.get("revoked_at")
            and (token.get("expires_at") is None or int(token["expires_at"]) > now)
        )
        db_size = 0
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(str(self.config.db_path) + suffix)
            try:
                db_size += candidate.stat().st_size
            except OSError:
                pass
        return {
            "version": APP_VERSION,
            "now": util.ms_to_iso(util.now_ms()),
            "started_at": util.ms_to_iso(self.started_at),
            "uptime_seconds": max(0, int((util.now_ms() - self.started_at) / 1000)),
            "admin_user": ctx.name,
            "config": {
                "admin_prefix": self.config.admin_prefix,
                "retention_days": self.retention_days,
                "max_body_bytes": self.max_body_bytes,
                "max_headers_bytes": self.max_headers_bytes,
                "trust_forwarded": self.config.trust_forwarded,
                "trusted_proxies": list(self.config.trusted_proxies),
                "log_level": self.config.log_level,
                "data_dir": str(self.config.data_dir),
                "database_size_bytes": db_size,
                "port": self.config.port,
                "tcp_port": self.config.tcp_port,
                "response_tag": self._default_response_contract[0],
                "response_message": self._default_response_contract[1],
            },
            "response": {
                "tag": self.response_contract()[0],
                "message": self.response_contract()[1],
                "tag_custom": self.db.get_setting("response_tag") is not None,
                "message_custom": self.db.get_setting("response_message") is not None,
                "default_tag": self._default_response_contract[0],
                "default_message": self._default_response_contract[1],
            },
            "counts": {
                "requests": self.db.count_requests(),
                "admins": self.db.count_admins(),
                "tokens": len(tokens),
                "active_tokens": active_tokens,
            },
            "log_files": list_log_files(self.config),
        }


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------
class SSRFRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "SSRF-Signal"
    sys_version = ""
    timeout = 30

    def version_string(self) -> str:
        return self.server_version

    def __init__(self, *args, app: Optional[Application] = None, **kwargs):
        self.app = app
        self._response_started = False
        self._mode = "capture"
        self._remote_ip = ""
        self._is_https = False
        super().__init__(*args, **kwargs)

    # Any HTTP method is captured, not just the common do_* verbs.
    def __getattr__(self, name: str):
        if name.startswith("do_") and len(name) > 3:
            method = name[3:].upper()
            return lambda: self._safe_handle(method)
        raise AttributeError(name)

    def do_GET(self):
        self._safe_handle("GET")

    def do_HEAD(self):
        self._safe_handle("HEAD")

    def do_POST(self):
        self._safe_handle("POST")

    def do_PUT(self):
        self._safe_handle("PUT")

    def do_PATCH(self):
        self._safe_handle("PATCH")

    def do_DELETE(self):
        self._safe_handle("DELETE")

    def do_OPTIONS(self):
        self._safe_handle("OPTIONS")

    def do_TRACE(self):
        self._safe_handle("TRACE")

    def log_message(self, fmt, *args):
        self.app.logger.debug("http %s - %s", self.client_address[0], fmt % args)

    # ------------------------------------------------------------------
    # Low-level response helpers
    # ------------------------------------------------------------------
    def _security_headers(self) -> List[Tuple[str, str]]:
        return [
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Content-Security-Policy", CSP),
        ]

    def _start_response(
        self,
        status: int,
        headers: Iterable[Tuple[str, str]],
    ) -> None:
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self._response_started = True

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        extra_headers: Optional[List[Tuple[str, str]]] = None,
        mode: Optional[str] = None,
        write_body: bool = True,
        head_ok: bool = True,
        cache_control: Optional[str] = "no-store",
    ) -> None:
        mode = mode or self._mode
        headers: List[Tuple[str, str]] = [("Content-Type", content_type)]
        headers.append(("Content-Length", str(len(body))))
        if mode == "control":
            headers.extend(self._security_headers())
            if cache_control:
                headers.append(("Cache-Control", cache_control))
        else:
            contract = getattr(self, "_capture_contract", None) or self.app.response_contract()
            headers.extend(getattr(self, "_cors_headers", []))
            headers.append(("Cache-Control", "no-store"))
            headers.append(("X-SSRF-Response-Marker", contract[0]))
            headers.append(("X-SSRF-Message", contract[1]))
            headers.append(("Connection", "close"))
            self.close_connection = True
        if extra_headers:
            headers.extend(extra_headers)
        self._start_response(status, headers)
        if write_body and not (self.command == "HEAD" and head_ok):
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True

    def _send_json(
        self,
        status: int,
        payload: Any,
        *,
        extra_headers: Optional[List[Tuple[str, str]]] = None,
        pretty: bool = False,
        mode: Optional[str] = None,
    ) -> None:
        body = json.dumps(
            payload, ensure_ascii=False, indent=2 if pretty else None
        ).encode("utf-8")
        self._send_bytes(
            status,
            body,
            "application/json; charset=utf-8",
            extra_headers=extra_headers,
            mode=mode,
        )

    def _send_api_error(self, error: ApiError) -> None:
        headers: List[Tuple[str, str]] = []
        headers.extend(error.headers)
        if error.status == 401:
            headers.append(("WWW-Authenticate", 'Bearer realm="SSRF API"'))
        self._send_json(
            error.status,
            {"error": {"code": error.code, "message": error.message}},
            extra_headers=headers,
        )

    def _send_capture_payload(
        self,
        payload: Dict[str, Any],
        *,
        status: int = 200,
        pretty: bool = True,
    ) -> None:
        self._mode = "capture"
        self._send_json(
            status,
            payload,
            pretty=pretty,
        )

    # ------------------------------------------------------------------
    # Request body helpers
    # ------------------------------------------------------------------
    def _read_chunked(self, max_bytes: int) -> Tuple[bytes, bool]:
        data = bytearray()
        truncated = False
        while True:
            line = self.rfile.readline(65536)
            if not line:
                break
            size_text = line.strip().split(b";", 1)[0]
            try:
                chunk_size = int(size_text, 16)
            except ValueError:
                break
            if chunk_size == 0:
                # Consume optional trailers.
                while True:
                    trailer = self.rfile.readline(65536)
                    if not trailer or trailer in (b"\r\n", b"\n"):
                        break
                break
            remaining = max_bytes - len(data)
            if chunk_size > remaining:
                if remaining > 0:
                    data.extend(self.rfile.read(remaining))
                truncated = True
                self.close_connection = True
                break
            chunk = self.rfile.read(chunk_size)
            data.extend(chunk)
            self.rfile.read(2)  # trailing CRLF
        return bytes(data), truncated

    def _read_body(self, max_bytes: int) -> Tuple[bytes, bool]:
        transfer_encoding = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in transfer_encoding:
            return self._read_chunked(max_bytes)
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return b"", False
        try:
            length = int(str(raw_length).strip(), 10)
        except ValueError:
            return b"", False
        if length <= 0:
            return b"", False
        truncated = length > max_bytes
        amount = min(length, max_bytes)
        data = self.rfile.read(amount) if amount else b""
        if truncated:
            self.close_connection = True
        return data, truncated

    def _read_json(self) -> Dict[str, Any]:
        raw, truncated = self._read_body(MAX_ADMIN_JSON_BYTES)
        if truncated:
            raise ApiError(413, "payload_too_large", "request body is too large")
        if not raw:
            raise ApiError(400, "invalid_json", "request body is required")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ApiError(400, "invalid_json", "malformed JSON body") from exc
        if not isinstance(payload, dict):
            raise ApiError(400, "invalid_json", "JSON body must be an object")
        return payload

    # ------------------------------------------------------------------
    # Dispatch
    # ------------------------------------------------------------------
    def _safe_handle(self, method: str) -> None:
        try:
            self._dispatch(method)
        except ApiError as error:
            if not self._response_started:
                self._send_api_error(error)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception:
            self.app.logger.exception("unhandled request error")
            if not self._response_started:
                if self._mode == "capture":
                    contract = getattr(self, "_capture_contract", None) or self.app.response_contract()
                    payload = {
                        "response-marker": contract[0],
                        "message": contract[1],
                        "status": "error",
                        "error": "failed to record request",
                    }
                    try:
                        self._send_capture_payload(payload, status=500)
                    except Exception:
                        self.close_connection = True
                else:
                    try:
                        self._send_api_error(
                            ApiError(500, "internal_error", "Internal server error")
                        )
                    except Exception:
                        self.close_connection = True

    def _dispatch(self, method: str) -> None:
        self._response_started = False
        self._remote_ip = str(self.client_address[0])
        self._cors_headers = []
        self._preflight = False
        self._is_https = self._detect_https()
        self._mode = "control"
        self._capture_contract = None
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path or "/"
        prefix = self.app.config.admin_prefix
        if path == prefix or path.startswith(prefix + "/"):
            if path == prefix:
                if method in {"GET", "HEAD"}:
                    location = prefix + "/"
                    self._send_bytes(
                        308,
                        b"",
                        "text/plain; charset=utf-8",
                        extra_headers=[("Location", location)],
                        write_body=False,
                    )
                    return
                self._handle_control(method, "/", parsed)
                return
            subpath = path[len(prefix) :] or "/"
            self._handle_control(method, subpath, parsed)
            return
        self._mode = "capture"
        self._handle_capture(method, parsed)

    def _detect_https(self) -> bool:
        proto = (util.header_first(self._raw_headers(), "x-forwarded-proto") or "").lower()
        if proto == "https":
            return True
        if (util.header_first(self._raw_headers(), "x-forwarded-ssl") or "").lower() == "on":
            return True
        return False

    def _raw_headers(self) -> List[List[str]]:
        return util.headers_as_pairs(self.headers)

    # ------------------------------------------------------------------
    # Capture path (everything outside the reserved admin prefix)
    # ------------------------------------------------------------------
    def _handle_capture(self, method: str, parsed: urllib.parse.SplitResult) -> None:
        self._capture_contract = self.app.response_contract()
        remote_ip = self._remote_ip
        headers_all = self._raw_headers()
        origin = util.header_first(headers_all, "origin")
        requested_method = util.header_first(headers_all, "access-control-request-method")
        is_preflight = (
            method == "OPTIONS" and bool(origin) and bool(requested_method)
        )
        cors_config = self.app._cors
        if is_preflight and cors_config.get("enabled") and cors_config.get("preflight_enabled"):
            self._cors_headers = self.app.cors_headers_for(
                origin, headers_all, preflight=True
            )
            if not cors_config.get("record_preflight"):
                self._send_bytes(
                    204,
                    b"",
                    "text/plain; charset=utf-8",
                    write_body=False,
                )
                return
            self._preflight = True
        else:
            self._cors_headers = self.app.cors_headers_for(
                origin, headers_all, preflight=False
            )
        client_ip, forwarded_for = util.resolve_client_ip(
            remote_ip,
            headers_all,
            trust_forwarded=self.app.config.trust_forwarded,
            trusted_proxies=self.app.config.trusted_proxies,
        )
        raw_body, body_truncated = self._read_body(self.app.max_body_bytes)
        body, body_encoding = util.decode_body(raw_body, body_truncated)
        stored_headers, headers_truncated = util.header_pairs_within_limit(
            headers_all, self.app.max_headers_bytes
        )
        path = parsed.path or "/"
        query_string = parsed.query or ""
        host = util.header_first(headers_all, "host") or parsed.netloc or ""
        user_agent = util.header_first(headers_all, "user-agent") or ""
        tag = util.extract_request_tag(path, query_string, headers_all)
        created_at = util.now_ms()
        server_port = int(self.server.server_address[1])
        try:
            protocol = str(self.request_version)
        except Exception:
            protocol = "HTTP/1.0"

        record = {
            "created_at": created_at,
            "remote_ip": remote_ip,
            "client_ip": client_ip,
            "forwarded_for": forwarded_for,
            "source_port": int(self.client_address[1]),
            "target_port": server_port,
            "method": method,
            "host": host,
            "path": path,
            "query_string": query_string,
            "body": body,
            "body_encoding": body_encoding,
            "body_truncated": 1 if body_truncated else 0,
            "headers_json": json.dumps(stored_headers, ensure_ascii=False),
            "headers_truncated": 1 if headers_truncated else 0,
            "user_agent": user_agent,
            "tag": tag,
            "protocol": protocol,
            "transport": "http",
            "status": "new",
            "note": "",
        }
        try:
            request_id = self.app.db.record_request(record)
        except Exception:
            self.app.logger.exception("failed to record captured request")
            payload = {
                "response-marker": self._capture_contract[0],
                "message": self._capture_contract[1],
                "status": "error",
                "error": "failed to record request",
                "timestamp": util.ms_to_iso(created_at),
            }
            self._send_capture_payload(payload, status=500)
            return

        self.app.logger.debug(
            "captured request",
            extra={
                "request_id": request_id,
                "method": method,
                "path": path,
                "client_ip": client_ip,
                "tag": tag,
            },
        )
        if self._preflight:
            self._send_bytes(
                204,
                b"",
                "text/plain; charset=utf-8",
                write_body=False,
            )
            return
        headers_dict = util.headers_as_dict(headers_all)
        request_info = {
            "method": method,
            "path": path,
            "server_port": server_port,
        }
        if self.app._cors.get("echo_request_headers", True):
            request_info.update(headers_dict)
        payload = {
            "response-marker": self._capture_contract[0],
            "message": self._capture_contract[1],
            "status": "success",
            "id": request_id,
            "timestamp": util.ms_to_iso(created_at),
            "request_tag": tag,
            "client_info": {
                "ip": remote_ip,
                "client_ip": client_ip,
                "port": int(self.client_address[1]),
                "user_agent": user_agent,
            },
            "request_info": request_info,
        }
        self._send_capture_payload(payload)

    # ------------------------------------------------------------------
    # Control plane
    # ------------------------------------------------------------------
    def _handle_control(self, method: str, subpath: str, parsed: urllib.parse.SplitResult) -> None:
        params = urllib.parse.parse_qs(parsed.query or "", keep_blank_values=True)
        headers = self._raw_headers()

        if subpath == "/health" and method in {"GET", "HEAD"}:
            self._send_json(
                200,
                {
                    "status": "ok",
                    "version": APP_VERSION,
                    "time": util.ms_to_iso(util.now_ms()),
                    "uptime_seconds": max(0, int((util.now_ms() - self.app.started_at) / 1000)),
                    "http_port": int(self.server.server_address[1]),
                    "tcp_port": self.app.config.tcp_port,
                },
            )
            return

        if subpath in {"", "/", "/index.html"}:
            if method not in {"GET", "HEAD"}:
                self._method_not_allowed("GET, HEAD")
                return
            index = self.app.read_index()
            self._send_bytes(
                200,
                index,
                "text/html; charset=utf-8",
                cache_control="no-store",
            )
            return

        if subpath.startswith("/assets/"):
            if method not in {"GET", "HEAD"}:
                self._method_not_allowed("GET, HEAD")
                return
            asset = self.app.read_asset(subpath[len("/assets/") :])
            if asset is None:
                self._not_found("asset not found")
                return
            body, content_type = asset
            self._send_bytes(
                200,
                body,
                content_type,
                cache_control="no-cache",
            )
            return

        if subpath == "/api/auth/login":
            if method != "POST":
                self._method_not_allowed("POST")
                return
            self._login()
            return

        if subpath == "/api/auth/me":
            if method not in {"GET", "HEAD"}:
                self._method_not_allowed("GET, HEAD")
                return
            self._me()
            return

        if subpath == "/api/auth/logout":
            if method != "POST":
                self._method_not_allowed("POST")
                return
            self._logout()
            return

        if subpath.startswith("/api/"):
            self._handle_api(method, subpath, params, headers)
            return

        self._not_found("not found")

    def _handle_api(
        self,
        method: str,
        subpath: str,
        params: Dict[str, List[str]],
        headers: Sequence[Sequence[str]],
    ) -> None:
        # Requests that need an authenticated identity.
        if subpath == "/api/v1/requests":
            ctx = self._require_auth(headers)
            self._require_scope(ctx, "read")
            if method != "GET":
                self._method_not_allowed("GET")
                return
            filters, paging = self.app.parse_filters(params)
            items, total = self.app.db.search_requests(
                filters,
                limit=paging["limit"],
                offset=paging["offset"],
                sort=paging["sort"],
                allowed_tag=ctx.tag_scope,
            )
            self._send_json(
                200,
                {
                    "items": [serialize_summary(item) for item in items],
                    "total": total,
                    "limit": paging["limit"],
                    "offset": paging["offset"],
                    "has_more": paging["offset"] + len(items) < total,
                    "sort": paging["sort"],
                },
            )
            return

        if subpath == "/api/v1/stats":
            ctx = self._require_auth(headers)
            self._require_scope(ctx, "read")
            if method != "GET":
                self._method_not_allowed("GET")
                return
            filters, _paging = self.app.parse_filters(params)
            stats = self.app.db.stats(filters, allowed_tag=ctx.tag_scope)
            stats["series"] = [
                {
                    "ts": item["ts"],
                    "ts_iso": util.ms_to_iso(item["ts"]),
                    "count": item["count"],
                }
                for item in stats.get("series", [])
            ]
            for field in ("min_created", "max_created"):
                if stats.get(field) is not None:
                    stats[field + "_iso"] = util.ms_to_iso(int(stats[field]))
            self._send_json(200, stats)
            return

        if subpath == "/api/v1/requests/export":
            ctx = self._require_auth(headers)
            self._require_scope(ctx, "read")
            if method != "GET":
                self._method_not_allowed("GET")
                return
            self._export_requests(ctx, params)
            return

        match = REQUEST_ID_PATTERN.match(subpath)
        if match:
            ctx = self._require_auth(headers)
            request_id = int(match.group(1))
            if method == "GET":
                self._require_scope(ctx, "read")
                row = self.app.db.get_request(request_id)
                if not row or (ctx.tag_scope is not None and row.get("tag") != ctx.tag_scope):
                    raise ApiError(404, "not_found", "request not found")
                self._send_json(200, {"request": serialize_detail(row)})
                return
            if method == "PATCH":
                self._require_scope(ctx, "triage")
                self.app.require_csrf(ctx, method, headers)
                self._patch_request(ctx, request_id)
                return
            if method == "DELETE":
                self._require_session(ctx)
                self.app.require_csrf(ctx, method, headers)
                row = self.app.db.get_request(request_id)
                if not row:
                    raise ApiError(404, "not_found", "request not found")
                self.app.db.delete_request(request_id)
                self._audit(ctx, "request.delete", str(request_id), {"path": row.get("path")})
                self._send_json(200, {"ok": True, "id": request_id})
                return
            self._method_not_allowed("GET, PATCH, DELETE")
            return

        if subpath == "/api/admin/tokens":
            ctx = self._require_session(self._require_auth(headers))
            if method == "GET":
                self._list_tokens()
                return
            if method == "POST":
                self.app.require_csrf(ctx, method, headers)
                self._create_token(ctx)
                return
            self._method_not_allowed("GET, POST")
            return

        token_match = TOKEN_ID_PATTERN.match(subpath)
        if token_match:
            ctx = self._require_session(self._require_auth(headers))
            if subpath.endswith("/revoke"):
                if method != "POST":
                    self._method_not_allowed("POST")
                    return
                self.app.require_csrf(ctx, method, headers)
                self._revoke_token(ctx, int(token_match.group(1)))
                return
            if method == "DELETE":
                self.app.require_csrf(ctx, method, headers)
                self._revoke_token(ctx, int(token_match.group(1)))
                return
            self._method_not_allowed("DELETE, POST")
            return

        if subpath == "/api/admin/admins":
            ctx = self._require_session(self._require_auth(headers))
            if method == "GET":
                self._list_admins(ctx)
                return
            if method == "POST":
                self.app.require_csrf(ctx, method, headers)
                self._create_admin(ctx)
                return
            self._method_not_allowed("GET, POST")
            return

        admin_match = ADMIN_ID_PATTERN.match(subpath)
        if admin_match:
            ctx = self._require_session(self._require_auth(headers))
            if method == "PATCH":
                self.app.require_csrf(ctx, method, headers)
                self._update_admin(ctx, int(admin_match.group(1)))
                return
            if method == "DELETE":
                self.app.require_csrf(ctx, method, headers)
                self._delete_admin(ctx, int(admin_match.group(1)))
                return
            self._method_not_allowed("PATCH, DELETE")
            return

        if subpath == "/api/admin/settings":
            ctx = self._require_session(self._require_auth(headers))
            if method == "GET":
                self._get_settings()
                return
            if method == "PATCH":
                self.app.require_csrf(ctx, method, headers)
                self._patch_settings(ctx)
                return
            self._method_not_allowed("GET, PATCH")
            return

        if subpath == "/api/admin/settings/reset":
            ctx = self._require_session(self._require_auth(headers))
            if method != "POST":
                self._method_not_allowed("POST")
                return
            self.app.require_csrf(ctx, method, headers)
            self._reset_settings(ctx)
            return

        if subpath == "/api/admin/audit":
            self._require_session(self._require_auth(headers))
            if method != "GET":
                self._method_not_allowed("GET")
                return
            self._audit_list(params)
            return

        if subpath == "/api/admin/logs":
            self._require_session(self._require_auth(headers))
            if method != "GET":
                self._method_not_allowed("GET")
                return
            self._logs(params)
            return

        if subpath == "/api/admin/system":
            ctx = self._require_session(self._require_auth(headers))
            if method != "GET":
                self._method_not_allowed("GET")
                return
            self._send_json(200, self.app.system_info(ctx))
            return

        self._not_found("API endpoint not found")

    # ------------------------------------------------------------------
    # Auth endpoints
    # ------------------------------------------------------------------
    def _login(self) -> None:
        payload = self._read_json()
        username = str(payload.get("username") or "").strip()
        password = payload.get("password")
        if not isinstance(password, str):
            password = ""
        if not username or not password:
            raise ApiError(400, "invalid_credentials", "username and password are required")
        if len(username) > 64 or len(password) > 512:
            raise ApiError(400, "invalid_credentials", "username or password is too long")
        remote = self._remote_ip
        client_ip = util.resolve_client_ip(
            remote,
            self._raw_headers(),
            trust_forwarded=self.app.config.trust_forwarded,
            trusted_proxies=self.app.config.trusted_proxies,
        )[0]
        user_agent = (util.header_first(self._raw_headers(), "user-agent") or "")[:512]
        if self.app.throttle.is_blocked(remote):
            self.app.db.add_audit(
                actor="anonymous",
                action="auth.login_blocked",
                target=username[:64],
                detail={"reason": "rate_limit"},
                ip=client_ip,
                remote_ip=remote,
            )
            self.app.logger.warning(
                "admin login blocked by rate limit",
                extra={"username": username[:64], "remote_ip": remote, "client_ip": client_ip},
            )
            raise ApiError(
                429,
                "too_many_attempts",
                "Too many failed login attempts. Try again later.",
            )
        admin = self.app.db.get_admin_by_username(username)
        if not admin or not auth.verify_password(password, admin["password_hash"]):
            self.app.throttle.record_failure(remote)
            self.app.db.add_audit(
                actor="anonymous",
                action="auth.login_failed",
                target=username[:64],
                detail={"reason": "bad_credentials"},
                ip=client_ip,
                remote_ip=remote,
            )
            self.app.logger.warning(
                "admin login failed",
                extra={"username": username[:64], "remote_ip": remote, "client_ip": client_ip},
            )
            raise ApiError(401, "invalid_credentials", "Invalid username or password")
        if not int(admin.get("is_active", 1)):
            self.app.db.add_audit(
                actor="anonymous",
                action="auth.login_failed",
                target=username[:64],
                detail={"reason": "account_disabled"},
                ip=client_ip,
                remote_ip=remote,
            )
            self.app.logger.warning(
                "admin login rejected: account disabled",
                extra={"username": username[:64], "remote_ip": remote, "client_ip": client_ip},
            )
            raise ApiError(403, "account_disabled", "Admin account is disabled")

        self.app.throttle.reset(remote)
        session_token = auth.generate_session_token()
        ttl_ms = self.app.config.session_ttl_hours * 3600 * 1000
        expires_at = util.now_ms() + ttl_ms
        self.app.db.create_session(
            token_hash=auth.hash_token(session_token),
            admin_id=int(admin["id"]),
            expires_at=expires_at,
            ip=remote,
            user_agent=user_agent,
        )
        self.app.db.update_admin_login(int(admin["id"]), client_ip, remote)
        self.app.db.add_audit(
            actor="admin:" + username,
            action="auth.login",
            target=username,
            detail={"session_expires_at": expires_at, "user_agent": user_agent},
            ip=client_ip,
            remote_ip=remote,
        )
        self.app.logger.info(
            "admin login",
            extra={"username": username, "remote_ip": remote, "client_ip": client_ip},
        )
        cookie = self.app.session_cookie(session_token, self.app.config.session_ttl_hours * 3600)
        if self._is_https and self.app.config.cookie_secure == "auto":
            # session_cookie only emits Secure for "always"; for auto we emit it here.
            cookie = cookie + "; Secure"
        self._send_json(
            200,
            {
                "user": {"id": int(admin["id"]), "username": admin["username"]},
                "csrf_token": auth.csrf_token(self.app.secret, session_token),
                "expires_at": util.ms_to_iso(expires_at),
            },
            extra_headers=[("Set-Cookie", cookie.replace("Set-Cookie: ", "", 1))],
        )

    def _me(self) -> None:
        headers = self._raw_headers()
        ctx = self.app.resolve_session(headers)
        if not ctx:
            self._send_json(200, {"authenticated": False, "user": None})
            return
        self._send_json(
            200,
            {
                "authenticated": True,
                "user": {"id": ctx.admin_id, "username": ctx.name},
                "csrf_token": ctx.csrf_token,
                "expires_at": util.ms_to_iso(ctx.expires_at),
                "admin_prefix": self.app.config.admin_prefix,
                "version": APP_VERSION,
            },
        )

    def _logout(self) -> None:
        headers = self._raw_headers()
        ctx = self.app.resolve_session(headers)
        if ctx:
            self.app.require_csrf(ctx, "POST", headers)
            raw_token = self.app.parse_cookies(headers).get(SESSION_COOKIE)
            if raw_token:
                self.app.db.delete_session(auth.hash_token(raw_token))
            client_ip = util.resolve_client_ip(
                self._remote_ip,
                self._raw_headers(),
                trust_forwarded=self.app.config.trust_forwarded,
                trusted_proxies=self.app.config.trusted_proxies,
            )[0]
            self.app.db.add_audit(
                actor="admin:" + ctx.name,
                action="auth.logout",
                target=ctx.name,
                ip=client_ip,
                remote_ip=self._remote_ip,
            )
            self.app.logger.info(
                "admin logout",
                extra={"username": ctx.name, "remote_ip": self._remote_ip, "client_ip": client_ip},
            )
        cookie = self.app.clear_session_cookie()
        if self._is_https and self.app.config.cookie_secure == "auto":
            cookie = cookie + "; Secure"
        self._send_json(
            200,
            {"ok": True},
            extra_headers=[("Set-Cookie", cookie.replace("Set-Cookie: ", "", 1))],
        )

    # ------------------------------------------------------------------
    # Request management
    # ------------------------------------------------------------------
    def _patch_request(self, ctx: AuthContext, request_id: int) -> None:
        payload = self._read_json()
        changes: Dict[str, Any] = {}
        if "status" in payload:
            if payload["status"] not in TRIAGE_STATUSES:
                raise ApiError(400, "invalid_status", "invalid triage status")
            changes["status"] = payload["status"]
        if "note" in payload:
            note = payload["note"]
            if not isinstance(note, str):
                raise ApiError(400, "invalid_note", "note must be a string")
            if len(note) > MAX_NOTE_LENGTH:
                raise ApiError(400, "invalid_note", f"note must be <= {MAX_NOTE_LENGTH} characters")
            changes["note"] = note
        if "tag" in payload:
            if ctx.kind != "session":
                raise ApiError(403, "forbidden", "API tokens cannot change tags")
            tag_value = payload["tag"]
            if tag_value in (None, ""):
                changes["tag"] = None
            else:
                tag = util.clean_tag(str(tag_value))
                if not tag:
                    raise ApiError(400, "invalid_tag", "tag contains unsupported characters")
                changes["tag"] = tag
        if not changes:
            raise ApiError(400, "no_changes", "provide status, note or tag")

        row = self.app.db.get_request(request_id)
        if not row or (ctx.tag_scope is not None and row.get("tag") != ctx.tag_scope):
            raise ApiError(404, "not_found", "request not found")
        actor = self._actor(ctx)
        updated = self.app.db.update_request(
            request_id,
            changes,
            actor=actor,
            allowed_tag=ctx.tag_scope,
        )
        if not updated:
            raise ApiError(404, "not_found", "request not found")
        self._audit(ctx, "request.update", str(request_id), changes)
        row = self.app.db.get_request(request_id)
        self._send_json(200, {"request": serialize_detail(row)})

    def _actor(self, ctx: AuthContext) -> str:
        return ("admin:" if ctx.kind == "session" else "token:") + ctx.name

    # ------------------------------------------------------------------
    # Export
    # ------------------------------------------------------------------
    def _export_requests(self, ctx: AuthContext, params: Dict[str, List[str]]) -> None:
        filters, paging = self.app.parse_filters(params)
        fmt = self.app._param(params, "format") or "csv"
        if fmt not in {"csv", "json"}:
            raise ApiError(400, "invalid_format", "format must be csv or json")
        rows = self.app.db.search_requests_full(
            filters,
            limit=EXPORT_LIMIT + 1,
            sort=paging["sort"],
            allowed_tag=ctx.tag_scope,
        )
        truncated = len(rows) > EXPORT_LIMIT
        rows = rows[:EXPORT_LIMIT]
        stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime())
        if fmt == "csv":
            output = io.StringIO()
            output.write("\ufeff")
            writer = csv.writer(output, lineterminator="\n")
            writer.writerow(
                [
                    "id",
                    "created_at",
                    "created_at_ms",
                    "method",
                    "host",
                    "path",
                    "query_string",
                    "client_ip",
                    "remote_ip",
                    "forwarded_for",
                    "source_port",
                    "target_port",
                    "user_agent",
                    "tag",
                    "status",
                    "note",
                    "protocol",
                    "transport",
                    "body_encoding",
                    "body_truncated",
                    "body",
                    "headers_json",
                ]
            )
            for row in rows:
                writer.writerow(
                    [
                        row.get("id"),
                        util.ms_to_iso(row.get("created_at")),
                        row.get("created_at"),
                        row.get("method"),
                        row.get("host"),
                        row.get("path"),
                        row.get("query_string"),
                        row.get("client_ip"),
                        row.get("remote_ip"),
                        row.get("forwarded_for"),
                        row.get("source_port"),
                        row.get("target_port"),
                        row.get("user_agent"),
                        row.get("tag"),
                        row.get("status"),
                        row.get("note"),
                        row.get("protocol"),
                        row.get("transport"),
                        row.get("body_encoding"),
                        row.get("body_truncated"),
                        row.get("body"),
                        row.get("headers_json"),
                    ]
                )
            body = output.getvalue().encode("utf-8")
            content_type = "text/csv; charset=utf-8"
            filename = f"ssrf-requests-{stamp}.csv"
        else:
            payload = {
                "exported_at": util.ms_to_iso(util.now_ms()),
                "count": len(rows),
                "truncated": truncated,
                "items": [serialize_detail(row) for row in rows],
            }
            body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
            content_type = "application/json; charset=utf-8"
            filename = f"ssrf-requests-{stamp}.json"
        self._audit(
            ctx,
            "requests.export",
            str(len(rows)),
            {"format": fmt, "filters": filters, "truncated": truncated},
        )
        self._send_bytes(
            200,
            body,
            content_type,
            extra_headers=[
                ("Content-Disposition", f'attachment; filename="{filename}"'),
                ("X-Export-Truncated", "true" if truncated else "false"),
            ],
        )


    # ------------------------------------------------------------------
    # Admin account management
    # ------------------------------------------------------------------
    def _list_admins(self, ctx: AuthContext) -> None:
        items = [
            serialize_admin(row, ctx.admin_id) for row in self.app.db.list_admins()
        ]
        self._send_json(200, {"items": items, "total": len(items)})

    def _create_admin(self, ctx: AuthContext) -> None:
        payload = self._read_json()
        username = payload.get("username")
        password = payload.get("password")
        if not isinstance(username, str):
            raise ApiError(400, "invalid_username", "username is required")
        username = username.strip()
        if not ADMIN_USERNAME_PATTERN.match(username):
            raise ApiError(
                400,
                "invalid_username",
                "username must be 1-64 characters of letters, digits, _ . @ -",
            )
        if not isinstance(password, str) or not password:
            raise ApiError(400, "invalid_password", "password is required")
        try:
            auth.validate_password_strength(password)
        except ValueError as exc:
            raise ApiError(400, "invalid_password", str(exc)) from exc
        if self.app.db.get_admin_by_username(username):
            raise ApiError(409, "admin_exists", "An admin with this username already exists")
        try:
            admin_id = self.app.db.create_admin(username, auth.hash_password(password))
        except sqlite3.IntegrityError as exc:
            raise ApiError(409, "admin_exists", "An admin with this username already exists") from exc
        admin = self.app.db.get_admin_by_id(admin_id)
        self._audit(
            ctx,
            "admin.create",
            username,
            {"admin_id": admin_id, "is_active": True},
        )
        self._send_json(
            201,
            {"admin": serialize_admin(admin, ctx.admin_id)},
            extra_headers=[("Location", f"{self.app.config.admin_prefix}/api/admin/admins")],
        )

    def _update_admin(self, ctx: AuthContext, admin_id: int) -> None:
        admin = self.app.db.get_admin_by_id(admin_id)
        if not admin:
            raise ApiError(404, "not_found", "admin not found")
        payload = self._read_json()
        has_password = "password" in payload
        has_active = "is_active" in payload
        if has_password and has_active:
            raise ApiError(
                400,
                "ambiguous_update",
                "update password and is_active in separate requests",
            )
        if has_password:
            password = payload.get("password")
            if not isinstance(password, str) or not password:
                raise ApiError(400, "invalid_password", "password is required")
            try:
                auth.validate_password_strength(password)
            except ValueError as exc:
                raise ApiError(400, "invalid_password", str(exc)) from exc
            self.app.db.update_admin_password(admin_id, auth.hash_password(password))
            self.app.db.delete_sessions_for_admin(admin_id)
            self._audit(
                ctx,
                "admin.password_updated",
                admin["username"],
                {
                    "admin_id": admin_id,
                    "self": admin_id == ctx.admin_id,
                    "source": "console",
                },
            )
            updated = self.app.db.get_admin_by_id(admin_id)
            self._send_json(
                200,
                {
                    "admin": serialize_admin(updated, ctx.admin_id),
                    "session_invalidated": admin_id == ctx.admin_id,
                },
            )
            return
        if has_active:
            is_active = payload.get("is_active")
            if not isinstance(is_active, bool):
                raise ApiError(400, "invalid_is_active", "is_active must be true or false")
            if admin_id == ctx.admin_id and not is_active:
                raise ApiError(400, "self_disable", "You cannot disable the current admin")
            result = self.app.db.set_admin_active(admin_id, is_active)
            if result == "not_found":
                raise ApiError(404, "not_found", "admin not found")
            if result == "last_active":
                raise ApiError(
                    409,
                    "last_active_admin",
                    "At least one active admin must remain",
                )
            updated = self.app.db.get_admin_by_id(admin_id)
            self._audit(
                ctx,
                "admin.enabled" if is_active else "admin.disabled",
                admin["username"],
                {"admin_id": admin_id, "is_active": is_active},
            )
            self._send_json(200, {"admin": serialize_admin(updated, ctx.admin_id)})
            return
        raise ApiError(400, "no_changes", "provide password or is_active")

    def _delete_admin(self, ctx: AuthContext, admin_id: int) -> None:
        admin = self.app.db.get_admin_by_id(admin_id)
        if not admin:
            raise ApiError(404, "not_found", "admin not found")
        if admin_id == ctx.admin_id:
            raise ApiError(400, "self_delete", "You cannot delete the current admin")
        result = self.app.db.delete_admin(admin_id)
        if result == "not_found":
            raise ApiError(404, "not_found", "admin not found")
        if result == "last_active":
            raise ApiError(
                409,
                "last_active_admin",
                "At least one active admin must remain",
            )
        self._audit(
            ctx,
            "admin.delete",
            admin["username"],
            {"admin_id": admin_id, "was_active": bool(admin.get("is_active"))},
        )
        self._send_json(200, {"ok": True, "id": admin_id})

    # ------------------------------------------------------------------
    # Token management
    # ------------------------------------------------------------------
    def _list_tokens(self) -> None:
        tokens = [_token_public(row) for row in self.app.db.list_tokens()]
        self._send_json(200, {"items": tokens, "total": len(tokens)})

    def _create_token(self, ctx: AuthContext) -> None:
        payload = self._read_json()
        name = payload.get("name")
        if not isinstance(name, str):
            raise ApiError(400, "invalid_name", "name is required")
        name = name.strip()
        if not name or len(name) > MAX_TOKEN_NAME_LENGTH:
            raise ApiError(400, "invalid_name", f"name must be 1-{MAX_TOKEN_NAME_LENGTH} characters")
        scopes_value = payload.get("scopes", ["read"])
        if not isinstance(scopes_value, list) or not all(
            isinstance(item, str) for item in scopes_value
        ):
            raise ApiError(400, "invalid_scopes", "scopes must be a list of strings")
        scopes: List[str] = []
        for scope in scopes_value:
            if scope not in TOKEN_SCOPES:
                raise ApiError(400, "invalid_scopes", f"unknown scope: {scope}")
            if scope not in scopes:
                scopes.append(scope)
        if "read" not in scopes:
            scopes.insert(0, "read")

        tag_scope = None
        if payload.get("tag_scope") not in (None, ""):
            tag_scope = util.clean_tag(str(payload.get("tag_scope")))
            if not tag_scope:
                raise ApiError(400, "invalid_tag", "tag_scope contains unsupported characters")

        expires_at = None
        if "expires_in_days" in payload:
            days = payload.get("expires_in_days")
            if days in (None, "", 0):
                expires_at = None
            else:
                if isinstance(days, bool):
                    raise ApiError(400, "invalid_expiry", "expires_in_days must be an integer")
                try:
                    days = int(days)
                except (TypeError, ValueError) as exc:
                    raise ApiError(400, "invalid_expiry", "invalid expires_in_days") from exc
                if days < 1 or days > MAX_TOKEN_LIFETIME_DAYS:
                    raise ApiError(
                        400,
                        "invalid_expiry",
                        f"expires_in_days must be 1-{MAX_TOKEN_LIFETIME_DAYS}",
                    )
                expires_at = util.now_ms() + days * 24 * 3600 * 1000
        else:
            expires_at = util.now_ms() + 30 * 24 * 3600 * 1000

        token = auth.generate_api_token()
        token_id = self.app.db.create_token(
            name=name,
            token_prefix=auth.token_prefix(token),
            token_hash=auth.hash_token(token),
            scopes=scopes,
            tag_scope=tag_scope,
            expires_at=expires_at,
            created_by=self._actor(ctx),
        )
        row = self.app.db.get_token(token_id)
        self._audit(
            ctx,
            "token.create",
            str(token_id),
            {"name": name, "scopes": scopes, "tag_scope": tag_scope},
        )
        item = _token_public(row)
        item["token"] = token
        self._send_json(201, {"token": item}, extra_headers=[("Location", f"{self.app.config.admin_prefix}/api/admin/tokens")])

    def _revoke_token(self, ctx: AuthContext, token_id: int) -> None:
        row = self.app.db.get_token(token_id)
        if not row:
            raise ApiError(404, "not_found", "token not found")
        if row.get("revoked_at"):
            item = _token_public(row)
        else:
            self.app.db.revoke_token(token_id)
            self._audit(ctx, "token.revoke", str(token_id), {"name": row.get("name")})
            item = _token_public(self.app.db.get_token(token_id))
        self._send_json(200, {"token": item})

    # ------------------------------------------------------------------
    # Runtime settings
    # ------------------------------------------------------------------
    def _settings_payload(self) -> Dict[str, Any]:
        return self.app.settings_snapshot()

    def _get_settings(self) -> None:
        self._send_json(200, self._settings_payload())

    def _patch_settings(self, ctx: AuthContext) -> None:
        payload = self._read_json()
        updates = {
            key: payload[key]
            for key in SETTING_KEYS
            if key in payload
        }
        if not updates:
            raise ApiError(
                400,
                "no_changes",
                "provide at least one runtime setting",
            )
        try:
            snapshot = self.app.update_settings(actor=self._actor(ctx), **updates)
        except ValueError as exc:
            raise ApiError(400, "invalid_settings", str(exc)) from exc
        self._audit(
            ctx,
            "settings.update",
            "runtime_settings",
            {key: snapshot[key] for key in SETTING_KEYS},
        )
        self._send_json(200, snapshot)

    def _reset_settings(self, ctx: AuthContext) -> None:
        snapshot = self.app.reset_settings(self._actor(ctx))
        self._audit(
            ctx,
            "settings.reset",
            "runtime_settings",
            {key: snapshot[key] for key in SETTING_KEYS},
        )
        self._send_json(200, snapshot)

    # ------------------------------------------------------------------
    # Audit / logs
    # ------------------------------------------------------------------
    def _audit_list(self, params: Dict[str, List[str]]) -> None:
        limit = self._int_param(params, "limit", 100, 1, 500)
        offset = self._int_param(params, "offset", 0, 0, None)
        items, total = self.app.db.list_audit(limit=limit, offset=offset)
        for item in items:
            item["created_at_iso"] = util.ms_to_iso(item.get("created_at"))
            if item.get("detail"):
                try:
                    item["detail"] = json.loads(item["detail"])
                except (TypeError, ValueError):
                    pass
        self._send_json(
            200,
            {"items": items, "total": total, "limit": limit, "offset": offset},
        )

    def _logs(self, params: Dict[str, List[str]]) -> None:
        file_name = self.app._param(params, "file") or "app.log"
        level = self.app._param(params, "level")
        if level:
            level = level.upper()
            if level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
                raise ApiError(400, "invalid_params", "invalid log level")
        query = self.app._param(params, "q")
        if query and len(query) > 300:
            raise ApiError(400, "invalid_params", "q is too long")
        limit = self._int_param(params, "limit", 200, 1, 1000)
        offset = self._int_param(params, "offset", 0, 0, None)
        try:
            result = read_log_entries(
                self.app.config,
                file_name=file_name,
                min_level=level,
                query=query,
                limit=limit,
                offset=offset,
            )
        except ValueError as exc:
            raise ApiError(400, "invalid_params", str(exc)) from exc
        except FileNotFoundError as exc:
            raise ApiError(404, "not_found", "log file not found") from exc
        self._send_json(200, result)

    @staticmethod
    def _int_param(
        params: Dict[str, List[str]],
        name: str,
        default: int,
        minimum: int,
        maximum: Optional[int],
    ) -> int:
        raw = Application._param(params, name)
        if raw is None:
            return default
        try:
            value = int(raw, 10)
        except ValueError as exc:
            raise ApiError(400, "invalid_params", f"{name} must be an integer") from exc
        if value < minimum:
            raise ApiError(400, "invalid_params", f"{name} must be >= {minimum}")
        if maximum is not None and value > maximum:
            raise ApiError(400, "invalid_params", f"{name} must be <= {maximum}")
        return value

    def _audit(self, ctx: AuthContext, action: str, target: str, detail: Any = None) -> None:
        client_ip = util.resolve_client_ip(
            self._remote_ip,
            self._raw_headers(),
            trust_forwarded=self.app.config.trust_forwarded,
            trusted_proxies=self.app.config.trusted_proxies,
        )[0]
        self.app.db.add_audit(
            actor=self._actor(ctx),
            action=action,
            target=target,
            detail=detail,
            ip=client_ip,
            remote_ip=self._remote_ip,
        )

    # ------------------------------------------------------------------
    # Access control helpers
    # ------------------------------------------------------------------
    def _require_auth(self, headers: Sequence[Sequence[str]]) -> AuthContext:
        ctx = self.app.resolve_auth(headers, self._remote_ip)
        if ctx is None:
            raise ApiError(401, "auth_required", "Authentication required")
        return ctx

    def _require_session(self, ctx: AuthContext) -> AuthContext:
        if ctx.kind != "session":
            raise ApiError(403, "admin_session_required", "An admin session is required")
        return ctx

    def _require_scope(self, ctx: AuthContext, scope: str) -> None:
        if not ctx.has_scope(scope):
            raise ApiError(403, "forbidden", f"missing scope: {scope}")

    # ------------------------------------------------------------------
    # 404 / 405 helpers
    # ------------------------------------------------------------------
    def _not_found(self, message: str) -> None:
        if self._mode == "control":
            self._send_api_error(ApiError(404, "not_found", message))
        else:
            contract = getattr(self, "_capture_contract", None) or self.app.response_contract()
            self._send_capture_payload(
                {
                    "response-marker": contract[0],
                    "message": contract[1],
                    "status": "error",
                    "error": message,
                },
                status=404,
            )

    def _method_not_allowed(self, allow: str) -> None:
        raise ApiError(
            405,
            "method_not_allowed",
            "Method not allowed",
            headers=[("Allow", allow)],
        )


def create_server(app: Application) -> ThreadingHTTPServer:
    handler = lambda *args, **kwargs: SSRFRequestHandler(*args, app=app, **kwargs)
    return ThreadingHTTPServer((app.config.host, app.config.port), handler)


def main() -> None:
    import signal
    import sys

    config = Config.from_env()
    try:
        app = Application(config)
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    server = create_server(app)
    tcp_server = None
    tcp_thread = None
    try:
        tcp_server = create_tcp_server(app)
    except OSError as exc:
        print(
            f"unable to listen on TCP port {config.tcp_port}: {exc}",
            file=sys.stderr,
        )
        app.stop()
        server.server_close()
        raise SystemExit(1) from exc
    if tcp_server is not None:
        tcp_thread = threading.Thread(
            target=tcp_server.serve_forever,
            kwargs={"poll_interval": 0.5},
            name="ssrf-tcp-listener",
            daemon=True,
        )
        tcp_thread.start()
    app.start_housekeeping()

    def request_shutdown(signum, frame):
        app.logger.info("shutdown requested", extra={"signal": signum})

        def stop_servers():
            if tcp_server is not None:
                tcp_server.shutdown()
            server.shutdown()

        threading.Thread(target=stop_servers, daemon=True).start()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, request_shutdown)
        except ValueError:
            pass

    host = config.host
    if host in {"0.0.0.0", "::"}:
        host = "127.0.0.1"
    print(
        "\n"
        f"{'=' * 64}\n"
        f"SSRF / SIGNAL {APP_VERSION}\n"
        f"  Receiver : http://{host}:{config.port}/\n"
        f"  Console  : http://{host}:{config.port}{config.admin_prefix}/\n"
        f"  API base : http://{host}:{config.port}{config.admin_prefix}/api/v1/\n"
        f"  TCP      : {('tcp://' + host + ':' + str(tcp_server.server_address[1])) if tcp_server is not None else 'disabled'}\n"
        f"  Admin    : {config.admin_user}\n"
        f"  Data     : {config.data_dir}\n"
        f"  Retention: {app.retention_days} day(s)\n"
        f"{'=' * 64}",
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        app.logger.info("shutting down")
        app.stop()
        server.server_close()
        if tcp_server is not None:
            tcp_server.shutdown()
            tcp_server.server_close()
        if tcp_thread is not None:
            tcp_thread.join(timeout=2)


if __name__ == "__main__":
    main()
