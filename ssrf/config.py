"""Runtime configuration.

The service deliberately has no third-party dependencies.  Configuration is
read from environment variables so it works with systemd, containers and
plain ``nohup`` deployments alike.
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Tuple

from .constants import (
    DEFAULT_ADMIN_PREFIX,
    DEFAULT_RESPONSE_MESSAGE,
    DEFAULT_RESPONSE_TAG,
)

BASE_DIR = Path(__file__).resolve().parent.parent
PROJECT_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
ADMIN_PREFIX_RE = re.compile(r"^/(?:[A-Za-z0-9._~-]+)(?:/[A-Za-z0-9._~-]+)*$")


class ConfigError(ValueError):
    """Raised when an environment variable contains an invalid value."""


def _env(name: str) -> Optional[str]:
    value = os.environ.get(name)
    if value is None:
        return None
    value = value.strip()
    return value or None


def _env_bool(name: str, default: bool) -> bool:
    value = _env(name)
    if value is None:
        return default
    normalized = value.lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{name} must be one of true/false/1/0/yes/no/on/off")


def _env_int(
    name: str,
    default: int,
    *,
    minimum: Optional[int] = None,
    maximum: Optional[int] = None,
) -> int:
    value = _env(name)
    if value is None:
        return default
    try:
        number = int(value, 10)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer") from exc
    if minimum is not None and number < minimum:
        raise ConfigError(f"{name} must be >= {minimum}")
    if maximum is not None and number > maximum:
        raise ConfigError(f"{name} must be <= {maximum}")
    return number


def _resolve_path(value: str) -> Path:
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = BASE_DIR / path
    return path.resolve()


def _normalize_admin_prefix(value: str) -> str:
    prefix = value.strip()
    if not prefix.startswith("/"):
        prefix = "/" + prefix
    prefix = prefix.rstrip("/")
    if not prefix:
        raise ConfigError("SSRF_ADMIN_PREFIX cannot be '/'")
    if prefix == "/api":
        raise ConfigError("SSRF_ADMIN_PREFIX cannot shadow the legacy /api path")
    if not ADMIN_PREFIX_RE.match(prefix):
        raise ConfigError(
            "SSRF_ADMIN_PREFIX may only contain URL-safe path segments "
            "(letters, digits, '.', '_', '-', '~' and '/')"
        )
    return prefix


def _parse_trusted_proxies(value: Optional[str]) -> Tuple[str, ...]:
    if not value:
        return ()
    proxies = []
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise ConfigError(f"invalid entry in SSRF_TRUSTED_PROXIES: {item!r}") from exc
        proxies.append(str(network))
    return tuple(proxies)


@dataclass(frozen=True)
class Config:
    host: str
    port: int
    tcp_port: int
    data_dir: Path
    admin_prefix: str
    response_tag: str
    response_message: str
    retention_days: int
    max_body_bytes: int
    max_headers_bytes: int
    trust_forwarded: bool
    trusted_proxies: Tuple[str, ...]
    session_ttl_hours: int
    login_max_attempts: int
    login_window_seconds: int
    log_level: str
    log_max_bytes: int
    log_backups: int
    admin_user: str
    admin_password: Optional[str]
    secret_key: Optional[str]
    cookie_secure: str
    base_dir: Path = field(default=BASE_DIR)

    @property
    def web_dir(self) -> Path:
        return self.base_dir / "web"

    @property
    def assets_dir(self) -> Path:
        return self.web_dir / "assets"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "ssrf.db"

    @property
    def log_dir(self) -> Path:
        return self.data_dir / "logs"

    @property
    def log_path(self) -> Path:
        return self.log_dir / "app.log"

    @property
    def secret_path(self) -> Path:
        return self.data_dir / ".secret"

    @property
    def legacy_json_paths(self) -> Tuple[Path, ...]:
        candidates = (
            self.base_dir / "ssrf_connections.json",
            self.data_dir / "ssrf_connections.json",
            self.data_dir.parent / "ssrf_connections.json",
        )
        seen = []
        for candidate in candidates:
            if candidate not in seen:
                seen.append(candidate)
        return tuple(seen)

    @classmethod
    def from_env(cls) -> "Config":
        data_dir_value = _env("SSRF_DATA_DIR") or "data"
        data_dir = _resolve_path(data_dir_value)

        admin_prefix = _normalize_admin_prefix(
            _env("SSRF_ADMIN_PREFIX") or DEFAULT_ADMIN_PREFIX
        )

        log_level = (_env("SSRF_LOG_LEVEL") or "INFO").upper()
        if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ConfigError(
                "SSRF_LOG_LEVEL must be DEBUG, INFO, WARNING, ERROR or CRITICAL"
            )

        cookie_secure = (_env("SSRF_COOKIE_SECURE") or "auto").lower()
        if cookie_secure not in {"auto", "always", "never"}:
            raise ConfigError("SSRF_COOKIE_SECURE must be auto, always or never")

        admin_user = _env("SSRF_ADMIN_USER") or "admin"
        if not PROJECT_NAME_RE.match(admin_user):
            raise ConfigError(
                "SSRF_ADMIN_USER must be 1-64 characters of letters, digits, '.', '_' or '-'"
            )

        return cls(
            host=_env("SSRF_HOST") or "0.0.0.0",
            port=_env_int("SSRF_PORT", 8879, minimum=1, maximum=65535),
            tcp_port=_env_int("SSRF_TCP_PORT", 8880, minimum=0, maximum=65535),
            data_dir=data_dir,
            admin_prefix=admin_prefix,
            response_tag=_env("SSRF_RESPONSE_TAG") or DEFAULT_RESPONSE_TAG,
            response_message=_env("SSRF_RESPONSE_MESSAGE") or DEFAULT_RESPONSE_MESSAGE,
            retention_days=_env_int("SSRF_RETENTION_DAYS", 730, minimum=0, maximum=3650),
            max_body_bytes=_env_int(
                "SSRF_MAX_BODY_BYTES", 64 * 1024, minimum=1, maximum=10 * 1024 * 1024
            ),
            max_headers_bytes=_env_int(
                "SSRF_MAX_HEADERS_BYTES", 64 * 1024, minimum=1024, maximum=10 * 1024 * 1024
            ),
            trust_forwarded=_env_bool("SSRF_TRUST_FORWARDED", True),
            trusted_proxies=_parse_trusted_proxies(_env("SSRF_TRUSTED_PROXIES")),
            session_ttl_hours=_env_int("SSRF_SESSION_TTL_HOURS", 12, minimum=1),
            login_max_attempts=_env_int("SSRF_LOGIN_MAX_ATTEMPTS", 5, minimum=1),
            login_window_seconds=_env_int(
                "SSRF_LOGIN_WINDOW_SECONDS", 300, minimum=30
            ),
            log_level=log_level,
            log_max_bytes=_env_int(
                "SSRF_LOG_MAX_BYTES", 5 * 1024 * 1024, minimum=64 * 1024
            ),
            log_backups=_env_int("SSRF_LOG_BACKUPS", 5, minimum=1, maximum=50),
            admin_user=admin_user,
            admin_password=_env("SSRF_ADMIN_PASSWORD"),
            secret_key=_env("SSRF_SECRET_KEY"),
            cookie_secure=cookie_secure,
        )
