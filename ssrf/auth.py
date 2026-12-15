"""Authentication primitives: password hashes, API tokens and sessions."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import threading
import time
from collections import deque
from pathlib import Path
from typing import Deque, Dict, Optional, Sequence, Tuple

PASSWORD_ALGORITHM = "pbkdf2_sha256"
PBKDF2_ITERATIONS = 600_000
TOKEN_PREFIX = "ssrf_"


def hash_password(password: str) -> str:
    if not isinstance(password, str) or not password:
        raise ValueError("password must not be empty")
    salt = os.urandom(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=32
    )
    return "$".join(
        [
            PASSWORD_ALGORITHM,
            str(PBKDF2_ITERATIONS),
            base64.urlsafe_b64encode(salt).decode("ascii"),
            base64.urlsafe_b64encode(derived).decode("ascii"),
        ]
    )


def verify_password(password: str, encoded: str) -> bool:
    if not password or not encoded:
        return False
    try:
        parts = encoded.split("$")
        if len(parts) == 4 and parts[0] == PASSWORD_ALGORITHM:
            iterations = int(parts[1])
            salt = base64.urlsafe_b64decode(parts[2].encode("ascii"))
            expected = base64.urlsafe_b64decode(parts[3].encode("ascii"))
            actual = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt, iterations, dklen=len(expected)
            )
        elif len(parts) == 6 and parts[0] == "scrypt" and hasattr(hashlib, "scrypt"):
            # Compatibility with early builds of this rewrite.
            _algorithm, n_raw, r_raw, p_raw, salt_raw, hash_raw = parts
            salt = base64.urlsafe_b64decode(salt_raw.encode("ascii"))
            expected = base64.urlsafe_b64decode(hash_raw.encode("ascii"))
            actual = hashlib.scrypt(
                password.encode("utf-8"),
                salt=salt,
                n=int(n_raw),
                r=int(r_raw),
                p=int(p_raw),
                dklen=len(expected),
            )
        else:
            return False
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def validate_password_strength(password: str) -> None:
    if len(password) < 12:
        raise ValueError("admin password must be at least 12 characters")
    if len(password) > 512:
        raise ValueError("admin password is too long")


def generate_api_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


def token_prefix(token: str) -> str:
    # Enough to identify a token in the UI without revealing the secret part.
    return token[:12]


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_session_token() -> str:
    return secrets.token_urlsafe(40)


def csrf_token(secret: bytes, session_token: str) -> str:
    return hmac.new(secret, ("csrf:" + session_token).encode("utf-8"), hashlib.sha256).hexdigest()


def load_or_create_secret(path: Path, configured: Optional[str]) -> bytes:
    if configured:
        return configured.encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        value = path.read_text(encoding="utf-8").strip()
        if value:
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            return bytes.fromhex(value) if len(value) == 64 else value.encode("utf-8")
    value = secrets.token_hex(32)
    path.write_text(value + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return bytes.fromhex(value)


def extract_api_token(headers: Sequence[Sequence[str]]) -> Optional[str]:
    """Read a bearer-style token from common API headers.

    Supported forms (first match wins):
      Authorization: Bearer <token>
      Authorization: <token>        (legacy)
      X-API-Key: <token>
      Auth: <token>                 (legacy)
    """
    raw_headers = {}
    for pair in headers or ():
        if pair and len(pair) >= 2:
            raw_headers.setdefault(str(pair[0]).lower(), []).append(str(pair[1]))

    authorization = (raw_headers.get("authorization") or [None])[0]
    if authorization:
        value = authorization.strip()
        if value.lower().startswith("bearer "):
            return value[7:].strip() or None
        return value or None

    api_key = (raw_headers.get("x-api-key") or [None])[0]
    if api_key:
        return api_key.strip() or None

    legacy = (raw_headers.get("auth") or [None])[0]
    if legacy:
        return legacy.strip() or None
    return None


class LoginThrottle:
    """Small in-memory brute-force damper for the single admin login."""

    def __init__(self, max_attempts: int, window_seconds: int):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._attempts: Dict[str, Deque[float]] = {}

    def _prune(self, ip: str, now: float) -> Deque[float]:
        attempts = self._attempts.setdefault(ip, deque())
        cutoff = now - self.window_seconds
        while attempts and attempts[0] < cutoff:
            attempts.popleft()
        return attempts

    def is_blocked(self, ip: str) -> bool:
        now = time.monotonic()
        with self._lock:
            attempts = self._prune(ip, now)
            return len(attempts) >= self.max_attempts

    def record_failure(self, ip: str) -> None:
        now = time.monotonic()
        with self._lock:
            attempts = self._prune(ip, now)
            attempts.append(now)

    def reset(self, ip: str) -> None:
        with self._lock:
            self._attempts.pop(ip, None)
