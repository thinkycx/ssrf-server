"""Small, dependency-free helpers shared by capture, storage and the API."""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import time
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Iterable, List, Optional, Sequence, Tuple

from .constants import MAX_TAG_LENGTH

TAG_RE = re.compile(r"^[\w.:-]{1,%d}$" % MAX_TAG_LENGTH, re.UNICODE)
HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


def now_ms() -> int:
    return int(time.time() * 1000)


def ms_to_iso(value_ms: Optional[int]) -> Optional[str]:
    if value_ms is None:
        return None
    return (
        datetime.fromtimestamp(value_ms / 1000.0, tz=timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def parse_time_param(value: str) -> int:
    """Parse an API time parameter.

    Accepts Unix timestamps (seconds or milliseconds) or ISO-8601 strings.
    Naive ISO dates are interpreted as UTC so API behavior does not depend on
    the server's local timezone.
    """
    text = str(value).strip()
    if not text:
        raise ValueError("empty time value")
    try:
        number = float(text)
    except ValueError:
        number = None
    if number is not None:
        if number < 0:
            raise ValueError("negative time value")
        if number < 10**11:
            number *= 1000
        return int(number)

    normalized = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError("invalid ISO-8601 time") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp() * 1000)


def legacy_iso_to_ms(value: str) -> int:
    """Parse timestamps written by the old service.

    The legacy code used ``datetime.now().isoformat()`` without a timezone.
    Those values are local wall-clock times on the receiver host.  Treat naive
    values as local time so migrated records keep their original meaning.
    """
    normalized = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        parsed = parsed.astimezone()  # attach the host's local timezone
    return int(parsed.timestamp() * 1000)


def header_values(headers: Sequence[Sequence[str]], name: str) -> List[str]:
    wanted = name.lower()
    values: List[str] = []
    for pair in headers or ():
        if not pair or len(pair) < 2:
            continue
        key, value = pair[0], pair[1]
        if str(key).lower() == wanted:
            values.append(str(value))
    return values


def header_first(headers: Sequence[Sequence[str]], name: str) -> Optional[str]:
    values = header_values(headers, name)
    return values[0] if values else None


def headers_as_pairs(headers: Any) -> List[List[str]]:
    """Normalize message headers / dicts into a JSON-friendly list of pairs."""
    if not headers:
        return []
    if isinstance(headers, dict):
        return [[str(k), str(v)] for k, v in headers.items()]
    if isinstance(headers, (list, tuple)):
        pairs = []
        for pair in headers:
            if isinstance(pair, (list, tuple)) and len(pair) >= 2:
                pairs.append([str(pair[0]), str(pair[1])])
        return pairs
    pairs = []
    try:
        iterator = headers.items()
    except AttributeError:
        return pairs
    for key, value in iterator:
        pairs.append([str(key), str(value)])
    return pairs


def headers_as_dict(headers: Sequence[Sequence[str]]) -> dict:
    result = {}
    for pair in headers or ():
        if pair and len(pair) >= 2:
            result[str(pair[0])] = str(pair[1])
    return result


def header_pairs_within_limit(
    headers: Sequence[Sequence[str]], max_bytes: int
) -> Tuple[List[List[str]], bool]:
    """Keep complete header pairs up to a serialized-size budget."""
    kept: List[List[str]] = []
    total = 2
    truncated = False
    for name, value in headers_as_pairs(headers):
        piece = json.dumps([name, value], ensure_ascii=False).encode("utf-8")
        extra = len(piece) + (2 if kept else 0)
        if total + extra > max_bytes:
            truncated = True
            break
        kept.append([name, value])
        total += extra
    # If the very first header does not fit, keep a truncated version of it.
    if not kept and headers:
        first = headers_as_pairs(headers)[0]
        kept = [[first[0][:128], first[1][: max(0, max_bytes - 256)]]]
        truncated = True
    return kept, truncated


def _valid_ip_candidate(candidate: str) -> Optional[str]:
    text = candidate.strip().strip('"').strip("'")
    if not text or text.lower() == "unknown":
        return None
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    elif text.count(":") == 1 and "." in text:
        # IPv4 with an explicitly attached port.
        host, _port = text.rsplit(":", 1)
        if host.count(".") == 3:
            text = host
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def parse_networks(values: Iterable[str]) -> Tuple[ipaddress._BaseNetwork, ...]:
    networks = []
    for value in values or ():
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            continue
    return tuple(networks)


def resolve_client_ip(
    remote_ip: str,
    headers: Sequence[Sequence[str]],
    *,
    trust_forwarded: bool = True,
    trusted_proxies: Iterable[str] = (),
) -> Tuple[str, Optional[str]]:
    """Return (effective client IP, raw forwarded header value).

    Forwarded headers are only honoured when ``trust_forwarded`` is enabled and
    the TCP peer matches the optional trusted-proxy allowlist.  The raw TCP
    peer is always stored separately as ``remote_ip``.
    """
    raw_forwarded = ", ".join(header_values(headers, "x-forwarded-for")) or None
    if not raw_forwarded:
        raw_forwarded = header_first(headers, "x-real-ip")
    if not trust_forwarded:
        return remote_ip, raw_forwarded

    networks = parse_networks(trusted_proxies)
    if networks:
        try:
            peer = ipaddress.ip_address(remote_ip)
        except ValueError:
            return remote_ip, raw_forwarded
        if not any(peer in network for network in networks):
            return remote_ip, raw_forwarded

    candidates: List[str] = []
    for value in header_values(headers, "x-forwarded-for"):
        candidates.extend(value.split(","))
    candidates.extend(header_values(headers, "x-real-ip"))
    for candidate in candidates:
        normalized = _valid_ip_candidate(candidate)
        if normalized:
            return normalized, raw_forwarded
    return remote_ip, raw_forwarded


def clean_tag(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    tag = str(value).strip()
    if not tag:
        return None
    if len(tag) > MAX_TAG_LENGTH:
        tag = tag[:MAX_TAG_LENGTH]
    if not TAG_RE.match(tag):
        return None
    return tag


def extract_request_tag(
    path: str, query_string: str, headers: Sequence[Sequence[str]]
) -> Optional[str]:
    """Extract the probe tag.

    Precedence: ``?tag=`` > ``X-SSRF-Tag`` / ``X-Tag`` > ``/t/<tag>/...``.
    """
    try:
        params = urllib.parse.parse_qs(query_string or "", keep_blank_values=False)
    except Exception:
        params = {}
    for value in params.get("tag", []):
        tag = clean_tag(value)
        if tag:
            return tag
    for name in ("x-ssrf-tag", "x-tag"):
        for value in header_values(headers, name):
            tag = clean_tag(value)
            if tag:
                return tag
    try:
        segments = [urllib.parse.unquote(part) for part in (path or "").split("/")]
    except Exception:
        segments = []
    if len(segments) >= 3 and segments[1] == "t":
        tag = clean_tag(segments[2])
        if tag:
            return tag
    return None


def escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def like_pattern(value: str) -> str:
    return "%" + escape_like(value) + "%"


def ip_in_cidr(value: Optional[str], cidr: Optional[str]) -> int:
    """SQLite UDF: is IP in CIDR? Returns 1/0 and tolerates malformed input."""
    if not value or not cidr:
        return 0
    try:
        address = ipaddress.ip_address(str(value))
        network = ipaddress.ip_network(str(cidr), strict=False)
    except ValueError:
        return 0
    try:
        return 1 if address in network else 0
    except TypeError:
        return 0



def validate_response_text(value: object, name: str, max_length: int) -> str:
    """Validate configurable response contract strings.

    The values are emitted both in JSON and in HTTP response headers, so keep
    them printable ASCII and single-line.
    """
    if value is None:
        raise ValueError(f"{name} is required")
    text = str(value).strip()
    if not text:
        raise ValueError(f"{name} must not be empty")
    if len(text) > max_length:
        raise ValueError(f"{name} must be <= {max_length} characters")
    if any(ord(character) < 32 or ord(character) > 126 for character in text):
        raise ValueError(f"{name} must contain printable ASCII only")
    return text


def extract_tcp_fields(raw: bytes) -> Tuple[Optional[str], str, str]:
    """Best-effort tag/path extraction from a raw TCP or gopher payload.

    Gopher clients normally send a selector followed by CRLF.  We treat the
    first non-empty line like an HTTP request target (``?tag=``,
    ``/t/<tag>/...``) so the same tag conventions are usable over TCP.
    """
    if not raw:
        return None, "", ""
    text = raw[:4096].decode("utf-8", errors="replace")
    first = ""
    for line in text.splitlines():
        if line.strip():
            first = line.strip()
            break
    if not first:
        return None, "", ""
    try:
        parts = urllib.parse.urlsplit(first)
        path = parts.path or first.split("?", 1)[0]
        query = parts.query
    except Exception:
        path, query = first.split("?", 1)[0], ""
    path = "".join(character if character.isprintable() else "?" for character in path)[:512]
    query = "".join(character if character.isprintable() else "?" for character in query)[:1024]
    tag = extract_request_tag(path, query, [])
    if not tag:
        match = re.search(r"(?:^|[?&;\s])tag=([\w.:-]{1,%d})" % MAX_TAG_LENGTH, first, re.UNICODE)
        if match:
            tag = clean_tag(match.group(1))
    return tag, path, query

def validate_ip_or_cidr(value: str) -> Tuple[str, bool]:
    """Return (normalized value, is_cidr) or raise ValueError."""
    text = str(value).strip()
    if not text:
        raise ValueError("empty IP")
    if "/" in text:
        network = ipaddress.ip_network(text, strict=False)
        return str(network), True
    address = ipaddress.ip_address(text)
    return str(address), False


def decode_body(raw: bytes, truncated: bool = False) -> Tuple[str, str]:
    """Store text bodies as UTF-8 and binary bodies as base64."""
    if not raw:
        return "", "text"
    if b"\x00" not in raw:
        try:
            return raw.decode("utf-8"), "text"
        except UnicodeDecodeError:
            pass
    return base64.b64encode(raw).decode("ascii"), "base64"


def parse_query_pairs(query_string: str) -> List[List[str]]:
    try:
        return [
            [k, v]
            for k, v in urllib.parse.parse_qsl(
                query_string or "", keep_blank_values=True
            )
        ]
    except Exception:
        return []


def safe_header_name(name: str) -> bool:
    return bool(HEADER_NAME_RE.match(str(name)))


def compact_text(value: Optional[str], limit: int = 500) -> str:
    text = str(value or "").replace("\n", " ").replace("\r", " ")
    if len(text) > limit:
        return text[: limit - 1] + "…"
    return text


def parse_json_object(value: Any) -> dict:
    if isinstance(value, dict):
        return value
    if not value:
        return {}
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def json_loads_or(value: Any, default: Any) -> Any:
    if value is None:
        return default
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def is_valid_status(value: str) -> bool:
    from .constants import TRIAGE_STATUSES

    return value in TRIAGE_STATUSES


def is_valid_scope(value: str) -> bool:
    from .constants import TOKEN_SCOPES

    return value in TOKEN_SCOPES


def truncate(value: Optional[str], limit: int) -> Optional[str]:
    if value is None:
        return None
    if len(value) <= limit:
        return value
    return value[:limit]
