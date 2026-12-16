#!/usr/bin/env python3
"""ssrfctl - small CLI for SSRF Signal's capture/search API.

Zero third-party dependencies. Configuration is loaded like the internal
bas-hub-cli skill (config.<env>.json / config.local.json / config.json), with
environment variables taking precedence.
"""

from __future__ import annotations

import argparse
import base64
import csv
import json
import os
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

__version__ = "0.2.0"
SKILL_DIR = Path(__file__).resolve().parent.parent
USER_CONFIG = Path.home() / ".config" / "ssrf-signal" / "config.json"
SECRET_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
}
STATUSES = ["new", "interesting", "confirmed", "false_positive", "ignored"]
TRANSPORTS = ["http", "tcp"]


class CliError(Exception):
    def __init__(self, message: str, hint: str = ""):
        super().__init__(message)
        self.hint = hint


def jprint(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2))


def shorten(value: Any, limit: int) -> str:
    text = "" if value is None else str(value)
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    return text[: max(1, limit - 1)] + "…"


def fmt_time(value: Any) -> str:
    if value in (None, ""):
        return "-"
    try:
        if isinstance(value, (int, float)):
            dt = datetime.fromtimestamp(float(value) / 1000.0)
        else:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone()
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return str(value)


def fmt_bytes(value: Any) -> str:
    try:
        size = float(value)
    except (TypeError, ValueError):
        return "-"
    for unit in ("B", "KB", "MB", "GB"):
        if abs(size) < 1024 or unit == "GB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024
    return "-"


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _config_search(explicit: Optional[str]) -> Tuple[Optional[Path], List[Path]]:
    searched: List[Path] = []

    def check(path: Path) -> Optional[Path]:
        searched.append(path)
        return path if path.is_file() else None

    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_file():
            raise CliError(f"config file not found: {path}")
        return path, [path]

    env_path = os.environ.get("SSRF_SIGNAL_CONFIG")
    if env_path:
        path = Path(env_path).expanduser()
        if not path.is_file():
            raise CliError(f"SSRF_SIGNAL_CONFIG points to missing file: {path}")
        return path, [path]

    env_name = os.environ.get("SSRF_SIGNAL_ENV") or os.environ.get("SKILL_ENV")
    candidates: List[Path] = []
    if env_name:
        candidates.append(SKILL_DIR / f"config.{env_name}.json")
    candidates.extend(
        [
            SKILL_DIR / "config.local.json",
            SKILL_DIR / "config.json",
            USER_CONFIG,
        ]
    )
    for candidate in candidates:
        found = check(candidate)
        if found:
            return found, searched
    return None, searched


def load_config(explicit: Optional[str]) -> Dict[str, Any]:
    path, searched = _config_search(explicit)
    if path is None:
        listing = "\n".join(f"  - {item}" for item in searched)
        raise CliError(
            "no SSRF Signal config found",
            f"searched:\n{listing}\nCreate one from config.example.json, or set SSRF_SIGNAL_CONFIG.",
        )
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise CliError(f"failed to read config {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise CliError(f"config must be a JSON object: {path}")

    server = os.environ.get("SSRF_SIGNAL_SERVER") or raw.get("server") or raw.get("base_url")
    if not server:
        raise CliError(f"config is missing 'server': {path}")
    server = str(server).rstrip("/")
    prefix = (
        os.environ.get("SSRF_SIGNAL_ADMIN_PREFIX")
        or raw.get("admin_prefix")
        or raw.get("prefix")
        or "/__ssrf"
    )
    prefix = "/" + str(prefix).strip("/")
    token = os.environ.get("SSRF_SIGNAL_TOKEN") or raw.get("token") or raw.get("api_token") or ""
    timeout_raw = os.environ.get("SSRF_SIGNAL_TIMEOUT") or raw.get("timeout") or 15
    try:
        timeout = float(timeout_raw)
    except (TypeError, ValueError):
        timeout = 15.0
    insecure_raw = os.environ.get("SSRF_SIGNAL_INSECURE")
    insecure = _truthy(insecure_raw) if insecure_raw is not None else _truthy(raw.get("insecure", False))
    tcp_port = os.environ.get("SSRF_SIGNAL_TCP_PORT") or raw.get("tcp_port", 8880)
    try:
        tcp_port = int(tcp_port)
    except (TypeError, ValueError):
        tcp_port = 8880
    tcp_host = os.environ.get("SSRF_SIGNAL_TCP_HOST") or raw.get("tcp_host") or ""
    tcp_host = str(tcp_host).strip()
    return {
        "server": server,
        "admin_prefix": prefix,
        "token": str(token),
        "timeout": timeout,
        "insecure": insecure,
        "tcp_port": tcp_port,
        "tcp_host": tcp_host,
        "config_path": str(path),
    }


class Api:
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.server = config["server"]
        self.prefix = config["admin_prefix"]
        self.token = config["token"]
        self.timeout = config["timeout"]
        context = ssl._create_unverified_context() if config["insecure"] else ssl.create_default_context()
        self.context = context
        self.user_agent = f"ssrfctl/{__version__}"

    def _url(self, path: str, params: Optional[Dict[str, Any]] = None) -> str:
        url = self.server + path
        if params:
            query = urllib.parse.urlencode(
                {key: value for key, value in params.items() if value not in (None, "")}
            )
            if query:
                url += ("&" if "?" in url else "?") + query
        return url

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        body: Optional[Dict[str, Any]] = None,
        auth: bool = True,
        decode: bool = True,
    ) -> Any:
        url = self._url(path, params)
        data = None
        headers = {
            "Accept": "application/json",
            "User-Agent": self.user_agent,
        }
        if auth:
            if not self.token:
                raise CliError(
                    "no API token configured",
                    "Create a token in the SSRF Signal console (访问令牌), then put it in config.json as \"token\".",
                )
            headers["Authorization"] = "Bearer " + self.token
        if body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout, context=self.context) as response:
                payload = response.read()
                if not decode:
                    return payload
                try:
                    return json.loads(payload.decode("utf-8"))
                except Exception as exc:
                    raise CliError(
                        f"server returned non-JSON response from {url}",
                        payload[:500].decode("utf-8", "replace"),
                    ) from exc
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            message = raw.decode("utf-8", "replace")
            code = ""
            try:
                parsed = json.loads(message)
                error = parsed.get("error") or {}
                code = str(error.get("code") or "")
                message = str(error.get("message") or message)
            except Exception:
                message = message[:500]
            hint = ""
            if exc.code == 401:
                hint = "Check that the API token exists, is not expired/revoked, and is configured in the active config file."
            elif exc.code == 403:
                hint = "The token needs the required scope (read/triage) and matching tag scope."
            elif exc.code == 404:
                hint = "Check the request id and the configured admin prefix."
            elif exc.code == 429:
                hint = "Wait before retrying; the server is rate limiting login attempts."
            raise CliError(f"HTTP {exc.code} {code}: {message}", hint) from exc
        except urllib.error.URLError as exc:
            raise CliError(f"cannot reach {self.server}: {exc.reason}") from exc
        except socket.timeout as exc:
            raise CliError(f"request timed out after {self.timeout:g}s") from exc

    # --- API helpers -------------------------------------------------
    def health(self) -> Dict[str, Any]:
        return self.request("GET", self.prefix + "/health", auth=False)

    def list_requests(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return self.request("GET", self.prefix + "/api/v1/requests", params=params)

    def get_request(self, request_id: int) -> Dict[str, Any]:
        return self.request("GET", self.prefix + f"/api/v1/requests/{request_id}")

    def triage(self, request_id: int, body: Dict[str, Any]) -> Dict[str, Any]:
        return self.request("PATCH", self.prefix + f"/api/v1/requests/{request_id}", body=body)

    def stats(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return self.request("GET", self.prefix + "/api/v1/stats", params=params)

    def export(self, params: Dict[str, Any]) -> bytes:
        return self.request("GET", self.prefix + "/api/v1/requests/export", params=params, decode=False)


def add_filter_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--tag", help="request tag (exact)")
    parser.add_argument("--ua", help="User-Agent contains")
    parser.add_argument("--ip", help="IP or CIDR")
    parser.add_argument("--ip-scope", choices=["client", "remote", "any"], help="IP scope")
    parser.add_argument("--from", dest="from_", help="from ISO-8601 or epoch")
    parser.add_argument("--to", dest="to_", help="to ISO-8601 or epoch")
    parser.add_argument("--method", help="HTTP method, or TCP")
    parser.add_argument("--transport", choices=TRANSPORTS, help="http or tcp")
    parser.add_argument("--status", choices=STATUSES, help="triage status")
    parser.add_argument("--path", dest="path_filter", help="path contains")
    parser.add_argument("--host", help="host contains")
    parser.add_argument("--q", help="keyword search")


def filter_params(args: argparse.Namespace) -> Dict[str, Any]:
    mapping = {
        "tag": getattr(args, "tag", None),
        "ua": getattr(args, "ua", None),
        "ip": getattr(args, "ip", None),
        "ip_scope": getattr(args, "ip_scope", None),
        "from": getattr(args, "from_", None),
        "to": getattr(args, "to_", None),
        "method": getattr(args, "method", None),
        "transport": getattr(args, "transport", None),
        "status": getattr(args, "status", None),
        "path": getattr(args, "path_filter", None),
        "host": getattr(args, "host", None),
        "q": getattr(args, "q", None),
    }
    return {key: value for key, value in mapping.items() if value not in (None, "")}


def print_request_table(items: List[Dict[str, Any]], total: int, limit: int, offset: int) -> None:
    if not items:
        print("No requests found.")
        return
    print(
        f"Total: {total} | showing {offset + 1}-{offset + len(items)}"
        f" | limit={limit} offset={offset}"
    )
    print(f"{'ID':>6}  {'TIME':<19}  {'METHOD':<6}  {'TAG':<18}  {'CLIENT IP':<15}  {'STATUS':<14}  PATH")
    print("-" * 116)
    for item in items:
        method = str(item.get("method") or "-")
        transport = str(item.get("transport") or "http")
        method_label = method if transport != "tcp" else "TCP"
        path = str(item.get("path") or "/")
        query = str(item.get("query_string") or "")
        if query:
            path += "?" + query
        print(
            f"{str(item.get('id','-')):>6}  "
            f"{fmt_time(item.get('created_at_iso') or item.get('created_at')):<19}  "
            f"{method_label:<6}  "
            f"{shorten(item.get('tag') or '-', 18):<18}  "
            f"{shorten(item.get('client_ip') or '-', 15):<15}  "
            f"{shorten(item.get('status') or '-', 14):<14}  "
            f"{shorten(path, 56)}"
        )


def print_headers(headers: Any, show_secrets: bool) -> None:
    if not isinstance(headers, list) or not headers:
        print("  (no headers)")
        return
    for pair in headers:
        if not isinstance(pair, (list, tuple)) or len(pair) < 2:
            continue
        name, value = str(pair[0]), str(pair[1])
        if not show_secrets and name.lower() in SECRET_HEADERS:
            value = "*** masked (use --show-secrets to reveal) ***"
        print(f"  {name}: {shorten(value, 180)}")


def print_request_detail(request: Dict[str, Any], show_secrets: bool) -> None:
    print(f"id:                  {request.get('id')}")
    print(f"time:                {fmt_time(request.get('created_at_iso') or request.get('created_at'))}")
    print(f"method:              {request.get('method')}")
    print(f"transport:           {request.get('transport') or 'http'}")
    print(f"path:                {request.get('path')}")
    print(f"query:               {request.get('query_string') or '-'}")
    print(f"request tag:         {request.get('tag') or '-'}")
    print(f"status:              {request.get('status')}")
    print(f"note:                {request.get('note') or '-'}")
    print(f"client IP:           {request.get('client_ip')}")
    print(f"remote IP:           {request.get('remote_ip')}")
    print(f"forwarded for:       {request.get('forwarded_for') or '-'}")
    print(f"host:                {request.get('host') or '-'}")
    print(f"source port:         {request.get('source_port')}")
    print(f"user agent:          {request.get('user_agent') or '-'}")
    print(f"protocol:            {request.get('protocol') or '-'}")
    print(
        f"body:                {fmt_bytes(request.get('body_length'))}"
        f" truncated={request.get('body_truncated')}"
        f" encoding={request.get('body_encoding')}"
    )
    print("headers:")
    print_headers(request.get("headers"), show_secrets)
    params = request.get("query_params") or request.get("query") or []
    print("query params:")
    if isinstance(params, list) and params:
        for pair in params:
            if isinstance(pair, (list, tuple)) and len(pair) >= 2:
                print(f"  {pair[0]}: {shorten(pair[1], 180)}")
    else:
        print("  (none)")
    print("body:")
    body = request.get("body") or ""
    if body:
        text = str(body)
        if request.get("body_encoding") == "base64":
            try:
                text = base64.b64decode(text).decode("utf-8", "replace")
            except Exception:
                text = str(body)
        print("  " + shorten(text, 3000).replace("\n", "\n  "))
    else:
        print("  (empty)")


def _check_tcp(config: Dict[str, Any]) -> Dict[str, Any]:
    host = _tcp_host(config["server"], config["tcp_host"])
    port = int(config["tcp_port"])
    if port == 0:
        return {"ok": True, "skipped": True, "reason": "disabled", "host": host, "port": port}
    timeout = min(float(config["timeout"]), 3.0)
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"ok": True, "host": host, "port": port}
    except OSError as exc:
        return {"ok": False, "host": host, "port": port, "error": str(exc)}


def cmd_health(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    http_result: Dict[str, Any] = {"ok": False, "server": config["server"]}
    try:
        data = Api(config).health()
        http_result["ok"] = True
        for key in ("status", "version", "http_port", "tcp_port", "uptime_seconds", "time"):
            if key in data:
                http_result[key] = data[key]
    except CliError as exc:
        http_result["error"] = str(exc)
        if exc.hint:
            http_result["hint"] = exc.hint

    if args.skip_tcp:
        tcp_result: Dict[str, Any] = {"ok": True, "skipped": True, "reason": "skip requested"}
    else:
        tcp_result = _check_tcp(config)

    overall_ok = bool(http_result["ok"] and tcp_result.get("ok", False))
    if args.json:
        jprint(
            {
                "ok": overall_ok,
                "http": http_result,
                "tcp": tcp_result,
                "server": config["server"],
                "config": config["config_path"],
            }
        )
        return 0 if overall_ok else 2

    if http_result["ok"]:
        print(
            f"HTTP:       ok (status={http_result.get('status')}, "
            f"version={http_result.get('version')}, "
            f"http_port={http_result.get('http_port')})"
        )
    else:
        print(f"HTTP:       FAILED ({config['server']}): {http_result.get('error')}")
    if tcp_result.get("skipped"):
        print(f"TCP:        skipped ({tcp_result.get('reason', '')})")
    elif tcp_result.get("ok"):
        print(f"TCP:        ok ({tcp_result.get('host')}:{tcp_result.get('port')})")
    else:
        print(
            f"TCP:        FAILED ({tcp_result.get('host')}:{tcp_result.get('port')}): "
            f"{tcp_result.get('error')}"
        )
    if http_result["ok"]:
        print(f"uptime:     {http_result.get('uptime_seconds', 0)}s")
        print(f"http_port:  {http_result.get('http_port')}")
    print(f"server:     {config['server']}")
    print(f"tcp_host:   {tcp_result.get('host') or _tcp_host(config['server'], config['tcp_host'])}")
    print(f"tcp_port:   {config['tcp_port']}")
    print(f"config:     {config['config_path']}")
    return 0 if overall_ok else 2


def cmd_config(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    redacted = dict(config)
    redacted["token"] = "***configured***" if config["token"] else "(not configured)"
    if args.json:
        jprint(redacted)
        return 0
    print(f"config:       {config['config_path']}")
    print(f"server:       {config['server']}")
    print(f"admin_prefix: {config['admin_prefix']}")
    print(f"token:        {redacted['token']}")
    print(f"tcp_host:     {config['tcp_host'] or '(server host)'}")
    print(f"tcp_port:     {config['tcp_port']}")
    print(f"timeout:      {config['timeout']}s")
    print(f"insecure:     {config['insecure']}")
    print("profiles:     use SSRF_SIGNAL_ENV=<name> to select config.<name>.json")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    params = filter_params(args)
    params.update({"limit": args.limit, "offset": args.offset, "sort": args.sort})
    data = Api(config).list_requests(params)
    if args.json:
        jprint(data)
        return 0
    print_request_table(
        data.get("items") or [],
        int(data.get("total") or 0),
        int(data.get("limit") or args.limit),
        int(data.get("offset") or args.offset),
    )
    if data.get("has_more"):
        print("More records exist; increase --limit/--offset or narrow filters.")
    return 0


def cmd_get(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    data = Api(config).get_request(args.id)
    if args.json:
        jprint(data)
        return 0
    print_request_detail(data.get("request") or {}, args.show_secrets)
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    data = Api(config).stats(filter_params(args))
    if args.json:
        jprint(data)
        return 0
    print(f"total requests:   {data.get('total', 0)}")
    print(f"unique clients:   {data.get('unique_ips', 0)}")
    print(f"unique tag count: {data.get('unique_tags', 0)}")
    print(f"unique UA count:  {data.get('unique_uas', 0)}")
    print("transports:", json.dumps(data.get("transport_counts") or {}, ensure_ascii=False))
    print("statuses:  ", json.dumps(data.get("status_counts") or {}, ensure_ascii=False))
    print("methods:   ", json.dumps(data.get("method_counts") or {}, ensure_ascii=False))
    for key, label in (("top_tags", "top tags"), ("top_paths", "top paths"), ("top_ips", "top IPs")):
        rows = data.get(key) or []
        if rows:
            print(label + ":")
            for row in rows[:10]:
                print(f"  {shorten(row.get('value'), 72)}  ({row.get('count')})")
    return 0


def cmd_wait(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    api = Api(config)
    params = filter_params(args)
    params.update({"limit": 50, "offset": 0, "sort": "newest"})
    deadline = time.monotonic() + args.timeout
    last_error: Optional[str] = None
    while True:
        try:
            data = api.list_requests(params)
            items = data.get("items") or []
            if items:
                if args.json:
                    jprint(data)
                else:
                    print(f"FOUND {len(items)} matching request(s)")
                    print_request_table(items, int(data.get("total") or 0), int(data.get("limit") or 50), 0)
                return 0
            last_error = None
        except CliError as exc:
            last_error = str(exc)
        if time.monotonic() >= deadline:
            hint = (
                "wait only polls callbacks already captured; it does not send payload. "
                "Generate the URL, actually send it to the target (or curl/send-probe for a self-test), then wait/list."
            )
            if last_error:
                raise CliError(f"timed out after {args.timeout:g}s: {last_error}", hint)
            raise CliError(f"timed out after {args.timeout:g}s waiting for a matching callback", hint)
        time.sleep(max(0.2, args.interval))


def cmd_triage(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    body: Dict[str, Any] = {"status": args.status}
    if args.note is not None:
        body["note"] = args.note
    if args.tag is not None:
        body["tag"] = args.tag
    data = Api(config).triage(args.id, body)
    if args.json:
        jprint(data)
        return 0
    request = data.get("request") or {}
    print(f"updated request #{request.get('id', args.id)}")
    print(f"status: {request.get('status')}")
    print(f"tag:    {request.get('tag') or '-'}")
    print(f"note:   {request.get('note') or '-'}")
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    params = filter_params(args)
    params["format"] = args.format
    payload = Api(config).export(params)
    if args.output:
        target = Path(args.output).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
        print(f"exported {len(payload)} bytes to {target}")
    else:
        sys.stdout.buffer.write(payload)
        if not payload.endswith(b"\n"):
            sys.stdout.buffer.write(b"\n")
    return 0


def _server_parts(server: str) -> Tuple[str, str, int]:
    parsed = urllib.parse.urlsplit(server)
    host = parsed.hostname
    if not host:
        raise CliError(f"invalid server URL: {server}")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return parsed.scheme or "http", host, port


def _normalize_path(path: Optional[str]) -> str:
    path = path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return path


def _tcp_host(server: str, tcp_host: str = "") -> str:
    value = str(tcp_host or "").strip()
    if not value:
        _, host, _ = _server_parts(server)
        return host
    if "://" in value:
        parsed = urllib.parse.urlsplit(value)
        value = parsed.hostname or ""
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if not value:
        _, host, _ = _server_parts(server)
        return host
    return value


def build_probe_url(
    server: str,
    tag: Optional[str],
    *,
    url_id: Optional[str] = None,
    mode: str = "path",
    path: str = "/",
    transport: str = "http",
    tcp_port: int = 8880,
    tcp_host: str = "",
) -> str:
    path = _normalize_path(path)
    encoded_tag = urllib.parse.quote(str(tag), safe="") if tag else ""
    encoded_url_id = urllib.parse.quote(str(url_id or uuid.uuid4()), safe="")
    if transport == "tcp":
        host = _tcp_host(server, tcp_host)
        host_part = f"[{host}]" if ":" in host and not host.startswith("[") else host
        if mode == "path":
            prefix = f"/t/{encoded_tag}" if encoded_tag else ""
            selector = f"{prefix}/{encoded_url_id}{path}"
        else:
            selector = f"/{encoded_url_id}{path}"
            if encoded_tag:
                sep = "&" if "?" in path else "?"
                selector = f"{selector}{sep}tag={encoded_tag}"
        return f"gopher://{host_part}:{tcp_port}/_{selector}"
    base = server.rstrip("/")
    if mode == "query":
        url = f"{base}/{encoded_url_id}{path}"
        if encoded_tag:
            sep = "&" if "?" in path else "?"
            url = f"{url}{sep}tag={encoded_tag}"
        return url
    if not encoded_tag:
        return f"{base}/{encoded_url_id}{path}"
    return f"{base}/t/{encoded_tag}/{encoded_url_id}{path}"


def cmd_probe_url(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    url_id = args.url_id or str(uuid.uuid4())
    url = build_probe_url(
        config["server"],
        args.tag,
        url_id=url_id,
        mode=args.mode,
        path=args.path,
        transport=args.transport,
        tcp_port=args.tcp_port or config["tcp_port"],
        tcp_host=args.tcp_host or config["tcp_host"],
    )
    if args.json:
        jprint(
            {
                "transport": args.transport,
                "mode": args.mode,
                "tag": args.tag,
                "url_id": url_id,
                "url": url,
                "server": config["server"],
                "tcp_host": _tcp_host(config["server"], args.tcp_host or config["tcp_host"]),
                "tcp_port": args.tcp_port or config["tcp_port"],
            }
        )
    else:
        print(url)
    return 0


def cmd_send_probe(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    transport = args.transport
    url_id = args.url_id or str(uuid.uuid4())
    url = build_probe_url(
        config["server"],
        args.tag,
        url_id=url_id,
        mode=args.mode,
        path=args.path,
        transport=transport,
        tcp_port=args.tcp_port or config["tcp_port"],
        tcp_host=args.tcp_host or config["tcp_host"],
    )
    if transport == "tcp":
        host = _tcp_host(config["server"], args.tcp_host or config["tcp_host"])
        port = args.tcp_port or config["tcp_port"]
        path = _normalize_path(args.path)
        encoded_tag = urllib.parse.quote(str(args.tag), safe="") if args.tag else ""
        encoded_id = urllib.parse.quote(str(url_id), safe="")
        if args.mode == "path":
            prefix = f"/t/{encoded_tag}" if encoded_tag else ""
            payload = f"{prefix}/{encoded_id}{path}\r\n".encode()
        else:
            payload = f"/{encoded_id}{path}"
            if encoded_tag:
                sep = "&" if "?" in path else "?"
                payload = f"{payload}{sep}tag={encoded_tag}"
            payload = (payload + "\r\n").encode()
        try:
            with socket.create_connection((host, port), timeout=config["timeout"]) as sock:
                sock.sendall(payload)
        except OSError as exc:
            raise CliError(f"TCP probe failed to {host}:{port}: {exc}") from exc
        result = {
            "transport": "tcp",
            "target": f"{host}:{port}",
            "tag": args.tag,
            "url_id": url_id,
            "sent": True,
        }
        if args.json:
            jprint(result)
        else:
            print(f"PROBE_SENT tcp target={host}:{port} tag={args.tag or '-'} url_id={url_id}")
        return 0

    try:
        request = urllib.request.Request(
            url,
            headers={"Accept": "application/json", "User-Agent": f"ssrfctl/{__version__}"},
        )
        with urllib.request.urlopen(
            request,
            timeout=config["timeout"],
            context=ssl._create_unverified_context() if config["insecure"] else ssl.create_default_context(),
        ) as response:
            raw = response.read()
            response_payload = json.loads(raw.decode("utf-8"))
    except urllib.error.URLError as exc:
        raise CliError(f"HTTP probe failed to {url}: {exc.reason}") from exc
    except Exception as exc:
        raise CliError(f"HTTP probe failed to {url}: {exc}") from exc
    if args.json:
        jprint({"transport": "http", "url": url, "url_id": url_id, "response": response_payload})
    else:
        print(f"PROBE_OK id={response_payload.get('id')} tag={response_payload.get('request_tag') or '-'}")
        print(f"response-marker: {response_payload.get('response-marker')}")
        print(f"message:         {response_payload.get('message')}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ssrfctl",
        description="Query, test, and triage SSRF Signal callbacks.",
    )
    parser.add_argument("--config", help="config JSON path (overrides SSRF_SIGNAL_CONFIG)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("health", help="check HTTP + TCP connectivity (no token required)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--skip-tcp", action="store_true", help="skip TCP connectivity check")
    p.set_defaults(func=cmd_health)

    p = sub.add_parser("config", help="show effective config (token redacted)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_config)

    p = sub.add_parser("list", aliases=["search"], help="list/search captured requests")
    add_filter_args(p)
    p.add_argument("--sort", choices=["newest", "oldest"], default="newest")
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--offset", type=int, default=0)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("get", aliases=["detail"], help="show one request")
    p.add_argument("id", type=int)
    p.add_argument("--json", action="store_true")
    p.add_argument("--show-secrets", action="store_true", help="show cookie/auth header values")
    p.set_defaults(func=cmd_get)

    p = sub.add_parser("stats", help="show capture statistics")
    add_filter_args(p)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_stats)

    p = sub.add_parser("wait", help="poll until a matching callback appears (does NOT send payload)")
    add_filter_args(p)
    p.add_argument("--timeout", type=float, default=60.0)
    p.add_argument("--interval", type=float, default=2.0)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_wait)

    p = sub.add_parser("triage", aliases=["update"], help="update request status/note")
    p.add_argument("id", type=int)
    p.add_argument("--status", required=True, choices=STATUSES)
    p.add_argument("--note")
    p.add_argument("--tag")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_triage)

    p = sub.add_parser("export", help="export matching requests")
    add_filter_args(p)
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", help="write to file instead of stdout")
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("probe-url", aliases=["url"], help="generate a callback URL only (does NOT send)")
    p.add_argument("--tag", help="optional fixed semantic tag (no uuid)")
    p.add_argument("--url-id", help="optional URL random id; uuid4 by default")
    p.add_argument("--mode", choices=["path", "query"], default="path")
    p.add_argument("--path", default="/")
    p.add_argument("--transport", choices=TRANSPORTS, default="http")
    p.add_argument("--tcp-host", help="TCP host/IP override (for gateway deployments)")
    p.add_argument("--tcp-port", type=int)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_probe_url)

    p = sub.add_parser("send-probe", aliases=["send"], help="send a test probe to the receiver")
    p.add_argument("--tag", help="optional fixed semantic tag (no uuid)")
    p.add_argument("--url-id", help="optional URL random id; uuid4 by default")
    p.add_argument("--mode", choices=["path", "query"], default="path")
    p.add_argument("--path", default="/")
    p.add_argument("--transport", choices=TRANSPORTS, default="http")
    p.add_argument("--tcp-host", help="TCP host/IP override (for gateway deployments)")
    p.add_argument("--tcp-port", type=int)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_send_probe)

    p = sub.add_parser("version", help="show CLI version")
    p.set_defaults(func=lambda args: (print(f"ssrfctl {__version__}") or 0))
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except CliError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        if exc.hint:
            print(exc.hint, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("[INTERRUPTED]", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
