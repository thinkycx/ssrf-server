"""Structured application logging and the read-only log viewer helpers."""

from __future__ import annotations

import json
import logging
import logging.handlers
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .util import ms_to_iso

LOG_FILE_RE = re.compile(r"^app\.log(?:\.\d+)?$")
RESERVED_RECORD_ATTRS = {
    "args",
    "asctime",
    "created",
    "exc_info",
    "exc_text",
    "filename",
    "funcName",
    "levelname",
    "levelno",
    "lineno",
    "module",
    "msecs",
    "message",
    "msg",
    "name",
    "pathname",
    "process",
    "processName",
    "relativeCreated",
    "stack_info",
    "thread",
    "threadName",
    "taskName",
}
LEVEL_ORDER = {
    "DEBUG": 10,
    "INFO": 20,
    "WARNING": 30,
    "ERROR": 40,
    "CRITICAL": 50,
}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: Dict[str, Any] = {
            "ts": ms_to_iso(int(record.created * 1000)),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key in RESERVED_RECORD_ATTRS or key.startswith("_"):
                continue
            payload.setdefault(key, value)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def setup_logging(config) -> logging.Logger:
    log_dir = Path(config.log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    try:
        log_dir.chmod(0o700)
    except OSError:
        pass

    logger = logging.getLogger("ssrf")
    logger.setLevel(getattr(logging, config.log_level, logging.INFO))
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass

    file_handler = logging.handlers.RotatingFileHandler(
        str(config.log_path),
        maxBytes=config.log_max_bytes,
        backupCount=config.log_backups,
        encoding="utf-8",
    )
    file_handler.setFormatter(JsonFormatter())
    try:
        Path(config.log_path).chmod(0o600)
    except OSError:
        pass
    logger.addHandler(file_handler)

    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)-8s %(name)s %(message)s")
    )
    logger.addHandler(console)
    return logger


def list_log_files(config) -> List[Dict[str, Any]]:
    log_dir = Path(config.log_dir)
    if not log_dir.exists():
        return []
    files = []
    for path in log_dir.iterdir():
        if not path.is_file() or not LOG_FILE_RE.match(path.name):
            continue
        try:
            stat = path.stat()
        except OSError:
            continue
        files.append(
            {
                "name": path.name,
                "size": stat.st_size,
                "modified_at": int(stat.st_mtime * 1000),
            }
        )
    files.sort(key=lambda item: (item["name"] != "app.log", item["name"]))
    return files


def _parse_line(line: str) -> Dict[str, Any]:
    raw = line.rstrip("\n")
    try:
        entry = json.loads(raw)
        if not isinstance(entry, dict):
            raise ValueError("not an object")
        entry.setdefault("ts", None)
        entry.setdefault("level", "INFO")
        entry.setdefault("logger", "ssrf")
        entry.setdefault("message", "")
        entry["raw"] = raw
        return entry
    except Exception:
        return {
            "ts": None,
            "level": "INFO",
            "logger": "legacy",
            "message": raw,
            "raw": raw,
        }


def read_log_entries(
    config,
    *,
    file_name: str = "app.log",
    min_level: Optional[str] = None,
    query: Optional[str] = None,
    limit: int = 200,
    offset: int = 0,
) -> Dict[str, Any]:
    files = list_log_files(config)
    if not LOG_FILE_RE.match(file_name or ""):
        raise ValueError("invalid log file name")
    path = Path(config.log_dir) / file_name
    if not path.is_file():
        raise FileNotFoundError(file_name)

    threshold = LEVEL_ORDER.get((min_level or "DEBUG").upper(), 0)
    needle = (query or "").lower()
    entries: List[Dict[str, Any]] = []
    # The files are rotated at a few megabytes, so a bounded read is cheap.
    max_lines = 200000
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not line.strip():
                continue
            entry = _parse_line(line)
            if LEVEL_ORDER.get(str(entry.get("level", "INFO")).upper(), 0) < threshold:
                continue
            if needle and needle not in json.dumps(entry, ensure_ascii=False, default=str).lower():
                continue
            entries.append(entry)
            if len(entries) > max_lines:
                entries.pop(0)
    total = len(entries)
    if offset < 0:
        offset = 0
    end = max(0, total - offset)
    start = max(0, end - max(1, limit))
    page = entries[start:end]
    return {
        "file": file_name,
        "files": files,
        "entries": page,
        "total": total,
        "offset": offset,
        "limit": limit,
        "has_more": offset + limit < total,
    }
