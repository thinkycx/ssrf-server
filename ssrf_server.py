#!/usr/bin/env python3
"""Entrypoint for SSRF Signal.

Example:
    SSRF_ADMIN_PASSWORD='choose-a-long-password' python3 ssrf_server.py
"""

from __future__ import annotations

import sys

from ssrf.app import main
from ssrf.constants import APP_VERSION


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] in {"--version", "-V"}:
        print(APP_VERSION)
        raise SystemExit(0)
    main()
