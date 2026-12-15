"""Shared constants for the SSRF receiver."""

APP_NAME = "SSRF Signal"
APP_SLUG = "ssrf-signal"
APP_VERSION = "2.0.0"

# This is part of the public probe contract. Keep it stable.
DEFAULT_RESPONSE_TAG = "ssrf-response-marker"
DEFAULT_RESPONSE_MESSAGE = "SSRF test received"

TRIAGE_STATUSES = ("new", "interesting", "confirmed", "false_positive", "ignored")
DEFAULT_TRIAGE_STATUS = "new"

# API-token scopes. "read" always allows searching; "triage" also allows
# updating the review status / note of matching requests.
TOKEN_SCOPES = ("read", "triage")

MAX_TAG_LENGTH = 64
MAX_NOTE_LENGTH = 5000
MAX_TOKEN_NAME_LENGTH = 80
MAX_TOKEN_LIFETIME_DAYS = 3650

# A reserved prefix keeps the admin console out of the SSRF capture space.
DEFAULT_ADMIN_PREFIX = "/__ssrf"
