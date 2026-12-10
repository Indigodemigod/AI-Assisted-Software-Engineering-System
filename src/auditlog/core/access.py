"""Shape rules for "someone accessed client account data" events (Scenario C).

Pure functions only: no I/O, no framework. The service layer calls
:func:`validate_access_event` and turns a :class:`ValueError` into an HTTP 422.

The event reuses the normal audit record, so it is hashed and verified like any other. What this
module adds is a *fixed shape*, so a regulator can rely on the fields being present and sane.
"""

from __future__ import annotations

from typing import Any

ACCOUNT_DATA_ACCESSED = "ACCOUNT_DATA_ACCESSED"
ACCOUNT_RESOURCE_TYPE = "ACCOUNT"

ACCESS_TYPES = frozenset({"VIEW", "SEARCH", "EXPORT"})

# payload keys: accessType is required, the rest are optional. Anything else is rejected so the
# shape stays predictable (and nobody smuggles client values into the log under a new key).
REQUIRED_KEYS = frozenset({"accessType"})
OPTIONAL_KEYS = frozenset({"fields", "purpose", "channel"})

MAX_FIELDS = 100
MAX_FIELD_NAME_LENGTH = 100
MAX_PURPOSE_LENGTH = 500
MAX_CHANNEL_LENGTH = 100


def validate_access_event(resource_type: str, payload: dict[str, Any]) -> None:
    """Raise ``ValueError`` (client-safe message) if this is not a valid access event."""
    if resource_type != ACCOUNT_RESOURCE_TYPE:
        raise ValueError(
            f"{ACCOUNT_DATA_ACCESSED} events must have resourceType '{ACCOUNT_RESOURCE_TYPE}'"
        )

    missing = sorted(REQUIRED_KEYS - payload.keys())
    if missing:
        raise ValueError(f"payload is missing required field(s): {', '.join(missing)}")

    unknown = sorted(payload.keys() - REQUIRED_KEYS - OPTIONAL_KEYS)
    if unknown:
        allowed = ", ".join(sorted(REQUIRED_KEYS | OPTIONAL_KEYS))
        raise ValueError(f"unknown payload field(s): {', '.join(unknown)} (allowed: {allowed})")

    access_type = payload["accessType"]
    if not isinstance(access_type, str) or access_type not in ACCESS_TYPES:
        raise ValueError(f"accessType must be one of {', '.join(sorted(ACCESS_TYPES))}")

    if "fields" in payload:
        _validate_fields(payload["fields"])
    if "purpose" in payload:
        _validate_text("purpose", payload["purpose"], MAX_PURPOSE_LENGTH)
    if "channel" in payload:
        _validate_text("channel", payload["channel"], MAX_CHANNEL_LENGTH)


def has_purpose(payload: dict[str, Any]) -> bool:
    """True if the access event states a reason. Used by the report (Scenario C, step 4)."""
    purpose = payload.get("purpose")
    return isinstance(purpose, str) and bool(purpose.strip())


def _validate_fields(value: Any) -> None:
    if not isinstance(value, list):
        raise ValueError("fields must be a list of field names")
    if len(value) > MAX_FIELDS:
        raise ValueError(f"fields may contain at most {MAX_FIELDS} names")
    for name in value:
        if not isinstance(name, str) or not name.strip() or len(name) > MAX_FIELD_NAME_LENGTH:
            raise ValueError(
                f"each entry in fields must be a non-empty string of at most "
                f"{MAX_FIELD_NAME_LENGTH} characters (names only, never values)"
            )


def _validate_text(name: str, value: Any, max_length: int) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string (omit it if there is none)")
    if len(value) > max_length:
        raise ValueError(f"{name} must be at most {max_length} characters")
