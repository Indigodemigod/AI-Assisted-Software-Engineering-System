"""Token matching and parsing for the writer / auditor / admin roles (pure, no I/O).

Tokens are compared in constant time so response timing does not leak how many leading characters
of a guess were right.
"""

from __future__ import annotations

import hmac
from collections.abc import Mapping


def token_matches(expected: str, presented: str | None) -> bool:
    """True if ``presented`` equals ``expected`` (constant-time)."""
    if presented is None:
        return False
    return hmac.compare_digest(presented.encode("utf-8"), expected.encode("utf-8"))


def find_auditor(tokens: Mapping[str, str], presented: str | None) -> str | None:
    """Return the name of the auditor that owns ``presented``, or ``None``.

    Every configured token is compared (no early exit) so timing does not reveal which entry
    matched or how many auditors exist.
    """
    found: str | None = None
    for name, expected in tokens.items():
        if token_matches(expected, presented):
            found = name
    return found


def parse_auditor_tokens(raw: str | None) -> dict[str, str]:
    """Parse ``"name:token,name:token"`` into ``{name: token}``.

    Misconfiguration raises ``ValueError`` at startup instead of silently disabling a role.
    Error messages never echo a token value.
    """
    result: dict[str, str] = {}
    if not raw:
        return result
    for position, entry in enumerate(raw.split(","), start=1):
        entry = entry.strip()
        if not entry:
            continue
        name, separator, token = entry.partition(":")
        name, token = name.strip(), token.strip()
        if not separator or not name or not token:
            raise ValueError(f"AUDIT_AUDITOR_TOKENS entry {position} must look like name:token")
        if name in result:
            raise ValueError(f"AUDIT_AUDITOR_TOKENS lists the name '{name}' twice")
        if token in result.values():
            raise ValueError(
                f"AUDIT_AUDITOR_TOKENS entry {position} reuses another auditor's token; "
                "each auditor needs their own so the report can say who ran it"
            )
        result[name] = token
    return result
