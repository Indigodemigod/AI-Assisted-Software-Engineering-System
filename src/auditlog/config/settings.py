"""Application configuration, read from environment variables.

* ``AUDIT_DB_PATH``         - path of the SQLite file (default ``auditlog.db``)
* ``AUDIT_HMAC_KEY``        - optional secret; if set, hashes are HMAC-SHA-256 keyed
* ``AUDIT_RETENTION_DAYS``  - default retention window for the archive endpoint
* ``AUDIT_ADMIN_TOKEN``     - ``X-Admin-Token`` for redaction and retention
* ``AUDIT_WRITER_TOKEN``    - ``X-Writer-Token`` for ``POST /audit/events`` (the systems that
                              report events)
* ``AUDIT_AUDITOR_TOKENS``  - ``name:token,name:token``; each auditor/regulator sends their own
                              token in ``X-Auditor-Token`` to query, export and run reports

Every role fails closed: if its variable is not set, its endpoints are refused.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field

from auditlog.core.auth import parse_auditor_tokens

DEFAULT_DB_PATH = "auditlog.db"


@dataclass(frozen=True)
class Settings:
    db_path: str = DEFAULT_DB_PATH
    hmac_key: bytes | None = None
    retention_days: int | None = None
    admin_token: str | None = None
    writer_token: str | None = None
    auditor_tokens: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # One token must not serve two roles, otherwise "writer" access could quietly double as
        # "admin" or "auditor" access if someone reuses a secret.
        tokens = [self.admin_token, self.writer_token, *self.auditor_tokens.values()]
        configured = [t for t in tokens if t]
        if len(configured) != len(set(configured)):
            raise ValueError("the admin, writer and auditor tokens must all be different")

    @classmethod
    def from_env(cls) -> Settings:
        key = os.environ.get("AUDIT_HMAC_KEY")
        days = os.environ.get("AUDIT_RETENTION_DAYS")
        return cls(
            db_path=os.environ.get("AUDIT_DB_PATH", DEFAULT_DB_PATH),
            hmac_key=key.encode("utf-8") if key else None,
            retention_days=int(days) if days else None,
            admin_token=os.environ.get("AUDIT_ADMIN_TOKEN") or None,
            writer_token=os.environ.get("AUDIT_WRITER_TOKEN") or None,
            auditor_tokens=parse_auditor_tokens(os.environ.get("AUDIT_AUDITOR_TOKENS")),
        )
