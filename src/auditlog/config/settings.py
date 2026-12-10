"""Application configuration, read from environment variables.

* ``AUDIT_DB_PATH``        - path of the SQLite file (default ``auditlog.db``)
* ``AUDIT_HMAC_KEY``       - optional secret; if set, hashes are HMAC-SHA-256 keyed
* ``AUDIT_RETENTION_DAYS`` - default retention window for the archive endpoint
* ``AUDIT_ADMIN_TOKEN``    - token required in the ``X-Admin-Token`` header for the redaction and
                             retention endpoints. If unset those endpoints are refused.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

DEFAULT_DB_PATH = "auditlog.db"


@dataclass(frozen=True)
class Settings:
    db_path: str = DEFAULT_DB_PATH
    hmac_key: bytes | None = None
    retention_days: int | None = None
    admin_token: str | None = None

    @classmethod
    def from_env(cls) -> Settings:
        key = os.environ.get("AUDIT_HMAC_KEY")
        days = os.environ.get("AUDIT_RETENTION_DAYS")
        return cls(
            db_path=os.environ.get("AUDIT_DB_PATH", DEFAULT_DB_PATH),
            hmac_key=key.encode("utf-8") if key else None,
            retention_days=int(days) if days else None,
            admin_token=os.environ.get("AUDIT_ADMIN_TOKEN") or None,
        )
