"""Application configuration, read from environment variables.

| Variable         | Meaning                                                   | Default       |
|------------------|-----------------------------------------------------------|---------------|
| AUDIT_DB_PATH    | path of the SQLite file                                   | auditlog.db   |
| AUDIT_HMAC_KEY   | optional secret; if set, hashes are HMAC-SHA-256 keyed    | (unset)       |
"""

from __future__ import annotations

import os
from dataclasses import dataclass

DEFAULT_DB_PATH = "auditlog.db"


@dataclass(frozen=True)
class Settings:
    db_path: str = DEFAULT_DB_PATH
    hmac_key: bytes | None = None

    @classmethod
    def from_env(cls) -> Settings:
        key = os.environ.get("AUDIT_HMAC_KEY")
        return cls(
            db_path=os.environ.get("AUDIT_DB_PATH", DEFAULT_DB_PATH),
            hmac_key=key.encode("utf-8") if key else None,
        )
