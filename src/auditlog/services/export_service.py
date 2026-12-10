r"""Bulk export: a self-contained, independently verifiable bundle.

A bundle contains

* ``records``  - every matching record (live and archived) with its hash, ``prevHash``,
                 salted commitments and, for values that were not redacted, value + salt;
* ``links``    - ``{sequence, hash, prevHash}`` stubs (no content, so nothing sensitive) for the
                 records *between* the exported ones, so the recipient can check the chain is
                 continuous across the gaps of a filtered export;
* ``spec``     - how hashes are computed (algorithm, canonical JSON, hashed fields);
* ``chainHead``- the newest record at export time (compare it with a value obtained over a
                 trusted channel to anchor the bundle in time);
* ``bundleDigest`` - SHA-256 over everything above, so any change to the file is detectable.

``scripts/verify_bundle.py`` re-checks all of this without the service or the database.

Honest limitation: a bundle is only as trustworthy as its anchor. A forger who controls the file
*and* recomputes every hash and the digest produces a self-consistent bundle. The recipient must
compare ``chainHead``/``bundleDigest`` with a value published or signed out-of-band. With HMAC
enabled the record hashes can only be recomputed by someone holding the key.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any

from auditlog.core.hashing import (
    GENESIS_HASH,
    HASH_VERSION,
    HASHED_FIELDS,
    canonical_json,
    format_timestamp,
)
from auditlog.errors import InvalidRequestError
from auditlog.repositories.event_repository import EventRepository

BUNDLE_VERSION = 1


class ExportService:
    def __init__(self, repository: EventRepository, hmac_protected: bool = False) -> None:
        self._repo = repository
        self._hmac_protected = hmac_protected

    def export(
        self,
        *,
        actor_id: str | None = None,
        resource_id: str | None = None,
        include_links: bool = True,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        if actor_id is None and resource_id is None:
            raise InvalidRequestError("provide actorId and/or resourceId to export")

        records = self._repo.records_for_export(actor_id, resource_id)
        for record in records:
            record.pop("redactedFields", None)  # derived; the recipient recomputes it

        exported = {r["sequence"] for r in records}
        links: list[dict[str, Any]] = []
        if include_links and records:
            first, last = records[0]["sequence"], records[-1]["sequence"]
            links = [s for s in self._repo.link_stubs(first, last) if s["sequence"] not in exported]

        head = self._repo.head()
        bundle: dict[str, Any] = {
            "bundleVersion": BUNDLE_VERSION,
            "exportedAt": format_timestamp(now or datetime.now(UTC)),
            "filter": {"actorId": actor_id, "resourceId": resource_id},
            "spec": {
                "hashVersion": HASH_VERSION,
                "algorithm": "HMAC-SHA-256" if self._hmac_protected else "SHA-256",
                "hmacProtected": self._hmac_protected,
                "canonicalization": "JSON, sorted keys, separators (',',':'), UTF-8, "
                "ensure_ascii=false",
                "hashedFields": sorted(HASHED_FIELDS),
                "commitment": "SHA-256(salt + ':' + canonical_json(value)), hex",
                "genesisHash": GENESIS_HASH,
            },
            "chainHead": None if head is None else {"sequence": head.sequence, "hash": head.hash},
            "records": records,
            "links": links,
        }
        bundle["bundleDigest"] = hashlib.sha256(canonical_json(bundle)).hexdigest()
        return bundle
