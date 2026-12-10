"""Construction of a new chain record (pure: all inputs are explicit)."""

from __future__ import annotations

import json
import uuid
from typing import Any

from auditlog.core.commitments import commit_payload
from auditlog.core.hashing import GENESIS_HASH, HASH_VERSION, canonical_json, compute_hash

# Event types written only by the service itself. Clients may not post them through the write
# API, otherwise they could forge the "permission" that makes a redaction/archive look legitimate
# (or invent/erase the record of who ran a report). They also cannot be redacted.
FIELD_REDACTED = "FIELD_REDACTED"
RETENTION_ARCHIVED = "RETENTION_ARCHIVED"
REPORT_GENERATED = "REPORT_GENERATED"  # an auditor ran a compliance report (Scenario C)
RESERVED_EVENT_TYPES = frozenset({FIELD_REDACTED, RETENTION_ARCHIVED, REPORT_GENERATED})


def build_record(
    *,
    head: tuple[int, str] | None,
    event_type: str,
    actor_id: str,
    resource_type: str,
    resource_id: str,
    payload: dict[str, Any],
    occurred_at: str | None,
    recorded_at: str,
    hmac_key: bytes | None,
) -> dict[str, Any]:
    """Build the next record. ``head`` is ``(sequence, hash)`` of the newest record, or ``None``.

    ``occurred_at``/``recorded_at`` are already-normalized UTC strings.
    """
    # Normalize the payload exactly as it will be re-read from storage, so the commitments and
    # hash computed here always equal the values recomputed during verification.
    normalized = json.loads(canonical_json(payload))
    salts, commitments = commit_payload(normalized)
    record: dict[str, Any] = {
        "hashVersion": HASH_VERSION,
        "sequence": 1 if head is None else head[0] + 1,
        "eventId": str(uuid.uuid4()),
        "eventType": event_type,
        "actorId": actor_id,
        "resourceType": resource_type,
        "resourceId": resource_id,
        "payload": normalized,
        "payloadSalts": salts,
        "payloadCommitments": commitments,
        "redactedFields": [],
        "occurredAt": occurred_at or recorded_at,
        "recordedAt": recorded_at,
        "prevHash": GENESIS_HASH if head is None else head[1],
    }
    record["hash"] = compute_hash(record, hmac_key)
    return record
