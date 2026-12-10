"""Turn account-access records into the numbers a regulator asks for (pure, no I/O).

The input is an iterable of stored records (already filtered to one account). Counts are always
complete; only the *lists* are capped, so a very busy account cannot produce an unbounded response.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from auditlog.core.access import has_purpose

DEFAULT_MAX_LISTED = 500
UNKNOWN = "UNKNOWN"  # access type of a record whose payload is not in the expected shape


def summarize_accesses(
    records: Iterable[dict[str, Any]], max_listed: int = DEFAULT_MAX_LISTED
) -> dict[str, Any]:
    """Summarize access records (given in ascending ``sequence`` order)."""
    total = 0
    by_type: dict[str, int] = {}
    by_actor: dict[str, dict[str, Any]] = {}
    without_purpose = 0
    without_purpose_sequences: list[int] = []
    accesses: list[dict[str, Any]] = []
    truncated = False

    for record in records:
        payload = record["payload"]
        access_type = _access_type(payload)
        occurred_at = record["occurredAt"]
        purpose_given = has_purpose(payload)

        total += 1
        by_type[access_type] = by_type.get(access_type, 0) + 1

        actor = by_actor.setdefault(
            record["actorId"],
            {
                "actorId": record["actorId"],
                "count": 0,
                "byType": {},
                "firstAccessAt": occurred_at,
                "lastAccessAt": occurred_at,
            },
        )
        actor["count"] += 1
        actor["byType"][access_type] = actor["byType"].get(access_type, 0) + 1
        # timestamps use one fixed-width UTC format, so string comparison is time comparison
        actor["firstAccessAt"] = min(actor["firstAccessAt"], occurred_at)
        actor["lastAccessAt"] = max(actor["lastAccessAt"], occurred_at)

        if not purpose_given:
            without_purpose += 1
            if len(without_purpose_sequences) < max_listed:
                without_purpose_sequences.append(record["sequence"])
            else:
                truncated = True

        if len(accesses) < max_listed:
            accesses.append(
                {
                    "sequence": record["sequence"],
                    "eventId": record["eventId"],
                    "actorId": record["actorId"],
                    "accessType": access_type,
                    "fields": _fields(payload),
                    "purpose": payload.get("purpose") if purpose_given else None,
                    "channel": _text(payload.get("channel")),
                    "occurredAt": occurred_at,
                }
            )
        else:
            truncated = True

    return {
        "totalAccesses": total,
        "byAccessType": dict(sorted(by_type.items())),
        "byActor": sorted(by_actor.values(), key=lambda a: (-a["count"], a["actorId"])),
        "accessesWithoutPurpose": without_purpose,
        "withoutPurposeSequences": without_purpose_sequences,
        "accesses": accesses,
        "listsTruncated": truncated,
    }


def _access_type(payload: dict[str, Any]) -> str:
    value = payload.get("accessType")
    return value if isinstance(value, str) and value else UNKNOWN


def _fields(payload: dict[str, Any]) -> list[str]:
    value = payload.get("fields")
    if isinstance(value, list):
        return [name for name in value if isinstance(name, str)]
    return []


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value.strip() else None
