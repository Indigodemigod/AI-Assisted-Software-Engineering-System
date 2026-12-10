# 01 - Requirements, Ambiguities, Assumptions, Task Plan

## 1. Problem (normalized)

Build an HTTP service that stores an **append-only** history of events and lets anyone later
**detect** (not prevent) modification or deletion of past records, using a **hash chain**.

Success is demonstrated only through the API:
write events -> query them -> `GET /audit/verify` says intact -> edit a row directly in the
database -> `GET /audit/verify` reports the first broken record and the violation type.

## 2. Scenario A requirements (this stage)

| ID | Requirement | Acceptance criteria |
|----|-------------|---------------------|
| A1 | Write API accepting `eventType`, `actorId`, `resourceType`, `resourceId`, `payload`, `timestamp` | `POST /audit/events` returns 201 with the stored record incl. `sequence`, `hash`, `prevHash`. Invalid input returns 422. |
| A2 | Append-only | No PUT/PATCH/DELETE routes exist (test asserts 405/404). |
| A3 | Query by any combination of `actorId`, `resourceType`, `resourceId`, `eventType`, `from`, `to` | Each filter works alone and combined; unknown filters ignored by schema. |
| A4 | Pagination | `limit` + `cursor`; stable ordering by `sequence`; no duplicates/skips across pages. |
| A5 | Hash chain | Each record stores `hash` (of its content) and `prevHash`; first record uses genesis value (64 zeros). |
| A6 | `GET /audit/verify` | Reports `intact`, number of records checked, and on failure `firstInvalidSequence`, `violation`, details. |

## 3. Ambiguities and the decisions taken

| # | Ambiguity | Decision | Rationale |
|---|-----------|----------|-----------|
| 1 | "timestamp: caller-supplied or server-assigned" | **Both**: caller may send optional `occurredAt`; server always assigns `recordedAt`. Both are inside the hash. `occurredAt` defaults to `recordedAt`. | Callers know when the event happened, but a caller clock cannot be trusted for ordering. Ordering is by `sequence`. |
| 2 | Time-range filter applies to which time? | `occurredAt`, half-open `[from, to)`. | "When the event occurred" is what auditors ask about. |
| 3 | Timestamp format / zones | ISO-8601, must include a timezone, stored and hashed as UTC `YYYY-MM-DDTHH:MM:SS.ffffffZ`. | Fixed format = deterministic hash and lexicographic range queries. |
| 4 | Hash algorithm | SHA-256, optional HMAC-SHA-256 when `AUDIT_HMAC_KEY` is set. | See architecture doc. |
| 5 | What is hashed | Canonical JSON (sorted keys, no whitespace, UTF-8) of all event fields + `sequence`, `eventId`, `recordedAt`, `prevHash`, `hashVersion`. | Unambiguous encoding, avoids delimiter-injection problems of string concatenation. |
| 6 | Concurrency | Appends are serialized with a SQLite `BEGIN IMMEDIATE` transaction; `sequence` is the primary key. | A chain is inherently sequential; a fork must be impossible. |
| 7 | Authentication | Out of scope for Scenario A (documented limitation). **Resolved in Scenario C:** writer / auditor / admin tokens, see `docs/04-scenario-c-design.md`. | Keeps the core focused; access control was added once the regulator requirement made it necessary. |
| 8 | Payload types | Any JSON object. Floats are allowed but NaN/Infinity are rejected. | Canonical JSON of floats relies on Python's deterministic `repr`; documented limitation. |
| 9 | Tail truncation (deleting the newest records) | Not detectable by the chain alone. Documented; mitigation = externally stored head hash/checkpoint. | Fundamental limit of a hash chain without an external anchor. |
| 10 | Attacker with full DB write access can recompute the whole chain | Mitigated by HMAC key held outside the DB. Without the key, documented as a limitation. | Standard trade-off. |

## 3b. Scenario B requirements (summary - full design in `docs/03-scenario-b-design.md`)

| ID | Requirement | Acceptance criteria |
|----|-------------|---------------------|
| B1 | Retention: archive records older than a configurable window | `POST /audit/retention/archive`; window from request or `AUDIT_RETENTION_DAYS`; `verify` reports **no** break afterwards; full verification still possible. |
| B2 | Structured redaction without breaking the chain | Value erased, `verify` still `intact`, erasure itself recorded and tamper-evident; silent erasure detected. |
| B3 | Bulk export by `resourceId` or `actorId` as a verifiable bundle | `GET /audit/export`; `scripts/verify_bundle.py` detects an altered bundle without the service. |

Ambiguities decided: retention applies to `recordedAt` (server time, not caller-controlled);
archived data is kept (soft delete) rather than destroyed; redaction granularity is top-level
payload fields; redaction/retention are admin-only (fail closed without `AUDIT_ADMIN_TOKEN`).

## 4. Task decomposition (with dependencies)

```
T1 setup (repo hygiene, attestation, AI log, tooling)
 +-> T2 canonical JSON + hashing (pure functions)            [no deps besides T1]
      +-> T3 storage layer (SQLite schema, atomic append)    [needs T2]
           +-> T4 write API                                   [needs T3]
           +-> T5 query API + pagination                      [needs T3]
           +-> T6 verify logic + endpoint                     [needs T2, T3]
                +-> T7 tests (unit, API, tamper, concurrency) [needs T4-T6]
                     +-> T8 tamper demo script + docs
Scenario B: T9 retention, T10 redaction, T11 export           [need T6]
Scenario C: T12 clarified requirement, design, minimal report [needs T5, T6]
```

Each task has intent, constraints and acceptance criteria recorded here and in
`docs/ai-usage-log.md` (what was asked of the AI, what was accepted/changed/rejected).
