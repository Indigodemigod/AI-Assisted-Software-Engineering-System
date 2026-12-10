# 02 - Architecture (Scenarios A, B and C)

## Components

```
HTTP client
   |
api/            one router per resource + dependencies.py (token guards). Parse the request,
   |            call a service, map domain errors to HTTP status codes. No business logic.
   |            schemas/ = request/response models (the API contract)
services/       business logic, no FastAPI imports
   |              event_service        write (validate, build, append) and query
   |              verification_service chain verification (live / full)
   |              redaction_service    erase fields, record the erasure in the chain
   |              retention_service    archive a prefix, write checkpoint + anchor event
   |              export_service       self-contained verifiable bundle
   |              report_service       account-access report + audit-the-auditors
repositories/   EventRepository + Database - SQLite only, no hashing or HTTP knowledge
   |
core/           pure functions, no I/O
                  hashing, commitments, records, verification   (A and B)
                  access, access_report, auth                    (C)
config/         Settings (environment variables)
main.py         wires everything together (create_app)
```

Dependency direction: `api -> services -> repositories -> core` (schemas and config are shared).
The rule that makes the code easy to test and to explain: **anything that decides something is
pure and lives in `core/`; anything that touches the disk lives in `repositories/`; services only
connect the two; handlers only translate HTTP.**

| Module | Responsibility |
|--------|----------------|
| `core/hashing.py` | The only place the hash format is defined (canonical JSON, SHA-256 / HMAC). |
| `core/commitments.py` | Per-field salted commitments, so a value can be redacted without changing the hash. |
| `core/records.py` | Builds the next chain record; defines the reserved event types. |
| `core/verification.py` | Walks any iterable of records and reports the first violation; no database needed. |
| `core/access.py` | Fixed shape of an `ACCOUNT_DATA_ACCESSED` event (Scenario C). |
| `core/access_report.py` | Counts per actor / access type, accesses without a purpose (Scenario C). |
| `core/auth.py` | Constant-time token comparison; parsing of `AUDIT_AUDITOR_TOKENS`. |
| `repositories/event_repository.py` | The only code that writes. It exposes `append` but no update or delete of events. `append` takes a callback that builds the next record from the current chain head **inside the transaction**, so the repository stays unaware of hashing while appends stay atomic. Redaction and archiving are the only operations that touch stored rows. |
| `config/settings.py` | `AUDIT_DB_PATH`, `AUDIT_HMAC_KEY`, `AUDIT_RETENTION_DAYS`, `AUDIT_ADMIN_TOKEN`, `AUDIT_WRITER_TOKEN`, `AUDIT_AUDITOR_TOKENS`. Refuses to start on contradictory token settings. |

## API design

| Endpoint | Role needed | Scenario | Purpose |
|----------|-------------|----------|---------|
| `POST /audit/events` | writer | A, C | Append an event (201). Server assigns `recordedAt`. `ACCOUNT_DATA_ACCESSED` events are shape-checked. |
| `GET /audit/events` | auditor | A | Filter by actor, resource, type, time (`from` inclusive, `to` exclusive); cursor pagination. |
| `GET /audit/verify` | none | A, B | Walk the chain. `includeArchived=true` verifies from the first record. |
| `POST /audit/redactions` | admin | B | Erase chosen payload fields of one record; chain stays valid. |
| `POST /audit/retention/archive` | admin | B | Archive records older than a window; checkpoint + anchor event. |
| `GET /audit/export` | auditor | B | Verifiable bundle for an `actorId` and/or `resourceId` (live + archived). |
| `GET /audit/reports/account-access` | auditor | C | Who accessed an account, plus an integrity proof; the run is logged. |

Status codes: 201 created, 200 ok, 401 missing/wrong token, 403 role not configured (fails closed),
404 unknown record, 422 invalid input. There is deliberately **no** update or delete endpoint for
events.

## Access control (Scenario C)

Three roles, each with its own header, each failing closed when its environment variable is unset:
writer (`X-Writer-Token`), auditor (`X-Auditor-Token`, one named token per auditor), admin
(`X-Admin-Token`). `verify` is open because it returns only integrity status. The server refuses to
start if two roles (or two auditors) share a token. Details and reasoning:
`docs/04-scenario-c-design.md`.

## Reserved event types
The service itself writes three event types into the chain: `FIELD_REDACTED` (a redaction),
`RETENTION_ARCHIVED` (an archive checkpoint) and `REPORT_GENERATED` (a report run). Clients cannot
post them (422) and they cannot be redacted. Each exists so that an operation which changes or
reads data is itself tamper-evident.

## Data model (`audit_events`)

| Column | Notes |
|--------|-------|
| `sequence` | INTEGER PRIMARY KEY, 1,2,3... gap-free; position in the chain |
| `event_id` | UUID, unique |
| `hash_version` | version of the hashing scheme (currently 2) |
| `event_type`, `actor_id`, `resource_type`, `resource_id` | event fields |
| `payload` | canonical JSON text of the values (a redacted field is removed) |
| `payload_salts` | per-field random salts (removed together with the value on redaction) |
| `payload_commitments` | per-field `SHA-256(salt:value)`; **this is what the hash covers** |
| `occurred_at` | caller-supplied (or = recorded_at) UTC `YYYY-MM-DDTHH:MM:SS.ffffffZ` |
| `recorded_at` | server-assigned UTC, same format |
| `prev_hash` | hash of record `sequence-1`, or 64 zeros (genesis) for the first |
| `hash` | hash of this record's content |

Indexes support the query filters: `(actor_id, sequence)`, `(resource_type, resource_id, sequence)`,
`(event_type, sequence)`, `(occurred_at)`.

## Hash and chain design

**Hashed content** = canonical JSON of
`{hashVersion, sequence, eventId, eventType, actorId, resourceType, resourceId, payloadCommitments, occurredAt, recordedAt, prevHash}`.

*Hash version 2 (Scenario B)*: the raw payload is not hashed directly. Each top-level field is
hashed through a salted commitment so values can be redacted without breaking the chain (details
and trade-offs in `docs/03-scenario-b-design.md`). Version 1 hashed the raw payload; the prototype
has no v1 data, so there is no migration.

Scenario B tables: `audit_events_archive` (same columns + `archived_at`) and `chain_checkpoints`
(`through_sequence`, `through_hash`, `record_count`, `cutoff`, `created_at`).

* *Canonical JSON*: sorted keys, `(",", ":")` separators, UTF-8, no NaN/Infinity. Two equal
  payloads always serialize identically regardless of key order.
* *Why JSON and not string concatenation*: concatenation is ambiguous (`"ab"+"c"` vs `"a"+"bc"`);
  there is a test for this.
* *Why `prevHash`, `sequence` and `eventId` are inside the hash*: the link, the position and the
  identity are all tamper-evident; reordering or renumbering is detected.
* *Algorithm*: **SHA-256** (collision resistant, standard library, universally verifiable).
  Optional **HMAC-SHA-256** if `AUDIT_HMAC_KEY` is set.
* *`hashVersion`* is hashed too so the scheme can evolve unambiguously.
* *Genesis*: `prevHash` of the first record = 64 zeros.

### Why optional HMAC
A plain hash chain only proves *consistency*. Someone with write access to the database can edit
record N and recompute every later hash, and the chain looks valid again. With HMAC the attacker
needs the secret key, which is kept outside the database (environment/secret manager).
Trade-off: verification requires the key, so third parties cannot verify HMAC chains
(the Scenario B export therefore also carries key-less evidence - salted commitments, chain links
and a bundle digest - and the verifier warns when record hashes could not be recomputed).

## Timestamp decision
Caller-supplied `occurredAt` (optional) **and** server-assigned `recordedAt`. Caller clocks can be
wrong or malicious, so ordering and retention rely on `sequence`/`recordedAt`, while queries by
time use `occurredAt` ("when did it happen").

## Violation types (first violation wins)

| Violation | Meaning | Typical cause |
|-----------|---------|---------------|
| `SEQUENCE_GAP` | sequence is not previous+1 | record deleted, inserted or renumbered |
| `HASH_MISMATCH` | recomputed hash differs from stored hash | any hashed field edited |
| `PREV_HASH_MISMATCH` | `prevHash` differs from previous record's hash | edited record *and* recomputed its hash (caught at the next record) |
| `REDACTION_NOT_RECORDED` | a payload value is missing but no `FIELD_REDACTED` event authorizes it | evidence erased and passed off as a redaction (Scenario B) |
| `CHECKPOINT_NOT_ANCHORED` | an archive checkpoint is not backed by a matching `RETENTION_ARCHIVED` event | forged checkpoint hiding deleted records (Scenario B) |

Check order per record: sequence, then hash (including payload commitments), then link to the
previous record. The redaction and checkpoint checks run after the walk. That is why renumbering a
record shows up as `SEQUENCE_GAP` rather than `HASH_MISMATCH`.

## Concurrency
`EventRepository.append` runs `BEGIN IMMEDIATE` -> read head -> build record (service callback) -> insert -> `COMMIT`. SQLite allows one writer at a
time, so two writers cannot both extend the same head. `sequence` PRIMARY KEY is a second safety
net. Tested with 60 appends from 8 threads (chain stays intact, sequences unique and gap-free).

## Pagination
Cursor-based on `sequence` (`cursor` = last sequence seen). Stable under concurrent appends (no
skipped/duplicated rows, unlike offset paging) and index-friendly. The server fetches `limit+1`
rows to know if a next page exists.

## Trade-offs and limitations (all scenarios; the full list is in `docs/05-testing-and-limitations.md`)

| Limitation | Why / mitigation |
|-----------|------------------|
| **Tail truncation is undetectable** from the chain alone | Fundamental to hash chains. Mitigation: periodically publish/store the head hash (checkpoint) somewhere the DB admin cannot edit. Test documents the behaviour. |
| Attacker with DB access *and* no HMAC key configured can rebuild the chain | Configure `AUDIT_HMAC_KEY`. |
| DB admin can drop/replace the whole database | Out of scope; needs external anchoring. |
| `verify` is O(n) and loads records in batches of 1000 | Fine for a prototype; checkpoints (Scenario B) allow incremental verification. |
| Float payload values rely on Python's deterministic `repr` for canonicalization | Documented; money amounts should be sent as strings. |
| SQLite = single writer | Appropriate for a prototype; a production system would use Postgres with a serialized head lock or a single-writer queue. |
| Authentication is token based: writer (`POST /audit/events`), auditor (query, export), admin (redaction, retention); each role fails closed; `verify` is open (integrity status only) | Tokens live in environment variables, with no expiry, rotation or revocation: acceptable for a prototype, see `docs/04-scenario-c-design.md`. |
| Verification reports only the *first* violation | Deliberate: after the first break, later results are untrustworthy. |
