# 02 - Architecture (Scenario A)

## Components

```
HTTP client
   |
api/            routers (events.py, verify.py) - parse request, call a service, map errors to HTTP
   |            schemas/ = request/response models
services/       EventService, VerificationService - business logic, no FastAPI imports
   |
repositories/   EventRepository + Database - SQLite only, no hashing knowledge
   |
core/           hashing.py, verification.py - pure functions, no I/O
config/         Settings (environment variables)
main.py         wires everything together (create_app)
```

Dependency direction: `api -> services -> repositories -> core`.

* `core/hashing.py` - pure functions. Easy to unit test, the only place the hash format is defined.
* `core/verification.py` - consumes any iterable of records, so it is testable without a database.
* `repositories/event_repository.py` - the only code that writes; it exposes `append` but no
  update/delete. `append` takes a callback that builds the next record from the current chain head
  inside the transaction, so the repository stays unaware of hashing while appends stay atomic.
* `services/` - orchestrate: build the record and hash it, paginate, validate cursors and filters.
* `api/` - thin handlers only; every endpoint is a few lines that delegate to a service.
* `config/settings.py` - `AUDIT_DB_PATH`, `AUDIT_HMAC_KEY`, `AUDIT_RETENTION_DAYS`, `AUDIT_ADMIN_TOKEN`.
* Scenario B adds `core/commitments.py`, `core/records.py` (record construction), and the
  `redaction_`, `retention_`, `export_service.py` services with matching routers.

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

## Concurrency
`EventRepository.append` runs `BEGIN IMMEDIATE` -> read head -> build record (service callback) -> insert -> `COMMIT`. SQLite allows one writer at a
time, so two writers cannot both extend the same head. `sequence` PRIMARY KEY is a second safety
net. Tested with 8 threads x 60 appends (chain stays intact, sequences unique and gap-free).

## Pagination
Cursor-based on `sequence` (`cursor` = last sequence seen). Stable under concurrent appends (no
skipped/duplicated rows, unlike offset paging) and index-friendly. The server fetches `limit+1`
rows to know if a next page exists.

## Trade-offs and limitations (Scenario A)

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
