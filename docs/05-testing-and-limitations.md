# 05 - Testing approach, limitations and trade-offs

## 1. Testing approach

### 1.1 Principle: attack the data store, not just the API
The product promise is "tampering is detected". An API test cannot prove that, because the API has
no update or delete. So the key tests **change the database file directly** (the `raw_db` fixture
runs SQL against the SQLite file, simulating a DBA or attacker) and then ask the service whether it
notices. Every violation type has at least one such test.

### 1.2 Three layers

| Layer | Folder | What it checks | Needs |
|-------|--------|----------------|-------|
| Unit | `tests/unit/` | Pure logic in `core/` and `config/`: hashing, commitments, chain walking, access-event rules, report counting, token parsing | nothing (no DB, no HTTP) |
| API | `tests/api/` | Endpoint behaviour through FastAPI's test client: status codes, validation, pagination, who may call what | temp SQLite file |
| Integration | `tests/integration/` | End-to-end attacks on a real SQLite file: edit, delete, renumber, truncate, HMAC, concurrency, forged checkpoints, forged bundles | temp SQLite file |

Why this split: the logic that decides things is pure and tested without I/O; the I/O layers are
tested at the edges. If a unit test fails, the bug is in a pure function; if only an integration test
fails, the bug is in the wiring.

### 1.3 What is covered, by scenario

| Scenario | Files (tests) | Examples of what they prove |
|----------|---------------|-----------------------------|
| A - tamper-evident log (84) | `test_events_api` (30), `test_hashing` (18), `test_chain_verification` (13), `test_tamper_detection` (21), `test_settings` (2) | Hash is deterministic and key-order independent; delimiter-ambiguity cannot collide; an edit is `HASH_MISMATCH`, a deletion `SEQUENCE_GAP`, an edit-and-rehash `PREV_HASH_MISMATCH`; HMAC stops recomputation; 60 appends from 8 threads never fork the chain; pagination is stable; `from` inclusive / `to` exclusive |
| B - retention, redaction, export (54) | `test_redaction_api` (14), `test_retention_api` (10), `test_export_api` (13), `test_commitments` (7), `test_scenario_b_tampering` (10) | Redaction keeps the chain valid but erasing a value *without* a `FIELD_REDACTED` event is caught; archiving gives no false alarm, a forged checkpoint or edited archive row is caught; an exported bundle verifies offline and a modified bundle does not |
| C - access reporting (127) | `test_access_event` (34) + `test_access_event_api` (8), `test_access_control_api` (21), `test_auth` (18), `test_access_report` (9), `test_report_api` (37) | Access events have a fixed shape and client values cannot be smuggled in; every role fails closed; a report counts only the right account/period; a deleted or edited access record makes `integrity.intact` false; every report run is recorded and cannot be forged or redacted |

Total **265 tests**.

### 1.4 Negative and boundary cases that were deliberately written
* Missing / wrong / wrong-role token (401), role not configured (403), `verify` open without a token
  and leaking no event content.
* Invalid input: bad types, blank strings, unknown payload keys, naive timestamps, `from >= to`,
  limit 0, bad cursor, unknown sequence (404), redacting twice (422), reserved event types (422).
* Boundaries: `from` inclusive vs `to` exclusive, exact page-size multiples, an empty log, an account
  with no accesses, list caps with complete counts.
* Failure paths that leave nothing behind: a rejected write or a refused report adds no record.

### 1.5 Bugs the tests found in my own work (honest list)
* A renumbered record is reported as `SEQUENCE_GAP`, not `HASH_MISMATCH` - the *test expectation* was
  wrong (the sequence check runs first); fixed the test and documented the order.
* The first "silent erasure" attack used a fake salt, so it failed for the wrong reason; rewrote it to
  remove only the real value and salt.
* A response field was named `valid` in my own design doc but is `intact` in the API.
* Running the demo scripts without tokens produced a raw Python traceback; now a clear message.
* The static gates found real issues too: an `assert` used for input validation in production code
  (stripped under `python -O`, so replaced by an explicit exception), `subprocess` in a demo script
  (removed), and a deprecated HTTP status constant (replaced).

### 1.6 Quality gates

| Gate | Command | Result |
|------|---------|--------|
| Tests + coverage | `pytest --cov=auditlog --cov-report=term-missing` | 265 passed, **98%** line coverage (937 statements, 18 not hit - mostly defensive branches in `event_repository.py`) |
| Lint | `ruff check src tests scripts` (rules E, F, I, B, UP, S) | clean |
| Format | `ruff format --check src tests scripts` | clean |
| Types | `mypy` (strict, pydantic plugin) | clean |
| Security | `bandit -q -r src` | clean; the SQL-string findings (B608) are reviewed and suppressed with a comment because only constant column names are interpolated and every value is a bound parameter |
| Performance | `python scripts/perf_check.py --count 5000` | see 1.7 |

### 1.7 Performance check (measured on the development laptop, Windows, SQLite file on local disk)

| Operation | 2,000 events | 5,000 events | 10,000 events | Growth |
|-----------|--------------|--------------|---------------|--------|
| Append (one transaction + disk flush each) | 48 events/s | 50 events/s | 51 events/s | constant per append |
| Query, one page of 200 (indexed filter) | 5 ms | 10 ms | 14 ms | index-friendly, cursor-based |
| Query, last page by cursor | 5 ms | 6 ms | 8 ms | roughly constant (no offset scan) |
| Verify the whole chain | 58 ms | 141 ms | 327 ms | linear, about 30 us per record |
| Report for one account + full verify | 81 ms | 168 ms | 338 ms | dominated by the verify |

**Reading the numbers.** Reads are cheap. **Writes are slow: about 20 ms each.** That is not an
accident: SQLite runs in WAL mode with the default `synchronous=FULL`, so every append is flushed to
disk before it is acknowledged. For an audit log that is the right default - an acknowledged event
survives a crash. Options if more throughput were needed (not done, because each one weakens a
guarantee or adds a component): batch several events per transaction, relax `synchronous` (risk: the
most recent acknowledged events can be lost on power failure), or move to PostgreSQL with a
single-writer queue. Verification is linear, so very large logs would need incremental verification
from checkpoints (the retention checkpoint already makes that possible for the "live" scope).

### 1.8 What is deliberately not tested automatically
* Real multi-process deployment and network failure (only threads in one process are tested).
* Very large logs (millions of records): the performance table above is the only evidence.
* Real identity providers, TLS, secret management (out of scope, see 2).
* The Swagger UI itself. It is covered by the manual guide: `docs/manual-testing-guide.md`.

### 1.9 Manual testing
`docs/manual-testing-guide.md` walks through every feature on a live server (write, query, verify,
the direct-database attacks, redaction, retention, export, roles, the access report, auditing the
auditors), with the exact expected result for each step.

---

## 2. Limitations (stated up front)

| # | Limitation | Consequence | Mitigation / what a production system would do | Scenario |
|---|-----------|-------------|-----------------------------------------------|----------|
| L1 | **Tail truncation is undetectable** by the chain alone: deleting the newest records leaves a shorter but valid chain | Recent events can vanish unnoticed | Periodically store the head hash somewhere the DB admin cannot edit (the report and verify both return `headHash` for this) | A |
| L2 | Without `AUDIT_HMAC_KEY`, someone who can write the database can edit a record and **recompute every later hash** | A skilled insider can forge a consistent chain | Set `AUDIT_HMAC_KEY`, kept outside the database. Trade-off: third parties then cannot recompute record hashes | A |
| L3 | A DBA can replace the **whole** database with a different valid one | Wholesale rewrite | External anchoring of the head hash | A |
| L4 | Verification is **O(n)** | 10,000 records = 327 ms; millions would take minutes | Incremental verification from checkpoints | A |
| L5 | Append throughput is **about 50 events/s** (every write is flushed to disk) | Not suitable for very high event rates | See 1.7 | A |
| L6 | SQLite allows **one writer** | Single node only | PostgreSQL + serialized head lock or single-writer queue | A |
| L7 | Floats in payloads rely on Python's deterministic `repr` | A different language re-deriving the hash could differ | Send money as strings | A |
| L8 | Only the **first** violation is reported | Later records are untrustworthy after the first break, so reporting more would mislead | Deliberate | A |
| L9 | Only **top-level** payload fields can be redacted; **field names stay visible** after a redaction | Nested structures cannot be partially erased; the fact that a field existed is not hidden | Flatten the payload, or redact the whole field | B |
| L10 | The **live-scope** verify does not re-read the archive | An edited archived row is found only by `includeArchived=true` | Run the full verification periodically | B |
| L11 | **Before** a redaction the value is stored in clear next to its salt. **After** it, the commitment remains but cannot be brute-forced (even for a short value such as a 4-digit PIN) only because the random salt is deleted together with the value | Anyone with database access can read a value until it is redacted | Do not log secrets in the first place; redact promptly | B |
| L12 | An export bundle is only as trustworthy as its **out-of-band anchor** (digest or head hash) | A forged bundle that is self-consistent verifies on its own | Give the digest/head to the recipient through another channel | B |
| L13 | **Unreported accesses are invisible** | A system that forgets to report an access leaves no trace | Log at the data layer (gateway / database proxy) | C |
| L14 | The **caller asserts** `actorId`; one shared writer token cannot tell which system wrote | A compromised calling system can name a false actor | Per-system writer tokens recorded in the event | C |
| L15 | Tokens are environment variables: **no expiry, rotation, revocation, rate limiting**; no TLS in the prototype | Credential leakage has no automatic recovery; guessing is not throttled | Identity provider, mTLS, secret manager, rate limits | C |
| L16 | Only **report runs** are audited, not every auditor read (query/export); **failed** attempts are not recorded | An auditor could browse via query without a `REPORT_GENERATED` record | Log those calls with the same mechanism | C |
| L17 | A **redacted `purpose`** looks like a missing one in the report | Slightly overstates "no purpose" | Do not redact `purpose`, or flag redacted fields in the report | C |
| L18 | The report lists at most **500** accesses (counts stay complete) | Very busy accounts need several narrower periods | Period filters, or pagination of the list | C |

## 3. Trade-offs I chose on purpose

| Decision | Chose | Gave up | Why |
|----------|-------|---------|-----|
| Redaction method | Salted per-field commitments (hash covers commitments, not values) | Simplicity: one more table of salts, hash version 2 | Lets a value be erased without breaking the chain; "rewrite the chain" or "replace with [REDACTED] and re-hash" would defeat tamper evidence |
| Redaction must be a chain event | `FIELD_REDACTED` | A little extra storage | Otherwise an attacker could delete evidence and call it a redaction (`REDACTION_NOT_RECORDED`) |
| Retention | Archive a prefix + checkpoint **anchored by a chain event** | A second table | A checkpoint row alone could be forged to hide deleted records (`CHECKPOINT_NOT_ANCHORED`) |
| Write durability | Flush every append | Throughput (about 50/s) | An audit log must not lose an acknowledged event |
| HMAC | Optional | Third-party verifiability when enabled | Real protection against a DB-write attacker; the export carries key-less evidence as well |
| Access control | Three token roles, fail closed, `verify` open | Not production-grade auth | Smallest design that closes the bypass (reading the log directly); documented in `docs/04-scenario-c-design.md` |
| Scenario C scope | One report endpoint + audit the auditors | A dashboard, alerts, per-regulator scoping | The assignment calls C a thinking and documentation exercise; a partial implementation with a documented scope boundary is acceptable |
| Layering | `api -> services -> repositories -> core` | A few more files | Deciding logic is pure and testable; I/O is isolated; easy to explain in a defense |
