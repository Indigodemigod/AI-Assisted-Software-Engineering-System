# Audit Log Service: tamper-evident, append-only

**Assignment:** AI-Assisted Software Engineering System (Audit Log Service).
**Author:** Sarthak Shandilya. **Stack:** Python 3.11, FastAPI, SQLite. 265 automated tests, 98% coverage.

A small HTTP service that stores audit events in an append-only log and lets anyone **detect** later
modification or deletion using a hash chain. It also supports redacting personal data without breaking
the chain, retention/archival, verifiable exports, and an access report for regulators.

---

## The problem in plain words

**The situation.** A bank keeps a record of important things that happen: who logged in, who changed a
customer's details, who looked at a client's account. These records are the proof the bank shows to
regulators and auditors. The weak point is that records stored in an ordinary database can be quietly
edited or deleted, by a careless employee, a bug or someone with bad intentions. If that happens, the bank
can no longer prove what really happened.

**An everyday analogy.** Think of a bound notebook where every page is numbered and each page starts by
copying a short "fingerprint" of the page before it. You can still add new pages at the end. But if
someone tears out page 7, or rewrites a line on page 4, the fingerprints stop matching from that point on
and anyone can see the notebook was altered. This service is that notebook, built as software.

**A real use case.**
1. An employee, *employee-77*, opens a customer's account (*acct-1001*) and exports the data. The bank's
   systems report this to the service, and it is added to the log.
2. Months later a customer complains that their data was misused. A regulator asks: "Who accessed this
   account, when, and why?"
3. The bank runs the access report for *acct-1001*. It lists every access per person, flags the ones with
   no stated reason, and includes a check that proves the log itself has not been tampered with.
4. Suppose someone had deleted the export record beforehand. The check would fail and point at the exact
   place where the chain breaks, so the missing record cannot go unnoticed.

**The three problems the assignment asks us to solve**

| Scenario | The question in plain words | My answer in short |
|---|---|---|
| A | How do we keep a log that nobody can change without it showing? | A hash chain: each record carries a fingerprint of the one before it. |
| B | Privacy law says we must erase some personal data, and old data must be archived. How do we do that without breaking the proof? | Erase only the value and keep its fingerprint. Archive behind a checkpoint. Let regulators verify an exported file offline. |
| C | "Regulators need to audit access to client account data." That sentence is vague, so what exactly should the system do? | Write down the clarified requirement first, then log each access, restrict who can read what, and produce a report that includes an integrity proof. |

---

## Start here (reading order for reviewers)

| If you want to... | Open |
|---|---|
| Understand the problem in simple terms | the section "The problem in plain words" above |
| Understand what I built and why, in plain words | the section "My understanding of the project" below |
| Run it in 5 minutes | "Setup and run" below |
| Test every feature yourself, end to end | `docs/manual-testing-guide.md` |
| See the engineering story (plan, decisions, risks) | `docs/06-engineering-summary.md` |
| See exactly what the AI did and what I accepted, changed or rejected | `docs/ai-usage-log.md` |
| See honest limits and test results | `docs/05-testing-and-limitations.md` |
| Check the attestation | `ATTESTATION.md` |

---

## My understanding of the project

### The core idea (Scenario A: tamper-evident log)
Every record stores `hash = SHA-256(its own content + the previous record's hash)`. The first record
points to 64 zeros. If someone edits an old record, its hash no longer matches. If they fix that hash,
the *next* record's `prevHash` no longer matches, and so on. `GET /audit/verify` walks the chain and
reports the first problem: `HASH_MISMATCH`, `PREV_HASH_MISMATCH` or `SEQUENCE_GAP` (a deleted record).
Optionally, an HMAC key (`AUDIT_HMAC_KEY`) stops someone with database access from recomputing a valid chain.
The service has no update or delete endpoint for events.

### Removing personal data without breaking the chain (Scenario B)
- **Redaction:** each payload field is stored as a salted commitment (a hash) next to its value. The
  value can be erased and the commitment stays, so the chain still verifies. Every redaction is itself
  logged as a `FIELD_REDACTED` event. If someone erases a value directly in the database without that
  event, verification reports `REDACTION_NOT_RECORDED`.
- **Retention:** old records move to an archive. A checkpoint plus a `RETENTION_ARCHIVED` event anchors
  the chain, so verification still passes from the checkpoint (`live`) and in full (`includeArchived=true`).
- **Export:** a regulator can download a bundle for an actor or resource and verify it **offline**
  with `scripts/verify_bundle.py`, with no access to the server.

### "Regulators must be able to audit access to client account data" (Scenario C)
The requirement is ambiguous, so I wrote down a clarified version first (`docs/04-scenario-c-design.md`:
ambiguities, assumptions, what is in and out of scope). What is implemented:
- an `ACCOUNT_DATA_ACCESSED` event (who viewed, searched or exported an account, which fields by name only,
  an optional purpose and channel)
- three roles with separate tokens: writer, auditor (one named token per regulator) and admin. A role
  with no configured token is refused with 403 (fails closed)
- `GET /audit/reports/account-access`: counts per actor and type, accesses without a stated purpose, and a
  full integrity check of the chain
- audit of the auditors: each report run is recorded in the chain as a `REPORT_GENERATED` event, naming the auditor

What is deliberately not solved (for example, accesses that were never reported to this service are
invisible) is documented as a scope boundary in `docs/04-scenario-c-design.md` and `docs/05-testing-and-limitations.md`.

---

## Setup and run

Requires Python 3.11+. Commands below are for cmd.exe, run from the repository root
(PowerShell: activate with `.\venv\Scripts\Activate.ps1` and set variables with `$env:NAME = "value"`).

```bat
python -m venv venv
venv\Scripts\activate.bat
pip install -r requirements-dev.txt
pip install -e .
```

Start the server:

```bat
set AUDIT_DB_PATH=demo.db
set AUDIT_ADMIN_TOKEN=demo-token
set AUDIT_WRITER_TOKEN=demo-writer
set AUDIT_AUDITOR_TOKENS=regulator-1:demo-auditor
uvicorn auditlog.main:app_factory --factory --port 8000
```

The three role tokens must all differ, or the server refuses to start.
Interactive API docs: <http://127.0.0.1:8000/docs>. Paste the token into the `x-writer-token`,
`x-auditor-token` or `x-admin-token` field of the endpoint you call. A browser address bar cannot send
headers, so use Swagger or the helper script `scripts\api_get.py`.

### 2-minute smoke test (second terminal, venv activated)

```bat
python scripts\seed_demo.py
python scripts\api_get.py "/audit/events"
```

The first command writes 5 events, the second reads them back. Then open
<http://127.0.0.1:8000/audit/verify>. It should show `"intact": true`.
To watch tampering get caught: `python scripts\tamper_demo.py --db demo.db`.
For redaction, export and retention: `python scripts\scenario_b_demo.py --token demo-token`.

### Test everything end to end

Follow **`docs/manual-testing-guide.md`**. It covers every feature and failure case with the expected
result for each step, including simulated attacks on the database (`scripts\db_tool.py`).

---

## Who can call what

| Role | Header | Endpoints |
|---|---|---|
| writer (systems that report events) | `X-Writer-Token` | `POST /audit/events` |
| auditor / regulator | `X-Auditor-Token` | `GET /audit/events`, `GET /audit/export`, `GET /audit/reports/account-access` |
| admin | `X-Admin-Token` | `POST /audit/redactions`, `POST /audit/retention/archive` |
| nobody (open) | none | `GET /audit/verify` (integrity status only, no event contents) |

Missing or wrong token gives 401. Role not configured on the server gives 403.

## API summary

| Scenario | Method and path | Purpose |
|---|---|---|
| A | `POST /audit/events` | Append an event (201). |
| A | `GET /audit/events` | Query by `actorId`, `resourceType`, `resourceId`, `eventType`, `from` (inclusive), `to` (exclusive), `limit` (1-200), `cursor`, `includeArchived`. |
| A | `GET /audit/verify` | Check the chain. `includeArchived=true` verifies from the first record. |
| B | `POST /audit/redactions` | Body: `sequence`, `fields`, `reason`, `actorId` (who asks for it). |
| B | `POST /audit/retention/archive` | Body: `{"retentionDays": N}`. |
| B | `GET /audit/export` | Verifiable bundle for `actorId` and/or `resourceId`. |
| C | `POST /audit/events` | With `eventType: "ACCOUNT_DATA_ACCESSED"`, `resourceType: "ACCOUNT"` and `payload.accessType` of `VIEW`, `SEARCH` or `EXPORT`. |
| C | `GET /audit/reports/account-access` | `accountId` (required), `from`, `to`. |

Example write:

```bat
curl -X POST http://127.0.0.1:8000/audit/events -H "Content-Type: application/json" -H "X-Writer-Token: demo-writer" -d "{\"eventType\":\"USER_LOGIN\",\"actorId\":\"user-42\",\"resourceType\":\"SESSION\",\"resourceId\":\"s-1\",\"payload\":{\"ip\":\"10.0.0.1\"}}"
```

Times: the caller may send `occurredAt` (a timezone is required, stored as UTC). The server always sets
`recordedAt`. Both are part of the hash.

## Configuration

| Variable | Purpose |
|---|---|
| `AUDIT_DB_PATH` | SQLite file (default `auditlog.db`) |
| `AUDIT_HMAC_KEY` | optional: keyed hashes |
| `AUDIT_RETENTION_DAYS` | optional default window for archiving |
| `AUDIT_WRITER_TOKEN` | needed to write events |
| `AUDIT_AUDITOR_TOKENS` | `name:token,name:token`, one per regulator; a malformed value stops the server at start-up |
| `AUDIT_ADMIN_TOKEN` | needed for redaction and retention |

---

## Project structure

```
README.md                    this file
ATTESTATION.md               attestation
requirements.txt             runtime dependencies
requirements-dev.txt         test and quality tools
src/auditlog/
  main.py                    wires config -> repository -> services -> routers
  config/settings.py         environment-variable configuration
  api/                       HTTP layer: events, verify, redactions, retention, export, reports,
                             dependencies (token checks)
  schemas/                   request and response models
  services/                  business logic: event, verification, redaction, retention, export, report
  repositories/              SQLite persistence: database.py, event_repository.py
  core/                      pure logic: hashing, commitments, records, verification, access,
                             access_report, auth
  errors.py                  domain errors, translated to HTTP in the api layer
scripts/                     seed_demo, api_get, tamper_demo, scenario_b_demo, db_tool (simulates
                             an attacker), verify_bundle (offline check), perf_check
tests/                       unit/, api/, integration/
docs/                        design docs, testing guide, AI usage log
```

Dependency direction: `api -> services -> repositories -> core` (schemas and config are shared).

---

## Documentation map

| File | What it contains |
|---|---|
| `docs/01-requirements.md` | requirements, ambiguities, assumptions, plan |
| `docs/02-architecture.md` | design, data model, hash decisions, API |
| `docs/03-scenario-b-design.md` | redaction, retention, export: options and decisions |
| `docs/04-scenario-c-design.md` | access auditing: clarified requirement, scope boundary |
| `docs/05-testing-and-limitations.md` | tests, measured performance, known limitations |
| `docs/06-engineering-summary.md` | the engineering summary |
| `docs/manual-testing-guide.md` | step-by-step manual test of every feature |
| `docs/ai-usage-log.md` | what the AI did at each step, and what I accepted, modified or rejected |

Suggested reading order: this README, then `01` to `04` (what and why), `05` (evidence and limits),
`06` (summary), and the AI usage log.

## How AI was used

I used an AI assistant throughout the project. `docs/ai-usage-log.md` records, step by step, what the AI
produced and what I accepted, changed or rejected, with the reason. `docs/06-engineering-summary.md` ties
the decisions together.

## Quality checks

```bat
pytest --cov=auditlog --cov-report=term-missing
ruff check src tests scripts
mypy
bandit -q -r src
python scripts\perf_check.py --count 2000
```

The last command prints rough timings and takes about 45 seconds. Use a throwaway database for it.

## Known limitations (short list; details in `docs/05-testing-and-limitations.md`)

- Deleting the newest records (tail truncation) is not detectable without an external anchor.
- Someone who can write to the database and has no HMAC key can rebuild the chain, so use `AUDIT_HMAC_KEY`.
- Verification reads the whole chain (about 330 ms for 10,000 records), and writes run at about 50 per second.
- The `actorId` on an event is asserted by the caller. Accesses that were never reported to this service are invisible.
- Tokens come from environment variables, which is a simplification for this assignment.
