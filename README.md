# Audit Log Service (tamper-evident, append-only)

A small HTTP service that stores events in an append-only log and lets you **detect** any later
modification or deletion using a **hash chain**. Built for the "AI-Assisted Software Engineering
System" assignment (see `ATTESTATION.md`).

## How it works in one minute

Every record stores `hash = H(its own content + the previous record's hash)`. Change any past
record and its hash no longer matches; fix that hash and the *next* record's `prevHash` no longer
matches, and so on. `GET /audit/verify` walks the chain and reports the first inconsistency.

## Prerequisites

* Python 3.11+

## Setup

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1          # cmd.exe: venv\Scripts\activate.bat
pip install -r requirements-dev.txt  # runtime + dev tools (requirements.txt = runtime only)
pip install -e .                     # makes the `auditlog` package importable
```

## Run

```powershell
# optional: HMAC key so someone with DB write access cannot recompute the chain
$env:AUDIT_HMAC_KEY = "change-me"
$env:AUDIT_DB_PATH  = "auditlog.db"        # default: auditlog.db
# access control (each role is refused until its variable is set - see "Who can call what")
$env:AUDIT_WRITER_TOKEN   = "change-me-writer"                 # systems that report events
$env:AUDIT_AUDITOR_TOKENS = "regulator-1:change-me-auditor"    # name:token[,name:token]
$env:AUDIT_ADMIN_TOKEN    = "change-me-admin"                  # redaction + retention
uvicorn auditlog.main:app_factory --factory --port 8000
```

(cmd.exe: use `set AUDIT_DB_PATH=demo.db` instead of `$env:...`.) The three tokens must all differ.

## Project structure

```
requirements.txt            runtime dependencies
requirements-dev.txt        dev / quality-gate tools
src/auditlog/
  main.py                   app factory: wires config -> repository -> services -> routers
  config/settings.py        configuration (environment variables)
  api/                      HTTP layer only: one router module per resource
    events.py                 POST/GET /audit/events
    verify.py                 GET /audit/verify
    dependencies.py           hands services to the handlers; writer/auditor/admin token guards
  schemas/                  request/response models (the API contract)
  services/                 business logic (no FastAPI imports)
    event_service.py          write + query (cursor pagination, validation)
    verification_service.py   chain verification
  repositories/             persistence (SQLite), no hashing or HTTP knowledge
    database.py               connection + schema
    event_repository.py       append / query / stream records
  core/                     pure logic, no I/O
    hashing.py                canonical JSON + SHA-256 / HMAC
    verification.py           chain-walking algorithm
    access.py                 shape rules for ACCOUNT_DATA_ACCESSED events (Scenario C)
    access_report.py          counts per actor/type, accesses without purpose (Scenario C)
    auth.py                   constant-time token matching, auditor-token parsing
  errors.py                 domain errors (translated to HTTP in the api layer)
scripts/                    tamper_demo.py
tests/
  unit/                     hashing, verification logic, settings
  api/                      endpoint behaviour (write, query, pagination)
  integration/              tamper detection against a real SQLite file, HMAC, concurrency
docs/                       requirements, architecture, AI usage log
```

Dependency direction: `api -> services -> repositories -> core` (schemas and config are shared).

Interactive API docs: <http://127.0.0.1:8000/docs>

## Configuration (environment variables)

| Variable | Purpose |
|----------|---------|
| `AUDIT_DB_PATH` | SQLite file (default `auditlog.db`) |
| `AUDIT_HMAC_KEY` | optional: keyed hashes, so a DB-write attacker cannot recompute the chain |
| `AUDIT_RETENTION_DAYS` | optional default window for the archive endpoint |
| `AUDIT_ADMIN_TOKEN` | required for redaction and retention (`X-Admin-Token` header); if unset those endpoints return 403 |
| `AUDIT_WRITER_TOKEN` | required to write events (`X-Writer-Token` header); if unset writing returns 403 |
| `AUDIT_AUDITOR_TOKENS` | `name:token,name:token` - one entry per regulator/auditor, each sends their own token in `X-Auditor-Token` to query and export; if unset reading returns 403. A malformed value stops the server at start-up. |

### Who can call what

| Role | Header | Endpoints |
|------|--------|-----------|
| writer (the systems that report events) | `X-Writer-Token` | `POST /audit/events` |
| auditor / regulator | `X-Auditor-Token` | `GET /audit/events`, `GET /audit/export`, `GET /audit/reports/account-access` |
| admin | `X-Admin-Token` | `POST /audit/redactions`, `POST /audit/retention/archive` |
| nobody (open) | - | `GET /audit/verify` (returns only integrity status, no event contents) |

Missing or wrong token -> **401**. Role not configured on the server -> **403** (fails closed).
A browser address bar cannot send these headers: use Swagger (`/docs`), `curl -H`, or
`python scripts/api_get.py "/audit/events"`.

## API

**Scenario A**

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `/audit/events` | Append an event (201). |
| `GET`  | `/audit/events` | Query: `actorId`, `resourceType`, `resourceId`, `eventType`, `from` (inclusive), `to` (exclusive), `limit` (1-200, default 50), `cursor`, `includeArchived`. |
| `GET`  | `/audit/verify` | Walk the chain; report `intact` or the first violation. Default starts at the archive checkpoint; `includeArchived=true` verifies from the first record. |

**Scenario B**

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `/audit/redactions` | (admin) Erase chosen payload fields of one record; chain stays valid; recorded as a `FIELD_REDACTED` event. |
| `POST` | `/audit/retention/archive` | (admin) Archive records older than `retentionDays`; writes a checkpoint + `RETENTION_ARCHIVED` event. |
| `GET`  | `/audit/export` | Verifiable bundle of all records for `actorId` and/or `resourceId` (live + archived). |

**Scenario C** (details: `docs/04-scenario-c-design.md`)

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `/audit/events` | With `eventType: "ACCOUNT_DATA_ACCESSED"`: record that someone accessed an account. Needs `resourceType: "ACCOUNT"` and `payload.accessType` = `VIEW` / `SEARCH` / `EXPORT`; optional `fields` (names only), `purpose`, `channel`; any other payload key is rejected. |
| `GET`  | `/audit/reports/account-access` | (auditor) `accountId` (required), `from` (inclusive), `to` (exclusive): who accessed the account, per actor and type, accesses with no purpose, plus a full integrity check of the chain. Each run is recorded in the chain as a `REPORT_GENERATED` event naming the auditor. |

There is intentionally **no** update or delete endpoint for events. Redaction and archival are the
only operations that touch stored rows, they are admin-only, and each leaves an event in the chain.
Design and trade-offs: `docs/03-scenario-b-design.md`.

```powershell
curl -X POST http://127.0.0.1:8000/audit/events -H "Content-Type: application/json" -H "X-Writer-Token: change-me-writer" -d '{
  "eventType": "USER_LOGIN", "actorId": "user-42", "resourceType": "ACCOUNT",
  "resourceId": "acct-1001", "payload": {"ip": "10.0.0.1"}}'
```

`timestamp` handling: the caller may send `occurredAt` (timezone required); the server always
assigns `recordedAt`. Both are hashed. Details in `docs/02-architecture.md`.

## The tamper demo (what the reviewers will do)

```powershell
# terminal 1
$env:AUDIT_DB_PATH = "demo.db"
$env:AUDIT_WRITER_TOKEN = "demo-writer"
$env:AUDIT_AUDITOR_TOKENS = "regulator-1:demo-auditor"
uvicorn auditlog.main:app_factory --factory

# terminal 2
python scripts/tamper_demo.py --db demo.db
```

It writes events, queries, verifies (intact), edits a row **directly in SQLite**, and verifies again
(reports `HASH_MISMATCH` at the tampered sequence).

## The Scenario B demo (redaction, retention, export)

```powershell
# terminal 1 (fresh database + admin token)
$env:AUDIT_DB_PATH = "demo_b.db"
$env:AUDIT_ADMIN_TOKEN = "demo-token"
$env:AUDIT_WRITER_TOKEN = "demo-writer"
$env:AUDIT_AUDITOR_TOKENS = "regulator-1:demo-auditor"
uvicorn auditlog.main:app_factory --factory

# terminal 2
python scripts/scenario_b_demo.py --token demo-token
```

(cmd.exe: `set AUDIT_ADMIN_TOKEN=demo-token`.) It redacts an account number and shows `verify` still
passes, exports a bundle and verifies it offline, then archives everything and shows `verify` passes
both from the checkpoint and in full.

Verify a bundle yourself (no service needed):

```powershell
curl -H "X-Auditor-Token: demo-auditor" "http://127.0.0.1:8000/audit/export?resourceId=acct-42" -o bundle.json
python scripts/verify_bundle.py bundle.json        # add --hmac-key SECRET for HMAC deployments
```

In the Swagger UI (`/docs`) each protected endpoint shows an `x-writer-token`, `x-auditor-token` or
`x-admin-token` field; paste the matching token there.

## Quality gates

```powershell
pytest --cov=auditlog --cov-report=term-missing
ruff check src tests scripts ; ruff format --check src tests scripts
mypy
bandit -q -r src
python scripts/perf_check.py --count 2000   # rough performance numbers (about 45 s)
```

## Documentation

* `docs/01-requirements.md` - normalized requirements, ambiguities, assumptions, task plan
* `docs/02-architecture.md` - design, data model, hash/chain decisions, trade-offs
* `docs/03-scenario-b-design.md` - redaction scheme, retention, export: options, decisions, limits
* `docs/04-scenario-c-design.md` - auditing access to client account data: ambiguities, decisions, roles, report
* `docs/05-testing-and-limitations.md` - testing approach, quality gates, measured performance, limitations, trade-offs
* `docs/06-engineering-summary.md` - plan, artifacts, key decisions, risks, how AI was used
* `docs/manual-testing-guide.md` - step-by-step manual test of every feature
* `docs/ai-usage-log.md` - AI traceability (accepted / modified / rejected, with rationale)
