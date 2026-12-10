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
.\venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Run

```powershell
# optional: HMAC key so someone with DB write access cannot recompute the chain
$env:AUDIT_HMAC_KEY = "change-me"
$env:AUDIT_DB_PATH  = "auditlog.db"        # default: auditlog.db
uvicorn auditlog.main:app_factory --factory --port 8000
```

Interactive API docs: <http://127.0.0.1:8000/docs>

## API (Scenario A)

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `/audit/events` | Append an event (201). |
| `GET`  | `/audit/events` | Query: `actorId`, `resourceType`, `resourceId`, `eventType`, `from` (inclusive), `to` (exclusive), `limit` (1-200, default 50), `cursor`. |
| `GET`  | `/audit/verify` | Walk the whole chain; report `intact` or the first violation. |

There is intentionally **no** update or delete endpoint.

```powershell
curl -X POST http://127.0.0.1:8000/audit/events -H "Content-Type: application/json" -d '{
  "eventType": "USER_LOGIN", "actorId": "user-42", "resourceType": "ACCOUNT",
  "resourceId": "acct-1001", "payload": {"ip": "10.0.0.1"}}'
```

`timestamp` handling: the caller may send `occurredAt` (timezone required); the server always
assigns `recordedAt`. Both are hashed. Details in `docs/02-architecture.md`.

## The tamper demo (what the reviewers will do)

```powershell
# terminal 1
$env:AUDIT_DB_PATH = "demo.db"
uvicorn auditlog.main:app_factory --factory

# terminal 2
python scripts/tamper_demo.py --db demo.db
```

It writes events, queries, verifies (intact), edits a row **directly in SQLite**, and verifies again
(reports `HASH_MISMATCH` at the tampered sequence).

## Quality gates

```powershell
pytest --cov=auditlog --cov-report=term-missing
ruff check src tests scripts ; ruff format --check src tests scripts
mypy
bandit -q -r src
```

## Documentation

* `docs/01-requirements.md` - normalized requirements, ambiguities, assumptions, task plan
* `docs/02-architecture.md` - design, data model, hash/chain decisions, trade-offs
* `docs/ai-usage-log.md` - AI traceability (accepted / modified / rejected, with rationale)
