# Manual testing guide (Scenario A, B and access control)

Commands are for **Command Prompt (cmd)**. In PowerShell replace `set X=Y` with `$env:X="Y"` and
`del` with `Remove-Item`.

You need **two terminals**, both in the project folder with the venv active
(`venv\Scripts\activate.bat`).

| Terminal | Purpose |
|----------|---------|
| **T1** | runs the server |
| **T2** | seeding, attacks, scripts |
| Browser | `http://127.0.0.1:8000/docs` (Swagger) to call the API by clicking |

## 0. Start (and how to reset)

**T1**
```bat
set AUDIT_DB_PATH=manual.db
set AUDIT_ADMIN_TOKEN=demo-token
set AUDIT_WRITER_TOKEN=demo-writer
set AUDIT_AUDITOR_TOKENS=regulator-1:demo-auditor
uvicorn auditlog.main:app_factory --factory --port 8000
```

**Three roles, three headers** (a role whose variable is not set is refused with 403):

| Role | Header | Token above | Used for |
|------|--------|-------------|----------|
| writer | `X-Writer-Token` | `demo-writer` | `POST /audit/events` |
| auditor | `X-Auditor-Token` | `demo-auditor` | `GET /audit/events`, `GET /audit/export` |
| admin | `X-Admin-Token` | `demo-token` | redaction, retention |

`GET /audit/verify` needs no token. A browser address bar cannot send headers, so **every
"open `/audit/events...`" below means**: `python scripts\api_get.py "/audit/events?actorId=alice"`
(it sends the auditor token and pretty-prints the JSON). In Swagger, paste the token into the
`x-...-token` field of the endpoint.

**Reset between experiments** (needed after every attack, because a broken chain stays broken):
`Ctrl+C` in T1, then `del manual.db*`, then start the server again (the env vars stay set in T1).

**T2: load sample data**
```bat
python scripts\seed_demo.py
python scripts\db_tool.py --db manual.db show
```
You should see 5 records: #1 alice USER_LOGIN, #2 alice RECORD_UPDATED (has `accountNumber`),
#3 bob USER_LOGIN, #4 bob PERMISSION_GRANTED, #5 carol RECORD_UPDATED (has `accountNumber`).
`db_tool show` reads the database directly - this is "what is really stored".

---

# PART A - core audit log

## A1. Write (Swagger)
`/docs` -> `POST /audit/events` -> Try it out -> paste `demo-writer` into `x-writer-token` -> Execute.
(Without the token you get **401**; with a wrong one **401**; with the auditor or admin token also **401**.)
Check the response:
* `sequence` increments; the first record's `prevHash` is 64 zeros; each `prevHash` = previous `hash`;
* `recordedAt` was set by the server; `occurredAt` defaults to it;
* `payloadCommitments` has one hash per payload field (this is what the record hash covers).

Rejected input (expect **422**): empty `eventType`, `occurredAt` without a timezone
(`2026-01-01T10:00:00`), unknown extra field, payload that is not an object.
Reserved types `FIELD_REDACTED` / `RETENTION_ARCHIVED` / `REPORT_GENERATED` are also rejected (422).
Timezone handling: send `"occurredAt": "2026-01-01T05:30:00+05:30"` -> stored as
`2026-01-01T00:00:00.000000Z` (always UTC).

Append-only: Swagger lists **no** PUT/PATCH/DELETE routes for events.

## A2. Query (auditor token)

Run each path with `python scripts\api_get.py "<path>"`. Also check access control: the same path
in Swagger **without** a token -> 401; with the writer token -> 401.

| Path | Expect |
|------|--------|
| `/audit/events` | all 5 |
| `/audit/events?actorId=alice` | #1, #2 |
| `/audit/events?eventType=USER_LOGIN` | #1, #3 |
| `/audit/events?resourceId=acct-1001` | #1, #2, #4 |
| `/audit/events?actorId=bob&resourceId=acct-1001` | #4 |
| `/audit/events?from=2020-01-01T00:00:00Z&to=2030-01-01T00:00:00Z` | all 5 |
| `/audit/events?limit=2` | #1, #2 and `"nextCursor":"2"` |
| `/audit/events?limit=2&cursor=2` | #3, #4, `"nextCursor":"4"` |
| `/audit/events?limit=2&cursor=4` | #5, `"nextCursor":null` |
| `/audit/events?limit=0` or `/audit/events?cursor=abc` | 422 |

## A2b. Time boundaries (`from` inclusive, `to` exclusive)
After seeding, run `python scripts\api_get.py "/audit/events?limit=1"` and copy the `occurredAt` of
record #1 (e.g. `2026-12-10T11:11:42.371505Z`). Then:
* `/audit/events?from=<that value>` -> includes #1 (inclusive)
* `/audit/events?to=<that value>` -> does **not** include #1 (exclusive; empty list)
* `from` without a timezone, e.g. `from=2026-01-01T10:00:00` -> **422**

## A3. Verify the clean chain
`http://127.0.0.1:8000/audit/verify` (no token needed - open it in the browser) ->
`{"intact":true,"recordsChecked":5,"scope":"live",...,"headHash":"..."}`

## A4. Attacks directly on the database
For each attack: **reset (section 0) -> seed -> attack -> open `/audit/verify`**.

| Attack (T2) | What it simulates | Expected `/audit/verify` |
|-------------|-------------------|--------------------------|
| `python scripts\db_tool.py --db manual.db edit-actor 2` | someone edits a record | `intact:false`, `firstInvalidSequence:2`, `HASH_MISMATCH` ("record content does not match its stored hash") |
| `python scripts\db_tool.py --db manual.db edit-payload 3 ip` | someone changes a payload value | `firstInvalidSequence:3`, `HASH_MISMATCH` ("payload field 'ip' does not match its commitment") |
| `python scripts\db_tool.py --db manual.db delete 3` | a record is deleted | `firstInvalidSequence:4`, `SEQUENCE_GAP` ("expected sequence 3 but found 4") |
| `python scripts\db_tool.py --db manual.db delete-after 3` | the **newest** records are deleted | still `intact:true` with 3 records - the **documented limitation** (tail truncation needs an external head hash) |

Why the first one is caught: the stored hash no longer equals the hash recomputed from the edited
content. Try `show` after the attack to see the row that changed.

*Optional:* `/audit/verify` with `AUDIT_HMAC_KEY` set in T1 (`set AUDIT_HMAC_KEY=secret`, fresh db)
means that even someone who recomputes the hashes cannot produce a chain that verifies.

---

## A5. HMAC mode (keyed hashes)
1. Stop the server, `del manual.db*`, then `set AUDIT_HMAC_KEY=secret` and start the server.
2. `python scripts\seed_demo.py` -> `/audit/verify` -> `intact:true`, 5 records.
3. Stop the server, **change the key** (`set AUDIT_HMAC_KEY=wrong`), start it again on the same
   database -> `/audit/verify` -> `intact:false`, `firstInvalidSequence:1`, `HASH_MISMATCH`
   (the server no longer has the secret, so it cannot confirm anything). Without any key the result
   is the same.
4. Clean up: `set AUDIT_HMAC_KEY=` (empty) before the next parts.
(That an attacker without the key cannot *recompute* a valid chain is covered by the automated test
`test_hmac_prevents_attacker_from_recomputing_a_consistent_chain`.)

---

# PART B - redaction, retention, export

Reset and seed first. The admin endpoints need the header `X-Admin-Token: demo-token`
(in Swagger: the `x-admin-token` field of each admin endpoint). Reads (`/audit/events`,
`/audit/export`) need the auditor token, as explained in section 0.

## B1. Redaction
`POST /audit/redactions` with
```json
{"sequence": 2, "fields": ["accountNumber"], "reason": "GDPR request 1234", "actorId": "dpo-1"}
```
Expect 200 with `auditEventSequence: 6` (the redaction is itself recorded in the chain).

Check:
1. `/audit/events?actorId=alice` -> record #2 payload is now `{"note":"address changed"}`, with
   `"redactedFields":["accountNumber"]`, and its `hash` is **unchanged** (compare with before).
2. `/audit/verify` -> `intact:true`, `redactedFieldCount:1` (the key point: privacy + tamper-evidence).
3. `/audit/events?eventType=FIELD_REDACTED` -> who/why, and the number itself is **not** there.
4. `python scripts\db_tool.py --db manual.db show` -> the value is gone from the database too.

Negative checks (Swagger). Every body needs all four fields (`sequence`, `fields`, `reason`,
`actorId`); only the part named below changes:
* same request without the token -> **401**; with no `AUDIT_ADMIN_TOKEN` configured on the server -> **403**
* redact `accountNumber` of #2 again -> **422** (already redacted)
* `sequence: 99` -> **404**; `fields: ["nope"]` -> **422**
* redact the `FIELD_REDACTED` record itself (`sequence: 6`, `fields: ["reason"]`) -> **422**
  ("service-generated events cannot be redacted")
* same request with the **writer** token instead of the admin token -> **401**

**Attack: pretend an erasure was a redaction.** (reset, seed, no redaction)
```bat
python scripts\db_tool.py --db manual.db erase-field 5 accountNumber
```
`/audit/verify` -> `firstInvalidSequence:5`, `REDACTION_NOT_RECORDED`
("payload field 'accountNumber' is missing and no FIELD_REDACTED event authorizes it").
That is the difference between a legitimate redaction and evidence tampering.

## B2. Export and offline verification
(After B1, or fresh seed.)
```bat
curl.exe -s -H "X-Auditor-Token: demo-auditor" "http://127.0.0.1:8000/audit/export?resourceId=acct-1001" -o bundle.json
python scripts\verify_bundle.py bundle.json
```
Expect `OK: 3 record(s) verified`. Open `bundle.json`: `records` (hash, prevHash, commitments),
`links` (content-free stubs for #3, which is not part of the export), `spec`, `chainHead`, `bundleDigest`.
Records 1, 2 and 4 are exported; redacted values are not in the bundle.

Tamper with the **file** (PowerShell):
```powershell
(Get-Content bundle.json -Raw) -replace '"alice"','"mallory"' | Set-Content bundle_bad.json
python scripts\verify_bundle.py bundle_bad.json
```
Expect `FAIL: bundleDigest does not match ...` and `FAIL: record N: hash does not match its content`.
Also try `/audit/export?actorId=bob` and `/audit/export` (no filter -> 422), and the export without
the auditor header (`curl.exe -s -i "http://127.0.0.1:8000/audit/export?resourceId=acct-1001"` -> 401).

## B3. Retention
`POST /audit/retention/archive` with `{"retentionDays": 0}` ("everything older than now") ->
`archivedCount` = every record so far, plus `checkpointEventSequence`.

Check:
1. `/audit/verify` -> `intact:true`, `scope:"live"`, `archivedThroughSequence` set - **no false alarm**
   although records 1..N are no longer in the live table.
2. `/audit/verify?includeArchived=true` -> `intact:true`, `scope:"full"` - re-checks from the first record.
3. `/audit/events` -> only the `RETENTION_ARCHIVED` event; `/audit/events?includeArchived=true` -> everything.
4. `python scripts\db_tool.py --db manual.db show --archive` -> archived rows and the checkpoint.
5. Write a new event, verify again -> still intact; the chain keeps growing.
6. Negatives: `POST /audit/retention/archive` with `{}` and no `AUDIT_RETENTION_DAYS` -> **422**
   (no window); without the admin token -> **401**.

**Attacks on the archive** (after archiving):

| Attack | Expected |
|--------|----------|
| `python scripts\db_tool.py --db manual.db edit-archived 3` | `/audit/verify` still `intact:true` (live scope does not re-read the archive) but `/audit/verify?includeArchived=true` -> `HASH_MISMATCH` at #3 |
| `python scripts\db_tool.py --db manual.db drop-checkpoints` | `/audit/verify` -> `SEQUENCE_GAP` (live chain no longer starts at 1) |

---

# PART C - who accessed a client account (regulator report)

Reset, then start the server as in section 0 (writer + auditor tokens needed). Skip `seed_demo`;
write these four access events in Swagger (`POST /audit/events`, `x-writer-token` = `demo-writer`).
Same body each time, changing the values:

```json
{"eventType": "ACCOUNT_DATA_ACCESSED", "actorId": "employee-77", "resourceType": "ACCOUNT",
 "resourceId": "acct-1001",
 "payload": {"accessType": "VIEW", "purpose": "customer call #123", "fields": ["balance"]}}
```

| # | actorId | resourceId | payload |
|---|---------|-----------|---------|
| 1 | employee-77 | acct-1001 | `{"accessType":"VIEW","purpose":"customer call #123","fields":["balance"]}` |
| 2 | employee-77 | acct-1001 | `{"accessType":"EXPORT","fields":["balance","address"]}` (no purpose) |
| 3 | employee-12 | acct-1001 | `{"accessType":"VIEW","purpose":"fraud review"}` |
| 4 | employee-12 | acct-2002 | `{"accessType":"VIEW","purpose":"call"}` (a different account) |

## C1. Bad access events (expect 422)
Same endpoint, change one thing: `"accessType":"PEEK"`; leave `accessType` out;
`"resourceType":"CUSTOMER"`; add `"balance": 5000` to the payload (client values are refused).

## C2. The report
```bat
python scripts\api_get.py "/audit/reports/account-access?accountId=acct-1001"
```
Expect: `totalAccesses: 3` (acct-2002 is not counted), `requestedBy: "regulator-1"`,
`byActor`: employee-77 -> 2 (VIEW 1, EXPORT 1), employee-12 -> 1,
`accessesWithoutPurpose: 1` with `withoutPurposeSequences: [2]`, and
`integrity.intact: true`, `scope: "full"`.

Try: `...&from=2030-01-01T00:00:00Z` -> 0 accesses; `...?accountId=acct-9999` -> 0 accesses, still
`intact: true`; no `accountId` -> 422; `...&from=2026-01-01T00:00:00` (no timezone) -> 422.

## C3. Who can run it
Swagger `GET /audit/reports/account-access` with no token -> 401; with `demo-writer` or `demo-token`
-> 401; with `demo-auditor` -> 200. Start the server without `AUDIT_AUDITOR_TOKENS` -> 403.

## C4. The report cannot be quietly falsified
Someone with database access removes their own export (record #2) and hides the trace:
```bat
python scripts\db_tool.py --db manual.db delete 2
python scripts\api_get.py "/audit/reports/account-access?accountId=acct-1001"
```
The deleted access is no longer listed (it really is gone), **but** `integrity.intact` is `false`
with `violation: "SEQUENCE_GAP"`. The report tells the regulator it cannot be trusted. (Reset before
the next experiment, as in section 0. `edit-actor 3` instead gives `HASH_MISMATCH`.)

## C5. Audit the auditors
Every successful report run is itself recorded. After running the C2 report once or twice:
```bat
python scripts\api_get.py "/audit/events?eventType=REPORT_GENERATED"
```
Expect one record per run: `actorId: "auditor:regulator-1"`, `resourceId: "acct-1001"`, and a payload
with the period. The report's `reportEventSequence` is the sequence number of its own entry. Check:
* running the report again does **not** change `totalAccesses` (report runs are not accesses);
* a request with a bad token, or without `accountId`, adds **no** `REPORT_GENERATED` record;
* `POST /audit/events` with `"eventType": "REPORT_GENERATED"` -> **422** (reserved);
* `POST /audit/redactions` on a run record's sequence (admin token) -> **422**
  ("service-generated events cannot be redacted");
* attack (reset first, then run the report once): hide who ran it with
  `python scripts\db_tool.py --db manual.db edit-actor <reportEventSequence>`, then open
  `/audit/verify` -> `intact:false`, `HASH_MISMATCH` at that sequence.

# PART D - roles fail closed, start-up checks, automated gates

## D1. A role that is not configured is refused (403, not "open")
Stop the server (`Ctrl+C`), then start it **without** `AUDIT_AUDITOR_TOKENS`
(`set AUDIT_AUDITOR_TOKENS=`), and try:
* `/audit/events`, `/audit/export`, `/audit/reports/account-access` -> **403**
* `/audit/verify` -> still **200**

Repeat without `AUDIT_WRITER_TOKEN` -> `POST /audit/events` -> **403**; without
`AUDIT_ADMIN_TOKEN` -> redaction and retention -> **403**. 401 means "token missing or wrong",
403 means "that role is not set up on the server".

## D2. Bad configuration stops the server
```bat
set AUDIT_AUDITOR_TOKENS=oops
uvicorn auditlog.main:app_factory --factory --port 8000
```
Expect an error mentioning `name:token` and the server does not start. Same for two auditors with
the same token, or two roles sharing a token (`set AUDIT_WRITER_TOKEN=demo-token`).

## D3. Automated gates (everything above, repeated by machine)
```bat
pytest --cov=auditlog --cov-report=term-missing
ruff check src tests scripts
mypy
bandit -q -r src
python scripts\perf_check.py --count 2000
```
Expect: 265 passed, about 98% coverage, ruff/mypy/bandit clean. `perf_check` prints append,
query, verify and report timings (appends about 50 per second: see `docs/05-testing-and-limitations.md`).

---

## What to look for (how it works)
* Every record's hash covers its fields **and** the previous record's hash, so any edit breaks that
  record, and an edit that recomputes the hash breaks the next link.
* The hash covers **commitments** to the payload values, not the values. Erasing a value leaves the
  commitment, so the hash still matches; but the erasure must be recorded in the chain, otherwise
  verification reports it.
* Archiving moves records but anchors the move in the chain, so honest archiving verifies and a
  forged archive does not.
* Export gives someone else enough to check the records without your database.
