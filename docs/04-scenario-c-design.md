# Scenario C - Auditing access to client account data

> Requirement as given: **"Regulators need to be able to audit access to client account data."**

This document turns that one ambiguous sentence into a requirement we can build and test. It
records the ambiguities I found, the decision taken for each, the assumptions, the design and the
scope boundary. Decisions marked **[SIGN-OFF]** were confirmed by me (the engineer).

---

## 1. Clarified requirement

The audit log so far records what *changed* (writes). The requirement is about what was
*looked at*. A regulator must be able to ask:

> "Between date X and date Y, **who** accessed **client account Z**, **how**, **when**, and
> **why** - and can I trust that this answer has not been altered?"

So the system must:

1. **Record** every access to client account data as an event in the existing tamper-evident chain.
2. **Restrict who can read** the audit data, because the log itself reveals who looked at which
   client (that is sensitive).
3. **Answer** the regulator's question with a report, together with an integrity proof.
4. **Audit the auditors**: every report run is itself recorded in the chain.

## 2. Ambiguities and decisions

| # | Ambiguity | Options considered | Decision | Why |
|---|-----------|--------------------|----------|-----|
| 1 | What is "access"? | Writes only / reads too / logins | **Reads and exports.** Access types `VIEW`, `SEARCH`, `EXPORT`. Writes are already covered by Scenario A events. | The gap is reads; a curious employee changes nothing but still matters to a regulator. |
| 2 | Who is "the actor"? | Employees only / any principal | **Any identified caller** (employee, service account, customer). The audit service stores the `actorId` it is told. | The service cannot know more than what the calling system reports (see limitations). |
| 3 | What is "client account data"? | Specific field list / everything | **Any data of a client account**, identified by `accountId`. The event lists the *names* of the fields touched, never their values. | Putting values in the log would copy the sensitive data into a second place. |
| 4 | One event per search? | One per search query / one per account returned | **One event per account touched.** A search that returns 20 accounts is reported as 20 `SEARCH` events by the calling system. | A regulator asks per account; this keeps the report query simple. |
| 5 | Is the *reason* for access required? | Required / optional / absent | **Optional `purpose` field; the report flags accesses without one.** **[SIGN-OFF]** | Not every legacy caller can supply a reason on day one, but missing reasons must be visible, not hidden. |
| 6 | Who is "a regulator", and how do they get in? | Shared login / named identities | **Named auditor tokens**, one per regulator/auditor, configured outside the code. **[SIGN-OFF]** | We must know *who* ran each report in order to audit the auditors. |
| 7 | Which endpoints need protection? | Only the new report / writes + reads / everything | **Writes need a writer token. Query, export and report need an auditor token. `verify` stays open.** **[SIGN-OFF]** | Protecting only the report would leave `GET /audit/events` and `GET /audit/export` as a bypass. `verify` returns only integrity status (no client data), so it is left open. |
| 8 | Real-time or on demand? | Dashboard / alerts / report | **On-demand report.** | Smallest thing that answers the regulator's question. |
| 9 | How does the regulator trust the report? | Trust us / integrity proof | **Report carries the chain verification result and chain head hash.** | The regulator can compare the head hash with a value they stored earlier. |
| 10 | Report format | JSON / CSV / PDF | **JSON.** | CSV/PDF are presentation only. |

## 3. Assumptions

* A1. The systems that serve client data (the "calling systems") call this service to report each
  access. This service cannot observe accesses by itself.
* A2. Calling systems authenticate with a **writer token**. The `actorId` inside the event is
  asserted by the caller, i.e. we trust the calling system to report the true end user.
* A3. Regulator and auditor identities are provisioned out of band (environment configuration for
  this prototype; an identity provider in production).
* A4. Clock: `occurredAt` is supplied by the calling system; `recordedAt` is assigned by this service
  and is the time used for retention, as in Scenario B.
* A5. Account identifiers are not secret on their own; client values (balances, names) never go
  into access events.
* A6. Money/legal retention periods for access events are set by policy, not by this prototype.

## 4. Design

### 4.1 The access event

Uses the existing `POST /audit/events` with a fixed shape for this event type:

| Field | Value |
|-------|-------|
| `eventType` | `ACCOUNT_DATA_ACCESSED` |
| `actorId` | who accessed (e.g. `employee-77`) |
| `resourceType` | must be `ACCOUNT` |
| `resourceId` | the account id |
| `payload.accessType` | **required**: `VIEW`, `SEARCH` or `EXPORT` |
| `payload.fields` | optional list of field *names*, e.g. `["balance", "address"]` |
| `payload.purpose` | optional text reason (flagged in the report if missing) |
| `payload.channel` | optional, e.g. `branch-portal`, `api` |

Because these are ordinary chain records, they are tamper-evident, verifiable and exportable, and
Scenario B redaction/retention apply to them without new code.

### 4.2 Roles and tokens

| Role | Header | Configured by | May call |
|------|--------|---------------|----------|
| writer | `X-Writer-Token` | `AUDIT_WRITER_TOKEN` | `POST /audit/events` |
| auditor | `X-Auditor-Token` | `AUDIT_AUDITOR_TOKENS="name:token,name:token"` | `GET /audit/events`, `GET /audit/export`, `GET /audit/reports/account-access` |
| admin | `X-Admin-Token` | `AUDIT_ADMIN_TOKEN` (existing) | redaction, retention |
| none | - | - | `GET /audit/verify` |

All roles **fail closed**: if the matching variable is not configured the endpoints refuse the
request (403), exactly as the admin guard already does. A missing or wrong token gives 401. Tokens
are compared in constant time, and every configured auditor token is compared on each request
(no early exit), so timing does not reveal which auditor matched.

Safety rules added while building this step (not in the first draft):

* **One token, one role.** The server refuses to start if the admin, writer and auditor tokens are
  not all different, so a reused secret cannot quietly turn "writer" access into "admin" access.
* **One token, one auditor.** Two auditors may not share a token, otherwise the name written into
  the "audit the auditors" record would be unreliable.
* **Bad configuration stops the server at start-up** (a malformed `AUDIT_AUDITOR_TOKENS` raises an
  error that never echoes a token value) instead of silently running with a role disabled.

### 4.3 The report

`GET /audit/reports/account-access?accountId=...&from=...&to=...` (auditor token)

Returns:

* `accountId`, period (`from` inclusive, `to` exclusive - same convention as `/audit/events`),
  `generatedAt`, `requestedBy` (the auditor name)
* `totalAccesses`
* `byActor`: for each actor, the count, counts per access type, first and last access time
* `accessesWithoutPurpose`: count and the sequence numbers, so the regulator can follow up
* `accesses`: the list of access records (sequence, eventId, actor, type, fields, purpose, time)
* `integrity`: the full result of chain verification, with the same fields as `/audit/verify`
  (`intact`, first violation if any, `headHash`, ...). It is a **full** verification (live +
  archive), because the report also reads archived records. `headHash` is the chain head at report
  time; when the chain is broken `intact` is false and `headHash` is null.

Implementation notes (what was actually built):

* The period filters on `occurredAt`, exactly like `GET /audit/events`.
* Archived records are included: a regulator's question does not stop at the retention window.
* The summary counts are always complete. Only `accesses` and `withoutPurposeSequences` are capped
  (500 entries); `listsTruncated` says when a cap was hit.
* Only `ACCOUNT_DATA_ACCESSED` events with `resourceType=ACCOUNT` and `resourceId=accountId` count.
  A normal write to the same account is not an access.
* A deleted or edited access record is **not** hidden by the report: the missing record simply is
  not listed, but `integrity.intact` is false, so the report says it cannot be trusted.
* Reading the log needs an auditor token, so a report is only available to named auditors.

### 4.4 Auditing the auditors

Every report run that passes input validation appends a `REPORT_GENERATED` event to the chain:

| Field | Value |
|-------|-------|
| `actorId` | `auditor:<name>` (the prefix keeps auditors apart from employees with the same name) |
| `resourceType` / `resourceId` | `ACCOUNT` / the account the report was about |
| `payload` | `{"report": "account-access", "periodFrom": ..., "periodTo": ...}` (`null` = open ended) |

How it behaves:

* **Reserved type.** `REPORT_GENERATED` is in the reserved set, so clients cannot forge one through
  `POST /audit/events` (422), and admins cannot redact one - the record of who looked is permanent.
* **Written before the report is built.** No report exists without a record of who ran it, and the
  report's own `integrity` check covers that record. The report returns `reportEventSequence`, the
  sequence number of its own log entry, so a regulator can cite it.
* **Tamper-evident like everything else.** Editing the actor of a run record is a `HASH_MISMATCH`;
  deleting one is a `SEQUENCE_GAP`.
* **Not counted as an access.** The report only counts `ACCOUNT_DATA_ACCESSED` events, so running a
  report does not change the numbers in the next report.
* **Findable by account.** Because the resource is the account, `GET /audit/events?resourceId=...`
  shows both the accesses and the reports that looked at them.
* **Failed requests are not recorded** (401/403 or invalid input): nothing was produced. That is a
  limitation, see section 6.

## 5. Scope boundary

**In scope:** the access event shape and validation, three roles, protected read endpoints, one
report endpoint, recording report runs, tests, a demo.

**Out of scope (deliberately):**

* Real authentication (SSO/OAuth/mTLS), token rotation or expiry
* A UI or dashboard, CSV/PDF output
* Real-time alerting or anomaly detection ("employee viewed 500 accounts")
* Discovering accesses that no system reported
* Per-regulator limits on which accounts they may query
* Pagination of the report's `accesses` list (it is capped, see limitations)

## 6. Known limitations (stated honestly)

1. **Unreported accesses are invisible.** The service can only prove what it was told. A calling
   system that forgets to log an access leaves no trace. Mitigation in production: log at the data
   layer (database proxy or gateway), not in each application.
2. **The caller asserts the actor.** A compromised calling system can submit false `actorId`s.
   With one shared writer token we also cannot tell *which* system wrote an event. Mitigation:
   per-system writer tokens recorded in the event (future work).
3. **Tokens live in environment variables.** No expiry, rotation or revocation. Acceptable for a
   prototype; not for production.
4. **The report is as trustworthy as the chain.** The integrity proof detects edits and deletions
   inside the chain, but the Scenario A limits still apply (tail truncation, DB-write attacker
   without an HMAC key). A regulator should store the `integrity.headHash` from each report.
5. **Verification at report time is O(n).** Fine for a prototype; production would verify
   incrementally from checkpoints.
6. **The report caps the number of listed accesses** (the summary counts are always complete).
7. **A redacted `purpose` counts as "no purpose".** If an admin later redacts the `purpose` field
   of an access event (Scenario B), the report cannot tell that apart from a purpose that was never
   given. The redaction itself is still recorded in the chain.
8. **Only report runs are audited, not every auditor read.** An auditor who uses
   `GET /audit/events` or `GET /audit/export` directly instead of the report leaves no
   `REPORT_GENERATED` record. Scoped out to keep the prototype small; the fix would be to log those
   calls the same way (same mechanism, different event type).
9. **Failed or denied attempts are not recorded** (wrong token, invalid input). Repeated guessing
   of auditor tokens would only show up in the web server's own logs. The run event is written
   before the report is built, so if building the report then fails (for example the database goes
   away) a run is recorded that never returned data - over-recording, which is the safe direction.

## 7. Acceptance criteria (used to check the build)

| # | Criterion |
|---|-----------|
| C1 | `ACCOUNT_DATA_ACCESSED` with missing/invalid `accessType` or `resourceType != ACCOUNT` is rejected with 422. |
| C2 | `POST /audit/events` without a valid writer token is refused (401); unconfigured -> 403. |
| C3 | `GET /audit/events`, `/audit/export` and the report are refused without a valid auditor token. |
| C4 | `GET /audit/verify` still works without any token. |
| C5 | The report for an account returns only that account's accesses within the period, correctly counted per actor and type. |
| C6 | Accesses without a purpose are counted and listed in the report. |
| C7 | Tampering with an access record makes the report's `integrity.intact` false. |
| C8 | Each report run creates a `REPORT_GENERATED` event naming the auditor; clients cannot post that type themselves. |
| C9 | All 138 existing tests still pass. |
