# 06 - Final engineering summary

Audit Log Service: a tamper-evident, append-only audit log with retention, redaction, verifiable
export and regulator reporting. Author: Sarthak Shandilya (see `ATTESTATION.md`).

## 1. What was asked and what was delivered

| Scenario | Ask | Delivered | Design doc |
|----------|-----|-----------|------------|
| **A** | Append-only log, queryable, with a way to **prove** nobody edited or deleted past records | SHA-256 hash chain (optional HMAC), `POST/GET /audit/events`, `GET /audit/verify` reporting the first violation and its type, concurrency-safe appends | `02-architecture.md` |
| **B** | Retention, redaction of sensitive data, bulk export - without breaking the proof | Archive + anchored checkpoint; per-field salted commitments so a value can be erased while the chain stays valid; redaction and archiving recorded *in* the chain; verifiable export bundle + offline verifier | `03-scenario-b-design.md` |
| **C** | "Regulators need to be able to audit access to client account data" (deliberately ambiguous) | Clarified requirement with 10 ambiguities and decisions; defined access event; writer / auditor / admin roles; account-access report with integrity proof; every report run recorded in the chain | `04-scenario-c-design.md` |

Constraint check against the brief: private repo with real history (15 commits), `ATTESTATION.md`,
runnable prototype with setup in `README.md`, architecture and per-scenario documents, testing and
limitations (`05-testing-and-limitations.md`), AI usage log (`ai-usage-log.md`, 20 entries), this
summary. No UI or external consumer was needed; everything is validated through the API.

## 2. Plan and how it was executed

1. **Understand** the assignment and reduce it to one sentence per scenario (log entry 1).
2. **Scenario A first**, because B and C both build on the chain: hashing, storage, API, verification,
   tamper demo, then tests (entries 2-9).
3. **Restructure** into `api -> services -> repositories -> core` before adding more features, so B and
   C were added to a clean layout (entry 10).
4. **Scenario B** in the order that made each step verifiable: design options first (redaction has five
   candidate designs), then redaction, retention, export, then attack tests for each (entries 11-15).
5. **Scenario C**, requirement first: clarify, decide, document; then four small steps - define the
   access event, roles and tokens, the report, audit the auditors - each committed separately
   (entries 16-20).
6. **Close-out**: architecture update, testing and limitations, this summary, manual test guide.

Every step ended with the same gates (tests, ruff, mypy, bandit) before a commit.

## 3. Artifacts

| Kind | Where |
|------|-------|
| Code | `src/auditlog/` - `api/`, `services/`, `repositories/`, `core/`, `schemas/`, `config/`; about 1,800 lines |
| Tests | `tests/unit`, `tests/api`, `tests/integration` - 265 tests, 98% coverage; about 1,700 lines |
| Demos | `scripts/` - `tamper_demo.py`, `scenario_b_demo.py`, `verify_bundle.py` (stdlib only), `seed_demo.py`, `db_tool.py`, `api_get.py`, `perf_check.py` |
| Docs | `README.md`, `docs/01` to `06`, `docs/manual-testing-guide.md`, `docs/ai-usage-log.md` |

## 4. The decisions that matter most (and why)

1. **Canonical JSON, not string concatenation, is hashed** - concatenation is ambiguous
   (`"ab"+"c"` = `"a"+"bc"`); there is a test.
2. **`sequence`, `prevHash`, `eventId`, `hashVersion` are inside the hash** - position, link and identity
   are tamper-evident, so reordering or renumbering is caught.
3. **Optional HMAC** - a plain chain only proves consistency; an insider with write access can
   recompute it. HMAC moves the secret out of the database, at the cost of third-party verifiability.
4. **Redaction by salted commitments** - the hash covers commitments, not values, so a value can be
   erased and the chain still verifies. I rejected "rewrite the chain" and "replace with
   `[REDACTED]` and re-hash" because both destroy the tamper evidence the product exists to give.
5. **Redaction and archiving must themselves be chain events** - otherwise an attacker could delete
   evidence and call it a redaction (`REDACTION_NOT_RECORDED`) or invent a checkpoint
   (`CHECKPOINT_NOT_ANCHORED`).
6. **Serialized appends** (`BEGIN IMMEDIATE`, read head, insert) so the chain cannot fork.
7. **Every acknowledged write is flushed to disk** - costs throughput (about 50 events/s measured),
   chosen because an audit log must not lose an acknowledged event.
8. **Scenario C: protect the reads, not only the report** - otherwise `GET /audit/events` would be a
   bypass. Three fail-closed roles, named auditor tokens, `verify` left open because it exposes no
   event content.
9. **Audit the auditors** - a report run is written to the chain before the report is built, so no
   report exists without a record of who ran it; the record cannot be forged or redacted.
10. **Scope** - Scenario C is a thinking exercise; I built one report endpoint and documented what I
    scoped out (alerts, dashboard, real authentication, per-regulator scoping).

## 5. Risks, assumptions and limitations

Full list with mitigations: `docs/05-testing-and-limitations.md` (L1-L18). The ones I would raise
first in a review:

| Risk | Why it matters | Status |
|------|----------------|--------|
| Tail truncation (deleting the newest records) is undetectable from the chain alone | Fundamental to hash chains | Documented; mitigation is to store the head hash externally |
| Without HMAC, a database-write attacker can rebuild the chain | The "proof" then only holds against accidental or naive edits | Documented; `AUDIT_HMAC_KEY` closes it |
| Unreported accesses are invisible; the caller asserts the actor | The report proves what it was told, not what happened | Documented as the scope boundary of Scenario C |
| Tokens are plain environment variables | No rotation, expiry, rate limiting or TLS | Prototype-level, documented |
| Append throughput (about 50 events/s) | Unsuitable for high-volume logging as built | Measured and explained |

Key assumptions: the calling systems report accesses honestly and authenticate with the writer
token; auditor identities are provisioned out of band; the clocks of calling systems are not
trusted (so `recordedAt` is server-assigned and used for retention); money amounts are sent as
strings.

## 6. How AI was used

AI assistance produced the first draft of most code, tests and documents. The traceable record is in
`docs/ai-usage-log.md` (20 entries, each with intent, output, **accepted / modified / rejected**, and
reasons). Examples of where the output was changed or rejected rather than accepted:

* A test expected a renumbered record to be `HASH_MISMATCH`; running it showed the code was right
  (the sequence check runs first) and the *expectation* was wrong (entry 7).
* The first checkpoint design trusted a database row alone; a forged checkpoint could hide deleted
  records, so the checkpoint must be anchored by an event in the chain (entry 12).
* The first "silent erasure" attack test failed for the wrong reason (fake salt) and was rewritten
  (entry 15).
* Writes are protected as well as reads, after seeing that protecting only the report left a bypass
  (entries 16, 18).
* Running the demos for real exposed an unhelpful traceback when a token was missing; fixed
  (entry 18).

Human decisions are marked **[SIGN-OFF]** in the log: hash design, layering, redaction scheme,
checkpoint anchoring, the Scenario C role model and the report's integrity semantics. No real
customer data or secrets were used in any prompt.

## 7. What I would do next

1. Anchor the chain head outside the database (closes the tail-truncation gap).
2. Per-system writer tokens recorded in each event, and an identity provider instead of static tokens.
3. Audit every auditor read (query and export), not only report runs.
4. Incremental verification from checkpoints and batched appends for higher volume.
5. Gateway-level capture of data access so reporting does not depend on each application remembering
   to report.
