# 03 - Scenario B: Retention, Redaction, Export

## 1. The three conflicts this scenario resolves

| Feature | Conflict with the tamper-evidence guarantee | Resolution |
|---------|---------------------------------------------|------------|
| Redaction | The hash covers the sensitive value; erasing it breaks the hash. | Hash *commitments* to values, not the values. Erase value + salt, keep commitment. |
| Retention | Removing old records looks exactly like tampering (sequence gap). | Archive a *prefix* and anchor it with a checkpoint that is also recorded inside the chain. |
| Export | A recipient has no database access, so they cannot re-run `/audit/verify`. | A self-describing bundle plus a stdlib-only offline verifier. |

---

## 2. Redaction

### 2.1 Problem
`hash = H(content)`. If `content` contains `accountNumber = 1234-5678`, deleting the number changes
`content`, so the hash no longer matches and every later hash is "broken". Privacy law (e.g. an
erasure request) requires the value to disappear.

### 2.2 Options considered

| Option | Idea | Why accepted / rejected |
|--------|------|-------------------------|
| A. Rewrite the chain after redaction | Recompute all following hashes | **Rejected** - destroys tamper evidence; an attacker can do exactly the same. |
| B. Replace value by `"[REDACTED]"` and re-hash only that record | | **Rejected** - the record's hash changes, so the *next* record's `prevHash` no longer matches. |
| C. Store sensitive data outside the chain, hash only a reference | | Viable, but the split is decided at write time and the log becomes two systems. Not chosen. |
| D. Encrypt sensitive fields, hash the ciphertext, delete the key (crypto-shredding) | | Viable; needs key management per record/subject and key storage that survives backups. Heavier. |
| **E. Salted per-field commitments (chosen)** | Hash `SHA-256(salt : value)` per field; erase value + salt | No key management, works for any field decided at redaction time, chain untouched. |

### 2.3 The chosen scheme
For each top-level payload field `k` with value `v` a random 128-bit salt `s_k` is generated and

```
c_k = SHA-256( s_k + ":" + canonical_json(v) )
record.hash = H( ..., payloadCommitments = { k: c_k, ... }, ... )      # hash version 2
```

Stored per record: `payload` (values), `payloadSalts`, `payloadCommitments`. Redaction deletes
`payload[k]` and `payloadSalts[k]` and leaves `payloadCommitments[k]`, so **`record.hash` and every
later hash are unchanged**.

Why it satisfies both goals:
* *Tamper evidence*: while a value is present, verification recomputes `c_k` and compares it to the
  hashed commitment, so editing a value is still detected (`HASH_MISMATCH`).
* *Privacy*: after redaction only `c_k` remains. The salt is random and deleted, so the value
  cannot be recovered or dictionary-attacked (an unsalted hash of a short account number could be
  brute-forced; a test demonstrates the commitment differs from the unsalted hash).

### 2.4 Redaction must itself be tamper-evident
If "a missing value" were accepted as "redacted", an attacker could delete incriminating payload
values and claim it was a redaction. So every redaction appends a **`FIELD_REDACTED` event** to the
chain (who, which record, which fields, why - never the value). Verification then requires, for every
field with a commitment but no value, a matching `FIELD_REDACTED` event; otherwise it reports
`REDACTION_NOT_RECORDED`. Clients cannot post `FIELD_REDACTED`/`RETENTION_ARCHIVED` through the
normal write API (reserved event types), otherwise they could forge that authorization.

### 2.5 Trade-offs and limitations
| Limitation | Notes |
|------------|-------|
| Field **names** and the fact a field existed stay visible | The commitment key is the field name. Do not put sensitive data in field names. |
| Only **top-level** fields are individually redactable | A nested object is one unit; redact the whole field. Per-leaf commitments (a Merkle tree) would allow finer granularity. |
| Redaction is **irreversible** | By design. Back-ups made earlier still contain the value (operational concern). |
| Data must be classified at redaction time | There is no automatic PII detection; the caller names the fields. |
| Redaction events are in the chain forever | They name the record and fields, never the value. |
| Admin-only | `POST /audit/redactions` needs `X-Admin-Token` and is refused if `AUDIT_ADMIN_TOKEN` is unset (fail closed). |
| Redaction *mutates* stored rows | It is the only operation (besides archival) that touches existing data, and only the unhashed value/salt columns. The append-only API for events is unchanged. |
| Without `AUDIT_HMAC_KEY` a DB-write attacker can still append a forged `FIELD_REDACTED` event at the tail | Same class of limitation as plain hash chains; HMAC removes it. |

---

## 3. Retention

### 3.1 Behaviour
`POST /audit/retention/archive` (admin) with `{"retentionDays": N}` (or `AUDIT_RETENTION_DAYS`):

1. cutoff = now - N days; the **prefix** of live records with `recordedAt < cutoff` is chosen
   (a prefix keeps the live chain contiguous; `recordedAt` is server-assigned, so callers cannot
   influence it, unlike `occurredAt`).
2. Those rows move to `audit_events_archive` (soft delete - nothing is destroyed; they can be
   exported and re-verified).
3. A **checkpoint** `(throughSequence, throughHash)` is stored.
4. A **`RETENTION_ARCHIVED` event** carrying the same numbers is appended to the chain.
   Steps 2-4 happen in one transaction.

### 3.2 Verification with archived records
* `GET /audit/verify` (default, scope `live`): starts at the latest checkpoint - expected next
  sequence is `throughSequence + 1` and expected `prevHash` is `throughHash`. Archived records are
  therefore **not** reported missing (no false positive).
* The verifier also requires the live chain to contain a `RETENTION_ARCHIVED` event that matches
  the checkpoint (`CHECKPOINT_NOT_ANCHORED` otherwise). A checkpoint row is plain data in the DB; this
  stops an attacker deleting records and inventing a checkpoint to hide it.
* `GET /audit/verify?includeArchived=true` (scope `full`): walks archive + live from the genesis
  record, no checkpoint trusted.
* `GET /audit/events?includeArchived=true` queries across both tables.

### 3.3 Trade-offs and limitations
* Default verification does not re-read archived rows (that is what makes it fast); use
  `includeArchived=true` periodically. A test shows tampering in the archive is invisible to the
  live scope and caught by the full scope.
* The latest `RETENTION_ARCHIVED` event is always live, so the chain head always survives archival.
* Archiving does not shrink the database file by itself (the archive is in the same SQLite file);
  production would move the archive table to cold storage.
* Retention is triggered by calling the endpoint (e.g. from a scheduler); there is no built-in cron.
* Hard deletion after archival (a legal "destroy after N years") is out of scope; the design
  supports it by deleting from the archive after exporting a final bundle.

---

## 4. Bulk export

`GET /audit/export?resourceId=...` and/or `actorId=...` (optional `includeLinks=false`).

### 4.1 Bundle contents
| Key | Purpose |
|-----|---------|
| `records` | Every matching record (live **and** archived): fields, `hash`, `prevHash`, `payloadCommitments`, and value + salt for fields that are not redacted. |
| `links` | `{sequence, hash, prevHash}` stubs (no content, nothing sensitive) for records *between* the exported ones, so continuity can be checked across the gaps of a filtered export. |
| `spec` | Hash version, algorithm, canonicalization rules, hashed field list, commitment formula, genesis hash. |
| `chainHead` | Newest record at export time. |
| `bundleDigest` | SHA-256 of everything else: any edit to the file is detected. |

### 4.2 Offline verification (`scripts/verify_bundle.py`, standard library only)
1. recompute `bundleDigest`;
2. for each record: stored values vs commitments, and the record hash recomputed from the `spec`;
3. chain continuity over `records + links` (`prevHash` of each equals the hash of the one before);
4. optional anchors: `--expect-digest`, `--expect-head-hash`.

### 4.3 Limitations (honest ones)
* **Trust anchor**: a forger who controls the file can recompute every hash *and* the digest and
  produce a self-consistent fake. Independence is only complete when the recipient compares
  `bundleDigest`/`chainHead.hash` with a value obtained out-of-band (or the bundle is signed -
  asymmetric signing is out of scope for this prototype). A test shows that a partial forgery
  (record hash + digest fixed) is still caught by the chain link.
* **HMAC mode**: record hashes can only be recomputed by the key holder. Without the key the
  verifier still checks commitments, links and digest, and prints a warning.
* Export of a filtered subset cannot prove *absence* of other records, only that those listed are
  unmodified and correctly placed.
* `links` grows with the gap between the first and last exported record (`includeLinks=false` omits it,
  at the price of unproven continuity - the verifier says so).
* Bundles contain all unredacted values: treat as sensitive; the export endpoint is read-only but
  unauthenticated in this prototype (access control is addressed in Scenario C).

---

## 5. Validation (see `tests/`)
* `unit/test_commitments.py`, `unit/test_chain_verification.py` - scheme and verifier rules.
* `api/test_redaction_api.py` - chain valid after redaction, value gone from every response, event
  recorded, admin guard (fail closed), reserved types, double redaction.
* `api/test_retention_api.py` - no false positive after archiving, live vs full scope, repeatable
  archival, window respected (time-travelled records).
* `api/test_export_api.py` - bundle contents, offline verification, edited/forged bundles, HMAC.
* `integration/test_scenario_b_tampering.py` - direct-DB attacks: silent erasure, forged checkpoint,
  edited/deleted archive rows, removed checkpoint, tampered commitment.
