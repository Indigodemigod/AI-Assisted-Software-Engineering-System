# AI Usage Log

Traceability of AI assistance. Every entry records the intent of the prompt, what the AI
produced, and what the engineer did with it (**Accepted / Modified / Rejected**) and why.
The engineer reviews and signs off on every change; high-impact decisions are marked **[SIGN-OFF]**.

Secure-AI rules followed: no real customer data or secrets in prompts; assignment text is
used only inside my own tooling/accounts; AI output is never committed unreviewed; generated
dependencies are checked before use.

| # | Date | Task | Prompt intent | AI output | Decision | Rationale / notes |
|---|------|------|---------------|-----------|----------|------------------|
| 1 | 2026-12-10 | Understand assignment | Explain the assignment, constraints, scenarios and propose a plan | Summary + plan | Accepted (plan trimmed to fit one day) | Used to confirm my own reading of the PDF. |
| 2 | 2026-12-10 | T1 setup | Scaffold repo: `pyproject.toml`, `.gitignore`, attestation, docs skeleton | Files | Accepted, attestation fields left for me to fill in personally | Attestation must be my own statement. |
| 3 | 2026-12-10 | T2-T6 design | Propose hashing/canonicalization, storage, verify design for Scenario A | Design in `docs/01-requirements.md` | Modified | Chose HMAC as optional hardening; chose cursor pagination on `sequence`. **[SIGN-OFF]** hash design (canonical JSON + SHA-256/HMAC, prevHash and sequence inside the hash). |
| 4 | 2026-12-10 | T2 hashing | Implement pure canonical-JSON + hash functions with unit tests | `hashing.py`, `test_hashing.py` | Accepted after review | Added a test for delimiter ambiguity myself; confirmed NaN is rejected. |
| 5 | 2026-12-10 | T3-T5 storage + API | Implement SQLite append (atomic), query with filters, cursor pagination, Pydantic models | `storage.py`, `schemas.py`, `main.py` | Modified | AI first returned the row as stored; I normalize the payload through canonical JSON *before* hashing so write-time and verify-time hashes always agree. Kept `from` inclusive / `to` exclusive. |
| 6 | 2026-12-10 | T6 verify | Implement chain walk reporting first violation + type | `verification.py` | Accepted after review | Decided the check order (sequence -> hash -> prevHash) so an edit-and-rehash attack surfaces at the *next* record as `PREV_HASH_MISMATCH`. |
| 7 | 2026-12-10 | T7 tests | Generate tamper/API/concurrency tests | `tests/` (69 tests) | Modified | **Rejected AI expectation**: a renumbered record was expected to be `HASH_MISMATCH`; running the test showed the sequence check fires first (`SEQUENCE_GAP`). The code was right, my test expectation was wrong - fixed the test and documented why. |
| 8 | 2026-12-10 | Quality gates | Run ruff, mypy (strict), bandit, coverage | 97% coverage, no lint/type findings | Modified | Bandit flagged 3 SQL-string findings (B608). Reviewed manually: only constant column names are interpolated, all values are bound parameters -> suppressed with justification comments instead of ignoring silently. |
| 9 | 2026-12-10 | T8 demo | Script that writes, verifies, tampers directly in SQLite, verifies again | `scripts/tamper_demo.py` | Accepted | Ran it against a live uvicorn server: verify reported `HASH_MISMATCH` at the tampered sequence. |
| 10 | 2026-12-10 | Refactor: project structure | I asked for a clearer layout: APIs, logic and config in separate folders, `requirements.txt` in the root | Split the single-module code into `api/`, `services/`, `repositories/`, `core/`, `schemas/`, `config/`; tests into `unit/`, `api/`, `integration/` | Modified | **[SIGN-OFF]** layering decision (api -> services -> repositories -> core). Changed the repository `append` to take a "build next record" callback so hashing stays out of the persistence layer while the head-read + insert remains one atomic transaction. `pyproject.toml` reads runtime dependencies from `requirements.txt`; dev tools in `requirements-dev.txt` (setuptools cannot parse `-r` lines, so I did not wire that one into pyproject). Behaviour unchanged: the existing 69 tests passed unmodified apart from imports; added 7 unit tests for config and pure verification. |
