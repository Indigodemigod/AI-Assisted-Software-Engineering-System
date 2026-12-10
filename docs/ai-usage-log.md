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
| 3 | 2026-12-10 | T2-T6 design | Propose hashing/canonicalization, storage, verify design for Scenario A | Design in `docs/01-requirements.md` | Modified | Chose HMAC as optional hardening; chose cursor pagination on `sequence`. |
