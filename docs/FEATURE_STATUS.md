# PRIVACYLENS — Feature Status Matrix (Docs Mirror)

See [../FEATURE_STATUS.md](../FEATURE_STATUS.md) — kept synchronized at milestone completion.

| ID | Milestone | Module / Feature | Status | Notes |
|---|---|---|---|---|
| **M0-1** | M0 | Repository & Environment Audit | `VERIFIED` | Baseline docs generated |
| **M1-1** | M1 | Project Structure, Config & Docker Compose | `VERIFIED` | PostgreSQL 16 container started and became healthy on 2026-12-03 |
| **M1-2** | M1 | Database Schema & Alembic Migrations | `VERIFIED` | Clean database upgraded to `0002_scan_result_fields` |
| **M1-3** | M1 | Auth (Argon2id, JWT + Revocation), User Isolation & Consents | `TESTED` | Live register, login, and delete passed. Consent mutations remain unit-tested |
| **M1-4** | M1 | Unified Evidence Architecture (`/api/v1/evidence`) | `TESTED` | One live evidence insert passed. Epistemic rules remain unit-tested |
| **M1-5** | M1 | Frontend Shell, Overview Dashboard & Evidence Explorer | `TESTED` | Overview zeros observed in the browser. Evidence Explorer was not re-opened |
| **M2-1** | M2-T01 | SSRF Protection, URL Validation & Scanner Foundation | `TESTED` | 42 security tests passed with an injected DNS resolver |
| **M2-2** | M2-T02 | Website Data Collection (Cookies, Storage, Network, Resources) | `VERIFIED` | Real Chromium collected a local page, including an HttpOnly cookie and redacted secrets |
| **M2-3** | M2-T03 | Tracker Intelligence & Evidence Integration | `TESTED` | Local Chromium hosts stayed unknown. Known-tracker matches remain fixture tests |
| **M2-4** | M2-T04 | Website Scanner API & Frontend | `TESTED` | Live PostgreSQL persistence and browser UI passed. The live API request did not launch Chromium |
| **M2-5** | M2-T05 | Final integration, security, and verification | `TESTED` | Provisionally complete. See `M2_T05_FINAL_VERIFICATION_REPORT.md`. M2 is not fully verified |
| **M3-1** | M3 | Chromium MV3 Extension & Opt-in Sync | `TESTED` | Popup login, explicit sync, and history are implemented. Chrome 158 did not grant `activeTab` to the automated inspect click, so the toolbar inspection was not verified. See `M3_T05_FINAL_VERIFICATION_REPORT.md` |
| **M4–M9** | M4+ | APK, NLP, ML, Management | `PLANNED` | Not started |
