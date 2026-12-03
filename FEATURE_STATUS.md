# PRIVACYLENS — Feature Status Matrix

**Status Legend:** `PLANNED` | `IN_PROGRESS` | `IMPLEMENTED` | `TESTED` | `VERIFIED` | `BLOCKED`

> A feature is marked `VERIFIED` only when code, API contract, database migrations, frontend integration, live PostgreSQL checks, security checks, tests, and limitation notes are all observed passing.

---

## Milestone & Module Tracking

| ID | Milestone | Module / Feature | Status | Backend | DB Migration | Frontend | Tests | Known Limitations / Notes |
|---|---|---|---|---|---|---|---|---|
| **M0-1** | M0 | Repository & Environment Audit | `VERIFIED` | N/A | N/A | N/A | N/A | Completed 2026-12-02 |
| **M1-1** | M1 | Project Structure, Config & Docker Compose | `VERIFIED` | Implemented | Implemented | Implemented | Docker Compose started PostgreSQL 16 on 2026-12-03 | Container `privacylens-postgres` became healthy. A new `privacylens_pgdata` volume was created. |
| **M1-2** | M1 | Database Schema & Alembic Migrations | `VERIFIED` | Implemented | `0001_initial_schema`, `0002_scan_result_fields` | N/A | `alembic upgrade head` on a clean database | `alembic_version` is `0002_scan_result_fields`. `PARTIALLY_COMPLETED` is in the scan status check. Cookie flags and `party_type` are nullable. |
| **M1-3** | M1 | Auth (Argon2id, JWT + Revocation), User Isolation & Consents | `TESTED` | Implemented | Implemented | Implemented | Live register, login, and account delete passed; consent mutations remain unit-tested | Live consent writes were not repeated in M2-T05. |
| **M1-4** | M1 | Unified Evidence Architecture (`/api/v1/evidence`) | `TESTED` | Implemented | Implemented | Implemented | Unit tests plus one live evidence insert | Epistemic rules remain covered by unit tests. |
| **M1-5** | M1 | Initial Frontend Shell, Overview & Evidence Explorer | `TESTED` | Implemented | N/A | Implemented | 5 Vitest tests. Overview zeros observed in the browser against live PostgreSQL | Evidence Explorer was not re-opened in the browser during M2-T05. |
| **M2-1** | M2-T01 | SSRF Protection, URL Validation & Scanner Foundation | `TESTED` | Implemented (`app/scanner/`) | N/A | N/A | 42 URL security tests passed | DNS and rebinding cases use an injected resolver. A live malicious resolver was not used. |
| **M2-2** | M2-T02 | Website Data Collection (Cookies, Storage, Network, External Resources) | `VERIFIED` | Implemented (`app/scanner/collectors/`) | Persisted by M2-T04 | N/A | Real Chromium test passed on a local page | Chrome for Testing collected an HttpOnly cookie, redacted secrets, and closed its contexts. The fixture is HTTP, so a Secure cookie was not set. |
| **M2-3** | M2-T03 | Tracker Intelligence & Evidence Integration | `TESTED` | Implemented (`app/intelligence/trackers/`) | Assessments persist with a scan | Results page | 6 unit tests passed. The local Chromium page stayed `unknown` | Known-tracker matches were not confirmed on a live third-party site. |
| **M2-4** | M2-T04 | Website Scanner API & Frontend | `TESTED` | Implemented (`POST /api/v1/scans` and owned result routes) | `0002_scan_result_fields` applied on live PostgreSQL | Scanner, results, and history checked in the browser | Backend 87 passed, 0 skipped. Frontend 11 passed | Live PostgreSQL persistence used an injected scanner result. `POST /scans` did not launch Chromium. |
| **M2-5** | M2-T05 | Final integration, security, and verification | `TESTED` | Audited | Live migration applied | Browser journey checked | See `docs/M2_T05_FINAL_VERIFICATION_REPORT.md` | Provisionally complete. M2 is not fully verified because Chromium and PostgreSQL were not exercised in one API request. |
| **M3-1** | M3 | Chromium MV3 Extension & Opt-in Sync | `TESTED` | Login, consent-gated snapshot ingest, history, and owner isolation are implemented | `0003_extension_snapshots` on live PostgreSQL | Extension popup. Dashboard `/browser-monitoring` is still the planned page | Extension 57 passed. Backend 101 passed, 1 skipped. Chrome 158 loaded the unpacked extension | Not `VERIFIED`. Automated Chrome could not grant `activeTab`, so the toolbar Inspect and Sync Snapshot button were not exercised. See `docs/M3_T05_FINAL_VERIFICATION_REPORT.md` |
| **M4-1** | M4 | Secure APK Upload & Androguard Static Analysis | `PLANNED` | Pending | Schema ready | Planned view | Pending | Scheduled for M4 |
| **M5-1** | M5 | Privacy Policy Ingestion & NLP Extraction | `PLANNED` | Pending | Schema ready | Planned view | Pending | Scheduled for M5 |
| **M6-1** | M6 | ML Classifiers, Risk Assessor & Consent-Gated LLM Assistant | `PLANNED` | Pending | Schema ready | Planned view | Pending | Scheduled for M6 |
| **M7-1** | M7 | Privacy Controls & Data Rights Request Generator | `PLANNED` | Pending | Schema ready | Planned view | Pending | Scheduled for M7 |
| **M8-1** | M8 | Android Runtime Monitoring Design & Metadata API | `PLANNED` | Pending | Pending | Pending | Pending | Scheduled for M8 |
| **M9-1** | M9 | Full E2E, Security Battery & Release Docs | `PLANNED` | Pending | N/A | Pending | Pending | Scheduled for M9 |
