# PRIVACYLENS — Implementation Roadmap

This roadmap governs incremental development from **M0** through **M9**. Each milestone satisfies the Definition of Done (code, API docs, DB migrations, frontend integration, error handling, security controls, passing tests, and honest limitation notes) before advancing.

---

## Milestone Overview

| Milestone | Focus | Key Deliverables |
|---|---|---|
| **M0** | Repository & Architecture Audit | `PROJECT_INVENTORY.md`, `SYSTEM_ARCHITECTURE.md`, `IMPLEMENTATION_ROADMAP.md`, `FEATURE_STATUS.md` |
| **M1** | Core Platform | Project scaffolding, PostgreSQL + Alembic schema (18 tables), auth + RBAC + consent records, unified `evidence_records`, FastAPI shell, React/TS/Tailwind dashboard shell, overview metrics from real DB |
| **M2** | Website Privacy Scanner | SSRF-hardened URL validator, Playwright controlled scanner (cookies, local/session storage, third-party scripts/requests, CMP hints), tracker seed database, deterministic rule engine, website report UI |
| **M3** | Browser Extension | Chromium MV3 TypeScript extension (`chrome.cookies`, `chrome.storage`, `chrome.webRequest`/`declarativeNetRequest`), per-site cookie/storage deletion, consent-gated sync to backend, Browser Monitoring page |
| **M4** | Android Static Analyzer | Secure APK upload (magic bytes, size/zip-bomb checks, non-execution), Androguard manifest/component/permission/SDK extraction, Android permission encyclopedia, Mobile App report UI |
| **M5** | Privacy Policy Intelligence | Policy URL/text/file ingestion, deterministic + NLP clause segmentation across 15 categories, supporting quote + location preservation, Policy Analyzer UI |
| **M6** | AI/ML Intelligence Engine | Real labelled dataset ingestion (OPP-115 / public tracker datasets), Scikit-learn classifiers + Precision/Recall/F1/Confusion Matrix/CV evaluation, explainable risk scoring, consent-gated LLM assistant |
| **M7** | Privacy Management | Cookie/storage deletion confirmation flows, Android permission revocation instructions, GDPR/CCPA deletion/access/consent-withdrawal generator & status tracker |
| **M8** | Android Runtime Research & Integration | `VpnService` architecture spec, network metadata ingestion endpoint, explicit TLS/OS limitation documentation |
| **M9** | Testing & Release Preparation | Full Pytest + Vitest + Playwright E2E + security test suite (SSRF, auth isolation, upload fuzzing), production Docker Compose, complete technical docs |

---

## Detailed Milestone Breakdown

### M1 — Core Platform (Next Up)
- **Backend:** FastAPI app factory, Pydantic settings, structured JSON logging with secret redaction, SQLAlchemy 2.0 models + initial Alembic migration for all 18 entities, Argon2/bcrypt password hashing, JWT access/refresh flow, user-scoped CRUD for `/auth`, `/consents`, `/evidence`, `/reports/overview`, `/websites`, `/trackers` (seeded).
- **Frontend:** Vite + React + TypeScript + Tailwind CSS, light/dark theme switcher, left navigation covering all 10 sections, Login/Register flow, Overview dashboard backed exclusively by `/api/v1/reports/overview` (showing `0` counts cleanly before first scan), Evidence Explorer & Settings (consent toggles + account deletion).
- **Infra & Tests:** `docker-compose.yml` (PostgreSQL 16 + backend + frontend), Pytest unit & API integration tests, Vitest component tests.

### M2 — Website Privacy Scanner
- **Security First:** DNS resolution check + private/loopback/link-local/metadata IP blocking (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`), redirect hop cap, byte-size and timeout limits.
- **Playwright Inspector:** Isolated browser context per scan, captures cookies (without storing sensitive cookie values), `localStorage`/`sessionStorage` key metadata, network requests/responses, third-party scripts, basic CMP detection, and normalizes into `EvidenceRecord(OBSERVED)`.
- **Deterministic Rules & Tracker Seed:** Curated seed of known analytics/ad/CDN/CMP domains with source attribution; unknown domains stay `unknown`.

### M3 — Browser Extension
- **MV3 Extension:** `manifest.json` requesting minimal permissions (`cookies`, `storage`, `tabs`, `activeTab`, optional `declarativeNetRequest` / host permissions), popup UI showing active-tab cookies, storage, and third-party requests, user-confirmed cookie/storage clearing, and explicit opt-in backend sync.

### M4 — Android Static Analyzer
- **APK Security:** Max upload size enforcement, `.apk` ZIP signature check, decompression ratio limit, isolated temp directory cleanup, zero execution.
- **Androguard Extraction:** Package, version, min/target SDK, activities, services, receivers, providers, permissions mapped to protection levels (`normal`, `dangerous`, `signature`, `special`), and known SDK package prefix matching — all tagged `OBSERVED — STATIC DECLARATION`.

### M5 — Privacy Policy Intelligence
- **Ingestion:** SSRF-checked URL fetch, pasted text, `.txt`/`.md`/`.pdf` upload.
- **Extraction:** Paragraph-indexed segmentation across the 15 required categories storing exact `supporting_text`, `source_location`, `confidence`, and `explanation`.

### M6 — AI/ML Intelligence Engine
- **ML Discipline:** Use verifiable public policy/tracker datasets; generate real evaluation artifacts (Precision, Recall, F1, Confusion Matrix, CV); expose model metrics transparently in UI/docs.
- **Explainable Risk:** Rule-weighted factor breakdown producing `LOW`, `MODERATE`, `HIGH`, or `INSUFFICIENT_EVIDENCE` with inspectable reasons.
- **LLM Assistant:** Provider-independent adapter with strict database evidence grounding and explicit `external_llm` consent enforcement.

### M7 — Privacy Management
- Interactive cookie/storage deletion actions (via extension bridge or guided browser instructions), Android permission revocation walkthroughs, and privacy rights request generator + status tracker.

### M8 — Android Runtime Research & Integration
- Design document + Android Kotlin `VpnService` prototype/reference specification + `/api/v1/network-observations` runtime metadata ingestion schema, explicitly documenting Android sandbox and TLS restrictions.

### M9 — Testing & Release Preparation
- End-to-end Playwright verification, SSRF/auth/upload security test battery, API documentation audit, and deployment guide.
