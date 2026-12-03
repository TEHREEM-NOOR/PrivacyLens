# PRIVACYLENS — System Architecture

**"Know What They Collect. Understand Who Tracks You. Take Control."**

---

## 1. Architectural Style & Core Principles

PRIVACYLENS is designed as a **Modular Monolith** with strict internal module boundaries and a single normalized persistence layer. Microservices are deliberately avoided in the initial build to keep deployment, transactional consistency, schema migrations, and local development reliable and testable.

### Non-Negotiable Engineering Invariants

1. **Evidence Epistemology Separation:** Raw technical observations (`OBSERVED`, `OBSERVED — STATIC DECLARATION`), legal/policy claims (`DECLARED`), ML/LLM interpretations (`INFERRED`), and technical visibility gaps (`UNKNOWN`) are stored with explicit `evidence_type`, `source`, `source_reference`, and `detection_method`. They are **never merged**.
2. **Collector Pluggability:** Every collector (Website Scanner, Browser Extension, APK Static Analyzer, Policy Analyzer, future Android Runtime) implements a common collector output contract producing normalized `EvidenceRecord` payloads without rewriting the intelligence engine.
3. **Zero Fabricated Intelligence:** Unknown domains stay `unknown`; requested Android permissions are labeled static declarations (not proven runtime data access); cookies are not labeled trackers solely by name; ML models report real evaluation metrics on real datasets only.
4. **Consent-First Privacy:** Extension telemetry sync and external LLM calls require explicit persisted `user_consent_records`. Credentials, auth cookies' secret values, and browsing history are never silently captured or transmitted.
5. **Defense-in-Depth Security:** SSRF protection (DNS resolution + IP range blocking + redirect checks), APK validation without execution, JWT auth with user ownership isolation, rate limiting, and safe redacted logging.

---

## 2. High-Level System Architecture

```mermaid
flowchart TB
    subgraph Clients["Client Surfaces"]
        FE["React + TypeScript Dashboard<br/>(Vite + Tailwind)"]
        EXT["Chromium MV3 Browser Extension<br/>(Cookies, Requests, Storage, Blocking)"]
    end

    subgraph API["FastAPI Backend (/api/v1)"]
        AUTH["Auth & Consent Guard"]
        ROUTES["Versioned REST Routers"]
        RL["Rate Limiter & Input Validation"]
    end

    subgraph Collectors["Pluggable Collectors & Normalization"]
        WEB["Website Scanner<br/>(Playwright + SSRF Guard)"]
        APK["Android APK Analyzer<br/>(Androguard Static Parser)"]
        POL["Policy Ingestor<br/>(URL / Text / Document)"]
        EXT_IN["Extension Telemetry Ingestor"]
        MOB_RT["Android Runtime Collector<br/>(M8 Future Capability)"]
        NORM["Evidence Normalizer"]
    end

    subgraph Intelligence["AI/ML & Privacy Intelligence Engine"]
        RULES["Deterministic Rule Engine<br/>(Cookies, Domains, Permissions, SDKs)"]
        TRACKER_DB["Tracker Intelligence Registry"]
        ML["Scikit-learn Classifiers<br/>(Evaluated Models + Explainability)"]
        RISK["Explainable Risk Assessor"]
        LLM["Provider-Independent LLM Assistant<br/>(Evidence-Grounded + Consent-Gated)"]
    end

    subgraph Management["Privacy Management"]
        CTRL["Cookie/Storage & Permission Guides"]
        RIGHTS["Data Deletion / Access / Consent<br/>Withdrawal Request Generator"]
    end

    subgraph Data["Data Layer (PostgreSQL + SQLAlchemy + Alembic)"]
        PG[("PostgreSQL 16")]
    end

    FE --> API
    EXT -->|"Opt-in Consent Only"| API
    API --> Collectors
    API --> Management
    API --> Intelligence
    Collectors --> NORM --> PG
    Intelligence --> PG
    Management --> PG
```

---

## 3. Recommended Folder Structure

```text
PrivacyLens/
├── PROJECT_INVENTORY.md
├── SYSTEM_ARCHITECTURE.md
├── IMPLEMENTATION_ROADMAP.md
├── FEATURE_STATUS.md
├── README.md
├── .gitignore
├── .env.example
├── docker-compose.yml
├── backend/
│   ├── pyproject.toml
│   ├── requirements.txt
│   ├── alembic.ini
│   ├── alembic/
│   │   ├── env.py
│   │   └── versions/
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py
│   │   ├── core/
│   │   │   ├── config.py
│   │   │   ├── database.py
│   │   │   ├── logging.py
│   │   │   ├── rate_limit.py
│   │   │   ├── security.py          # Password hashing, JWT, auth dependencies
│   │   │   └── ssrf.py              # URL & DNS/IP SSRF protection
│   │   ├── models/                  # SQLAlchemy 2.0 ORM models (18 tables)
│   │   │   ├── __init__.py
│   │   │   ├── base.py
│   │   │   ├── user.py
│   │   │   ├── target.py            # websites, mobile_applications
│   │   │   ├── scan.py              # scans, scan_history
│   │   │   ├── web_artifacts.py     # cookies, storage_records, network_observations
│   │   │   ├── mobile_artifacts.py  # application_permissions, sdk_records
│   │   │   ├── tracker.py           # tracker_domains
│   │   │   ├── policy.py            # privacy_policies, policy_findings
│   │   │   ├── intelligence.py      # evidence_records, risk_assessments, ml_predictions
│   │   │   └── management.py        # privacy_requests, user_consent_records
│   │   ├── schemas/                 # Pydantic v2 request/response contracts
│   │   ├── collectors/              # Pluggable data collectors
│   │   │   ├── base.py
│   │   │   ├── web_scanner.py       # Playwright controlled inspector
│   │   │   ├── apk_analyzer.py      # Androguard static APK analyzer
│   │   │   ├── policy_ingestor.py   # Policy URL/text/file parser
│   │   │   └── extension_ingestor.py
│   │   ├── intelligence/
│   │   │   ├── normalizer.py        # Unified EvidenceRecord builder
│   │   │   ├── rules.py             # Deterministic rules (cookies, perms, SDKs, domains)
│   │   │   ├── tracker_registry.py  # Seed & lookup tracker intelligence
│   │   │   ├── policy_nlp.py        # Clause segmentation & category extraction
│   │   │   ├── ml_pipeline.py       # Scikit-learn training/eval/inference
│   │   │   ├── risk_assessor.py     # Transparent factor-based exposure scoring
│   │   │   └── llm_assistant.py     # Provider-agnostic grounded Q&A
│   │   ├── management/
│   │   │   ├── request_generator.py # Deletion/access/withdrawal templates
│   │   │   └── guides.py            # Browser & Android permission revocation guides
│   │   ├── data/                    # Curated open tracker/permission/SDK knowledge bases
│   │   │   ├── trackers_seed.json
│   │   │   ├── android_permissions.json
│   │   │   └── android_sdks.json
│   │   └── api/
│   │       └── v1/
│   │           ├── router.py
│   │           ├── auth.py
│   │           ├── websites.py
│   │           ├── web_scans.py
│   │           ├── cookies.py
│   │           ├── trackers.py
│   │           ├── network_observations.py
│   │           ├── mobile_apps.py
│   │           ├── apk_analysis.py
│   │           ├── permissions.py
│   │           ├── privacy_policies.py
│   │           ├── policy_analysis.py
│   │           ├── evidence.py
│   │           ├── risk_assessments.py
│   │           ├── assistant.py
│   │           ├── privacy_requests.py
│   │           ├── reports.py
│   │           └── consents.py
│   └── tests/
│       ├── conftest.py
│       ├── unit/
│       ├── integration/
│       └── security/
├── frontend/
│   ├── package.json
│   ├── tsconfig.json
│   ├── vite.config.ts
│   ├── tailwind.config.ts
│   ├── index.html
│   └── src/
│       ├── main.tsx
│       ├── App.tsx
│       ├── api/                     # Typed REST client & auth token handling
│       ├── types/                   # Shared TS interfaces matching backend schemas
│       ├── components/              # Layout, Sidebar, EvidenceBadge, RiskBreakdown, Charts
│       ├── pages/
│       │   ├── OverviewPage.tsx
│       │   ├── WebsiteScannerPage.tsx
│       │   ├── BrowserMonitoringPage.tsx
│       │   ├── MobileAnalyzerPage.tsx
│       │   ├── TrackerExplorerPage.tsx
│       │   ├── PrivacyPoliciesPage.tsx
│       │   ├── AssistantPage.tsx
│       │   ├── PrivacyManagementPage.tsx
│       │   ├── ScanHistoryPage.tsx
│       │   └── SettingsPage.tsx
│       └── tests/
├── extension/
│   ├── package.json
│   ├── tsconfig.json
│   ├── manifest.json                # Chromium Manifest V3
│   └── src/
│       ├── background/service_worker.ts
│       ├── popup/
│       ├── options/
│       └── shared/
├── ml/
│   ├── datasets/                    # Real open labelled policy/tracker datasets + provenance
│   ├── notebooks/
│   └── artifacts/                   # Versioned model cards & evaluation reports
└── docs/
    ├── API_CONTRACTS.md
    ├── RISK_METHODOLOGY.md
    ├── ANDROID_RUNTIME_DESIGN.md
    └── SECURITY_AND_PRIVACY.md
```

---

## 4. Standardized Evidence Model

Every collector normalizes outputs into `evidence_records` with the following canonical schema:

| Field | Type | Description |
|---|---|---|
| `evidence_id` | UUID (PK) | Stable unique identifier |
| `user_id` | UUID (FK -> `users`) | Owner user for strict tenant/user isolation |
| `scan_id` | UUID (FK -> `scans`, nullable) | Associated scan run |
| `target_id` | UUID | ID of `websites`, `mobile_applications`, or `privacy_policies` |
| `target_type` | Enum (`website`, `mobile_app`, `privacy_policy`) | Target entity category |
| `platform` | Enum (`web`, `browser_extension`, `android_static`, `android_runtime`, `policy_document`) | Collection surface |
| `evidence_category` | String | e.g., `cookie`, `storage`, `network_request`, `permission`, `sdk`, `policy_disclosure` |
| `evidence_type` | Enum (`OBSERVED`, `DECLARED`, `INFERRED`, `UNKNOWN`) | Epistemic classification — never merged |
| `observed_value` | Text / JSONB | Exact raw observation or excerpt (sanitized of credential secrets) |
| `normalized_value` | String | Canonicalized identifier (e.g., eTLD+1 domain, Android permission constant) |
| `source` | String | Collector/source name (e.g., `playwright_scanner`, `androguard_manifest`, `policy_nlp`) |
| `source_reference` | String | Exact URL, DOM/script reference, `AndroidManifest.xml`, or policy paragraph index |
| `detection_method` | String | e.g., `browser_cookie_jar`, `manifest_xml_parse`, `tracker_registry_exact_match`, `tfidf_classifier` |
| `confidence` | Float (`0.0`–`1.0`) | `1.0` for direct deterministic observation; calibrated probability for ML inference |
| `observed_at` | DateTime (TZ) | UTC timestamp of collection |
| `additional_metadata` | JSONB | Structured supplementary attributes (flags, protection level, etc.) |

---

## 5. Database Design (PostgreSQL + SQLAlchemy)

All 18 required entities with UUID primary keys, `created_at` / `updated_at` timestamps, foreign keys, and user-ownership scoping:

1. **`users`**: `id`, `email` (unique, indexed), `hashed_password`, `full_name`, `role` (`user`, `admin`), `is_active`, `retention_days`, `created_at`, `updated_at`.
2. **`user_consent_records`**: `id`, `user_id` (FK), `consent_type` (`external_llm`, `extension_sync`, `telemetry_storage`), `granted` (bool), `purpose_description`, `granted_at`, `revoked_at`, `created_at`, `updated_at`.
3. **`websites`**: `id`, `user_id` (FK), `url`, `domain` (indexed), `normalized_origin`, `title`, `created_at`, `updated_at`.
4. **`mobile_applications`**: `id`, `user_id` (FK), `package_name` (indexed), `app_name`, `version_name`, `version_code`, `min_sdk`, `target_sdk`, `sha256_hash`, `file_size_bytes`, `created_at`, `updated_at`.
5. **`scans`**: `id`, `user_id` (FK), `target_id`, `target_type`, `scan_type` (`web_scan`, `extension_snapshot`, `apk_static`, `policy_analysis`), `status` (`pending`, `running`, `completed`, `failed`, `blocked`), `error_message`, `started_at`, `completed_at`, `summary_metrics` (JSONB), `created_at`, `updated_at`.
6. **`scan_history`**: `id`, `user_id` (FK), `scan_id` (FK), `event_type`, `actor`, `details` (JSONB), `created_at`, `updated_at`.
7. **`tracker_domains`**: `id`, `domain` (unique, indexed), `company`, `category` (`analytics`, `advertising`, `social_media`, `fingerprinting`, `session_replay`, `customer_engagement`, `content_delivery`, `functional`), `known_purpose`, `related_domains` (JSONB), `evidence_source`, `source_reliability` (`high`, `medium`, `low`), `last_verified_at`, `created_at`, `updated_at`.
8. **`cookies`**: `id`, `user_id` (FK), `scan_id` (FK), `website_id` (FK), `name`, `domain`, `path`, `expires_at`, `is_secure`, `is_http_only`, `same_site`, `party_type` (`first_party`, `third_party`, `unknown`), `persistence_type` (`session`, `persistent`), `tracker_domain_id` (FK nullable), `known_provider`, `purpose`, `classification_basis`, `created_at`, `updated_at`. *(Note: cookie values are intentionally NOT stored by default to prevent credential/session capture).*
9. **`storage_records`**: `id`, `user_id` (FK), `scan_id` (FK), `website_id` (FK), `storage_type` (`local_storage`, `session_storage`, `indexed_db`), `origin`, `key_name`, `value_length`, `value_classification` (`identifier_like`, `preference_like`, `opaque`, `unknown`), `is_accessible`, `created_at`, `updated_at`. *(Note: raw values are inspected in-memory/truncated or hashed where sensitive, never storing auth tokens).*
10. **`network_observations`**: `id`, `user_id` (FK), `scan_id` (FK), `website_id` (FK nullable), `mobile_app_id` (FK nullable), `request_url` (sanitized query params), `destination_domain` (indexed), `resource_type`, `http_method`, `status_code`, `is_third_party`, `tracker_domain_id` (FK nullable), `category`, `created_at`, `updated_at`.
11. **`application_permissions`**: `id`, `user_id` (FK), `scan_id` (FK), `mobile_app_id` (FK), `permission_name` (indexed), `protection_level` (`normal`, `dangerous`, `signature`, `special`, `unknown`), `requires_runtime_approval`, `meaning`, `legitimate_purpose`, `privacy_implications`, `evidence_status` (`OBSERVED — STATIC DECLARATION`), `created_at`, `updated_at`.
12. **`sdk_records`**: `id`, `user_id` (FK), `scan_id` (FK), `mobile_app_id` (FK), `sdk_name`, `package_prefix`, `vendor`, `sdk_category` (`advertising`, `analytics`, `crash_reporting`, `social`, `payment`, `functional`, `unknown`), `detection_evidence` (JSONB), `evidence_status` (`OBSERVED — STATIC DECLARATION`), `created_at`, `updated_at`.
13. **`privacy_policies`**: `id`, `user_id` (FK), `website_id` (FK nullable), `mobile_app_id` (FK nullable), `source_type` (`url`, `pasted_text`, `uploaded_file`), `source_url`, `document_title`, `raw_text`, `content_sha256`, `word_count`, `created_at`, `updated_at`.
14. **`policy_findings`**: `id`, `user_id` (FK), `policy_id` (FK), `scan_id` (FK nullable), `category` (15 policy categories), `supporting_text`, `source_location` (paragraph/section offset), `classification`, `confidence`, `explanation`, `detection_method`, `created_at`, `updated_at`.
15. **`evidence_records`**: Unified canonical table described in Section 4, indexed on `(user_id, target_id, target_type)` and `(evidence_type, evidence_category)`.
16. **`risk_assessments`**: `id`, `user_id` (FK), `scan_id` (FK), `target_id`, `target_type`, `exposure_level` (`LOW`, `MODERATE`, `HIGH`, `INSUFFICIENT_EVIDENCE`), `score` (`0`–`100`), `methodology_version`, `factor_breakdown` (JSONB), `limitations`, `created_at`, `updated_at`.
17. **`ml_predictions`**: `id`, `user_id` (FK), `evidence_id` (FK nullable), `target_id`, `target_type`, `model_name`, `model_version`, `task_type`, `input_summary`, `predicted_label`, `confidence`, `feature_attributions` (JSONB), `created_at`, `updated_at`.
18. **`privacy_requests`**: `id`, `user_id` (FK), `target_id` (nullable), `target_type` (nullable), `provider_name`, `provider_contact`, `request_type` (`data_deletion`, `data_access`, `consent_withdrawal`), `status` (`draft`, `ready`, `submitted`, `acknowledged`, `completed`, `rejected`), `generated_subject`, `generated_body`, `user_notes`, `submitted_at`, `created_at`, `updated_at`.

### Raw Evidence vs. Interpreted Intelligence Separation
- **Raw / Observed Tables:** `cookies`, `storage_records`, `network_observations`, `application_permissions`, `sdk_records`, `privacy_policies`, and `evidence_records` (`OBSERVED` / `DECLARED`).
- **Interpreted Tables:** `risk_assessments`, `ml_predictions`, `policy_findings` (`INFERRED`), and `evidence_records` (`INFERRED`).

---

## 6. Versioned REST API Contract (`/api/v1`)

All endpoints return JSON, validate inputs with Pydantic v2, enforce JWT authentication & user ownership (except `/auth/register`, `/auth/login`, `/health`), use cursor/limit-offset pagination (`page`, `page_size`, `total`, `items`), and return a standard error shape (`{"error": {"code": "...", "message": "...", "details": ...}}`).

| Prefix | Core Endpoints | Purpose |
|---|---|---|
| `/api/v1/auth` | `POST /register`, `POST /login`, `POST /refresh`, `GET /me`, `DELETE /me`, `GET/PUT /consents` | Authentication, account deletion, consent management |
| `/api/v1/websites` | `GET /`, `POST /`, `GET /{id}`, `DELETE /{id}` | Manage inspected websites |
| `/api/v1/web-scans` | `POST /`, `GET /`, `GET /{id}` | Trigger Playwright scan & retrieve scan status/results |
| `/api/v1/cookies` | `GET /` (filter by `scan_id`, `website_id`, `party_type`, `persistence_type`) | Inspect captured cookie metadata |
| `/api/v1/trackers` | `GET /`, `GET /{id}`, `POST /` (admin/curated), `GET /lookup?domain=` | Explore & lookup tracker intelligence database |
| `/api/v1/network-observations` | `GET /`, `POST /extension-batch` (consent-checked) | Query observed requests & ingest extension snapshots |
| `/api/v1/mobile/apps` | `GET /`, `GET /{id}`, `DELETE /{id}` | Manage analyzed mobile apps |
| `/api/v1/mobile/apk-analysis` | `POST /upload`, `GET /{scan_id}` | Upload APK (size/type validated, non-executed) & retrieve static report |
| `/api/v1/permissions` | `GET /`, `GET /catalog/{permission_name}` | Query app permission findings & Android permission encyclopedia |
| `/api/v1/privacy-policies` | `POST /` (URL/text/file), `GET /`, `GET /{id}`, `DELETE /{id}` | Ingest privacy policy documents |
| `/api/v1/policy-analysis` | `POST /{policy_id}/analyze`, `GET /{policy_id}/findings` | Run NLP/ML extraction & inspect cited findings |
| `/api/v1/evidence` | `GET /` (filter by `target_id`, `evidence_type`, `category`) | Unified evidence explorer |
| `/api/v1/risk-assessments` | `POST /compute`, `GET /`, `GET /{id}` | Compute & inspect explainable risk breakdown |
| `/api/v1/assistant` | `POST /ask` (requires `external_llm` consent if external provider enabled) | Evidence-grounded privacy assistant |
| `/api/v1/privacy-requests` | `POST /generate`, `GET /`, `PATCH /{id}`, `DELETE /{id}` | Generate & track deletion/access/withdrawal requests |
| `/api/v1/reports` | `GET /overview`, `GET /targets/{type}/{id}` | Aggregated real database metrics & exportable report |

---

## 7. Module Dependencies (Directed Acyclic Graph)

```text
core (config, db, security, ssrf)
  └── models
        └── schemas
              ├── collectors (web_scanner, apk_analyzer, policy_ingestor, extension_ingestor)
              │     └── intelligence.normalizer
              ├── intelligence (rules, tracker_registry, policy_nlp, ml_pipeline, risk_assessor, llm_assistant)
              └── management (request_generator, guides)
                    └── api.v1 routers -> main.py
```

- **Frontend (`frontend/`)** depends solely on the `/api/v1/*` OpenAPI contract.
- **Browser Extension (`extension/`)** operates independently in Chromium MV3 and optionally posts consented snapshots to `/api/v1/network-observations/extension-batch` (or `/web-scans`).

---

## 8. Technical Feasibility & Risk Assessment

| Area | Feasibility | Key Risks & Limitations |
|---|---|---|
| **Website Scanner (Playwright)** | High | Headless Chromium consumes significant RAM/CPU; dynamic SPAs, bot-protection/CAPTCHAs, and authenticated flows limit automated visibility. Must enforce strict timeouts, page byte caps, concurrency limits, and DNS-pinning SSRF protection. |
| **Browser Extension (MV3)** | High | Manifest V3 restricts blocking `webRequest` in consumer browsers (must use `declarativeNetRequest` for user-configured blocking and `webRequest` read-only observation). Cannot inspect `HttpOnly` cookies via JS `document.cookie` (uses `chrome.cookies` API where permitted). |
| **Android APK Static Analysis** | High | `androguard` works cleanly in Python 3.12, though large APKs or obfuscated dex files increase parse time and memory. Static analysis **cannot prove** runtime transmission or dynamic code loading. |
| **Android Runtime Monitoring (M8)** | Constrained by OS | Android `VpnService` can observe IP/port/DNS/SNI metadata without root, **not** decrypted HTTPS payloads of third-party apps (TLS pinning & Android 7+ CA restrictions). Must be documented honestly as metadata-only. |
| **Privacy Policy NLP & ML** | Medium-High | Real labelled corpora (e.g., OPP-115 / open policy datasets) are needed for honest Scikit-learn evaluation; without downloading real datasets, ML must clearly report dataset provenance or remain disabled/untrained rather than using synthetic metrics. |
| **PostgreSQL & Docker in Windows Sandbox** | Operational Note | No local `psql` binary on PATH; Docker config requires unsandboxed host execution. Automated tests should support PostgreSQL via `DATABASE_URL` and isolated test DB fixtures. |
