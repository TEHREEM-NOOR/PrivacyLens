# PRIVACYLENS

**"Know What They Collect. Understand Who Tracks You. Take Control."**

Cross-Platform Privacy Intelligence & Data Tracking Management Platform.

---

## 1. Product Overview

PRIVACYLENS is a modular privacy intelligence platform designed to help users inspect and understand what websites and mobile applications collect, separate direct technical observations from policy declarations and ML/AI inferences, and manage privacy consents and rights requests.

Current Milestone: **M2 — Website Privacy Scanner**.

---

## 2. Features Implemented (M1)

- **FastAPI Modular Monolith Backend (`/api/v1`)**: Application factory, Pydantic v2 validation, structured JSON logging with automatic credential/token redaction, CORS configuration, centralized error envelopes, and Swagger/OpenAPI docs.
- **Argon2id Authentication & JWT Revocation**: User registration, duplicate email protection, login, refresh token rotation, server-side logout token revocation (`revoked_tokens`), user profile updates, and self-service account deletion.
- **PostgreSQL Schema & Alembic Migrations**: 19 normalized SQLAlchemy 2.x tables (including `users`, `revoked_tokens`, `user_consents`, `user_consent_history`, `websites`, `mobile_applications`, `scans`, `evidence_records`, and M2–M7 domain tables) with UUID primary keys, constraints, indexes, and Alembic migrations `0001_initial_schema` and `0002_scan_result_fields`.
- **Unified Evidence Architecture**: Standardized `EvidenceRecord` schema strictly separating `OBSERVED`, `DECLARED`, `INFERRED`, and `UNKNOWN` evidence, enforcing `[0, 1]` confidence bounds, credential redaction, target ownership checks, and an abstract `BaseEvidenceCollector` contract.
- **Default-Deny Consent Management**: Explicit per-category consent storage (`BROWSER_DATA_SYNC`, `EXTERNAL_AI_PROCESSING`, `OPTIONAL_ANALYTICS`, `OPTIONAL_DATA_COLLECTION`) with immutable audit history.
- **Connected React + TypeScript Dashboard**: Light theme default + dark mode toggle, protected routes, live Overview dashboard (real DB counts, zero fabricated metrics), filterable/paginated Evidence Explorer with record creation and inspection, Scan History, Settings & Consent Controls, and honest Planned-Module pages for M3–M7.
- **Website Scanner (M2)**: Authenticated `POST /api/v1/scans` runs the controlled Playwright scanner, reuses an owned website, and stores cookie, storage, and network metadata plus tracker assessments as evidence. The React scanner, results, and history pages read those records. Unknown domains stay unknown.

---

## 3. Technology Stack

- **Backend:** Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2.x, Alembic, Psycopg 3, `argon2-cffi`, PyJWT
- **Database:** PostgreSQL 16 (via Docker Compose)
- **Frontend:** React 18, TypeScript, Vite, Tailwind CSS, React Router, TanStack Query, Recharts, Lucide Icons
- **Testing:** Pytest, HTTPX, Vitest, React Testing Library

---

## 4. Prerequisites

- Python `3.12+`
- Node.js `20+` and `npm`
- Docker Desktop (for local PostgreSQL 16) or a local PostgreSQL 16 server

---

## 5. Installation (Windows PowerShell)

```powershell
# 1. Create Python virtual environment and install backend dependencies
python -m venv backend\.venv
backend\.venv\Scripts\python.exe -m pip install --upgrade pip
backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt

# 2. Install Playwright Chromium browser for website scanning (M2-T01+)
backend\.venv\Scripts\playwright.exe install chromium

# 3. Install frontend dependencies
npm --prefix frontend install
```

---

## 6. Environment Setup

```powershell
Copy-Item .env.example .env
```

Edit `.env` and set a strong `JWT_SECRET_KEY` (at least 32 characters). You can generate one in PowerShell:

```powershell
-join ((1..32) | ForEach-Object { '{0:x2}' -f (Get-Random -Maximum 256) })
```

---

## 7. Database Setup (PostgreSQL + Alembic)

Start Docker Desktop, then start PostgreSQL bound to `127.0.0.1:5432`:

```powershell
docker compose up -d postgres
```

Apply the initial Alembic schema migration:

```powershell
Push-Location backend
.\.venv\Scripts\alembic.exe upgrade head
Pop-Location
```

---

## 8. Backend Startup

```powershell
$env:PYTHONPATH = "backend"
backend\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload
```

---

## 9. Frontend Startup

```powershell
npm --prefix frontend run dev
```

Open `http://localhost:5173`.

---

## 10. Test Execution

```powershell
# Backend unit & PostgreSQL integration tests (integration test runs when PostgreSQL is reachable)
backend\.venv\Scripts\python.exe -m pytest backend\tests -rs

# Frontend unit & component tests
npm --prefix frontend test

# Frontend TypeScript check & production build
npm --prefix frontend run build
```

---

## 11. API Documentation

When running in `development` mode:
- Swagger UI: `http://127.0.0.1:8000/docs`
- ReDoc: `http://127.0.0.1:8000/redoc`
- OpenAPI Schema: `http://127.0.0.1:8000/api/v1/openapi.json`

See [docs/API_DOCUMENTATION.md](docs/API_DOCUMENTATION.md) for the complete M1 endpoint reference.

---

## 12. Known Limitations

- M2 is implemented and provisionally checked. It is not fully verified as one live request: Chromium collection passed on a local page, and PostgreSQL persistence passed with an injected scanner result. Loopback targets stay blocked, and no public website was scanned.
- Chromium MV3 browser extension (M3), Android static APK analysis (M4), privacy policy NLP (M5), ML/LLM intelligence (M6), and privacy request generation (M7) are not implemented.
- Python lint and type checkers are not configured. Frontend production checks are `tsc -b` and `vite build`.
