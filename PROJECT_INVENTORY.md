# PRIVACYLENS — Project Inventory (M0 Audit)

**Audit Date:** 2026-12-02  
**Workspace Path:** `C:\Users\USER2205\Documents\PORTFOLIO_PROJECTS\PrivacyLens`  
**Audit Milestone:** M0 — Repository and Architecture Audit

---

## 1. Repository Inspection Summary

A direct inspection of `C:\Users\USER2205\Documents\PORTFOLIO_PROJECTS\PrivacyLens` shows a **completely empty greenfield directory**:

- **Existing Source Files:** None (0 files, 0 subdirectories prior to M0 documentation).
- **Existing Technologies:** None configured inside `PrivacyLens/`.
- **Existing Dependencies:** None (`pyproject.toml`, `requirements.txt`, `package.json`, `Dockerfile` do not exist yet).
- **Existing Tests:** None.
- **Existing Database / Migrations:** None.

---

## 2. Version Control & Workspace Context

Running `git status` inside `PrivacyLens/` revealed:

- `PrivacyLens/` is currently a subdirectory inside a parent Git repository (`C:\Users\USER2205\Documents\PORTFOLIO_PROJECTS`) on branch `main` tracking `origin/main`.
- The parent working tree shows `deleted: ../README.md` and permission-restricted sibling directories (`portfolio/`, `Trace_project/`).
- **Potential Conflict / Risk:**
  1. `PrivacyLens/` does not yet have its own `.gitignore` or isolated Git repository boundary.
  2. Committing or running broad Git commands from the parent level could unintentionally interact with parent repository state outside `PrivacyLens/`.
  3. **Mitigation:** Create a comprehensive `PrivacyLens/.gitignore` before generating `.venv`, `node_modules`, build artifacts, SQLite/local scratch files, or `.env` files, and keep all project commands scoped strictly inside `PrivacyLens/`.

---

## 3. Development Environment Audit

Tools and runtimes verified on the host machine during M0:

| Tool / Runtime | Observed Version / Status | Notes & Constraints |
|---|---|---|
| Python | `3.12.10` | Clean global site-packages (only `pip 25.0.1` installed). Should use an isolated `.venv` in `backend/.venv`. |
| pip | `25.0.1` | Available; package downloads require network access outside the sandbox (`BypassSandbox: true`). |
| Node.js | `v24.14.0` | Available for React/Vite frontend and TypeScript browser extension builds. |
| npm | `11.9.0` | Available (`pnpm` and `uv` are **not** installed). |
| OpenJDK | `17.0.20.1` LTS | Installed (useful for Android tooling if needed). |
| Android `adb` | Not installed | Not on `PATH`; M4 uses Python static APK parsing (`androguard`), so `adb` is not required until M8 runtime research. |
| Docker | `29.4.0` (Compose `v5.1.1` plugin) | CLI installed; inside sandbox `C:\Users\USER2205\.docker\config.json` returns `Access is denied`, so Docker operations must run outside sandbox or directly by the user. |
| PostgreSQL (`psql`) | Not installed on `PATH` | No native `psql` binary detected; local PostgreSQL should run via `docker compose` (PostgreSQL 16) or user-installed PostgreSQL. |

---

## 4. Gap Analysis (Current vs. Target Platform)

| Component | Current State | Target State |
|---|---|---|
| Backend API (FastAPI + SQLAlchemy + Alembic) | Missing | Versioned `/api/v1/*` modular monolith with PostgreSQL |
| Frontend Dashboard (React + TS + Vite + Tailwind) | Missing | 10-section responsive privacy intelligence dashboard |
| Website Privacy Scanner (Playwright + SSRF Guard) | Missing | Controlled headless inspection with cookie/storage/network capture |
| Browser Extension (Chromium MV3 + TypeScript) | Missing | Active-tab cookie/storage/request inspector with consent-gated sync |
| Android Static Analyzer (Androguard) | Missing | Isolated APK parser for manifest, permissions, components, SDKs |
| Privacy Policy Intelligence (NLP) | Missing | URL/text/file ingestion with grounded category extraction & citations |
| Tracker Intelligence Registry | Missing | Sourced, reliability-rated domain/company/category database |
| AI/ML Privacy Engine | Missing | Deterministic rules, Scikit-learn models (real evals), consent-gated LLM assistant, explainable risk scoring |
| Privacy Management Controls | Missing | Cookie/storage controls, permission guides, data rights request generator |
| Test Suites & CI/Docker Infra | Missing | Pytest, Vitest, Playwright tests, security tests, Docker Compose |

---

## 5. Immediate M0 Conclusion

Because `PrivacyLens/` is greenfield, there is no legacy code at risk of being overwritten. All architectural decisions can be established cleanly before M1 implementation begins, with careful attention to:
1. Using `npm` (not `pnpm`) for Node workspaces.
2. Providing `docker-compose.yml` for PostgreSQL 16 while supporting test execution against PostgreSQL and isolated test fixtures.
3. Enforcing strict separation between **raw observed/declared evidence** and **inferred intelligence** from day one.
