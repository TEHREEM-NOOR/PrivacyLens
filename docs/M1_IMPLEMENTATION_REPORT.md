# PRIVACYLENS — M1 Implementation Report

**Milestone:** M1 — Core Platform Foundation  
**Date:** 2026-12-03

---

## 1. Executive Summary

M1 established the full-stack modular monolith foundation for PRIVACYLENS:
- FastAPI backend (`backend/`) with Argon2id password hashing, JWT access/refresh tokens with server-side `revoked_tokens` logout invalidation, user-scoped ownership enforcement, default-deny consent management, and the Unified Evidence Architecture.
- PostgreSQL 16 Docker Compose configuration (`docker-compose.yml`) and complete SQLAlchemy 2.x + Alembic initial migration (`0001_initial_schema`) covering 19 tables.
- React + TypeScript + Vite + Tailwind CSS frontend (`frontend/`) integrated with `/api/v1`, featuring Login, Registration, Protected Routes, Overview Dashboard, Evidence Explorer, Scan History, Settings & Consent Controls, Light/Dark themes, and honest Planned-Module views for M2–M7.

## 2. Architecture Implemented & M0 Adjustment

Following M1 structuring best practices while keeping the approved M0 modular monolith design, backend packages were refined cleanly into:
- `app/core/` (settings, Argon2id/JWT security, structured JSON logging with redaction, FastAPI dependency injection)
- `app/database/` (`base.py`, `session.py`, `models/` for all domain entities)
- `app/evidence/` (`models.py`, `schemas.py`, `validation.py`, `collector.py` interface for future M2–M8 collectors)
- `app/repositories/`, `app/services/`, `app/schemas/`, and `app/api/v1/endpoints/`

## 3. Verification Summary

- **Alembic Offline SQL Generation:** Verified (`alembic upgrade head --sql` outputs clean PostgreSQL DDL).
- **Backend Unit & API Contract Tests (`pytest`):** **12 passed, 1 skipped** (`test_alembic_migrations_and_live_postgres_flow` skipped because Docker Desktop Linux engine / PostgreSQL was not running on `127.0.0.1:5432`).
- **Frontend Tests (`vitest`):** **5 passed (5)**.
- **Frontend TypeScript & Production Build (`tsc -b && vite build`):** Passed cleanly (`dist/` generated).

## 4. Remaining Checks Requiring Host PostgreSQL

Because the Docker Desktop Linux engine daemon (`//./pipe/dockerDesktopLinuxEngine`) was not running during M1 verification and no native `psql` binary is installed:
1. Start Docker Desktop on Windows and run `docker compose up -d postgres`.
2. Run `backend\.venv\Scripts\alembic.exe upgrade head` inside `backend\`.
3. Re-run `backend\.venv\Scripts\python.exe -m pytest backend\tests -rs` to execute and verify `test_alembic_migrations_and_live_postgres_flow` against live PostgreSQL 16.
