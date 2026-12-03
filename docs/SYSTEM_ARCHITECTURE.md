# PRIVACYLENS — System Architecture (Updated for M1)

This document mirrors the approved M0 architecture in [../SYSTEM_ARCHITECTURE.md](../SYSTEM_ARCHITECTURE.md) with the M1 backend package refinement:

- `backend/app/core/`: `config.py`, `logging.py`, `security.py`, `dependencies.py`
- `backend/app/database/`: `base.py`, `session.py`, `models/` (`user.py`, `consent.py`, `target.py`, `scan.py`, `tracker.py`, `web_artifacts.py`, `mobile_artifacts.py`, `policy.py`, `intelligence.py`, `privacy_request.py`)
- `backend/app/evidence/`: `models.py`, `schemas.py`, `validation.py`, `collector.py`
- `backend/app/repositories/`, `backend/app/services/`, `backend/app/schemas/`, `backend/app/api/v1/endpoints/`

Additional M1 security refinements:
- **`revoked_tokens` table**: Enables real server-side JWT invalidation on `POST /api/v1/auth/logout` and refresh token rotation on `POST /api/v1/auth/refresh`.
- **`user_consent_history` table**: Preserves an immutable append-only audit trail alongside current `user_consents` preferences (all denied by default).
