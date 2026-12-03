# PRIVACYLENS — API Documentation (M1)

**Base URL:** `http://127.0.0.1:8000`  
**API v1 Prefix:** `/api/v1`  
**Authentication:** `Authorization: Bearer <access_token>` (JWT HS256 with `jti` revocation support)

---

## Standard Error Format

All error responses follow a consistent, stack-trace-free JSON structure:

```json
{
  "error": {
    "code": "unauthorized",
    "message": "Invalid email or password."
  }
}
```

---

## 1. System & Health

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/health` | Public | Reports live API and PostgreSQL connection status (`ok` / `degraded`) |
| `GET` | `/api/v1/health` | Public | Versioned health check alias |
| `GET` | `/api/v1/system/info` | Public | Non-sensitive app metadata and M1–M8 module readiness |

---

## 2. Authentication (`/api/v1/auth`)

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/api/v1/auth/register` | Public | Register a user (Argon2id hash, duplicate email returns `409`), returns JWT pair |
| `POST` | `/api/v1/auth/login` | Public | Authenticate credentials, returns access & refresh JWTs |
| `POST` | `/api/v1/auth/refresh` | Public | Rotate valid unrevoked refresh token for new access + refresh tokens |
| `POST` | `/api/v1/auth/logout` | Bearer | Revoke active access token `jti` (and optional refresh token `jti`) |
| `GET` | `/api/v1/auth/me` | Bearer | Retrieve current authenticated user profile |

---

## 3. Consent Management (`/api/v1/auth/consents`)

Supported categories (all default to `granted: false`):
- `BROWSER_DATA_SYNC`
- `EXTERNAL_AI_PROCESSING`
- `OPTIONAL_ANALYTICS`
- `OPTIONAL_DATA_COLLECTION`

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/api/v1/auth/consents` | Bearer | List current consent state across all 4 categories |
| `PUT` | `/api/v1/auth/consents/{category}` | Bearer | Grant or revoke consent and append immutable audit history |
| `GET` | `/api/v1/auth/consents/history` | Bearer | View chronological consent grant/revocation history |

---

## 4. User Profile (`/api/v1/users`)

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/api/v1/users/me` | Bearer | Read authenticated user settings |
| `PATCH` | `/api/v1/users/me` | Bearer | Update `full_name` and `retention_days` (`7`–`3650`) |
| `DELETE` | `/api/v1/users/me` | Bearer | Delete authenticated user and cascade-owned records |

---

## 5. Unified Evidence (`/api/v1/evidence`)

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/api/v1/evidence` | Bearer | Validate and create a normalized `EvidenceRecord` for an owned target |
| `GET` | `/api/v1/evidence` | Bearer | Filter (`target_type`, `target_id`, `platform`, `evidence_type`, `evidence_category`, `date_from`, `date_to`) & paginate |
| `GET` | `/api/v1/evidence/summary` | Bearer | Aggregate counts strictly grouped by `evidence_type`, `platform`, and `category` |
| `GET` | `/api/v1/evidence/{evidence_id}` | Bearer | Retrieve a single user-owned evidence record (`404` for other users' IDs) |

---

## 6. Target Registries & Scans

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/api/v1/websites` | Bearer | Register an owned website target (normalized origin) |
| `GET` | `/api/v1/websites` | Bearer | Paginated list of owned websites |
| `GET` | `/api/v1/websites/{website_id}` | Bearer | Retrieve an owned website (`404` if not owned) |
| `DELETE` | `/api/v1/websites/{website_id}` | Bearer | Delete an owned website |
| `POST` | `/api/v1/mobile/apps` | Bearer | Register an owned mobile application target |
| `GET` | `/api/v1/mobile/apps` | Bearer | Paginated list of owned mobile apps |
| `GET` | `/api/v1/mobile/apps/{app_id}` | Bearer | Retrieve an owned mobile app |
| `DELETE` | `/api/v1/mobile/apps/{app_id}` | Bearer | Delete an owned mobile app |
| `POST` | `/api/v1/scans` | Bearer | Start a website scan. Body: `{ "url": "https://example.com/path" }`. Ownership comes from the access token. Returns the scan record (`201`) |
| `GET` | `/api/v1/scans` | Bearer | Paginated list of owned scan records |
| `GET` | `/api/v1/scans/{scan_id}` | Bearer | Retrieve an owned scan record (`404` if not owned) |
| `GET` | `/api/v1/scans/{scan_id}/cookies` | Bearer | Paginated cookie metadata. Null Secure/HttpOnly means not observed |
| `GET` | `/api/v1/scans/{scan_id}/storage` | Bearer | Paginated storage key metadata. Values are not stored |
| `GET` | `/api/v1/scans/{scan_id}/network` | Bearer | Paginated request metadata |
| `GET` | `/api/v1/scans/{scan_id}/resources` | Bearer | Paginated script, stylesheet, image, font, and media rows |
| `GET` | `/api/v1/scans/{scan_id}/assessments` | Bearer | Paginated tracker assessments stored as `INFERRED` or `UNKNOWN` evidence |
| `GET` | `/api/v1/scans/{scan_id}/evidence` | Bearer | Paginated evidence for the scan, including `OBSERVED` metadata |

---

## 7. Dashboard (`/api/v1/dashboard`)

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/api/v1/dashboard/overview` | Bearer | Real DB counts (`total_websites`, `total_mobile_apps`, `total_scans`, `total_evidence_records`, `evidence_by_type`, `recent_evidence`, `recent_scans`) |

---

## 8. Planned Future Endpoints (M3–M8 — Not Yet Implemented)

- M2 scan results are served from the owned `/api/v1/scans/{scan_id}/...` routes above.
- M3: `/api/v1/network-observations/extension-batch`
- M4: `/api/v1/mobile/apk-analysis`, `/api/v1/permissions`
- M5: `/api/v1/privacy-policies`, `/api/v1/policy-analysis`
- M6: `/api/v1/risk-assessments`, `/api/v1/assistant`
- M7: `/api/v1/privacy-requests`
