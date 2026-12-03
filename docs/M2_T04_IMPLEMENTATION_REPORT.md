# PRIVACYLENS — M2-T04 Implementation Report
## Website Scanner API & Frontend

**Milestone Task:** M2-T04 (Scanner API & Frontend Integration)  
**Date:** 2026-12-03

---

## 1. Implementation Summary

An authenticated user can submit a website URL. The API validates it with the M2-T01 URL security layer, reuses or creates that user's website, creates a scan row, and runs the existing controlled scanner in the request. M2-T02 observations and M2-T03 assessments are stored with the existing cookie, storage, network, tracker-domain, and evidence models. The React scanner, results, and history pages read those records. The dashboard counts come from the same database queries as M1.

The user id is taken from the access token. A scan runs synchronously. There is no Celery, Redis, or other job worker. Unknown domains stay unknown. Cookie values, storage values, headers, and bodies are not stored.

---

## 2. Files Created and Modified

### Created

- `backend/app/services/scan_persistence.py` — Maps observations onto existing columns and evidence payloads.
- `backend/app/services/website_scan_service.py` — Scan lifecycle and owned result queries.
- `backend/app/repositories/artifact_repository.py` — Cookie, storage, network, tracker-domain, and scan evidence persistence.
- `backend/app/schemas/scans.py` — Scan request and observation response schemas.
- `backend/alembic/versions/20261203_0002_scan_result_fields.py` — Partial status and nullable observation fields.
- `backend/tests/unit/test_website_scan_api.py` — API, ownership, redaction, and lifecycle tests with a mocked browser.
- `frontend/src/pages/WebsiteScannerPage.tsx` — URL form and scan submission.
- `frontend/src/pages/ScanResultPage.tsx` — Overview, observations, assessments, and evidence.
- `frontend/src/tests/scanner.test.tsx` — Frontend scanner, results, history, error, and session tests.
- `docs/M2_T04_IMPLEMENTATION_REPORT.md` — This report.

### Modified

- `backend/app/api/v1/endpoints/scans.py` — Start scan and owned result routes.
- `backend/app/api/v1/endpoints/system.py` — Website scanner module marked implemented.
- `backend/app/core/dependencies.py` — `get_website_scan_service`.
- `backend/app/database/models/scan.py` — Allows `PARTIALLY_COMPLETED`.
- `backend/app/database/models/web_artifacts.py` — Nullable cookie flags and network `party_type`.
- `backend/app/repositories/target_repository.py` — Create and save scan rows.
- `backend/app/services/target_service.py` — Hostname fields on scan responses.
- `backend/app/services/dashboard_service.py` — Recent scans include hostname and counts from stored metrics.
- `backend/app/schemas/targets.py` — Optional website fields on `ScanResponse`.
- `backend/app/scanner/base.py` — Assessment exceptions no longer discard the collection. The exception text is not logged.
- `backend/app/scanner/__init__.py` — Lazy exports so tracker matching and the scanner package can import each other.
- `backend/app/intelligence/trackers/__init__.py` — Package import no longer pulls the engine during scanner startup.
- `backend/app/scanner/observations.py` — Notes that the scan API persists fitting rows.
- `backend/tests/conftest.py` — In-memory artifact store shared with the scan service.
- `frontend/src/App.tsx` — Scanner and result routes.
- `frontend/src/pages/ScanHistoryPage.tsx` — Owned history, summary, and empty state.
- `frontend/src/pages/OverviewPage.tsx` — Recent scans from the dashboard payload.
- `frontend/src/layouts/DashboardLayout.tsx` — Scanner navigation is no longer marked planned.
- `frontend/src/services/apiClient.ts` — A 401 clears the session.
- `frontend/src/services/privacylensApi.ts` — Scan API client.
- `frontend/src/features/auth/AuthContext.tsx` — Session-expired event returns the user to sign-in.
- `frontend/src/types/api.ts` — Scan observation types.
- `FEATURE_STATUS.md`, `docs/FEATURE_STATUS.md`, `README.md`, `docs/API_DOCUMENTATION.md`.

---

## 3. API Endpoints

All scan routes require `Authorization: Bearer <access_token>`.

| Method | Path | Success | Notes |
|---|---|---|---|
| `POST` | `/api/v1/scans` | `201` | Body `{ "url": string }`. Extra fields, including `user_id`, are rejected with `422`. |
| `GET` | `/api/v1/scans` | `200` | Owned history. `page`, `page_size` (1–100). |
| `GET` | `/api/v1/scans/{scan_id}` | `200` | `404` when the scan is missing or owned by someone else. |
| `GET` | `/api/v1/scans/{scan_id}/cookies` | `200` | Paginated cookie metadata. |
| `GET` | `/api/v1/scans/{scan_id}/storage` | `200` | Paginated storage key metadata. |
| `GET` | `/api/v1/scans/{scan_id}/network` | `200` | Paginated request metadata. |
| `GET` | `/api/v1/scans/{scan_id}/resources` | `200` | Rows whose resource type is script, stylesheet, image, font, or media. |
| `GET` | `/api/v1/scans/{scan_id}/assessments` | `200` | Tracker evidence for the scan. |
| `GET` | `/api/v1/scans/{scan_id}/evidence` | `200` | Observed metadata and tracker evidence. |

A blocked or invalid URL is rejected before a website row is created. Invalid URLs return `422`. SSRF blocks return `400`. Missing credentials return `401`.

---

## 4. Request and Response Schemas

`WebsiteScanCreate` accepts only `url`.

`ScanResponse` includes the existing scan columns plus `website_domain` and `website_url` copied from `summary_metrics`. Summary counts include cookie, storage, network, resource, known-tracker, known-provider, unknown-domain, and not-assessed totals, plus `personal_data_transmission: "not_determined"`.

Cookie responses use `is_secure` and `is_http_only` as `true`, `false`, or `null`. Null means the browser did not report the flag. `purpose` stays null. `known_provider` is set only when the hostname matches the seed.

Network responses include `party_type`. `is_third_party` is true only when that party is `third_party`. `category` is the dataset category or `unknown`.

Assessment responses keep `evidence_type` as `INFERRED` for a dataset match and `UNKNOWN` for an unmatched or not-assessed host. `classification_status` is `known_tracker`, `known_provider`, `unknown`, or `not_assessed`.

List bodies use `{ items, total, page, page_size }`.

---

## 5. Database Changes and Migrations

Migration `0002_scan_result_fields` revises `0001_initial_schema`.

- `scans.status` may be `PARTIALLY_COMPLETED`.
- `cookies.path`, `cookies.is_secure`, and `cookies.is_http_only` are nullable so an unobserved value is not stored as `/` or `false`.
- `network_observations.party_type` stores `first_party`, `third_party`, or `unknown`.

No new tables were added. Tracker domains are inserted from the existing seed when a scan matches one, and an existing domain row is reused.

---

## 6. Authentication and Ownership

`get_current_user` supplies the user id. The request body cannot set it. Website lookup uses `(user_id, normalized_origin)`. Scan, cookie, storage, network, and evidence queries filter by that user id and the scan id. Another user's scan id returns `404`. A revoked or missing token returns `401`, and the frontend clears the local session.

---

## 7. Frontend Pages and Components

- `/website-scanner` submits the URL, shows validation and API errors, and shows "Scanning website..." while the request is open.
- `/scans/:scanId` shows overview, cookies, storage, network, external resources, tracker assessments, and evidence type badges.
- `/scans` lists the user's scans with website, status, summary, date, and a result link. An empty account sees an empty state.
- The overview page shows recent scans from `/api/v1/dashboard/overview`. Zero scans stay an empty state.

Unknown hosts are labeled "Unknown domain". The results page states that unknown domains are not confirmed trackers and that a request does not show personal-data transmission.

---

## 8. Scan Lifecycle

Statuses use the existing uppercase values, plus `PARTIALLY_COMPLETED`.

| Status | When |
|---|---|
| `PENDING` | Row created before the scanner starts. |
| `RUNNING` | Committed before `inspect_url`. |
| `COMPLETED` | Navigation finished, collection exists, and tracker assessment exists. |
| `PARTIALLY_COMPLETED` | Navigation finished, but a collector reported an error, collection was truncated, or tracker assessment is missing. |
| `FAILED` | Timeout, browser failure, unexpected scanner exception, or persistence failure. |
| `BLOCKED` | The scanner blocked the target after the scan had started, such as a redirect. |

A URL that fails validation or SSRF checks before the browser starts does not create a scan. A failed scan keeps observations that were already prepared. The stored error text drops values that look like tokens, cookies, or authorization headers.

---

## 9. Persistence Behavior

Rows are replaced for the same scan id before insert, so a repeated persist does not duplicate them. A second scan of the same origin reuses the website and creates a new scan.

Stored when the columns can represent the observation:

- Cookies with a name and domain. Path and Secure/HttpOnly stay null when unobserved.
- Storage keys with an origin and a value length. The value itself is not stored.
- Network and external resource URLs with a hostname. A resource URL already stored as a network row is not inserted again.

Omitted rows are counted in `summary_metrics` as `omitted_cookies`, `omitted_storage`, and `omitted_network`. Inaccessible storage frames without a key are omitted because `storage_records.key_name` and `origin` are required.

Observed metadata becomes `OBSERVED` evidence with source `privacylens_website_scanner`. Dataset matches become `INFERRED` evidence and unmatched hosts become `UNKNOWN` evidence through the existing tracker evidence builder. Those generated evidence rows are the only evidence deleted when a scan's results are replaced.

---

## 10. Backend Test Results

Command:

```powershell
backend\.venv\Scripts\python.exe -m pytest backend\tests -q --tb=line
```

**84 passed, 2 skipped, 0 failed** in 14.89 seconds.

The five new API tests cover authentication, SSRF rejection without calling the browser, invalid URLs, rejected `user_id`, a completed scan with tracker assessments, pagination, history, dashboard counts, failed and partial scans, ownership isolation, secret redaction, and replacement without duplicate rows. Browser execution is a stub. The tracker engine itself runs on the stubbed collection.

Regression coverage still includes the M1 API tests, M2-T01 URL security tests, M2-T02 collection tests, and M2-T03 tracker tests.

---

## 11. Frontend Test Results

Command:

```powershell
npm test
```

Run in `frontend/`.

**10 passed, 0 failed** (2 files). Five are the existing M1 tests. Five new tests cover form validation, scan submission and the loading state, result rendering for known-tracker and unknown-domain rows, empty history, API failure text, and a 401 returning to the sign-in screen.

`npx tsc -b --pretty false` completed with exit code 0.

---

## 12. Chromium Verification Status

**Pending.** `test_real_chromium_collects_local_page_metadata` skipped. The suite does not claim a live browser scan. Playwright Chromium was not launched for M2-T04.

---

## 13. PostgreSQL Verification Status

**Pending.** `test_alembic_migrations_and_live_postgres_flow` skipped because PostgreSQL is not reachable at `127.0.0.1:5432`. A direct socket check returned Windows error `10035`. Migration `0002_scan_result_fields` has not been applied to a live database in this session. API persistence was verified against the in-memory repository used by the unit client, which is the project's existing substitute and is not a live PostgreSQL run.

---

## 14. Known Limitations

- The scan blocks the HTTP request until navigation finishes. There is no background job status beyond the row written before the scanner starts.
- A URL rejected by SSRF checks before the browser starts is not stored as a scan.
- Observations that do not fit the existing non-null columns are counted and omitted rather than stored with a false default.
- External resources share `network_observations`. There is no separate resource table.
- `is_third_party` is true only for an observed third party. The UI reads `party_type`.
- Cookie `purpose` stays empty. A provider name on a cookie is a dataset match, not an observed cookie purpose.
- A dataset match does not show that personal data was transmitted.
- The seed remains the nine-host M2-T03 list.

---

## 15. Unresolved Issues

- Live PostgreSQL migration and persistence have not been executed on this host.
- Real Chromium collection has not been executed on this host.
- The authenticated browser flow was exercised with Vitest and a mocked API. A live browser session against a running API was not run because PostgreSQL is unavailable.

No M2-T04 unit or frontend test is currently failing.

---

## 16. M2-T05 Readiness

**M2-T05 can begin.** The scanner API, ownership checks, and frontend read real scan records. This task did not start M2-T05, the browser extension, Android analysis, policy intelligence, or LLM features. Live Chromium and PostgreSQL verification remain pending and should stay visible as pending rather than treated as complete.
