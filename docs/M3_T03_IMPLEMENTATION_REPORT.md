# M3-T03 — Consent-Gated Browser Snapshot API

Date: 2026-12-03

Backend ingest for the metadata collected by the M3-T02 extension. The extension does not log in or upload yet. This task does not change the Playwright scanner.

## Decision

Extension inspections are stored in new tables, not in `scans` or `network_observations`.

A `scans` row would appear in `GET /api/v1/scans` and in the dashboard scan count. Those surfaces count server-side website scans. Resource timing does not include an HTTP method, and `network_observations.http_method` defaults to `GET`, so putting these URLs there would invent a method the browser did not report. A snapshot status of `PENDING` or `RUNNING` would also imply that the server navigated to the page.

`ConsentService.has_consent` already implements default-deny: a missing row and a row with `granted=false` both return false. Revoke is the existing upsert that sets `granted` to false and appends history. No change to that service was required.

`TrackerIntelligenceEngine` is not called. M3-T01 recommended dataset matches as `INFERRED` evidence. This task requires third-party origins to stay browser-observed metadata and forbids labeling them as confirmed trackers. A dataset match is therefore not stored. Tracker comparison remains for a later task.

`URLSecurityValidator` is not called. That validator resolves DNS and blocks loopback, which is correct for a server that is about to fetch a URL. This API stores a URL the user already opened and does not connect to it. `http://127.0.0.1` is accepted. The M2 SSRF checks on `POST /api/v1/scans` are unchanged.

## Files created

- `backend/app/database/models/extension_snapshot.py`
- `backend/alembic/versions/20261203_0003_extension_snapshots.py`
- `backend/app/schemas/extension_snapshot.py`
- `backend/app/repositories/extension_snapshot_repository.py`
- `backend/app/services/extension_snapshot_service.py`
- `backend/app/api/v1/endpoints/extension_snapshots.py`
- `backend/tests/unit/test_extension_snapshots.py`

## Files modified

- `backend/app/database/models/__init__.py` — register the new models with Alembic metadata
- `backend/app/core/dependencies.py` — `get_extension_snapshot_service`
- `backend/app/api/v1/router.py` — mount the router
- `backend/tests/conftest.py` — in-memory snapshot repository for the unit client
- `backend/tests/integration/test_postgres_integration.py` — live snapshot test, and the expected Alembic head is now `0003_extension_snapshots`

The scanner, consent rules, evidence validation rules, and `POST /api/v1/scans` were not changed. `FEATURE_STATUS.md` was not changed. `browser_extension` remains `PLANNED` until login and sync exist.

## Endpoint contract

Authentication is the existing Bearer access token. The user id is the token subject.

`POST /api/v1/extension/snapshots`

Extra fields are rejected. The body cannot set `user_id`, `consent_granted`, `evidence_type`, cookies, headers, or bodies. Party and counts are computed on the server. The client does not send them.

| Field | Rule |
|---|---|
| `client_snapshot_id` | Required UUID. Idempotency key for this user. |
| `page_url` | Required. `http` or `https` only. Max 4096 characters. No userinfo, whitespace, or browser-internal scheme. |
| `page_title` | Optional. Max 200 characters. Control characters are removed. |
| `inspected_at` | Required timezone-aware timestamp. More than 24 hours in the future is rejected. |
| `resource_urls` | Optional list of strings. Max 300 items. Each max 4096 characters. |

Body limit: 768 KiB, checked from `Content-Length` and from the bytes read. A larger body is `422` with message `The snapshot body is too large.` and is not parsed.

Rejected submissions are HTTP errors. Nothing is written.

| Result | Status | Body `status` |
|---|---|---|
| New snapshot | 201 | `accepted` |
| Same user and same `client_snapshot_id` | 200 | `already_stored` |
| Missing, denied, or revoked consent | 403 `forbidden` | — |
| No or invalid token | 401 | — |
| Invalid body or page URL | 422 `validation_error` | — |
| Another user's snapshot id | 404 | — |

Consent is checked before URL validation and before any website or snapshot write. A denied user who submits `chrome://newtab` receives 403, not a URL error. A consent flag in the body cannot grant access: the field is rejected with 422, and the service has no parameter for it.

A replay still requires current `BROWSER_DATA_SYNC` consent. The stored row is returned unchanged. A different page URL on the replay is ignored, so a second body cannot overwrite the stored URL.

`GET /api/v1/extension/snapshots/{snapshot_id}`

Added for M3-T04 and for the isolation tests. The caller must own the row. Another user receives the same 404 as a missing id. There is no list endpoint. M3-T04 still needs a paginated history query; this read is only the single record whose id the sync response will return.

GET does not re-check consent. Revoking `BROWSER_DATA_SYNC` stops new submissions. It does not hide a snapshot that was stored while consent was granted. Account deletion still cascades through `user_id`.

### Example

Request:

```http
POST /api/v1/extension/snapshots
Authorization: Bearer <access-token>
Content-Type: application/json
```

```json
{
  "client_snapshot_id": "6f1c0c3e-1b4a-4c2d-9a55-0a6e5c2b9f10",
  "page_url": "https://example.com/home?token=secret&id=42#session",
  "page_title": "Example",
  "inspected_at": "2026-12-03T10:15:00+00:00",
  "resource_urls": [
    "https://example.com/app.js",
    "https://cdn.example/lib.js?password=hunter2"
  ]
}
```

Response `201`:

```json
{
  "snapshot_id": "b7e1c2a0-5d44-4f1a-8c3e-91a0d6e2c111",
  "website_id": "3a9d0e77-6c21-4b55-9f10-2d8c4a1e7702",
  "status": "accepted",
  "inspected_at": "2026-12-03T10:15:00Z",
  "page_origin": "https://example.com",
  "counts": {
    "first_party_resources": 1,
    "third_party_resources": 1,
    "omitted_resources": 0,
    "duplicate_resources": 0,
    "third_party_origins": 1
  }
}
```

The stored page URL is `https://example.com/home?token=REDACTED&id=42`. The fragment is dropped. The resource is stored as `https://cdn.example/lib.js?password=REDACTED`. `GET` returns those sanitized URLs to the owner. The POST response does not.

## Consent

Every submission calls `ConsentService.has_consent(user_id, ConsentCategory.BROWSER_DATA_SYNC)`.

| Stored consent | Result |
|---|---|
| No row | 403, no website, no snapshot, no evidence |
| `granted=false` | 403, nothing written |
| Granted, then revoked | 403 for a new submission. The earlier snapshot remains. |
| `granted=true` | The snapshot may be stored |

Missing consent is not treated as approval. The three denial cases use the same 403 message and do not write.

## Persistence

Migration `0003_extension_snapshots` revises `0002_scan_result_fields`.

`extension_snapshots`

- `user_id` → `users.id` `ON DELETE CASCADE`
- `website_id` → `websites.id` `ON DELETE CASCADE`
- Unique `(user_id, client_snapshot_id)`
- Indexes on `user_id`, `(user_id, inspected_at)`, and `website_id`
- Sanitized `page_url` (max 2048), `page_title` (max 200), `page_origin` (max 512), `inspected_at`
- Stored counts and status `accepted`
- Count columns are constrained to be non-negative

`extension_snapshot_resources`

- `snapshot_id` and `user_id`, both `ON DELETE CASCADE`
- `origin`, `sanitized_url`, `party` constrained to `first_party` or `third_party`
- Unique `(snapshot_id, sanitized_url)`

The website is the existing `(user_id, normalized_origin)` row. A second inspection of the same origin does not create a second website. The first website row is left as it was. Each snapshot keeps its own sanitized page URL and title.

Party is origin equality: scheme, host, and port. `www` and the apex host are different origins. A different port or scheme is third-party. This matches the extension. It does not use `party.py` site keys.

Evidence uses the existing `evidence_records` table. `scan_id` is null. One page row and one row per stored resource:

| Field | Value |
|---|---|
| `evidence_type` | `OBSERVED` |
| `platform` | `BROWSER` |
| `source` | `privacylens_browser_extension` |
| `detection_method` | `browser_resource_timing` |
| `confidence` | `1.0` |
| `evidence_category` | `browser_page` or `browser_resource` |
| `additional_metadata.personal_data_transmission` | `not_determined` |
| `additional_metadata.tracker_assessment` | `not_performed` |

Descriptions state that the record does not prove tracking or personal-data transmission. Snapshot and evidence rows are inserted in one transaction. The website insert still uses the existing repository, which commits before that transaction. A crash between those commits can leave a website with no snapshot. A unique collision on `client_snapshot_id` rolls back and returns the original snapshot.

Dashboard scan counts do not include these rows. Dashboard evidence counts do, because the evidence table is shared. That is the existing evidence total, applied to new `OBSERVED` rows.

## Security and privacy

- The handler does not call `URLSecurityValidator`, Playwright, or a website scan.
- The submitted URL is not fetched, resolved, or logged.
- Logs include the snapshot id and host or origin. They do not include the query string.
- Cookie values, page text, form data, passwords, headers, and bodies are not accepted and are not stored.
- Sensitive query names use the existing `redact_url` helper. Values become `REDACTED`. Fragments and URL userinfo on a page URL are rejected rather than stored. A resource URL with userinfo or a non-http scheme is omitted and counted.
- Validation errors name the field. They do not echo the submitted value.
- Ownership is the JWT user id on every read and write.

An unsupported resource does not fail a valid page. `chrome://` in `resource_urls` increments `omitted_resources` and is not stored. An unsupported page URL rejects the whole request and writes nothing.

## Tests

Unit tests use `unit_client` and the in-memory fakes. They do not open PostgreSQL.

Live tests use the Docker PostgreSQL 16 container `privacylens-postgres` on `127.0.0.1:5432`. Docker Desktop was not running at the start of the session. It was started, the existing container was already defined, and it reported healthy. `alembic upgrade head` applied `0003_extension_snapshots` to that database. The volume was not dropped. Test users were deleted afterward.

Command, from `backend/`:

```text
.\.venv\Scripts\python.exe -m pytest tests/unit tests/security tests/integration --tb=line
```

Result on 2026-12-03: **100 passed, 1 skipped, 5 warnings in 16.00s**.

The skip is the pre-existing `test_real_chromium_collects_local_page_metadata`. It skips when Chromium cannot be launched. This task did not run it and did not change the scanner.

The 13 snapshot unit tests cover:

- Authenticated submission with consent, `OBSERVED` / `BROWSER` evidence, and no scan, cookie, or network rows
- Missing, explicitly denied, and revoked consent write nothing
- Revoke after a successful store blocks a new snapshot and keeps the old one readable by the owner
- `consent_granted`, `user_id`, `evidence_type`, `cookie`, and `headers` are rejected and write nothing
- Missing and invalid tokens
- Browser-internal schemes, `file`, `javascript`, `data`, `ftp`, userinfo, and malformed page URLs
- Query and fragment redaction, including log text
- Body over 768 KiB, 301 resources, a resource over 4096 characters, and a 300-resource boundary
- Duplicate and fragment-collapsed resources
- Loopback ports, scheme differences, and `www` as third-party, with one website row per origin
- Idempotent replay does not store the second URL
- Two users with the same client id get different snapshots and cannot read each other
- `URLSecurityValidator`, DNS lookup of the submitted host, Playwright startup, and `ControlledWebsiteScanner.inspect_url` are not called

`test_live_postgres_extension_snapshot_consent_and_isolation` is the live database check. It confirmed:

- Alembic version `0003_extension_snapshots`
- 403 with no consent, then a stored loopback snapshot after grant
- Redacted `page_url`, no `PGSECRET` in `extension_snapshots` or `extension_snapshot_resources`
- Resource parties `first_party` and `third_party`
- Evidence `OBSERVED`, platform `BROWSER`, `scan_id` null, description contains `does not prove`
- No `scans` or `cookies` rows for that user
- The other user receives 404
- Revoke leaves the one stored row and rejects the next post

The two existing PostgreSQL tests also passed, including the M2 scan persistence test. Its expected head was updated from `0002_scan_result_fields` to `0003_extension_snapshots`. The scan status and column checks in that test are unchanged.

The M2 SSRF suite in `tests/security/test_scanner_url_security.py` passed. Loopback is still rejected for `POST /api/v1/scans`.

## Known limitations

- The extension cannot authenticate or sync. Those are M3-T04.
- There is no paginated snapshot list. `GET` by id is the only retrieval route.
- Tracker dataset comparison is not performed. Third-party origins are not classified as known or unknown trackers.
- Cookie and storage metadata are not accepted. M3-T02 does not collect them.
- A resource that cannot be represented as a sanitized http(s) URL is omitted. It does not fail the snapshot when the page URL is valid.
- Website creation commits before the snapshot transaction.
- `GET /api/v1/evidence` can still create manual evidence without `BROWSER_DATA_SYNC`. That route was not reused for sync.
- `GET /api/v1/system/info` still reports `browser_extension` as `PLANNED`.

## Remaining M3 work

- M3-T04: popup login, session-only tokens, a sync action that posts this contract, and a dashboard history. History should read `extension_snapshots`, not `scans`. A list endpoint belongs in that task.
- M3-T05: extension security pass and a record of what ran in Chrome.
- Tracker labels, if added later, must be separate `INFERRED` or `UNKNOWN` evidence. They must not replace these `OBSERVED` rows or be described as proof of personal-data transmission.
- Cookie inspection and deletion stay out of scope.
