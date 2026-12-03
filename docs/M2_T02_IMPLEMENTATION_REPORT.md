# PRIVACYLENS — M2-T02 Implementation Report
## Website Data Collection Engine

**Milestone Task:** M2-T02 (Website Data Collection Engine)  
**Date:** 2026-12-03

---

## 1. Summary

M2-T02 collects website privacy observations on top of the M2-T01 controlled scanner. Four collectors read Playwright cookie, storage, and request lifecycle data and return typed in-memory results on `ScanExecutionResult.collection`.

The collectors record metadata only. Cookie values, storage values, request and response bodies, and request headers are not fields on the result models. A cookie or external script is not labeled a tracker, a vendor, or malicious. Unknown hosts stay unknown. One collector failing is recorded and does not discard the other collectors' results.

No new database tables or scan API were added. Existing `cookies`, `storage_records`, and `network_observations` models were not written, because a controlled scan still has no user id or website id to attach those rows to.

---

## 2. Files Created and Modified

### Created

- `backend/app/scanner/observations.py` — Typed observation and collection-result models.
- `backend/app/scanner/redaction.py` — URL, query, storage-key, and failure-reason redaction.
- `backend/app/scanner/party.py` — First-party / third-party hostname comparison.
- `backend/app/scanner/collectors/__init__.py` — Collector package exports.
- `backend/app/scanner/collectors/errors.py` — Sanitized `CollectorExecutionError` (not a `ScannerError`).
- `backend/app/scanner/collectors/limits.py` — `CollectionLimits`.
- `backend/app/scanner/collectors/request_facts.py` — Allowlisted request/response attribute reads.
- `backend/app/scanner/collectors/cookies.py` — `CookieCollector`.
- `backend/app/scanner/collectors/storage.py` — `StorageCollector` and the in-page storage probe.
- `backend/app/scanner/collectors/network.py` — `NetworkCollector`.
- `backend/app/scanner/collectors/resources.py` — `ResourceCollector`.
- `backend/app/scanner/collectors/lifecycle.py` — `WebsiteDataCollectionHooks` and `CompositeScanHooks`.
- `backend/tests/unit/test_scanner_collection.py` — Mocked collector, redaction, integration, partial-failure, and SSRF regression tests.
- `backend/tests/unit/test_scanner_collection_browser.py` — Real Chromium local-page check. It skips when Chromium cannot launch.
- `docs/M2_T02_IMPLEMENTATION_REPORT.md` — This report.

### Modified

- `backend/app/scanner/base.py` — Default collection hooks, `ScanExecutionResult.collection`, and export on both success and scanner-error paths.
- `backend/app/scanner/__init__.py` — Public exports for the collectors and observation models.
- `FEATURE_STATUS.md` — M2-T02 marked `TESTED`.
- `docs/FEATURE_STATUS.md` — Same status, split out from the old M2-T02+ row.

---

## 3. Collector Architecture

`ControlledWebsiteScanner` enables collection by default. It owns a `WebsiteDataCollectionHooks` instance and, when the caller also passes lifecycle hooks, wraps both in `CompositeScanHooks`. Collection exceptions are caught inside the collection hooks. Caller-hook exceptions still propagate, which preserves M2-T01 hook behavior. `enable_collection=False` restores a scan with no collection payload.

Hook mapping:

| M2-T01 hook | Collectors |
|---|---|
| `on_before_navigate` | Reset prior observations and register Playwright `requestfailed`. |
| `on_request` | Network collector, then external-resource collector. |
| `on_response` | Network collector attaches status when a response exists. |
| `requestfailed` | Network collector marks an already accepted request as failed. |
| `on_after_navigate` | Cookie collector, then storage collector, while the page is still open. |
| `export_observations` | Builds `WebsiteCollectionResult` from memory. Called after navigation and after a `ScannerError`. |

Caps, independent of pass/fail status:

- Cookies: 300
- Storage entries: 300
- Storage frames: 15
- Network observations: the smaller of 500 and `ScanConfig.max_requests`
- External resources: the smaller of 300 and `ScanConfig.max_requests`

Truncation sets `truncated` on the result and does not fail the scan.

Browser launch, context isolation, SSRF checks, redirects, timeouts, and byte limits remain in M2-T01. Collectors do not reimplement them. A collector error is not a `ScannerError`, so it cannot abort a request inside the route guard.

---

## 4. Exact Fields Collected

Shared non-claims are stored as fixed values so a later stage cannot confuse "not assessed" with a negative finding.

### Cookies (`CookieObservation`)

Source: Playwright `BrowserContext.cookies()`.

- `name`, `name_status` (`observed`, `unavailable`, or `redacted`)
- `domain`, `domain_status`
- `path`, `path_status`
- `expires_at` (UTC) or null
- `secure`: `true`, `false`, or `unknown`
- `http_only`: `true`, `false`, or `unknown`
- `same_site`: `Strict`, `Lax`, `None`, or null, plus `same_site_status`
- `persistence_type`: `session` (negative expiry, including Playwright `-1`), `persistent` (positive expiry), or `unknown` (missing, zero, or non-numeric)
- `party_type`: `first_party`, `third_party`, or `unknown`
- `observed_at`, `scan_id`, `target_hostname`
- `tracker_classification`: always `not_assessed`
- `purpose`: always null
- `source`: `playwright_browser_context_cookies`

There is no cookie value field. A missing flag stays `unknown` rather than defaulting to false, session, or `/`.

### Browser storage (`StorageObservation`)

Source: an in-page probe of `localStorage` and `sessionStorage` on each frame. The probe returns keys and value lengths only.

- `storage_type`: `local_storage` or `session_storage`
- `key_name`, `key_name_status`, `key_name_sensitivity` (`sensitive`, `not_flagged`, `redacted`, or `unknown`)
- `origin`, `frame_url`, `target_url`, `target_hostname`, `scan_id`, `observed_at`
- `is_accessible`
- `entry_state`: `key`, `empty`, or `inaccessible`
- `value_length` or null
- `value_collected`: always false
- `value_classification`: always `unknown`
- `access_error` when the frame or store cannot be read
- `source`: `playwright_page_storage_probe`

IndexedDB is not collected.

### Network (`NetworkRequestObservation`)

Source: request, response, and `requestfailed` events that already passed the M2-T01 route checks.

- `request_url` (redacted), `hostname`
- `http_method`, or `UNKNOWN` when the method is absent
- `resource_type`, or `unknown`
- `initiator` and `initiator_status` (`observed` or `unavailable`)
- `party_type`
- `status_code` or null
- `response_observed`
- `request_failed`, `failure_reason` (a `net::` / `NS_ERROR_` code, or the fixed text `request_failed`)
- `observed_at`, `scan_id`, `target_hostname`
- `personal_data_transmission`: always `not_determined`
- `headers_collected`, `cookies_collected`, `body_collected`: always false
- `category`: always `not_assessed`
- `source`: `playwright_request_lifecycle`

A request with no response keeps `response_observed=false` and `status_code=null`. A failed request stays failed and does not invent a status. Requests rejected by SSRF before `on_request` are not copied into this list.

### External resources (`ExternalResourceObservation`)

Recorded from the same requests when the resource is a script, a stylesheet, or a third-party subresource. The top-level first-party document is not duplicated here.

- `resource_url` (redacted), `hostname`, `resource_type`, `party_type`
- `observed_at`, `scan_id`, `target_hostname`
- `domain_identity`: always `unknown`
- `tracking_assessment`: always `not_assessed`
- `malicious_assessment`: always `not_assessed`
- `source`: `playwright_resource_request`

### Bundle (`WebsiteCollectionResult`)

`scan_id`, `target_url`, `target_hostname`, the four lists above, `collector_errors` (`collector`, `operation`, `error_type`, fixed `message`), `truncated`, and `limitations`.

`observed_at` is the time the collector saw the item, not a cookie creation time or a storage write time. Those timestamps are not available from this API.

---

## 5. Redaction and Privacy Protections

- Cookie `value` is never read into an observation, log line, or collector error message.
- The storage probe calls `getItem` only inside the page to measure length. The returned object has `key` and `valueLength`. The Python parser ignores a `value` field if one is present.
- Storage key names that look like JWTs, or are longer than 128 characters, are stored as `[REDACTED_KEY]`. Names matching credential, token, session, or similar patterns are kept and flagged `sensitive`. The value is still not stored.
- Request attribute reads are allowlisted: `url`, `method`, `resource_type`, `frame`, `is_navigation_request`, `failure`. Response reads are allowlisted: `url`, `status`, `request`. Headers, cookies, and bodies are not allowlisted.
- Query names for tokens, keys, passwords, sessions, credentials, authorization, and similar parameters are rewritten to `REDACTED`. JWT-like and long token-like values are redacted even when the parameter name is ordinary. Ordinary parameters such as `utm_source` and `author` are kept.
- URL userinfo and fragments are dropped. `data:`, `blob:`, `javascript:`, and `file:` URLs are stored as `scheme:[REDACTED]`.
- Failure text is reduced to a browser error code. Free-form exception text is not copied into `access_error` or `collector_errors`.
- Collector failures log only the collector name, operation, and exception class.
- Request correlation uses a weak reference. The Playwright request object, which holds headers and post data, is not retained on the collector.

---

## 6. Integration with M2-T01

`ScanLifecycleHooks` was not changed. Collection is a consumer of those hooks.

`ScanExecutionResult` gained `collection: WebsiteCollectionResult | None`. Pre-navigation URL rejection still returns `collection=None` because the browser never starts. After a browser session starts, success and `ScannerError` paths both export whatever was collected. Browser contexts still close in the existing `finally` / context-manager path.

Default collection is on. M2-T01 tests still pass with that default: missing cookie or storage APIs on the foundation fakes become collector errors or inaccessible storage rows and do not change `COMPLETED`, `BLOCKED`, or `FAILED`. A regression test navigates toward `169.254.169.254` with collection enabled and still returns `BLOCKED` without putting that address or the original query secret into the collection payload.

Party labels compare hostnames with a short public-suffix list (`example.co.uk` style suffixes included). An unrecognized suffix is not folded into a guessed parent. That comparison is not a vendor identity.

---

## 7. Tests Executed and Exact Results

Command:

```powershell
backend\.venv\Scripts\python.exe -m pytest backend\tests -rs --tb=line
```

Result:

- **`73 passed, 2 skipped, 1 warning` in `12.60s`**

Breakdown:

- `backend/tests/unit/test_scanner_collection.py`: **13 passed**
- `backend/tests/unit/test_scanner_collection_browser.py`: **1 skipped**
- `backend/tests/unit/test_scanner_foundation.py`: **6 passed** (M2-T01 regression)
- `backend/tests/security/test_scanner_url_security.py`: **42 passed** (M2-T01 regression)
- `backend/tests/unit/test_api_flows.py`: **4 passed**
- `backend/tests/unit/test_auth_and_security.py`: **3 passed**
- `backend/tests/unit/test_evidence_validation.py`: **5 passed**
- `backend/tests/integration/test_postgres_integration.py`: **1 skipped**

The 13 collection tests cover cookie metadata (Secure, HttpOnly, SameSite, session versus persistent, first-party versus third-party, no raw values), storage keys and sensitive-key redaction, inaccessible storage, network status, failed requests, query redaction, no header or body capture, external scripts and stylesheets, unknown domains, scanner lifecycle integration, partial collection, browser-context cleanup, and SSRF behavior with collection enabled.

Skipped tests:

1. `test_real_chromium_collects_local_page_metadata` — `Real Chromium verification pending: Unable to start Playwright Chromium browser. Ensure Chromium is installed.`
2. `test_alembic_migrations_and_live_postgres_flow` — PostgreSQL is not reachable at `127.0.0.1:5432`. This skip predates M2-T02.

The warning is the existing Starlette/`httpx` deprecation warning from FastAPI's test client.

---

## 8. Real Chromium Verification Status

**Pending.** `test_real_chromium_collects_local_page_metadata` attempted to launch Playwright Chromium and skipped because the browser binary is not installed. The mocked tests are not a substitute for that check.

The skipped test is written to use a local `127.0.0.1` page only. It does not call `inspect_url`, because M2-T01 correctly blocks loopback targets. When Chromium is installed, the check is:

```powershell
backend\.venv\Scripts\python.exe -m playwright install chromium
backend\.venv\Scripts\python.exe -m pytest backend\tests\unit\test_scanner_collection_browser.py -rs
```

HttpOnly cookie metadata was verified against a simulated cookie jar. It was not verified in a live browser.

---

## 9. Known Limitations

- Cross-origin frames and browser storage policy can hide `localStorage` and `sessionStorage`. Those frames are recorded as `inaccessible` and do not fail the scan.
- Service workers stay blocked by M2-T01, so worker-only requests are not observed.
- Inline scripts that never become network requests are not listed as external resources.
- IndexedDB is not collected.
- First-party versus third-party uses a limited suffix list. Sibling hosts under an unrecognized suffix are not treated as the same site.
- A network request or external script does not establish that personal data was sent, or that the resource is a tracker or malicious.
- Cookie purpose, vendor name, and tracker identity are intentionally unset.
- Observations are not inserted into `cookies`, `storage_records`, `network_observations`, or `evidence_records`.
- Collection stops at the caps above. Truncation is a limit, not a site finding.
- `observed_at` is collection time, not the time the browser originally set the cookie or storage key.

---

## 10. Unresolved Issues

- Real Chromium verification has not run on this host.
- Live PostgreSQL migration execution remains skipped for the same reason as M1/M2-T01: the database port is not open. M2-T02 does not depend on that database.

No mocked M2-T02 test is currently failing.

---

## 11. M2-T03 Readiness

**M2-T03 can begin.** The in-memory `WebsiteCollectionResult` is a stable input for tracker rules.

M2-T03 should treat `tracker_classification=not_assessed`, `domain_identity=unknown`, `tracking_assessment=not_assessed`, `malicious_assessment=not_assessed`, and `personal_data_transmission=not_determined` as "not assessed." Those values are not verdicts. M2-T03 also should not expect rows in the artifact tables until a later scan-persistence task has a user id and a website id. This task did not start M2-T03.
