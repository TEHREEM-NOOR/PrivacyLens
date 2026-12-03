# M2-T05 Final Verification Report

Date: 2026-12-03

Recommendation: **M2 is provisionally complete and is not fully verified.**

Chromium collection and PostgreSQL persistence each passed on this machine. They were not exercised together inside one `POST /api/v1/scans` request. Loopback targets remain blocked, and no public website was fetched.

## 1. Overall M2 implementation summary

M2-T01 through M2-T04 are present and wired together:

- URL validation and SSRF checks run before a website or scan row is created.
- An authenticated user can submit a scan. Ownership comes from the JWT.
- The scanner collects cookie, storage, network, and resource metadata without raw values, headers, or bodies.
- Tracker assessment stays `INFERRED` for dataset matches, `UNKNOWN` for unmatched hosts, and `not_assessed` when a hostname cannot be assessed.
- Results, history, and dashboard counts come from stored rows.
- Migration `0002_scan_result_fields` adds `PARTIALLY_COMPLETED` and nullable cookie security flags.

M3 and later were not started.

## 2. Audit findings

Previous implementation reports were not treated as proof. The code, migrations, tests, and a live database were inspected.

Confirmed behavior:

- Unauthenticated scan creation and result reads return 401.
- Another user's scan or website returns 404.
- A revoked access token returns 401 on scan history.
- A loopback URL is rejected before the scanner runs and does not create a website.
- Cookie and storage tables have no value columns. Network rows have no header or body columns.
- Sensitive query parameters are redacted again at persistence time.
- `OBSERVED`, `INFERRED`, and `UNKNOWN` stay distinct. `not_assessed` stays a classification status and uses `UNKNOWN` evidence.
- Unknown hosts are not labeled as trackers. A network request is not described as personal-data transmission.
- Failed and partial scans keep the observations that could be stored.

Gaps found during the audit are listed in section 3.

## 3. Issues discovered and fixes

| Issue | Fix |
|---|---|
| Migration `0002` dropped `ck_scans_valid_scan_status` through the naming convention, so Alembic looked for `ck_scans_ck_scans_valid_scan_status` and the upgrade failed on a clean database. | `drop_constraint` now uses `op.f("ck_scans_valid_scan_status")` on upgrade and downgrade. |
| A request URL that still contained a sensitive query parameter could be stored as given. | Persistence calls `redact_url` again. The API test includes `token=QUERYSECRET` and expects `token=REDACTED`. |
| Scan history treated an API failure as an empty list. | The page shows “Scan history could not be loaded.” A Vitest covers that state. |
| The history subtitle said browser, APK, and policy scans were stored. | The subtitle now describes website scans for the signed-in account. |
| The results summary counted collected cookies and network items, while the tables showed stored rows. A cookie without a name was counted, and an external resource was missing from the network count. | The summary line uses `persisted_cookies`, `persisted_storage`, and `persisted_network`, and it shows omitted and not-assessed counts when those fields are present. |
| A not-assessed evidence title included an internal reference such as `cookie:2:2`. | The title is now “Tracker assessment not completed”. The reference remains in the evidence payload. |

No M2 component was rewritten to make a test pass. Existing assertions were not removed or weakened.

## 4. PostgreSQL verification

Docker Desktop was installed but its daemon was initially stopped. Starting Docker Desktop succeeded. `docker compose up -d postgres` created a new `privacylens_pgdata` volume and the container `privacylens-postgres`. The volume did not already contain data. Nothing was dropped.

Result: **VERIFIED for schema, API persistence, history, dashboard, and ownership. The scanner result was injected.**

- Container health: `healthy`.
- `alembic upgrade head` applied `0001_initial_schema` and `0002_scan_result_fields`.
- `alembic_version` is `0002_scan_result_fields`.
- The scan status check includes `PARTIALLY_COMPLETED`.
- `cookies.path`, `cookies.is_secure`, and `cookies.is_http_only` are nullable.
- `network_observations.party_type` is nullable.
- `cookies.value`, `storage_records.value`, request headers, and response bodies are not columns.
- Two integration tests passed: the existing user/website/evidence flow, and a new scan flow.
- The scan flow registered two users, rejected an unauthenticated call, rejected `http://127.0.0.1/admin` without creating a website, stored a completed scan, and checked cookies, storage, network, resources, assessments, evidence, history, and dashboard counts.
- User B received 404 for user A's scan and website, and user B's history and dashboard stayed at zero.
- The stored network URL contained `token=REDACTED` and did not contain `QUERYSECRET`.
- The test users were deleted through `DELETE /api/v1/users/me`.

The live scan test does not launch Chromium. `URLSecurityValidator` blocks the local collection site, and a public website was not used. DNS for `example.com` in that test returns the fixed address `93.184.216.34`. That is a resolver double, not a live DNS lookup.

Alembic emitted a `path_separator` deprecation warning. The upgrade still completed.

## 5. Chromium verification

`backend\.venv\Scripts\python.exe -m playwright install chromium` completed. Chrome for Testing 159.0.8154.6 was installed as Playwright Chromium 1255.

`backend\.venv\Scripts\python.exe -m pytest backend\tests\unit\test_scanner_collection_browser.py -v` **passed** in the real browser. The same test passed again inside the full suite.

The page is a local `ThreadingHTTPServer`. It is not a public website. The test checks:

- Document cookies and one `Set-Cookie` HttpOnly cookie, including path, SameSite, and session versus persistent metadata.
- The HttpOnly secret, document-cookie secrets, storage secret, and pixel secret are absent from the serialized result.
- localStorage and sessionStorage keys and lengths, without stored values.
- Network metadata, with `token=REDACTED` on the pixel URL.
- First-party script and stylesheet resources.
- Tracker assessment of the local host stays `unknown`, with `personal_data_transmission=not_determined` and `malicious_assessment=not_assessed`.
- Browser contexts are closed (`active_contexts == 0`).

A Secure cookie was not set. The fixture is HTTP, and Chromium does not keep a Secure cookie on that origin. HttpOnly was the security attribute observed from the response header.

This test drives Playwright directly. It does not call `inspect_url`, because that API correctly rejects loopback.

## 6. Security test results

`backend/tests/security/test_scanner_url_security.py`: **42 passed**.

Covered with deterministic inputs and an injected resolver:

- Private, loopback, link-local, and metadata addresses.
- Localhost and internal hostnames.
- IPv6 and IPv4-mapped IPv6.
- Invalid schemes and disallowed ports.
- DNS answers that point at private or local addresses.
- A second resolution that changes to a blocked address.

Redirect blocking is covered in `test_scanner_blocks_redirect_to_private_ip_and_cleans_up`.

Authentication and ownership covered in the scan API tests and the live PostgreSQL test:

- Unauthenticated scan creation: 401.
- Another user's scan, cookies, and website: 404.
- A random scan id: 404.
- Logout, then scan history: 401.
- `user_id` in the scan body: 422.

The browser showed the loopback rejection as “Target resolves to prohibited non-public IP address (127.0.0.1).” No website row was created for that attempt in the API tests.

Live DNS rebinding against an external resolver was not performed. Those tests remain `TESTED`, not a live-network verification.

## 7. End-to-end workflow results

Two live halves passed, plus the browser journey:

1. Real Chromium collection on the local page, then in-process tracker assessment. Status: passed.
2. Real PostgreSQL and real API with an injected `ScanExecutionResult`. Status: passed. Cookies, storage, network, resources, assessments, evidence, history, dashboard, and two-user isolation were checked.
3. Browser journey against the running API and Vite app:
   - Registration and login reached the overview. All counts were zero.
   - The scanner rejected `http://127.0.0.1/admin`.
   - History was empty before a scan existed.
   - A fixture scan for `https://scan-fixture.invalid/privacy` was stored through `WebsiteScanService` with a stubbed scanner and stubbed DNS. The results page showed stored cookies, storage, redacted network and resource URLs, `INFERRED` known trackers, `UNKNOWN` unmatched domains, and one `not_assessed` row.
   - After the summary fix, the overview read “Cookies 2 (1 omitted) · Storage 1 · Network 4 · Known trackers 2 · Unknown domains 3 · Not assessed 1”.
   - Phone width still showed every results section.
   - `GET /api/v1/scans` returned total 1 after a reload. The verification account was then deleted.

The fixture scan is not a Chromium fetch of `scan-fixture.invalid`. It was used so the results page could be read without requesting a public site. The evidence title stored for that one row still has the old internal reference because the row was written before the title fix. New scans use “Tracker assessment not completed”, which the API test asserts.

Workflow cases covered by automated tests, with a mocked browser where noted: invalid URL, blocked URL, browser exception before collection, navigation timeout, partial collection, missing tracker intelligence, persistence failure, duplicate origin, ownership isolation, empty history, and frontend API failure.

## 8. Backend test results

Command: `backend\.venv\Scripts\python.exe -m pytest backend\tests -q --tb=line`

Final run after the fixes:

- Passed: **87**
- Failed: **0**
- Skipped: **0**

The first full run failed 2 integration tests because migration `0002` could not drop the scan status constraint. After the `op.f` fix, both passed. No test was skipped, deleted, or weakened.

Breakdown of the 87 collected tests: 2 PostgreSQL integration, 42 URL security, 4 API flows, 3 auth, 5 evidence, 13 collector, 1 real Chromium, 6 scanner foundation, 6 tracker intelligence, 5 website scan API.

## 9. Frontend test results

Command: `npm test` in `frontend/`

- Passed: **11**
- Failed: **0**
- Skipped: **0**

5 existing M1 tests and 6 scanner tests. The new test checks that a history API failure shows an alert and does not show the empty-state heading.

## 10. Build and type-check results

- `npx tsc -b --pretty false`: exit 0.
- `npm run build` (`tsc -b && vite build`): exit 0. Production output was written to `frontend/dist`. Vite reported the existing large JavaScript chunk warning.
- Python lint and type checks: **not configured**. `backend/pyproject.toml` configures pytest only. Ruff and mypy were not run because there is no project configuration for them.
- Alembic: `upgrade head` succeeded on the clean database. The `path_separator` deprecation warning remains.

## 11. Remaining limitations

- One API request does not both launch Chromium and write PostgreSQL. The security layer blocks the local test site, and public sites were out of scope.
- DNS rebinding protection was tested with an injected resolver.
- The Secure cookie flag was not observed from Chromium because the local fixture is HTTP.
- Known-tracker labels were not confirmed by scanning a site that actually loads those services. The local page stayed unknown, which is the expected result.
- Consent mutations and the Evidence Explorer were not re-checked in the browser during this pass.
- Scans remain synchronous inside the HTTP request. Redis and Celery were not added.
- M3 and later are not implemented. Planned navigation entries remain labeled as later milestones.

## 12. Outstanding risks

- A future change to the Alembic naming convention can break constraint drops again if a migration uses a bare constraint name.
- The synchronous scan holds a request open for browser work. A slow site can tie up an API worker. That is the accepted M2 design.
- Playwright browsers were installed into the environment cache used by this session. Another shell can fail to find Chromium if `PLAYWRIGHT_BROWSERS_PATH` differs.
- The local PostgreSQL password is the compose default. It is for this development database only.

## 13. Final M2 completion recommendation

Mark M2 **provisionally complete**.

Do not mark M2 fully verified. The missing critical combination is a single authenticated scan that launches Chromium and persists the result. That combination was intentionally not run against a public website, and it cannot target the local fixture without bypassing SSRF protection.

M2-T02 collection is `VERIFIED` on real Chromium. Database migrations and the injected-scanner persistence path are `VERIFIED` on live PostgreSQL. URL security, tracker matching against the cited dataset, and the scan API's browser launch remain `TESTED` where a live external service was not used.

Stop here. Do not start M3.
