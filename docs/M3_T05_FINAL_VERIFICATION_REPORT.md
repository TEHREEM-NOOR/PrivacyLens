# M3-T05 — Final Chromium Extension Security and Integration Verification

Date: 2026-12-03

The extension, snapshot API, and consent gate match the M3-T02 through M3-T04 reports. Chrome 158 loaded the unpacked extension and completed login, consent denial, snapshot persistence, history, detail, logout, and revocation against local PostgreSQL. Chrome did not grant `activeTab` to the automated inspect click, so the toolbar **Inspect Current Page** result and the **Sync Snapshot** button were not exercised. M3 is `TESTED`. It is not `VERIFIED`.

## What was compared

M3-T01 proposed `cookies` plus tracker evidence and a dashboard history of scans. The later tasks narrowed that design, and the code follows the later tasks:

- The probe reads the document address, title, and resource-timing URLs. It does not read cookies, storage, page text, or form fields.
- Snapshots are rows in `extension_snapshots`, not `scans`.
- `ConsentService.has_consent` for `BROWSER_DATA_SYNC` still runs before every write.
- The tracker engine is not called. A third-party origin stays observed metadata.
- `URLSecurityValidator` is not used on snapshot ingest. `POST /api/v1/scans` still uses it. The SSRF suite passed in this run.
- History is in the extension popup. The dashboard route `/browser-monitoring` is still the planned page.

## Files changed in this verification

- `extension/src/shared/api-origin.ts` — development origin stays `http://127.0.0.1:8000`; any other origin must be one explicit `https` origin
- `extension/src/background/backend-client.ts` — requests go through that check
- `extension/src/background/session-store.ts` — `chrome.storage.session.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" })` before a token read, write, or clear
- `extension/src/background/service-worker.ts` — applies that restriction when the worker starts
- `extension/scripts/build.mjs` — fails unless the manifest host permission is exactly that origin plus `/*`, and the worker contains `TRUSTED_CONTEXTS`
- `extension/tests/api-origin.test.ts`
- `extension/README.md` — production origin rule
- `FEATURE_STATUS.md` and `docs/FEATURE_STATUS.md` — M3 set to `TESTED`
- `docs/M3_T05_FINAL_VERIFICATION_REPORT.md`

No scanner, consent-enforcement, or CORS allow-list code was changed. Nothing was staged or committed.

## Manifest and permissions

`extension/manifest.json` requests `activeTab`, `scripting`, and `storage`. The only host permission is `http://127.0.0.1:8000/*`. There is no `<all_urls>`, `cookies`, `webRequest`, `declarativeNetRequest`, content script, or `externally_connectable` entry. The build rejects a wildcard host, an `http` origin other than `http://127.0.0.1:8000`, credentials in the origin, and a host permission that does not match the constant.

`storage` is required for `chrome.storage.session`. Tokens are not written to `chrome.storage.local`. The worker calls `setAccessLevel` so content scripts cannot read session storage. This package still has no content script. The page probe runs in the page's main world through `chrome.scripting.executeScript` and has no `chrome.storage` access.

## Authentication and sync behavior in code

The popup sends account and sync messages only to the service worker. The worker accepts a sender whose id and `chrome-extension://` URL match this extension. Login uses `POST /api/v1/auth/login`. Refresh uses `POST /api/v1/auth/refresh`. Logout uses `POST /api/v1/auth/logout` and then clears session storage even if that request throws. The popup reply to login is the email, not the tokens.

An access token is refreshed when fewer than 15 seconds remain, and once after HTTP 401. The retry sends the same snapshot body. A network failure is not retried. Inspection does not call the API. **Sync Snapshot** is rendered only after a local report exists and the user is signed in.

The server redacts snapshot URLs before insert and logs the snapshot id, host, or origin. Request logs record method, path, and status. They do not record bodies, passwords, or tokens.

## Production API origin

Development is the explicit origin `http://127.0.0.1:8000`.

A deployed backend should replace `API_ORIGIN` and the single manifest host permission together:

- `API_ORIGIN = "https://api.example.com"`
- `host_permissions`: `["https://api.example.com/*"]`

That host permission is one origin. It is not a website wildcard. Production communication has to be HTTPS. The build rejects `http://localhost:8000`, another HTTP port, `https://*.example.com`, and an origin that contains a username, password, path, or query. The bundle does not contain an API secret. CORS stays `http://localhost:5173` and `http://127.0.0.1:5173` for the dashboard. The extension does not need its origin added to CORS because the host permission authorizes the request.

No settings page was added. Changing the origin remains a deliberate build-time edit.

## Test commands and results

From `PrivacyLens` on 2026-12-03:

| Command | Result |
|---|---|
| `npm --prefix extension test` | 5 files, 57 tests passed |
| `npm --prefix extension run typecheck` | exit 0 |
| `npm --prefix extension run build` | exit 0 |
| `backend\.venv\Scripts\python.exe -m pytest backend\tests -q --tb=line` | 101 passed, 1 skipped, 6 warnings, 18.82s |

The skip is `test_real_chromium_collects_local_page_metadata` in `backend/tests/unit/test_scanner_collection_browser.py`. The test skips with `Real Chromium verification pending` when Playwright cannot launch its browser build. It is the existing M2 collection check, and it was not treated as an M3 pass.

The 101 passed tests include the snapshot history and cross-user unit test, the three live PostgreSQL integration tests, and `backend/tests/security/test_scanner_url_security.py`. Alembic head on that live database is `0003_extension_snapshots`.

## Chrome session

Chrome `158.0.8127.107` was launched with a temporary profile. `--load-extension` did not start the service worker. `Extensions.loadUnpacked` did, with extension id `mjpblelcbjbckckaddmonhmkclmbnbep`. The fixture pages were `http://127.0.0.1:8765/local-page.html` and a second origin on `127.0.0.1:8766`. The API was a temporary `uvicorn` process on `127.0.0.1:8000` using the local PostgreSQL container. Three test accounts were registered. Each was deleted with `DELETE /api/v1/users/me` (`204`), and each had zero `extension_snapshots` rows afterward. The API process was then stopped.

A person did not click the toolbar icon. The automated popup click cannot grant `activeTab`.

| Step | Result |
|---|---|
| Logged-out popup | Login form visible. History hidden. Status begins "No inspection yet". |
| Fixture page | Title `PrivacyLens Local Fixture`. Resource timing included the other origin and the query secret. |
| Inspect without login | Status: "The active tab address is not available. Open an http or https page, click the toolbar action, and try again." Result panel hidden. Counts empty. Secret absent. Sync panel hidden. |
| Local-only check | PostgreSQL snapshot count stayed 0. No snapshot request was logged before login. |
| Login | Popup showed the test email. Password field was cleared. Popup text did not contain `eyJ`. |
| After login | Inspection status was unchanged. No new inspection ran. Sync button stayed hidden because there was no local result. |
| Session storage | Keys were only `privacylens_access_token`, `privacylens_refresh_token`, `privacylens_email`, and `privacylens_access_expires_at`. `chrome.storage.local` was empty. |
| Consent denied | `PUT /api/v1/auth/consents/BROWSER_DATA_SYNC` with `granted: false` returned 200. The extension sync returned `consent_denied`. The API logged `403` and `reason: consent`. PostgreSQL stayed at 0 rows. |
| Consent granted and sync | The same extension message path returned `accepted`, origin `http://127.0.0.1:8765`, first-party 1, third-party 1. The API logged `201` with host `127.0.0.1` only. |
| Idempotent retry | The same `client_snapshot_id` returned `already_stored`. The API logged a replay and `200`. Distinct snapshot count stayed 1. |
| Expired access token | Session expiry was set in the past. The next sync logged `POST /api/v1/auth/refresh` `200`, then another replay `200`. The count stayed 1. |
| PostgreSQL | One snapshot. Two resource rows. Counts `(1, 1)`. Page title and origin matched the fixture. `token=REDACTED` was stored. The fixture secret string was not stored. `scans` for that user stayed 0. Fixture HTTP hits did not increase during the sync. |
| History and detail | The popup listed the title and origin and did not show the secret. Opening the row showed the stored origin, `REDACTED`, and the label `PREVIOUSLY STORED` (the stylesheet uppercases "Previously stored"). |
| Consent revoked | A new client id was rejected with `consent_denied` and API `403`. The row count stayed 1. |
| Logout | The Log out button returned the login form and hid history. Session keys were empty. `POST /api/v1/auth/refresh` with the previous refresh token returned `401`. A history request returned `signed_out`. |

The persisted sync was `chrome.runtime.sendMessage` of `SYNC_SNAPSHOT` from the extension popup. That is the worker handler the **Sync Snapshot** button calls. The button itself was not shown, because inspection never produced a local report. The scripted message included the fixture's raw secret query so the server redaction could be checked. The popup button path redacts URLs before sending, and that path was not run. Playwright did not emit the worker's `fetch` events, so the on-the-wire body was not captured in the test harness. The API log and the database row are the evidence of what was stored.

`chrome.storage.session.setAccessLevel` exists in this Chrome. `getAccessLevel` does not, so the access level could not be read back. Login stored the session only after `setAccessLevel` resolved, because a rejection there would fail the write.

## Security findings

No critical defect required a functional change beyond the origin rule and the trusted-context session restriction.

- Website host permissions were not added.
- Cookie values, page text, form contents, and response bodies are not collected.
- Tokens are not placed in URLs. The API log for this session has no token, password, or fixture secret.
- Logout cleared session state, and the refresh token was rejected afterward.
- Consent is still checked in `ExtensionSnapshotService.submit` before a write. Denial and revocation wrote nothing.
- Cross-user list and detail isolation passed in the unit test and in `test_live_postgres_extension_snapshot_consent_and_isolation` during this run. A second Chrome profile was not opened.
- Stored snapshot URLs were redacted. The server did not request the fixture while saving the snapshot.
- The scanner SSRF tests passed. Snapshot ingest still does not call `URLSecurityValidator` or fetch the submitted page.
- Inspection did not sync. A repeated client id did not create a second row.

## Known limitations

- A real toolbar click is still required before Chrome exposes the active tab URL. This session did not include that click, so resource classification inside the extension UI was not observed in Chrome.
- Popup history requests page 1 only. The API supports further pages.
- Tokens last for the browser session. `chrome.storage.session` is not an extra encryption layer.
- If logout cannot reach the API, local state is cleared and the refresh token can remain valid until it expires. This session's logout did reach the API.
- The default `BROWSER_DATA_SYNC` purpose text still says the extension may sync cookie, storage, and third-party request observations. This extension does not collect cookies or website storage. The purpose string was left unchanged.
- `GET /api/v1/system/info` still reports `browser_extension` as `PLANNED`. The dashboard placeholder was not changed.
- The page can override `performance` and `document.title` before the main-world probe reads them. The tab URL used for page identity comes from Chrome when `activeTab` is granted.
- Tracker labels, cookie inspection, and cookie deletion are not implemented.

## Unresolved

The unpacked extension is not `VERIFIED` until a person clicks the toolbar action on the local fixture, confirms the local result and redaction, and then clicks **Sync Snapshot**. The automated session could not take that permission-dependent step.
