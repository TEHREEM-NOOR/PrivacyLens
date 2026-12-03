# M3-T04 — Extension Authentication, User-Controlled Sync, and Snapshot History

Date: 2026-12-03

The Manifest V3 extension can sign in to an existing PRIVACYLENS account, inspect the active tab locally, and upload that inspection only when the user clicks **Sync Snapshot**. Signed-in users can list and open snapshots already stored for their account, and log out through the existing revocation endpoint.

Inspection still works with no account. Sync is a separate button. The Playwright website scanner, `ConsentService.has_consent`, and the CORS allow-list were left as they were.

## Files created

- `extension/src/shared/api-origin.ts` — single API origin, `http://127.0.0.1:8000`
- `extension/src/background/session-store.ts` — `chrome.storage.session` adapter
- `extension/src/background/backend-client.ts` — login, refresh, logout, sync, list, and detail
- `extension/tests/auth-sync.test.ts` — authentication and sync behavior with a fake `fetch`
- `docs/M3_T04_IMPLEMENTATION_REPORT.md`

## Files modified

- `backend/app/schemas/extension_snapshot.py` — `SnapshotSummaryResponse` and `SnapshotListResponse`
- `backend/app/repositories/extension_snapshot_repository.py` — `list_owned`
- `backend/app/services/extension_snapshot_service.py` — `list_for_user`
- `backend/app/api/v1/endpoints/extension_snapshots.py` — `GET /api/v1/extension/snapshots`
- `backend/tests/conftest.py` — in-memory `list_owned`
- `backend/tests/unit/test_extension_snapshots.py` — pagination and cross-user history
- `backend/tests/integration/test_postgres_integration.py` — live list assertions on the existing snapshot test
- `extension/manifest.json` — `storage` and the API host permission
- `extension/scripts/build.mjs` — session-storage checks on the worker bundle
- `extension/src/shared/messages.ts` — account and snapshot messages
- `extension/src/background/service-worker.ts` — dispatches those messages; inspection stays local
- `extension/src/popup/index.html`, `popup.css`, `popup.ts`, `view.ts` — login, sync, and history UI
- `extension/tests/manifest.test.ts` — permission and no-auto-sync checks
- `extension/README.md` — session tokens, host permission, and explicit sync

`FEATURE_STATUS.md` and `GET /api/v1/system` still describe M3 and `browser_extension` as planned. This task's documentation request named this report only, so those status surfaces were not edited. They are now behind the code.

## Authentication and token storage

The extension uses the existing auth API. It does not read the dashboard `localStorage` keys.

| Action | Endpoint | Body |
|---|---|---|
| Sign in | `POST /api/v1/auth/login` | `{ "email", "password" }` |
| Refresh | `POST /api/v1/auth/refresh` | `{ "refresh_token" }` |
| Log out | `POST /api/v1/auth/logout` | Bearer access token and `{ "refresh_token" }` |

A successful login returns `access_token`, `refresh_token`, `token_type`, `expires_in_seconds`, and `user`. Config defaults remain 30 minutes for the access token and 7 days for the refresh token. The worker stores both tokens, the email, and the access expiry only in `chrome.storage.session`, under `privacylens_access_token`, `privacylens_refresh_token`, `privacylens_email`, and `privacylens_access_expires_at`.

`chrome.storage.local` is not used. Session storage is cleared when the browser session ends, so the refresh token does not survive a browser restart. The user signs in again after that. During one browser session the refresh token is kept so a 30-minute access token can be rotated without another password prompt. `chrome.storage.session` is not an extra encryption layer; it is isolated from web pages and from the extension popup's own page, and Chrome clears it with the session. The service worker is the only extension context that reads it.

The popup talks to the worker with `chrome.runtime.sendMessage`. Login replies with `{ ok: true, email }` or an error string. Tokens are not included. The content probe does not receive them. Credentials and tokens are not written to logs and are not placed in URLs. `apiUrl` rejects any path outside `/api/v1/` on `http://127.0.0.1:8000`, and it rejects query keys whose names contain `token`, `password`, or `secret`.

Access tokens are refreshed when fewer than 15 seconds remain, and once after an HTTP 401. Refresh failure clears the session. Logout always clears the session, including when the revocation request throws. A failed login stores nothing and shows "The email or password was not accepted."

## Consent and sync

`Inspect Current Page` still runs the M3-T02 probe and does not call the API. The popup assigns `crypto.randomUUID()` as `client_snapshot_id` for that result and keeps the same id if the user syncs or if the worker retries after a token refresh. A new inspection gets a new id.

**Sync Snapshot** is shown only after a local result exists and the user is signed in. The popup states that sync sends the page address, title, time, and resource URLs, and that page text, cookies, and form contents are not sent. The POST body is only:

- `client_snapshot_id`
- `page_url`
- `page_title`
- `inspected_at`
- `resource_urls`

That is the M3-T03 contract. Party labels and counts are still computed on the server. `POST /api/v1/extension/snapshots` is unchanged: 201 `accepted`, 200 `already_stored`, 401, 403, 422. Consent is still `ConsentService.has_consent` for `BROWSER_DATA_SYNC` before any write. Missing, denied, and revoked consent stay 403 and write nothing. The extension maps 403 to a fixed explanation and does not send the snapshot again. A network failure is not retried. The single automatic retry is the token refresh of that same JSON body, which the existing `(user_id, client_snapshot_id)` unique key treats as a replay.

A signed-out sync request does not call the API.

## Snapshot history

M3-T03 could read one snapshot by id and had no list. This task adds:

`GET /api/v1/extension/snapshots?page=1&page_size=20`

The caller must be authenticated. The query filters `extension_snapshots.user_id` to that user, orders by `inspected_at` descending and then `created_at` descending, and applies offset and limit. `page` is at least 1. `page_size` is 1 through 50 and defaults to 20. Each item is `snapshot_id`, `page_title`, `page_origin`, `inspected_at`, `first_party_resources`, and `third_party_resources`. Resource URLs stay on `GET /api/v1/extension/snapshots/{snapshot_id}`, which is still owner-only and still returns 404 for another user's id. List and detail do not re-check consent; the write path is still the consent gate.

The popup history shows title, origin, inspection time, and the two resource counts. Opening a row loads the stored detail, including the sanitized resource list returned by the server. Empty history says "No saved snapshots yet." Counts come from the API response.

The local result is labeled "On this device". A completed sync is labeled accepted or already stored. History rows are labeled "Previously stored".

## Security decisions

- CORS allow-list remains `http://localhost:5173` and `http://127.0.0.1:5173`. The extension reaches the API through the host permission `http://127.0.0.1:8000/*`, not by widening CORS.
- Manifest permissions are `activeTab`, `scripting`, and `storage`. There is no `<all_urls>`, `cookies`, `webRequest`, or content-script match pattern.
- The worker bundle must contain `chrome.storage.session` and must not contain `chrome.storage.local`, `document.cookie`, `localStorage`, `sessionStorage`, `chrome.cookies`, or `<all_urls>`.
- Messages are accepted only from the extension itself, using the existing sender check.
- Consent denial text in the popup is a fixed string. The extension does not echo arbitrary server bodies into the popup for that case.
- No cookie inspection or deletion was added. No extra browser fields are collected. The tracker engine is still not called.

## Test commands and results

From `PrivacyLens`:

```powershell
npm --prefix extension test
npm --prefix extension run typecheck
npm --prefix extension run build
backend\.venv\Scripts\python.exe -m pytest backend\tests -q --tb=line
```

Results on 2026-12-03:

| Command | Result |
|---|---|
| `npm --prefix extension test` | 4 files, 54 tests passed (manifest 3, auth-sync 11, inspection 38, probe 2) |
| `npm --prefix extension run typecheck` | exit 0 |
| `npm --prefix extension run build` | exit 0, `extension/dist` written |
| `pytest backend\tests` | 101 passed, 1 skipped, 6 warnings, 18.07s |

The skip is the existing Chromium collection test in `backend/tests/unit/test_scanner_collection_browser.py` (`Real Chromium verification pending`). It is not part of this task.

Extension tests cover successful login (tokens absent from the returned object), invalid credentials, one refresh plus one retry of the same snapshot body after a 401, logout that still clears storage when revocation throws, a signed-out sync with zero fetches, a 403 with one POST, an `already_stored` replay, a network failure with one POST, history page 2, the M3-T03 field set, and a sync panel that stays hidden until both a local report and a session exist.

Backend `test_snapshot_history_is_paginated_newest_first_and_isolated` checks unauthenticated 401, `page=0` and `page_size=51` as 422, newest-first pages, absence of resource URLs on the list, and a second user who cannot see the first user's rows.

## Live database verification

PostgreSQL was reachable at `127.0.0.1:5432`. All three tests in `backend/tests/integration/test_postgres_integration.py` passed, including `test_live_postgres_extension_snapshot_consent_and_isolation`. That test still grants `BROWSER_DATA_SYNC`, stores one snapshot, rejects the other user with 404 on the detail read, and now also checks:

- the owner's `GET /api/v1/extension/snapshots?page=1&page_size=20` returns `total` 1, the stored id, origin `http://127.0.0.1:8765`, and first-party and third-party counts of 1
- the other user's list returns `total` 0 and `items` `[]`
- `GET /api/v1/scans` for the snapshot user still has `total` 0

Alembic head remains `0003_extension_snapshots`. No new migration was required. The volume was not dropped.

## What was not run

Chrome was not opened for a manual sign-in, sync, or history pass in this task. `activeTab` still depends on a user click on the extension action, which the M3-T02 automation check could not grant. The extension tests use a fake `fetch` and do not launch Chrome.

## Known limitations

- Tokens last only for the browser session. Closing the browser requires sign-in again even if the refresh token would still be valid on the server.
- If logout cannot reach the API, the local session is cleared and the refresh token may remain valid until it expires or a later logout revokes it.
- The API origin is fixed at `http://127.0.0.1:8000`. There is no settings field for another host.
- History in the popup is one page of 20. The API supports further pages; the popup does not yet request page 2.
- The React dashboard route for browser monitoring was not changed.
- `FEATURE_STATUS.md` and the system module list still say the extension is planned.
- Resource timing limits from M3-T02 still apply. A third-party origin is observed metadata, not a tracker label.

## Remaining M3 work

- M3-T05: extension security pass and a record of what ran in Chrome, including permission review and the `activeTab` grant.
- Tracker comparison of snapshot origins, if added later, stays a separate inferred result. It is not part of this sync path.
- Cookie inspection and cookie deletion remain out of scope.
- A dashboard history page, if wanted, should read `extension_snapshots`, not `scans`.
