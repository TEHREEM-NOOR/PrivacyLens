# M3-T01 — Chromium Extension Architecture and Integration Audit

Date: 2026-12-03

This audit is read-only. No application source, migration, or feature-status file was changed. Findings below come from the current tree. Items marked **Recommendation** are design choices for later tasks, not implemented behavior.

M3 has not started in code. There is no `extension/` directory, no Manifest V3 package, and no extension ingest route. `GET /api/v1/system/info` reports `browser_extension` as `PLANNED`. The dashboard route `/browser-monitoring` renders `PlannedModulePage`.

The parent git repository's latest commit does not contain this project. See section 11.

## 1. Existing architecture findings

### Repository shape

Verified layout under `PrivacyLens/`:

- `backend/app/` — FastAPI modular monolith: `api/v1/endpoints`, `core`, `database/models`, `evidence`, `intelligence/trackers`, `repositories`, `scanner`, `schemas`, `services`.
- `backend/alembic/versions/` — `0001_initial_schema`, `0002_scan_result_fields`.
- `backend/tests/` — unit, security, and PostgreSQL integration tests.
- `frontend/src/` — React 18, TypeScript, Vite, TanStack Query. Authenticated dashboard.
- `docs/` — M1 and M2 reports, API notes, this audit.
- Root planning files `SYSTEM_ARCHITECTURE.md` and `IMPLEMENTATION_ROADMAP.md` describe later milestones. They are not a description of running code.

No extension package, background script, content script, or popup exists.

### Backend API

Router registration in `backend/app/api/v1/router.py` mounts only:

| Prefix | Role |
|---|---|
| `/api/v1/health`, `/api/v1/system/info` | Public health and module labels |
| `/api/v1/auth` | Register, login, refresh, logout, `/me` |
| `/api/v1/auth/consents` | List, update, history |
| `/api/v1/users/me` | Profile, retention, account delete |
| `/api/v1/evidence` | Create, list, summary, get |
| `/api/v1/websites` | Owned website registry |
| `/api/v1/mobile/apps` | Owned mobile-app registry. No APK analyzer is implemented |
| `/api/v1/scans` | Website scan start and owned result reads |
| `/api/v1/dashboard/overview` | Counts from stored rows |

Authentication is a Bearer JWT (HS256) with a `jti`. Logout stores the `jti` in `revoked_tokens`. Access tokens expire on the server setting (default 30 minutes). Refresh tokens rotate. Passwords use Argon2id. The authenticated user id comes from the token subject. Request bodies are not trusted for `user_id` on scan creation.

CORS allow-list defaults to `http://localhost:5173` and `http://127.0.0.1:5173`. Extension origins are not listed. CORS is not the authorization boundary. JWT checks are.

Structured logging redacts mapping keys such as `token`, `access_token`, `refresh_token`, and `authorization`.

### Scans and evidence

`POST /api/v1/scans` accepts `{ "url" }` only, validates the URL with `URLSecurityValidator` (scheme, port, private/loopback/metadata addresses, DNS rebinding re-check), creates or reuses a website by `(user_id, normalized_origin)`, creates a `scans` row, and runs the server-side Playwright scanner inside the request. It persists cookie metadata, storage key metadata, network metadata, tracker assessments, and evidence. It does not store cookie values, storage values, headers, or bodies.

Result reads are owner-scoped: another user's scan or website returns 404.

`POST /api/v1/evidence` creates one `EvidenceRecord` for a website or mobile app the caller owns. It does not create `cookies`, `storage_records`, or `network_observations` rows. It does not check `BROWSER_DATA_SYNC`.

Evidence types in code and in the database check constraint are `OBSERVED`, `DECLARED`, `INFERRED`, and `UNKNOWN`. Platforms include `WEB` and `BROWSER`. Validation rejects `OBSERVED` when `detection_method` is `ml_classifier`, `heuristic_inference`, or `llm_interpretation`, rejects `OBSERVED` when `source` contains `llm`, and rejects `UNKNOWN` confidence above 0.5. Payload keys such as `cookie_value`, `raw_cookie`, `password`, and `authorization` are replaced with `[REDACTED_CREDENTIAL]` before save. That sanitizer is key-based. It does not by itself prove a nested URL query secret was removed.

Tracker assessment from the website scanner writes dataset matches as `INFERRED` and unmatched or incomplete hostnames as `UNKNOWN`. `personal_data_transmission` stays `not_determined`. A network request is described as metadata, not as proof of personal-data transmission.

### Data model that an extension can use

Verified tables, not new ones:

- `websites` — unique `(user_id, normalized_origin)`.
- `scans` — `target_type` is only `WEBSITE` or `MOBILE_APPLICATION`. `scan_type` is a free string up to 48 characters (the website scanner writes `website_privacy`). Status values include `COMPLETED` and `PARTIALLY_COMPLETED`. There is no extension-specific scan type constraint.
- `cookies` — name, domain, path, expiry, Secure, HttpOnly, SameSite, party, persistence, optional known provider. No value column.
- `storage_records` — type, origin, key name, value length, classification, accessibility. No value column.
- `network_observations` — redacted URL, destination domain, resource type, method, status, party, category. No header or body columns.
- `evidence_records` — epistemic type, source, detection method, confidence, owned `target_id`, optional `scan_id`.
- `tracker_domains` plus the in-memory dataset in `backend/app/intelligence/trackers/`.
- `user_consents` and `user_consent_history` — `BROWSER_DATA_SYNC` exists and defaults to denied when no row is stored.

`ConsentService.has_consent` exists and is not called by any router or by evidence/scan creation. Granting or withholding `BROWSER_DATA_SYNC` currently changes only the consent record.

Duplicate website origins reuse one website row. Scan artifact replacement deletes and reinserts rows for that `scan_id`. Generic evidence creation does not deduplicate.

### Frontend

The web app stores access and refresh tokens in `localStorage` (`privacylens_access_token`, `privacylens_refresh_token`). A 401 clears them. That storage is the dashboard origin only. An extension cannot read it.

`/browser-monitoring` is a planned-module page. It describes future cookie and storage deletion and consent-gated sync. Those behaviors are not implemented.

### Security and consent already present

- Default-deny consent categories, including `BROWSER_DATA_SYNC`.
- Owner checks on websites, scans, evidence, and dashboard counts.
- SSRF controls on server-side fetches.
- Evidence epistemic checks and a credential-key sanitizer.
- Server-side token revocation.

### Documentation conflict

`docs/API_DOCUMENTATION.md` section 8 and root `SYSTEM_ARCHITECTURE.md` name `POST /api/v1/network-observations/extension-batch`. That route is not registered. `IMPLEMENTATION_ROADMAP.md` asks for `chrome.webRequest` or `declarativeNetRequest` and cookie deletion. Those are planning statements. The running API does not ingest extension batches.

### M2 status as recorded in this tree

`FEATURE_STATUS.md` and `docs/M2_T05_FINAL_VERIFICATION_REPORT.md` say M2 is provisionally complete and not fully verified as one live Chromium-plus-PostgreSQL request. The scanner, collection, tracker engine, scan API, and results UI are implemented. This audit does not reopen that verdict and does not treat M2 as a browser extension.

## 2. Proposed extension architecture

**Recommendation.** Build a Manifest V3 extension that inspects the current tab only after the user invokes it. Do not run a continuous monitor, and do not give the extension `<all_urls>`.

The extension and the website scanner stay separate collectors:

| Collector | Who runs the browser | What starts it | What it must not do |
|---|---|---|---|
| Website scanner (exists) | Server Playwright | `POST /api/v1/scans` | Fetch private or metadata addresses |
| Extension (to build) | The user's Chrome | Action click or popup button | Send cookie values, storage values, form contents, or bodies |

Suggested runtime:

1. The user opens the popup or clicks the action on a tab. That user gesture is the collection switch.
2. The service worker uses `activeTab` plus `scripting` to run a metadata-only content script in that tab.
3. With the `cookies` permission, the service worker reads cookie metadata for the current tab's URL only. It drops the `value` field before the object is logged, stored, or sent.
4. The popup shows observed metadata, third-party versus first-party labels, and dataset matches as inferences. Unknown hosts stay unknown.
5. Local results stay in `chrome.storage.session` until the popup closes or the user discards them.
6. Upload happens only when the user presses a sync control and `GET /api/v1/auth/consents` shows `BROWSER_DATA_SYNC` granted. If it is denied, the popup explains how to grant it in the dashboard and does not post observations.

The extension does not call `POST /api/v1/scans`. That endpoint launches a server browser and applies SSRF rules. An extension observation is a report about a page the user already opened, including pages the server must not fetch (localhost, intranet). The server must store the report and must not navigate to the URL.

Cookie and storage deletion is described on the planned page and in the roadmap. It is not required to prove inspection. **Recommendation:** ship read-only inspection and consent-gated upload first. Add per-site deletion only in a later task, behind a second explicit confirmation, and never as part of sync.

## 3. Component and folder structure

**Recommendation.** Add a new tree. Do not place extension code inside `frontend/` or `backend/app/scanner/`.

```text
extension/
  manifest.json
  src/
    background/service-worker.ts    # user-gesture orchestration, cookie metadata, API client
    content/inspect-page.ts         # metadata-only page probe
    popup/
      index.html
      main.tsx                      # inspect, review, sync, disconnect
      popup.css
    shared/
      types.ts                      # observation DTOs with no value fields
      redaction.ts                  # query-secret redaction before storage or upload
      party.ts                      # first-party versus third-party from registrable host
      messages.ts                   # typed runtime messages
  tests/
    redaction.test.ts
    party.test.ts
    payload-rejects-secrets.test.ts
  package.json
  tsconfig.json
```

Backend work, when implementation starts, should be a new endpoint module that reuses existing services. It should not grow a second evidence model.

Dashboard work later is a read-only Browser Monitoring page that lists scans whose `scan_type` is the extension snapshot type and links to the existing result views. That page is not part of this audit's deliverable.

## 4. Manifest V3 permissions and justification

**Recommendation.** `manifest_version: 3`. Minimum set:

| Permission | Why it is needed | What it does not grant |
|---|---|---|
| `activeTab` | Temporary access to the tab the user invoked. Avoids broad host permissions. | No access to other tabs, no access after the user leaves the page, no standing watch of every site. |
| `scripting` | Run the metadata probe in the invoked tab. | Does not allow reading another origin. |
| `cookies` | Read cookie name, domain, path, expiration, Secure, HttpOnly, and SameSite for the invoked tab's URL. | Does not include third-party cookie jars unless those hosts are also permitted. A declared permission is not proof the probe succeeded. |
| `storage` | `chrome.storage.session` for the latest local report and a short-lived access token. | Not a license to store cookie or storage values. |

Host permission, narrow:

- `http://127.0.0.1:8000/*` and, if the developer API is on localhost, `http://localhost:8000/*`.
- This lets the extension call the existing API. It is not permission to inspect the web.

Optional, not installed by default:

- `optional_host_permissions` for a single origin the user adds later, if a future task needs cookie metadata for one chosen third party. The user must approve each origin in Chrome's permission prompt.

Do not request:

- `<all_urls>`, `*://*/*`, `http://*/*`, or `https://*/*`.
- `webRequest`, `webRequestBlocking`, or `declarativeNetRequest` for the first implementation. Observing every request requires host access the first version does not have, and blocking `webRequest` is not available to ordinary Chrome extensions.
- `tabs` beyond what `activeTab` already provides. If a later task needs `tabs.query`, add it with a written reason.
- `history`, `bookmarks`, `clipboardRead`, `geolocation`, `identity` (unless login later moves to a real OAuth flow).
- Content-script matches on all URLs. Injection stays `scripting.executeScript` on the active tab after a click.

`host_permissions` for the API origin is demonstrably necessary for upload. Web-wide host permissions are not.

## 5. Browser APIs and their limitations

Verified Chrome platform constraints to design around. These are limitations of the browser, not of the current PRIVACYLENS code.

| API | Usable for | Cannot reliably do |
|---|---|---|
| `chrome.cookies.getAll({ url })` | Metadata for cookies visible to an origin the extension may access. HttpOnly is visible here, unlike `document.cookie`. | Read third-party cookies without host permission for those hosts. Partitioned or CHIPS cookies may be hidden or scoped to a partition the call does not see. The `value` field is present in the API response and must be deleted immediately. A successful call is not evidence that the site transmitted the cookie. |
| Content script `document.cookie` | Names of non-HttpOnly cookies on the page origin. | HttpOnly cookies, other origins, values worth keeping. Prefer the cookies API and still drop values. |
| `localStorage` / `sessionStorage` key enumeration | Key names and value lengths on the page origin. | The stored value. IndexedDB object contents. Storage in cross-origin iframes. Chrome's extension origin storage. |
| `performance.getEntriesByType("resource")` | URLs the page exposed to resource timing. | Requests that never hit the page's timing buffer, cross-origin details blocked without `Timing-Allow-Origin`, request or response bodies, headers, or cookie attachment. A URL is not proof of personal data. |
| `chrome.webRequest` | Not in the first manifest. | Full interception or blocking in normal Chrome. Even the observational form needs host permissions this design refuses by default. |
| `chrome.declarativeNetRequest` | Not in the first manifest. | A general observation feed. It matches rules. It does not provide response bodies. |
| `chrome.webNavigation` | Not requested. | A complete list of third parties without host permissions and without turning the extension into a standing monitor. |
| Service worker | Short tasks after a click. | A long-lived background collector. Chrome can stop the worker. In-memory state dies with it. |
| Popup | Review and explicit sync. | Reliable display of every subresource. Popups close and lose transient UI state. |

The content script must not read `input`, `textarea`, `password`, form data, selected text, or DOM inner text. It must not hook `fetch` or `XMLHttpRequest` in a way that records bodies. It must not inject into iframes for the first version.

Party classification in the extension can mirror `backend/app/scanner/party.py`: compare the resource host with the page host. That label is an observation about names, not a tracker finding. Tracker identity stays a later call to the existing dataset, stored as `INFERRED` or `UNKNOWN`.

## 6. Backend integration design

### Reuse without changes to behavior

These existing endpoints are enough for account and review, once the extension has its own token:

- `POST /api/v1/auth/login`, `/auth/refresh`, `/auth/logout`, `GET /api/v1/auth/me`.
- `GET` and `PUT /api/v1/auth/consents` and consent history. The extension reads `BROWSER_DATA_SYNC`. The dashboard remains the place that grants it.
- `GET /api/v1/websites`, `GET /api/v1/scans`, `GET /api/v1/scans/{id}` and the cookie, storage, network, assessment, and evidence subresources.
- `GET /api/v1/evidence` filtered by `platform=BROWSER`.
- `GET /api/v1/dashboard/overview` for the web app, not the popup.

`POST /api/v1/websites` can register an origin, but it does not store observations.

`POST /api/v1/evidence` can attach one record to an owned website. It is a poor extension ingest: one row per observation, no consent check, no cookie or network tables, and no tracker pass. **Recommendation:** do not use it as the sync path.

`POST /api/v1/scans` must not be reused. It fetches the URL on the server.

### New endpoint

**Recommendation.** Add one authenticated route in a later task:

`POST /api/v1/extension/snapshots`

Body, extra fields forbidden:

- `page_url`, `page_title` optional and length-limited.
- `observed_at`.
- `client_snapshot_id` (UUID) for idempotency.
- `cookies`, `storage`, `network`: metadata objects only. Reject any `value`, `body`, `request_body`, `response_body`, `headers`, `authorization`, or `cookie` field with 422.
- No `user_id`. The user is the token subject.

Server behavior:

1. Require a valid unrevoked access token.
2. Call `ConsentService.has_consent(user_id, BROWSER_DATA_SYNC)`. If false, return 403 and write nothing.
3. Parse the page URL as a reported label. Allow `http` and `https` only. Reject userinfo and non-http schemes. Do not DNS-resolve and do not fetch. Localhost observed by the user may be stored. This is the important difference from the scanner.
4. Reuse website get-or-create on `(user_id, normalized_origin)`.
5. If `client_snapshot_id` already exists for that user, return the existing scan. Do not insert a second copy.
6. Create `scans.scan_type = "extension_snapshot"`, status `COMPLETED` or `PARTIALLY_COMPLETED` when rows were omitted.
7. Map rows through the existing redaction and persistence helpers, or a thin adapter that calls the same rules: no values, redact query secrets, omit rows that would need a false default.
8. Run `TrackerIntelligenceEngine` on the metadata. Matches become `INFERRED` evidence with source `privacylens_tracker_dataset`. Unmatched hosts become `UNKNOWN`. Do not copy a match into the cookie row as if it were observed.
9. Set evidence `platform` to `BROWSER` and `source` to `privacylens_browser_extension`.
10. Return the same scan summary shape the dashboard already renders.

No new table is required for the first ingest if `client_snapshot_id` is stored in `scans.summary_metrics` and uniqueness is checked in the service before insert. A unique index is safer and can be a later migration if a race matters. This audit does not add that migration.

### Authentication from the extension

**Recommendation.**

- The popup collects email and password, sends them only to `POST /api/v1/auth/login`, and does not log the body.
- Keep the access token in `chrome.storage.session` so it clears when the browser session ends.
- Keep the refresh token in `chrome.storage.session` as well for the first version, not in `local`, and not in `console` output. A later task can move refresh handling to a short re-login instead of a stored refresh token.
- Send `Authorization: Bearer` from the service worker. On 401, try one refresh, then clear tokens and show a signed-out popup.
- Never copy the dashboard `localStorage` token. Never put the token in a content script or in a page `postMessage`.
- The API host permission is the configured backend origin only.

Extension requests are authorized by the JWT, not by CORS. Adding `chrome-extension://*` to CORS would be broader than necessary and would not authenticate the caller. If a browser still sends an Origin check, allow only the configured API to be called from the extension via host permissions rather than widening the web app's allow-list to every extension.

### Duplicates

- Same origin, same user: one `websites` row, already enforced.
- Same snapshot id: one `scans` row, to be enforced by the new service.
- A second inspect of the same site creates a new snapshot only when the user syncs again with a new id. History stays append-only, matching website scans.
- Tracker domain rows stay get-or-create from the existing dataset. Unknown domains do not create fake tracker identities.

### Association

Every cookie, storage row, network row, and evidence row carries the token user's id, the scan id, and the owned website id. Queries keep the existing `user_id` and `scan_id` filters.

## 7. Evidence data flow

```text
User clicks Inspect
  -> activeTab content probe and cookie-metadata read
  -> drop values, redact URL queries, drop form and body fields
  -> popup shows OBSERVED metadata only
User clicks Sync, and BROWSER_DATA_SYNC is granted
  -> POST /api/v1/extension/snapshots
  -> consent check, ownership, idempotency
  -> website reuse, scan row, artifact rows
  -> tracker engine
  -> OBSERVED evidence for metadata
  -> INFERRED evidence for dataset matches
  -> UNKNOWN evidence for unmatched or not-assessed hosts
Dashboard scan and evidence pages read those rows
```

Epistemic rules for the extension, same as the scanner:

| Record | Type | Confidence | Meaning |
|---|---|---|---|
| Cookie flag, storage key, request URL metadata actually returned by the browser API | `OBSERVED` | 1.0 | The API returned this metadata. It does not mean the user was identified. |
| Dataset hostname match | `INFERRED` | existing dataset scale (exact 0.9, explicit subdomain 0.8) | A cited rule matched. It is not a measurement of sharing. |
| Host compared and not in the dataset | `UNKNOWN` | at most 0.5 | Not a confirmed tracker. |
| Missing hostname or failed probe | `UNKNOWN` with classification `not_assessed` | at most 0.5 | The dataset was not applied. |
| Privacy policy or site claims | Not collected by the extension | — | Those stay `DECLARED` and belong to a later milestone. |

`personal_data_transmission` stays `not_determined`. A third-party request is not labeled as sharing.

Rows that cannot be stored without inventing a flag are omitted and counted, using the scanner's existing omit behavior.

## 8. Security and privacy threat considerations

| Threat | Control |
|---|---|
| Over-broad host access | `activeTab` only. No `<all_urls>`. |
| Cookie or storage value theft | DTOs omit value fields. Service worker deletes `value` before copy. Tests fail if a fixture secret appears in the payload. |
| Password or form capture | Content script does not read form controls or page text. |
| Request or response body capture | No `webRequest` body filter. Content script does not wrap `fetch`. |
| Treating a permission as access | Popup copy says what the last probe returned. A declared permission is not shown as a successful read. |
| Treating a request as personal-data transmission | Same wording as the scan results page. |
| Tracker match upgraded to observation | Matches stay `INFERRED` and do not overwrite observed metadata. |
| Token theft from the page | Tokens stay in the service worker session store. Content scripts do not see them. |
| Token in logs | Do not log Authorization, bodies, or cookie jars. Backend logging already redacts those keys when they appear as mapping keys. |
| Sync without consent | New route checks `has_consent`. Default is deny. |
| Cross-user attachment | User id comes only from the JWT. Website and scan lookups stay owner-scoped. |
| Server-side fetch of a reported private URL | Snapshot ingest must not call `URLSecurityValidator.validate_url` in the fetch path and must not call Playwright. |
| Replay of a snapshot | `client_snapshot_id` returns the original scan. |
| Confused deputy via `POST /evidence` | Leave that route for explicit dashboard entry. Do not point the extension at it. Do not remove its ownership check. |
| Malicious page messaging the extension | Accept runtime messages only from the extension's own content script, and only after the user gesture. Ignore page `window.postMessage` for collection results. |
| Secret in an error string | Reuse `public_error_message` behavior: strip bearer tokens, cookie strings, and query secrets from client-visible errors. |

This design does not weaken scanner SSRF checks. Those remain on `POST /api/v1/scans`.

## 9. Testing strategy

Extension unit tests, no browser required at first:

- Redaction removes `token`, `password`, and similar query keys and does not leave the secret in the JSON.
- Cookie mapping drops `value` and keeps HttpOnly and Secure as observed flags.
- Storage mapping keeps key and length and drops the value.
- Party labels for the page host versus another host.
- Payload builder rejects a body field.

Chrome tests, later and explicit:

- Load the unpacked extension. Open a local fixture page, not a public site. Click Inspect. Confirm HttpOnly metadata is visible from `chrome.cookies` and the secret string is absent. Confirm `active` extension contexts do not retain the page afterward.

Backend tests when the route exists:

- 401 without a token.
- 403 when `BROWSER_DATA_SYNC` is denied, and no website row created.
- 201 when consent is granted, using a stubbed payload rather than a public fetch.
- Second post with the same `client_snapshot_id` does not duplicate rows.
- User B cannot read user A's snapshot.
- A body or cookie value field returns 422.
- Dataset match evidence is `INFERRED`. An unknown host is `UNKNOWN`.
- Existing scan SSRF tests still pass unchanged.

Frontend tests when the monitoring page is wired:

- Empty state when no extension scans exist.
- A fixture scan renders with the same epistemic labels as website results.
- API failure is an error, not an empty success.

Do not claim a mocked Chrome namespace is a real browser. Label those tests as unit tests.

## 10. Implementation task breakdown for M3-T02 onward

Do not start these in the audit task.

| Task | Scope | Done when |
|---|---|---|
| M3-T02 | Extension skeleton: Manifest V3, service worker, popup, `activeTab` plus `scripting` plus `cookies` plus `storage`, metadata probe, popup review, no network upload | Unpacked extension inspects a local fixture. Secrets are absent. No `<all_urls>`. |
| M3-T03 | `POST /api/v1/extension/snapshots`, consent gate, idempotency, reuse of persistence and tracker engine, tests | Denied consent writes nothing. Granted consent stores metadata and epistemic evidence. Scanner SSRF tests still pass. |
| M3-T04 | Popup login, session-only tokens, sync button, dashboard page that lists `extension_snapshot` scans and links to existing result components | User can sync one local fixture and see it after refresh. Other users cannot read it. |
| M3-T05 | Extension security pass: permission review, token handling, duplicate snapshot, partial probe, documentation of browser limits | Report states what was run in Chrome and what was mocked. |
| Later, not required for inspection | User-confirmed deletion of cookies or site storage for the active origin | Separate confirmation. Failure to delete is shown. Deletion is not implied by a permission. |

Each task should update feature status only when that task's own verification is honest. This audit does not change `FEATURE_STATUS.md`.

## 11. Risks, unresolved questions, and dependencies

### Risks

- `chrome.cookies` returns values. One missed assignment leaks secrets into `chrome.storage` or PostgreSQL. Tests need a hostile fixture.
- Resource Timing under-reports third parties. The popup must say the list is what the page exposed, not every request Chrome made.
- Without third-party host permissions, most third-party cookies are invisible. The UI must not show an empty cookie list as "no third-party cookies exist."
- Service-worker lifetime can drop an in-memory report. Session storage should hold the latest metadata-only report.
- Storing a refresh token, even in session storage, is still a bearer secret on the machine.
- `POST /api/v1/evidence` remains usable without `BROWSER_DATA_SYNC`. That matches the dashboard's manual evidence form. It becomes a problem only if a client treats it as extension sync.
- Roadmap text that requires `webRequest` conflicts with the minimum-permission design. The minimum-permission design should win unless a later task writes a new justification.

### Unresolved questions

- Should a refresh token be stored at all, or should the popup ask the user to sign in again after the access token expires? Recommendation leans to session storage first, re-login preferred if product owners want a smaller secret footprint.
- Should extension snapshots of `http://127.0.0.1` be stored? Recommendation: yes, as user-reported observations, and never fetched by the server.
- Is cookie deletion in M3 or M7? The roadmap lists it in both M3 and M7. Recommendation: inspection and sync first, deletion later with its own confirmation.
- Chrome's cookie partitioning behavior should be re-read against the Chrome version used for M3-T02 before the popup copy is frozen.

### Dependencies

- M1 auth, consent, websites, evidence, and owner checks.
- M2 redaction, party labels, artifact persistence, and tracker engine.
- A running API the extension can reach on a configured loopback origin.
- Chrome with Manifest V3. Firefox is out of scope until a later port.

### Last commit

Command `git log` and `git status` were run from the PrivacyLens directory.

- Git root: `C:/Users/USER2205/Documents/PORTFOLIO_PROJECTS`.
- Latest commit: `2c6c55257c61e29d1b1311065c6ade8367eec0bc`.
- Author: Tehreem Noor `<tehreem_nur@outlook.com>`.
- Date: Wed Dec 2 12:05:26 2026 +0500.
- Subject: `first commit`.
- That commit is the only commit shown. `git status` lists `CYBERSECURITY/` (this project), `Trace_project/`, and `portfolio/` as untracked. PrivacyLens application files are not in that commit.

No tests were run. This task did not need a passing suite to establish that the extension is absent and that the listed endpoints exist.
