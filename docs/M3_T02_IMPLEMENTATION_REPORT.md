# PRIVACYLENS — M3-T02 Implementation Report

## Chromium Extension Foundation and Local Inspection

**Milestone task:** M3-T02  
**Date:** 2026-12-03

This task adds a Manifest V3 extension that inspects the active tab only after the user clicks **Inspect Current Page**. The result is browser-observed metadata. It is not uploaded, and it is not a complete privacy assessment.

No backend route, login flow, cookie read, or cookie deletion was added. M1 and M2 application code was not changed. The parent Git repository was not committed, reset, or given a new repository boundary. PrivacyLens remains an untracked directory in that parent repository.

## 1. Files created and modified

### Created

- `extension/manifest.json` — Manifest V3 package. Permissions are `activeTab` and `scripting`.
- `extension/package.json`, `extension/package-lock.json`, `extension/tsconfig.json`, `extension/vitest.config.ts` — independent extension build and test setup.
- `extension/src/background/service-worker.ts` — accepts one message from this extension and runs the inspection.
- `extension/src/popup/index.html`, `extension/src/popup/popup.css`, `extension/src/popup/popup.ts`, `extension/src/popup/view.ts` — popup interface and its empty, progress, result, unsupported, and error states.
- `extension/src/inspection/probe.ts` — page probe. It reads the document address, title, and resource-timing URL names.
- `extension/src/inspection/inspect.ts` — URL guard, origin classification, duplicate handling, query redaction, and report assembly.
- `extension/src/shared/types.ts`, `extension/src/shared/messages.ts` — report types and the inspect message.
- `extension/tests/manifest.test.ts`, `extension/tests/inspection.test.ts`, `extension/tests/probe.test.ts` — unit tests. They do not launch Chrome.
- `extension/fixtures/local-page.html`, `extension/fixtures/empty.html`, `extension/fixtures/first-party.js`, `extension/fixtures/third-party.js` — local fixture. The page references `127.0.0.1` only.
- `extension/scripts/build.mjs` — bundles the extension and writes `extension/dist/`.
- `extension/scripts/browser_check.py` — loads the built extension in Chrome and opens the local fixture.
- `extension/README.md` — build, test, and unpacked-install instructions.
- `docs/M3_T02_IMPLEMENTATION_REPORT.md` — this report.

### Modified

None. `extension/node_modules/` and `extension/dist/` are build outputs and are already ignored. The dashboard, API, feature-status files, and M1/M2 source were left as they were. `GET /api/v1/system/info` still reports `browser_extension` as `PLANNED`.

## 2. Manifest permissions and justification

| Permission | Why it is present | What it does not grant |
|---|---|---|
| `activeTab` | After the user invokes the action, Chrome can reveal the active tab address and allow a script in that tab. | No standing access to other tabs, and no access before the invocation. |
| `scripting` | Injects the metadata probe into the invoked tab. | Does not allow reading another origin, and does not read response bodies. |

`storage` is not requested. The popup holds the result until it closes. `chrome.storage` is extension storage and is separate from a website's `localStorage`; neither is used here.

Not requested: `<all_urls>`, `*://*/*`, `http://*/*`, `https://*/*`, host permissions, `webRequest`, `declarativeNetRequest`, `cookies`, `tabs`, `history`, or content-script matches. There is no content script registered in the manifest. Injection uses `chrome.scripting.executeScript` on the active tab, top frame only, after the inspect message.

Cookie inspection is not implemented. The probe does not read `document.cookie`, website storage, form fields, or page text.

## 3. Implemented capabilities

The toolbar action opens the popup. That click is what grants `activeTab` during normal use. The inspection itself starts when the user clicks **Inspect Current Page**.

The service worker then:

1. Reads the active tab in the current window.
2. Rejects a missing address, a browser-internal page (`chrome:`, `edge:`, `about:`, `view-source:`, `devtools:`, `chrome-extension:`, and the other browser schemes in the guard), and any non-HTTP(S) address such as `file:`, `data:`, `blob:`, `javascript:`, or `ftp:`. The rejection message does not repeat the address.
3. Injects the probe in the page's main world. The probe returns the page URL, title, origin, and `performance.getEntriesByType("resource")` names. It does not return entry bodies, headers, or timing sizes.
4. Builds a report in the extension. The page identity comes from the tab URL. Resources are classified against that origin.

A report contains:

- page URL, with userinfo and fragments removed and sensitive query values replaced by `REDACTED`
- page title, trimmed and length-limited
- page origin
- unique redacted resource URLs
- first-party and third-party counts
- the distinct third-party origins
- an inspection timestamp from the extension clock
- a fixed label that this is browser-observed metadata and that a third-party origin does not prove tracking or personal-data sharing

First-party means the same origin: scheme, host, and port. `www.example.com` and `example.com` are different origins. `127.0.0.1` and `localhost` are different origins. This is not the website scanner's registrable-domain comparison in `backend/app/scanner/party.py`.

Identical redacted URLs are kept once. Two URLs that differ only by a secret query value collapse to one redacted URL. Non-HTTP resource names, malformed names, and entries past the cap are counted as omitted rather than as third parties. The probe returns at most 300 names. The report builder scans at most 1,000 and keeps at most 300.

The popup starts with no counts. Counts appear only after a successful inspection and are the counts in that report. A report whose counts do not match its resource list is shown as an error. Closing the popup discards the result. Nothing is sent to a server.

## 4. Browser API limitations

These limits are properties of Chrome, confirmed against the Manifest V3 surface used here and against Google Chrome 158.0.8127.107 on this machine.

| API | What this extension uses it for | What it cannot do |
|---|---|---|
| `activeTab` | Temporary access to the tab the user invoked. | It does not reveal the tab URL until Chrome grants the invocation. An automated click is not that grant. See the browser-check result below. |
| `chrome.scripting.executeScript` | Runs the probe in the top frame. | It cannot read a page the grant does not cover. The Chrome error in that case is that the manifest must request host access. |
| Main-world probe | Reads the page's resource-timing names. An isolated content script would not see that buffer. | The page can replace `performance`, `document.title`, or `location` before the probe runs. The tab URL used as the page identity still comes from Chrome. |
| `performance.getEntriesByType("resource")` | URLs the page exposed to resource timing, including the query string. | Requests that never entered the buffer are absent. Timing-Allow-Origin is not required for the URL, but the buffer is not every request Chrome made. There are no bodies or headers. A URL is not evidence of personal data. |
| Service worker | Handles one inspect message and can be stopped by Chrome. | It is not a continuous monitor. In-memory state does not survive the worker. This task does not store the report. |
| Popup | Shows the latest result. | Chrome closes it when focus leaves. The action popup is not a reliable automation target. |
| `chrome.action.openPopup()` | Used only by the local Chrome check. | On this Chrome build it opened the popup but did not grant `activeTab`. |

Branded Chrome 137 and later ignores `--load-extension`. Chrome 158.0.8127.107 on this machine behaved that way: the browser started and no extension service worker appeared. The local check therefore loads `extension/dist` with the DevTools command `Extensions.loadUnpacked` and `--enable-unsafe-extension-debugging`. That is a test loader, not an extra extension permission.

## 5. Test commands and actual results

Commands were run from the PrivacyLens directory on 2026-12-03.

### Unit tests

```powershell
npm --prefix extension test
```

Vitest 2.1.9 reported:

```text
Test Files  3 passed (3)
     Tests  43 passed (43)
```

Those tests cover manifest permissions, unsupported addresses, origin classification, first-party and third-party resource classification, duplicate and secret-collapsed URLs, exclusion of cookie, password, body, storage, and page-text fields, an empty resource list, malformed probes, and error text that must not keep a bearer token. They are unit tests. They do not claim to be Chrome.

### Typecheck and build

```powershell
npm --prefix extension run typecheck
npm --prefix extension run build
```

`tsc --noEmit` exited 0. `node scripts/build.mjs` exited 0. The build rejects the service-worker bundle if it contains `document.cookie`, `localStorage`, `chrome.cookies`, `chrome.storage`, or an esbuild name helper. It then runs the serialized `probePageMetadata` function by itself, with only `performance`, `document`, and `location` provided, to confirm the injected function does not depend on the bundle.

### Chrome fixture check

```powershell
backend\.venv\Scripts\python.exe extension\scripts\browser_check.py
```

The script exited 0 against local servers on `127.0.0.1:8765` and `127.0.0.1:8766`. No public website was opened.

Chrome loaded the unpacked extension. The popup's first screen was:

`No inspection yet. Choose Inspect Current Page to read the active tab.`

The result section was hidden, and the count fields were empty.

Playwright read the fixture page directly, not through the extension. Its title was `PrivacyLens Local Fixture`. Its resource-timing names were:

- `http://127.0.0.1:8765/first-party.js`
- `http://127.0.0.1:8766/third-party.js`
- `http://127.0.0.1:8766/third-party.js?token=fixture-secret-value&id=1`
- `http://127.0.0.1:8766/third-party.js` again

The extension's `chrome.tabs.query` result for the active tab had `url: null` and `title: null`. Clicking **Inspect Current Page** from the loaded popup showed:

`The active tab address is not available. Open an http or https page, click the toolbar action, and try again.`

The result section stayed hidden. The popup text did not contain `fixture-secret-value`. A direct `chrome.scripting.executeScript` call from that extension page failed with:

`Cannot access contents of the page. Extension manifest must request permission to access the respective host.`

So the extension did not classify this fixture inside Chrome during automation. `activeTab` was not granted. The same fixture inputs are covered by the unit tests: the repeated `third-party.js` URL is one third-party resource, the token query becomes `token=REDACTED`, and `http://127.0.0.1:8766` is the third-party origin. A manual toolbar click is still required to confirm that path in Chrome. The script keeps the stricter popup assertions for a session in which Chrome does grant `activeTab`.

## 6. Chrome installation

1. `npm --prefix extension install`
2. `npm --prefix extension run build`
3. Open `chrome://extensions`.
4. Turn on **Developer mode**.
5. Choose **Load unpacked** and select `extension/dist`.
6. Serve the fixture without leaving the machine:

```powershell
python -m http.server 8765 --bind 127.0.0.1 --directory extension\fixtures
python -m http.server 8766 --bind 127.0.0.1 --directory extension\fixtures
```

7. Open `http://127.0.0.1:8765/local-page.html`. Do not open the fixture with `file://`.
8. Click the PRIVACYLENS toolbar action, then **Inspect Current Page**.

`empty.html` on the same server has no subresources. Browser pages and non-HTTP addresses are rejected before injection. The expected third-party origin for the fixture is `http://127.0.0.1:8766`. The token value in the fixture URL should appear as `REDACTED`, not as `fixture-secret-value`.

## 7. Known limitations

- The automated Chrome session did not grant `activeTab`, so the extension did not inspect the fixture there. The unit tests and the page's own resource timing are the evidence for classification and redaction.
- Resource timing is incomplete. An empty third-party list means those entries were not in the buffer, not that the page contacted no other origin.
- Origin comparison is exact. It does not use the public suffix list, so two hosts on the same registrable domain are third-party to each other.
- Ordinary query parameters are kept. Parameters whose names look like credentials, JWTs, bearer values, and long token-like values are redacted. The page title is shown as the tab provides it and can contain text the user would rather not keep on screen.
- The probe runs in the page's main world. A page can spoof the performance buffer and the title. The extension does not treat that output as proof of tracking.
- Results are not saved and are not sent to the API. There is no login, no consent check, and no sync button.
- Cookie metadata, website storage metadata, and deletion are not part of this extension.
- `FEATURE_STATUS.md` and the dashboard's planned Browser Monitoring page still describe M3 as not started. They were not updated because this task does not connect the extension to the product.

## 8. Remaining M3 work

Not started here:

- **M3-T03.** `POST /api/v1/extension/snapshots`, with the consent check, idempotency, and reuse of the existing persistence and tracker rules. The extension must not call `POST /api/v1/scans`.
- **M3-T04.** Popup sign-in, session-only tokens, an explicit sync action, and a dashboard page for `extension_snapshot` scans.
- **M3-T05.** A security pass that records what ran in Chrome and what was unit-tested, including permission review and partial-probe behavior.
- Later, and not required for this inspection: cookie metadata without values, and user-confirmed deletion of cookies or site storage.

The roadmap text that asks for `webRequest` or `declarativeNetRequest` was not followed. The minimum permission set in the M3-T01 audit, narrowed further by this task's exclusion of `cookies` and `storage`, is the manifest that was built.
