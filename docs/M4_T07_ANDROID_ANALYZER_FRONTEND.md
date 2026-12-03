# M4-T07 — Android analyzer frontend

The `/mobile-analyzer` page replaces the planned-module card and calls the M4-T06 APK analysis API. It uploads an APK, shows the stored static result, and lists the signed-in user's earlier analyses.

The page does not install or execute an APK, does not keep the file, and does not score privacy risk. A completed analysis is not a statement that the application is safe.

## Files

Created:

- `frontend/src/pages/MobileAnalyzerPage.tsx`
- `frontend/src/components/ApkAnalysisView.tsx`
- `frontend/src/tests/mobileAnalyzer.test.tsx`
- `docs/M4_T07_ANDROID_ANALYZER_FRONTEND.md`

Modified:

- `frontend/src/App.tsx` — `/mobile-analyzer` and `/mobile-analyzer/:analysisId`
- `frontend/src/pages/OverviewPage.tsx` — link from the mobile-application card
- `frontend/src/services/apiClient.ts` — leave the multipart boundary to the browser
- `frontend/src/services/privacylensApi.ts` — APK analysis calls
- `frontend/src/types/api.ts` — response types copied from the M4-T06 schemas

The sidebar entry already pointed at `/mobile-analyzer`. No backend file was changed.

## Route and page

`/mobile-analyzer` is the upload and history page. `/mobile-analyzer/:analysisId` loads that analysis's detail, permissions, SDK matches, and evidence. Both routes use the existing dashboard layout, bearer token, and protected route.

The overview card **Mobile Applications** links to **Open Android analyzer**.

## API integration

The client uses the existing `apiRequest` helper. Uploads send `multipart/form-data` with the field name `file`. The helper does not set `Content-Type` when the body is `FormData`, so the browser supplies the boundary.

| Call | Endpoint |
| --- | --- |
| Upload | `POST /api/v1/mobile/apk-analyses` |
| History | `GET /api/v1/mobile/apk-analyses?page=&page_size=10` |
| Detail | `GET /api/v1/mobile/apk-analyses/{analysis_id}` |
| Permissions | `GET .../permissions` |
| SDK matches | `GET .../sdks` |
| Evidence | `GET .../evidence` |

History uses `page` and `page_size` and reads `items`, `total`, `page`, and `page_size`. A successful upload refreshes the first history page and opens the returned analysis id.

A 401 clears the session and returns to sign-in. A 413 says the file exceeds 32 MiB. A 404 on an analysis says it could not be found. Server failures use a generic message. Tokens and tracebacks are not shown.

## Upload

The user chooses a file. The page shows the filename and size. The button stays disabled while the request is in progress.

Before the request:

- An empty file is rejected.
- A file larger than 32 MiB is rejected.
- A name that does not end in `.apk` is rejected as a filename convenience check.

The server remains the authority for archive contents, size, and MIME type. The page states that analysis is static and that the APK is not installed or executed.

## Results and history

The result view uses the stored detail. Missing strings are shown as unavailable, unresolved, not established, not assessed, or not available. They are not turned into a negative finding.

Status labels cover `COMPLETED`, `PARTIALLY_COMPLETED`, `FAILED`, `BLOCKED`, `PENDING`, and `RUNNING`. Partial and failed results use their own descriptions. A completed result includes the statement that completion does not mean the application is safe.

Manifest fields that the API stores are shown as text: package, version, SDK versions, application label, component count, certificate status, signature blocks, signature verification, and certificate trust. Activities, activity aliases, services, receivers, providers, and intent filters are marked unavailable because the stored summary has a component count and does not include those records.

Permissions keep duplicates and unknown names. Catalog status, description, category, protection level, privacy relevance, and an HTTPS documentation link are shown when the API supplies them. Runtime grant and runtime use display `Not established` when that is the stored value.

SDK rows show the display name, vendor, catalog version, supporting classes, detection method, coverage, evidence type, and confidence. The page states that a class-prefix match is not proof of initialization, execution, collection, transmission, or vendor receipt. Unclassified-code counts come from the detail fields and are separate from catalog matches. Unmatched classes are not labeled malicious.

Warnings, limitations, and the safe parser message are shown when present. Evidence keeps the stored type: `OBSERVED`, `DECLARED`, `INFERRED`, or `UNKNOWN`.

History shows application name, package, version, status, permission count, SDK match count, coverage, and date. It is paginated. An empty list and a failed history request are different messages.

## Security

Manifest strings, permission names, class descriptors, and parser messages are rendered as React text. The page does not use `dangerouslySetInnerHTML`. A documentation value becomes a link only when it parses as `https`. Other values, including `javascript:` URLs, stay plain text.

The APK is not stored in component state after a successful upload, and it is not written to local storage.

## Tests

Frontend tests mock `fetch`. The product code does not contain mock analysis data.

From `frontend`:

```text
npm test
```

21 passed across 3 files, in 16.83s. The new file is `src/tests/mobileAnalyzer.test.tsx` with 10 tests covering upload success, empty and oversized files, HTTP 413, authentication failure, completed, partial, and failed results, unknown permissions, SDK matches, unclassified code, warnings, limitations, evidence types, history pagination, opening an analysis, empty history, a history error, and safe rendering of manifest strings.

```text
npm run build
```

`tsc -b && vite build` succeeded. Vite built the production bundle in 28.30s. The main JavaScript chunk is larger than 500 kB, which is the existing bundle-size warning.

No backend tests were required. Backend behavior was not changed.

## Known limitations

- Individual manifest components are not in the M4-T06 summary, so the page cannot list activities, services, receivers, providers, or intent filters.
- `GET /api/v1/system/info` still reports `android_static_analyzer` as `PLANNED`. The overview readiness card follows that response. This task did not change that endpoint.
- The current API stores a finished status. `PENDING` and `RUNNING` have labels, and the synchronous upload does not leave the page in those states.
- There is no drag-and-drop control. The existing scanner uses a form field, and this page follows that pattern.
- The page does not retain the APK, so a result cannot be regenerated from the browser.

## Manual browser verification

The page was opened at `http://127.0.0.1:5173/mobile-analyzer`. An anonymous visit redirects to sign-in. After registering, the overview card **Open Android analyzer** reaches the page. The upload form, static-analysis notice, and empty-file message render on a narrow viewport and at 1280px with the sidebar. The history request against the API process already listening on port 8000 returned 404, so the page showed the history error instead of an empty list. That process does not include the M4-T06 route. A real APK upload still needs a restarted API process.
