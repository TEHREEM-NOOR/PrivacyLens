# M4-T06 — APK analysis API and persistence

This task stores a static APK analysis for the authenticated user and returns it through the existing API. It does not install or execute the APK, and it does not score privacy risk.

Static results still do not establish runtime permission grants, permission use, SDK initialization, SDK execution, personal-data collection, transmission, or vendor receipt. A missing value stays missing. Certificate metadata does not establish signature validity or certificate trust.

## Database design

APK history is not website scan history. `POST /api/v1/mobile/apk-analyses` does not insert a row into `scans`. `GET /api/v1/scans` is unchanged and does not list these analyses.

`application_permissions` and `sdk_records` were not reused. Both require `scans.id`. Their runtime-approval column is a boolean, and their purpose text is required, so they cannot store `not_established` without inventing a purpose or writing a website scan. Those tables and their defaults are unchanged.

The new tables are:

- `apk_analyses` — one analysis owned by one `users.id`. Optional `mobile_app_id` points at `mobile_applications`. Stores SHA-256, file size, extracted package and version text, status, coverage, catalog versions, warnings, limitations, a manifest summary, and a safe parser error when the manifest could not be read. The APK bytes are not a column.
- `apk_permission_findings` — one manifest declaration, including a declaration the permission catalog does not know. `evidence_type` is constrained to `DECLARED`. Runtime grant and runtime use are constrained to `not_established`. Duplicate names are kept.
- `apk_sdk_findings` — one catalog match (`INFERRED`) or the single unclassified-code summary (`UNKNOWN`). The SDK list endpoint returns matches only. The summary stays on the analysis detail and on the evidence list.

`mobile_applications` is reused when the manifest has a package name that fits the existing column. Lookup is `(user_id, sha256_hash)`. A second upload of the same bytes creates a new analysis and reuses that application row. It does not overwrite the first analysis. A hash match is not performed across users. A manifest that never yields a package does not create an application row.

`evidence_records.apk_analysis_id` is a nullable foreign key to `apk_analyses` with `ON DELETE CASCADE`. Website evidence keeps `scan_id` and leaves `apk_analysis_id` null. APK evidence leaves `scan_id` null. The global evidence validator is unchanged. The APK path does not send evidence through the per-row evidence service, because that service commits each row on its own. The analysis, findings, and evidence commit once.

Indexes cover `apk_analyses (user_id, created_at)` and the analysis id on both finding tables. User foreign keys cascade on user delete.

Creating a `mobile_applications` row is visible to the existing dashboard count of mobile applications. That count already reads this table. Website scan counts are not affected.

## Migration

Revision `0004_apk_analyses` revises `0003_extension_snapshots`.

Upgrade creates the two finding tables and `apk_analyses`, then adds `evidence_records.apk_analysis_id`. Downgrade removes that column and then the new tables. It does not downgrade `0003` or earlier, and it does not delete website, consent, scan, or extension rows.

Alembic head is `0004_apk_analyses`.

## API

All routes use the existing bearer access token. The user id comes from that token. The body cannot choose an owner.

| Method | Path | Result |
| --- | --- | --- |
| POST | `/api/v1/mobile/apk-analyses` | Multipart field `file`. `201` with id, status, package, application name, version name, version code, SHA-256, permission count, SDK match count, coverage, and warnings. |
| GET | `/api/v1/mobile/apk-analyses` | That user's analyses, newest first. `page` starts at 1. `page_size` is 1–100, default 20. |
| GET | `/api/v1/mobile/apk-analyses/{analysis_id}` | Stored summary, manifest summary, limitations, catalog versions, DEX status, and the unclassified-code counts when a summary was stored. |
| GET | `.../permissions` | Enriched declarations, including `catalog_status=unknown`. |
| GET | `.../sdks` | Catalog matches and the supporting class descriptors that were retained. |
| GET | `.../evidence` | Evidence linked to that analysis. |

Another user's id returns `404` with `error.code=not_found` and the message `Analysis not found.` The body does not include that user's package name or hash. A missing id uses the same response.

Container rejection does not create a row. `file_too_large` is HTTP 413. Other container rejections are HTTP 400. Messages are the gate's fixed messages. They do not include the filename, a filesystem path, or a traceback.

A manifest that the gate accepts but the parser cannot read is stored as `FAILED` and returned as `201`, so the client can see the failed record. It is not `COMPLETED`.

## Processing sequence

The request is handled in the API process. There is no Redis, Celery, or other queue.

1. Authenticate the caller.
2. Pass the upload stream to `ApkContainerGate` through `ApkManifestExtractor.analyze`. The filename and MIME type are ignored.
3. While that gate holds the temporary file, one child process reads the manifest and the DEX class descriptors. The parent does not import Androguard.
4. Enrich permission declarations with `AndroidPermissionService`.
5. Enrich DEX matches with `AndroidSdkService`.
6. Build `EvidenceCreate` values and let the existing validator accept or reject them.
7. In one transaction, reuse or create the mobile application, insert the analysis, insert evidence with the real application id, and insert findings.
8. Return the summary. The gate has already deleted the temporary file.

`extract()` and `inspect_dex()` still open the gate separately. The API uses `analyze()` so the file is opened once.

`PENDING` and `RUNNING` remain legal status values and are not written. The row appears only with its final status. A client cannot poll an in-progress analysis. Concurrent uploads are not limited by a semaphore.

## Status semantics

| Situation | Status | Coverage |
| --- | --- | --- |
| Container rejected | no row | — |
| Manifest parser failed after the gate accepted the file | `FAILED` | `not_available` |
| Manifest read, DEX inspection `completed` / `complete` | `COMPLETED` | `complete` |
| Manifest read, DEX `partial`, `failed`, or `not_available` | `PARTIALLY_COMPLETED` | the DEX coverage |

Missing certificates add `certificates_unavailable` and do not change a `COMPLETED` result into a failure. Signature validity and trust stay `not_assessed`.

A DEX failure or a missing `classes.dex` does not drop permission findings. `sdk_match_count` can be `0` only together with `dex_status` and `coverage`. That zero is not reported as a finished SDK scan. No `UNKNOWN` summary is stored when no class descriptors were examined.

A class, file, time, or output limit stays `PARTIALLY_COMPLETED` with coverage `partial`. Unread classes are outside the result.

## Evidence classifications

| Record | Type | Meaning that is not claimed |
| --- | --- | --- |
| SHA-256 from the gate | `OBSERVED` | What the app does at runtime |
| Package name | `DECLARED` | That the app ran |
| Each permission declaration | `DECLARED` | Grant or use |
| Each SDK prefix match | `INFERRED` | Initialization, execution, collection, transmission, or vendor receipt |
| One unclassified-code summary, when the SDK service built one | `UNKNOWN` | That the unread or unmatched code is benign or malicious |

Confidence values are the catalog's fixed strengths (`1.0` for a declaration or the hash, `0.7` for a prefix match, `0.4` for the unknown summary). They are not probabilities. The permission ORM default `OBSERVED — STATIC DECLARATION` is not copied.

Evidence is inserted once, in the create transaction. Reading an analysis does not insert more rows. Uploading the same bytes again creates a second analysis and a second evidence set. Duplicate permission declarations inside one manifest stay duplicate. There is no unique constraint on permission name.

Evidence is stored only when a mobile application row exists, because `EvidenceCreate` requires a target id. A failed parse has a hash and size on the analysis and no evidence rows.

## Ownership

Every query filters on the authenticated user id and the analysis id. Permissions, SDK findings, and evidence use that same check. A foreign id is indistinguishable from a missing id.

## Upload security

The production cap remains 32 MiB (`MAX_APK_BYTES`). Tests that need a rejection use a lower `ApkContainerLimits` and do not allocate a 32 MiB buffer.

The upload is a stream. The gate rejects a known oversized `bytes` object before writing it, and it stops a stream after the chunk that crosses the cap. Archive entry limits, path checks, and the exact root `AndroidManifest.xml` rule are still the M4-T02 gate. The parser still runs only inside that gate, in the M4-T03 child, with the M4-T05 DEX limits. Nothing is extracted to a permanent directory. The APK is not installed or executed.

The temporary file uses the existing `privacylens-apk-` prefix. The gate deletes it when the `validate` block ends, including rejection, parser failure, and timeout. `analyze()` then checks that the path is gone and raises `temp_cleanup_failed` if it is still present. That failure is not stored as a completed analysis.

## Known limitations

- Processing is synchronous. A slow parse occupies the request until the child finishes or the 60 second timeout fires.
- `PENDING` and `RUNNING` are unused.
- There is no per-user upload limit beyond the 32 MiB cap.
- DEX inspection still lists class descriptors only, within the M4-T05 caps. A partial result is not a complete inventory of classes or SDKs.
- The SDK catalog is the small in-repo catalog from M4-T05. An unmatched prefix is not a judgment about the code.
- Certificate DER is not stored. Signature validity is not assessed.
- The uploaded file is not retained, so the analysis cannot be repeated from a stored APK.
- No frontend is included.

## Recommended next task

M4-T07 should add the `/mobile-analyzer` page: upload, status, manifest findings, permission matches, unknown permissions, SDK matches, partial coverage, and warnings. It should call these endpoints and should not render manifest strings as HTML. This task does not start that page.
