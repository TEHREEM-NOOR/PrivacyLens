# M4-T01 — Android APK Static Analyzer Architecture and Feasibility Audit

Date: 2026-12-03

This audit is read-only. No application source, migration, dependency, or feature-status file was changed. Findings below come from the tree at `C:\Users\USER2205\Documents\PORTFOLIO_PROJECTS\CYBERSECURITY\PrivacyLens`. The path named in the task brief, `C:\Users\USER2205\Documents\PORTFOLIO_PROJECTS\PrivacyLens`, is not present on disk.

Items marked **Recommendation** are design choices for later tasks. They are not implemented behavior.

M4 has not started in code. There is no APK parser, no upload route, and no Androguard dependency. `GET /api/v1/system/info` reports `android_static_analyzer` as `PLANNED`. The dashboard route `/mobile-analyzer` renders `PlannedModulePage`.

## 1. Existing architecture findings

### Repository shape

Verified layout under `PrivacyLens/`:

- `backend/app/` — FastAPI modular monolith: `api/v1/endpoints`, `core`, `database/models`, `evidence`, `intelligence/trackers`, `repositories`, `scanner`, `schemas`, `services`.
- `backend/alembic/versions/` — `0001_initial_schema`, `0002_scan_result_fields`, `0003_extension_snapshots`. Head is `0003_extension_snapshots`.
- `backend/requirements.txt` — FastAPI, SQLAlchemy 2, Alembic, Psycopg, Argon2, PyJWT, `python-multipart`, Playwright. No Android or archive-analysis library.
- `backend/tests/` — unit, security, and PostgreSQL integration tests.
- `frontend/src/` — React 18, TypeScript, Vite, Tailwind, TanStack Query. Authenticated dashboard.
- `extension/` — Chromium MV3 package from M3. It does not inspect APKs.
- `docker-compose.yml` — PostgreSQL 16 only. The API and frontend are not containerized here.
- `docs/` — M1–M3 reports and API notes. Root `SYSTEM_ARCHITECTURE.md` and `IMPLEMENTATION_ROADMAP.md` describe later milestones. They are not a description of running code.

No `apk_analyzer`, permission encyclopedia JSON, SDK prefix list, upload handler, or temp-file cleanup path exists. A search of `backend/` found no `UploadFile` use, even though `python-multipart` is already installed for FastAPI forms.

### What M1–M3 actually shipped

`FEATURE_STATUS.md` records M1 and M2 as tested or verified within the limits written in those rows, and M3 as `TESTED` but not `VERIFIED` because the extension popup workflow was not fully exercised. This audit does not reopen that verdict and does not change M3.

Two public labels are stale and were left untouched:

- `README.md` still says the current milestone is M2 and that the extension is not implemented.
- `backend/app/api/v1/endpoints/system.py` still lists `browser_extension` as `PLANNED`.

The running M3 code is the extension package plus `/api/v1/extension/snapshots`. `docs/API_DOCUMENTATION.md` section 8 still lists a planned `POST /api/v1/network-observations/extension-batch`. That route is not registered. The same section lists planned M4 paths `/api/v1/mobile/apk-analysis` and `/api/v1/permissions`. Those routes are not registered either.

### Backend API that exists today

Router registration in `backend/app/api/v1/router.py` mounts:

| Prefix | Role |
|---|---|
| `/api/v1/health`, `/api/v1/system/info` | Public health and module labels |
| `/api/v1/auth` | Register, login, refresh, logout, `/me` |
| `/api/v1/auth/consents` | List, update, history |
| `/api/v1/users/me` | Profile, retention preference, account delete |
| `/api/v1/evidence` | Create, list, summary, get |
| `/api/v1/websites` | Owned website registry |
| `/api/v1/mobile/apps` | Owned mobile-app registry. Manual package name only |
| `/api/v1/scans` | Website scan start and owned website-result reads |
| `/api/v1/extension/snapshots` | Consent-gated extension snapshot ingest and history |
| `/api/v1/dashboard/overview` | Counts from stored rows |

Authentication is a Bearer JWT (HS256) with a `jti`. Logout stores the `jti` in `revoked_tokens`. The authenticated user id comes from the token subject. Website scan creation does not trust a `user_id` in the body. The same rule must apply to any later APK route.

CORS allow-list defaults to `http://localhost:5173` and `http://127.0.0.1:5173`. There is no request-size middleware and no rate-limit middleware. `SYSTEM_ARCHITECTURE.md` mentions rate limiting. The running app does not implement it.

Structured logging redacts mapping keys such as `token`, `access_token`, `refresh_token`, `authorization`, `password`, and `secret`. It does not know about APK entry names or DEX strings.

### Mobile registry versus analysis

`POST /api/v1/mobile/apps` accepts a package name, optional display name, platform (default `ANDROID`), and optional version fields. `TargetService.create_mobile_app` stores that row and leaves `min_sdk`, `target_sdk`, `sha256_hash`, and `file_size_bytes` null. Those columns exist on `mobile_applications` and are returned by `MobileAppResponse`, but nothing in the API fills them.

There is no unique constraint on `(user_id, package_name)` or `(user_id, sha256_hash)`. The index `ix_mobile_apps_user_package` is not unique. Two manual registrations of the same package are allowed. Owner reads and deletes use `user_id` plus id and return not-found for another user's row.

`GET /api/v1/dashboard/overview` already counts `total_mobile_apps` from this table. A later analyzer that inserts `mobile_applications` rows will change that count. That is existing behavior, not a new dashboard feature.

### Scans

`scans.target_type` allows only `WEBSITE` and `MOBILE_APPLICATION`. `scan_type` is a free string up to 48 characters. The website scanner writes `website_privacy`. Status values are `PENDING`, `RUNNING`, `COMPLETED`, `PARTIALLY_COMPLETED`, `FAILED`, and `BLOCKED`. `target_id` is not a foreign key. It points at either `websites.id` or `mobile_applications.id` by convention.

`POST /api/v1/scans` accepts `{ "url" }` only. `WebsiteScanService` validates the URL, creates or reuses a website, and runs Playwright inside the request. The service docstring states there is no background worker. Result routes under `/api/v1/scans/{scan_id}/cookies|storage|network|resources|assessments|evidence` are website artifact reads.

`TargetRepository.list_scans` returns every owned scan, with no `scan_type` filter. The React history page assumes each row is a website scan: it shows `website_domain` and links to `/scans/:scanId`, and `ScanResultPage` renders cookies, storage, and tracker assessments. A future APK row in `scans` would appear in that list and open the wrong result page unless the list is filtered or the result page branches. That compatibility constraint is easy to miss because the table was designed to hold APK scans later.

### Evidence

`evidence_records` is the shared epistemic store. Check constraints allow:

- `target_type`: `WEBSITE`, `MOBILE_APPLICATION`
- `platform`: `WEB`, `BROWSER`, `ANDROID`, `IOS`, `UNKNOWN`
- `evidence_type`: `OBSERVED`, `DECLARED`, `INFERRED`, `UNKNOWN`
- `confidence` in `[0.0, 1.0]`

`EvidenceService.create_evidence` checks that the caller owns the website or mobile app and, when `scan_id` is set, owns the scan. It does not check consent. Validation rejects `OBSERVED` when `detection_method` is `ml_classifier`, `heuristic_inference`, or `llm_interpretation`, rejects `OBSERVED` when `source` contains `llm`, and rejects `UNKNOWN` confidence above 0.5. Payload keys such as `password`, `token`, `cookie_value`, and `authorization` are replaced with `[REDACTED_CREDENTIAL]`. That sanitizer is key-based. It will not redact a secret embedded in a DEX string unless the analyzer drops or masks the string before it becomes a JSON value.

`BaseEvidenceCollector` is the collector contract: `collect()` returns `EvidenceCreate` objects and does not touch the database. The only implementation is `TrackerAssessmentEvidenceCollector`. It writes dataset matches as `INFERRED` and unmatched hosts as `UNKNOWN`, with `personal_data_transmission` fixed to `not_determined`. Confidence is fixed by match kind (0.9 exact, 0.8 explicit subdomain, at most 0.5 for unknown). The tracker seed is an original cited list. Its module docstring says it is not a copy of EasyList, EasyPrivacy, Disconnect, or DuckDuckGo Tracker Radar.

### Tables that look like M4 but have no writer

`0001_initial_schema` already creates:

- `application_permissions` — permission name, protection level (default `unknown` in the ORM), runtime-approval flag, meaning, legitimate purpose, privacy implications, and `evidence_status`.
- `sdk_records` — SDK name, package prefix, vendor, category, `detection_evidence` JSON, and `evidence_status`.

Both require `user_id`, `scan_id`, and `mobile_app_id`. No repository or service inserts them. The ORM default for `evidence_status` is the string `OBSERVED — STATIC DECLARATION`. That string is not one of the four evidence types, and it mixes “observed” with “declared”. A manifest permission is a declaration. A catalog match is an inference. The column is a free `String(32)` wait, `String(64)`, with no check constraint, so a later writer can store a precise status. The default itself should not be copied into user-facing copy.

`meaning`, `legitimate_purpose`, and `privacy_implications` are non-null `Text`. A permission row cannot be saved without text. Unknown permissions need an explicit “not in the catalog” sentence, not a guessed purpose.

`network_observations.mobile_app_id` is nullable and foreign-keyed, but the row shape is an HTTP observation: URL, method, status code, resource type. Website scans fill `website_id`. M3 refused to invent an HTTP method for extension resources and used separate snapshot tables instead. Static URL literals from a DEX string pool are not HTTP observations. They do not belong in `network_observations`.

`risk_assessments` exists with `exposure_level` constrained to `LOW`, `MODERATE`, `HIGH`, or `INSUFFICIENT_EVIDENCE`, plus score, factor JSON, methodology version, and a limitations string. No service writes it. `ml_predictions` is also unused. M6 owns model evaluation. M4 should not pretend a permission count is that engine.

`privacy_policies.mobile_app_id` exists for M5. M4 does not parse policy text.

`users.retention_days` defaults to 90 and can be updated from Settings. No job in this tree deletes old scans or files from that value. Account deletion cascades owned rows through `users.id`.

### Consent

Categories are `BROWSER_DATA_SYNC`, `EXTERNAL_AI_PROCESSING`, `OPTIONAL_ANALYTICS`, and `OPTIONAL_DATA_COLLECTION`. Missing rows are treated as denied. The only production caller of `ConsentService.has_consent` found in this tree is extension snapshot ingest, which requires `BROWSER_DATA_SYNC`. Uploading an APK is not browser sync and is not an external LLM call.

### Frontend

Navigation already has **Mobile App Analyzer** at `/mobile-analyzer` with an `M4` badge. The page is the shared planned-module card. Its copy already says static inspection does not prove runtime access, and it names Androguard. That sentence is a plan, not a running analyzer.

Website Scanner (`/website-scanner`) is a short form that posts a URL and navigates to `/scans/:scanId`. Results use bordered sections, `EvidenceTypeBadge`, and honest empty states. Scan History is website-specific, as described above. Evidence Explorer already filters by platform and evidence type, so Android evidence rows will show up there once they exist. Tokens stay in `localStorage` on the dashboard origin.

### Documentation conflict

`IMPLEMENTATION_ROADMAP.md` and `SYSTEM_ARCHITECTURE.md` specify Androguard, magic-byte checks, zip-bomb limits, a permission encyclopedia, and `POST /api/v1/mobile/apk-analysis`. `FEATURE_STATUS.md` says the M4 schema is ready. The schema has the two artifact tables and the mobile target. It does not have component, certificate, or static-indicator tables, and no code performs the checks those documents name. `PROJECT_INVENTORY.md` says `adb` is not required for M4. That part matches this audit: static parsing does not need a device or `adb`.

## 2. Reusable components

These can be used without redesigning M1–M3:

| Piece | Reuse |
|---|---|
| JWT auth and owner-scoped 404s | Every APK route takes `user_id` from the token. |
| `mobile_applications` | Target row for package, version, SDK levels, SHA-256, and size. |
| `scans` | One analysis run, `target_type=MOBILE_APPLICATION`, `scan_type=apk_static`. |
| `application_permissions`, `sdk_records` | Normalized permission and SDK rows. |
| `evidence_records` plus `EvidenceCreate` validation | Epistemic records with source, method, confidence, and timestamp. |
| `BaseEvidenceCollector` | APK results become `EvidenceCreate` lists. The collector still must not insert rows itself. |
| Tracker dataset pattern | Versioned, cited, in-repo signatures; fixed confidence; unknown stays unknown; no copied third-party database. |
| `redact_url` and evidence key sanitizer | URL literals and secret-like JSON keys, if indicators are stored. |
| `python-multipart` | Already declared. A later upload route can use it. |
| Dashboard mobile-app count | No new overview metric is required for “apps registered”. |
| `/mobile-analyzer`, `EvidenceTypeBadge`, form and table styling | The M4 UI replaces the planned page and follows the scanner pages. |
| Error envelope (`DomainError`, validation handler) | Rejected uploads use the same `{ "error": { "code", "message" } }` shape. |

`POST /api/v1/scans` must stay a website scan. It launches a browser. An APK upload must not share that handler.

## 3. Gaps and limitations

Running code cannot:

- Accept a file upload.
- Reject a non-APK, a zip bomb, or a path-traversal entry.
- Parse a manifest, certificate, or DEX file.
- Fill permission or SDK tables.
- Explain Android protection levels. No encyclopedia file exists.
- Store activities, services, receivers, providers, intent filters, `debuggable`, `allowBackup`, or a network-security-config reference as columns.
- Store a signing certificate fingerprint except by stuffing it into `scans.summary_metrics` or an evidence payload.
- Cap parser CPU, memory, or wall time. `scanner_max_concurrency` applies to the website scanner settings only.
- Delete a temp file, because no temp file is created.
- Distinguish an APK scan from a website scan in history.

Static analysis, even after M4 is built, still cannot establish:

- That a declared permission was granted at runtime.
- That a declared permission was used to read personal data.
- That a detected SDK transmitted personal data.
- That a DEX string or API reference ran.
- Behavior hidden by reflection, `DexClassLoader`, native code, downloadable code, or a split the user did not upload.
- What an obfuscated (R8/ProGuard) package used to be called.
- The behavior of an Android App Bundle (`.aab`), `.apks`, or `.xapk` when only one slice is uploaded.

There is also no malware verdict in scope. A parse is not a virus scan.

## 4. Tool comparison and recommendation

Versions and licenses below were checked against public project pages on 2026-12-03. Nothing was installed.

| Tool | What it can extract | Backend fit | Environment | Executes the APK? | License | Drawbacks |
|---|---|---|---|---|---|---|
| **Androguard 4.1.4** (PyPI `androguard`) | ZIP/APK structure, binary `AndroidManifest.xml`, package and version, min/target SDK, permissions, components, certificate blocks (v1/v2/v3), DEX class, method, and string lists | Python import inside this backend. Best fit | Python 3.9+ (this project is 3.12). Pure Python plus its own dependencies such as `lxml`. No JDK and no Android SDK | No. It parses files. It does not install or launch the app | Apache 2.0 | Large or hostile DEX files cost RAM and CPU. Parser bugs are still a risk. Protection levels for platform permissions are not stored in the app manifest; a catalog is still required |
| **Androguard 5** (GitHub master, not the PyPI package) | Newer split: Rust `apk-parser` / `dex-parser`, optional decompiler, ARM disassembler, APK patch, method emulation, MCP server | Poor fit for this milestone | Rust toolchain and sibling checkouts. `pip install androguard` still installs 4.1.4 and the upstream README says that install replaces a local 5.x tree | Parse path does not install the app. Optional emulation, native decompile, and APK patch are out of scope and must not be enabled | Apache 2.0 | Unpublished as the pip package. Extras go beyond static reading |
| **JADX** | Java-like source, manifest, resources. CLI can run headless | Subprocess, not a Python library | 64-bit Java 11+ (JDK 17+ to build from source). Windows build uses `gradlew.bat` | The decompiler does not install the app. The GUI also documents a smali debugger, which M4 must not use | Apache 2.0 | JVM process, large output trees, decompiler DoS, awkward structured data compared with a Python API |
| **Apktool** | Decoded manifest and resources, smali. Can rebuild | Subprocess | Java. Upstream describes a fat jar. Rebuild can depend on `aapt`/`aapt2` | Decode does not install the app. Rebuild produces another APK and is unnecessary | Apache 2.0 | Writes a project tree. Easy to get path handling wrong. Heavier than manifest-and-DEX listing |
| **AAPT2** | Compiles and links Android resources. `aapt2 dump` can print some package data. Legacy `aapt dump badging` / `xmltree` is the older inspection command | Native binary on `PATH` | Android SDK Build-Tools 26.0.2+, per OS. On Windows, `aapt2.exe` | Dump/compile does not install the uploaded app. Linking can emit an unsigned APK, which M4 must not do | Apache 2.0 (AOSP) | SDK install is large. AAPT2 is a packager, not an application-privacy library. No DEX SDK catalog |
| **Android Studio APK Analyzer** | GUI view of entries, manifest, method references, size | Not automatable as a library | Full Android Studio | The analyzer view does not install the app | Android Studio terms, not a redistributable Python dependency | Cannot run on the API server |
| **MobSF, Quark-Engine** | Broad static and, in MobSF, dynamic analysis | Embedding a whole product | Their own servers and toolchains | MobSF's dynamic path executes apps. Out of scope | GPL product licenses | License and scope are wrong for a library inside this app. Rejected |

**Recommendation.** Use two layers, and only the first layer in the next task:

1. The Python standard library `zipfile` as a strict intake gate: size, magic bytes, entry count, uncompressed-size budget, compression ratio, and entry-name checks. This gate does not need a new dependency and does not need to understand Android.
2. **Androguard 4.1.4**, pinned, imported only after the gate accepts the file. Call archive, manifest, certificate, and DEX listing APIs. Do not call any emulate, patch, decompile, or native-disassembly entry point if one is present in the installed distribution.

Do not add JADX, Apktool, AAPT2, Androguard 5, or an Android SDK install for M4. Do not shell out to `adb`. Do not load `.so` files from the APK.

Androguard does not supply a trustworthy permission encyclopedia. Platform protection levels (`normal`, `dangerous`, `signature`, `signatureOrSystem` / known-signer style special cases) come from the Android framework for that SDK, not from `<uses-permission>`. **Recommendation:** keep a small original catalog in-repo, each entry citing the public Android permission documentation, on the same pattern as `backend/app/intelligence/trackers/dataset.py`. Do not copy the Exodus Privacy tracker database or any other third-party signature dump.

## 5. Proposed static-analysis capabilities

Each item is a proposal. None of it runs today.

### A. APK metadata

| Field | How it would be obtained | Epistemic type |
|---|---|---|
| Package name, version name, version code, min SDK, target SDK, app label | Manifest parse | `DECLARED` |
| File size, SHA-256 of the uploaded bytes, entry count | Computed by our gate before the parser | `OBSERVED` |
| Signing certificate SHA-256, subject, and which scheme blocks were present (v1/v2/v3) | Signature block parse, when the parser can read it | `OBSERVED` for the bytes and names that were read. Identity of the human publisher stays `UNKNOWN` |
| Parse failure or missing manifest | Gate or parser result | Scan `FAILED` or `BLOCKED`. Do not invent metadata |

A certificate fingerprint does not prove Play Store identity. A missing signature parse is `UNKNOWN`, not “unsigned” unless the parser positively reports that no signature block was present.

### B. Manifest analysis

Record, when the attribute or element is actually in the parsed manifest:

- `<uses-permission>` and `<uses-permission-sdk-23>` names.
- Protection level and a short meaning from the catalog. Names absent from the catalog stay `unknown`, with text that says they are not in the catalog.
- `requires_runtime_approval` true only for catalogued dangerous permissions when `targetSdk` is at least 23. The sentence stored with the row must say this is the platform rule for a declaration, not a grant and not an access.
- Activities, services, receivers, and providers: class name, the raw `exported` attribute, any `permission` attribute, and a capped intent-filter summary.
- Application flags that are present: `debuggable`, `allowBackup`, `usesCleartextTraffic`, and the `networkSecurityConfig` resource reference.

**Recommendation.** Store the raw `exported` value, including “attribute absent”. Do not silently apply the platform default (intent-filter implies exported on older targets; Android 12 requires the attribute). A later sentence may describe that documented rule as `INFERRED` and must not say the component was reached.

The network-security-config item in M4 is the manifest reference, not a full trust-anchor review. Reading that XML can be a later increment. M4 should not claim cleartext or pinning behavior from a file it did not parse.

### C. SDK and third-party library detection

**Recommendation.** Ship a versioned in-repo list, the same shape of discipline as the tracker seed:

- Fields: package prefix, display name, vendor, category (`advertising`, `analytics`, `crash_reporting`, `attribution`, `social`, `payment`, `other`), source URL, reliability, minimum prefix depth.
- Prefixes must be at least three segments. `com.google` is too broad. `com.google.android.gms.ads` is a candidate. The app’s own package never matches.
- A hit requires a DEX class descriptor or a manifest package attribute under that prefix. A substring inside an unrelated string is not a hit.
- Every row stores dataset version, the matching class or attribute, and the source URL inside `detection_evidence`.
- Confidence stays below 1.0. A prefix match does not observe a network call. `personal_data_transmission` stays `not_determined`.
- Obfuscated names will not match. The UI says “no catalog match”, not “no third-party code”.
- Unmatched classes do not each become an `UNKNOWN` row. One analysis-level `UNKNOWN` record states that unlisted code was not classified.
- The list is original and cited. It is not a copy of Exodus, ETIP, or a commercial SDK feed.

False positives are controlled by prefix specificity, an explicit exclude of the app package, and class-descriptor matching. False negatives are disclosed as a limitation, not patched by guessing.

### D. Code and resource indicators

**Recommendation.** One bounded DEX walk, not a decompiler:

- Sensitive API references from a fixed list (for example location, contacts, telephony device identifiers, camera, microphone, SMS). The finding is “this method is referenced”, type `OBSERVED`, and the description says the reference does not prove a call.
- `http` and `https` literals, passed through the existing URL redaction, capped (on the order of a few hundred). Store host and redacted URL. Do not fetch them. Non-web schemes are dropped.
- Embedded identifiers only when a documented pattern matches (for example a manifest meta-data name that the catalog calls out). Do not store the raw DEX string pool. Values that look like secrets are omitted or replaced with a redaction marker. Length and pattern can be kept.

Native libraries can be counted as file entries (“a `.so` is present”). They are not disassembled.

### E. Privacy assessment

**Recommendation.** M4 shows an evidence-backed declaration surface, not a behavioral score.

- Counts: permissions by protection level, exported components, SDK inferences by category, capped indicator counts.
- Each count links to rows and evidence types.
- User-facing recommendations are review steps: read the declared permission, compare it with the app’s stated purpose, treat SDK rows as catalog matches. They are not instructions to treat the app as malicious.
- Do not write `risk_assessments` until a separate task has a written rubric. A dangerous permission must not flip `exposure_level` to `HIGH`. If a later task uses that table, runtime collection stays `INSUFFICIENT_EVIDENCE`, `methodology_version` is explicit, and `limitations` is required.
- The results page always shows: static analysis did not run the app; declarations are not access; SDK matches are not proof of transmission; missing matches are not a clean bill of health.

## 6. Unified evidence integration

M4 writes the same `EvidenceRecord` rows as the website scanner and the tracker engine. Artifact tables hold the queryable detail. Evidence rows hold the epistemic claim.

| Fact | `evidence_type` | `detection_method` | `source` | Confidence |
|---|---|---|---|---|
| Size, hash, accepted zip limits | `OBSERVED` | `apk_container_inspection` | `apk_static_analyzer` | High, under 1.0, because the bytes were hashed locally |
| Package, version, SDK levels, permissions, components, manifest flags | `DECLARED` | `androguard_manifest` | `androguard_manifest` | High, under 1.0. Parser error means no row |
| Certificate fingerprint and scheme presence | `OBSERVED` | `androguard_signature_block` | `androguard_manifest` | High only when the parser returned the field |
| DEX class, method reference, or URL literal actually read | `OBSERVED` | `androguard_dex_listing` | `androguard_dex` | High for “this string or descriptor was in the file” |
| Catalog permission meaning | `DECLARED` for the name, catalog text stored on the artifact and cited in metadata | `permission_catalog` | `privacylens_permission_catalog` | Catalog confidence, not 1.0 |
| SDK prefix match | `INFERRED` | `sdk_package_signature` | `privacylens_sdk_catalog` | Fixed by rule, below 1.0, same idea as tracker 0.8/0.9 |
| No catalog match, unread native code, runtime grant, transmission | `UNKNOWN` | `not_established` | `apk_static_analyzer` | At most 0.5 |

`androguard_manifest` and `apk_container_inspection` are not in `INFERENCE_METHODS`, so they may be used on `OBSERVED` and `DECLARED` rows. `sdk_package_signature` must not be used with `evidence_type=OBSERVED`. The class descriptor that justified the match is a separate `OBSERVED` row, or it is stored inside `detection_evidence` while the user-facing claim stays `INFERRED`. **Recommendation:** do both. The SDK table is the inference. One observed evidence row cites the class name and DEX file. One inferred evidence row cites the catalog.

Do not set `application_permissions.evidence_status` or `sdk_records.evidence_status` to `OBSERVED — STATIC DECLARATION`. **Recommendation:** store `DECLARED` on permission rows and `INFERRED` on SDK rows so the column agrees with the evidence record. The column remains a label. The enforced type is `evidence_records.evidence_type`.

`source_reference` examples:

- `AndroidManifest.xml#uses-permission:android.permission.CAMERA`
- `classes.dex#class:Lcom/example/sdk/Foo;`
- `apk:sha256:<hex>` for file facts

`observed_at` is the analysis time, not a claim about when the app collected data. `platform` is `ANDROID`. `target_type` is `MOBILE_APPLICATION`.

A declared permission is never described as access. A detected SDK is never described as exfiltration. Copy uses “declared”, “referenced”, and “catalog match”.

## 7. Threat model and security controls

The attacker is anyone who can call the upload API with a Bearer token, including a normal user. The file is untrusted. The server must also survive a careless huge file.

| Threat | Control (**Recommendation**) |
|---|---|
| Unauthenticated upload | Same `get_current_user` dependency as scans. No anonymous analysis |
| Another user's results | Owner filter. Missing or foreign ids return 404 |
| Oversized body | Hard cap while reading, before a full in-memory copy. Start at 32 MiB, configurable, following the style of `scanner_max_response_bytes`. Reject with 413 |
| Not an APK | Require `PK\x03\x04` or an empty zip marker only after the EOCD is checked. Require an `AndroidManifest.xml` entry. Reject `.aab`, split archives, and renamed zips that fail these checks. Ignore the client `Content-Type` and filename |
| Zip bomb | Read central-directory metadata only. Cap entry count (for example 5,000), total declared uncompressed size (for example 150 MiB), single-entry uncompressed size, and compression ratio (for example 100:1). Do not `extractall`. Do not inflate every entry to “see” |
| Path traversal and odd names | Reject entries with `..`, absolute paths, drive prefixes, backslashes, or NUL. Do not use entry names as filesystem paths |
| Parser hang or memory spike | After the gate, run Androguard in a child process with a wall-clock timeout (for example 60 seconds) and one analysis at a time. On Windows, `signal.alarm` is not available, so the parent must terminate the child. A timeout marks the scan `FAILED` and deletes the temp file |
| APK execution | No `adb install`, no emulator, no `dex2oart`, no loading of `.so`, no Androguard emulate/patch/decompile extras, no JADX debugger |
| Temp file left behind | One directory per analysis, created by `tempfile`, mode restricted to the user. `finally` deletes it on success, rejection, and exception. Do not put the path under the web root |
| Storing malware for later | Do not insert APK bytes into PostgreSQL. Persist the hash and extracted facts only |
| Secrets in the DEX pool | Do not persist the string pool. Redact URL queries with `redact_url`. Drop values that match the existing secret-key rules |
| SSRF via a string in the APK | Never request hosts found in the file |
| Log leakage | Log scan id, size, and hash prefix or full hash. Do not log entry contents, certificate PEM blobs, or the original filename if it is long or binary |
| Concurrent uploads | A process-wide semaphore, default 1, separate from Playwright. Extra requests wait briefly or receive 429 |
| Parser vulnerabilities | The child process is the isolation boundary available without a new container. Document the residual risk: a native crash in `lxml` can still kill that child. It must not be allowed to kill the API parent without the timeout handler running cleanup |
| Account deletion | Existing `ON DELETE CASCADE` from `users` removes apps, scans, permissions, SDK rows, and evidence. Temp files must already be gone |

`retention_days` does not delete files today. M4 must not depend on it for APK cleanup.

Consent: **Recommendation.** Do not add a consent category and do not require `BROWSER_DATA_SYNC`. The user is uploading a file they chose, the bytes are not kept, and nothing is sent to an external model. `EXTERNAL_AI_PROCESSING` stays unused. If a later task wants to retain the APK or send contents to an LLM, that needs a new decision and must not be slipped into M4.

Docker Compose currently runs only PostgreSQL. Resource limits for the parser are therefore process limits on the host, not cgroup limits. A backend container is out of scope for M4 unless M9 adds one. The child-process timeout still applies.

## 8. Proposed database and API architecture

### What to reuse

- `mobile_applications` for the target. After a successful manifest parse, fill `app_name`, `version_name`, `version_code`, `min_sdk`, `target_sdk`, `sha256_hash`, and `file_size_bytes`.
- `scans` for the run: `scan_type=apk_static`, `summary_metrics` for counts, hash, dataset versions, and limitations. Status uses the existing enum, including `BLOCKED` for files the gate rejects after a row exists, or no row at all if rejection happens first.
- `application_permissions` and `sdk_records` as specified above.
- `evidence_records` for the epistemic claims.
- Existing `POST/GET/DELETE /api/v1/mobile/apps` for manual registry rows. Analysis should not require the user to register a package first.

**Recommendation for identity.** Reuse one `mobile_applications` row per `(user_id, sha256_hash)` when the hash is already stored. A second upload of the same bytes adds a new scan on that app. Do not merge on package name alone: versions differ, and hand-entered rows have a null hash. There is no unique index today, so the service must look up then insert. A unique index can wait until the persistence task, and only for non-null hashes, so manual rows stay valid.

Do not put static URL literals in `network_observations`.

### What to add later

One new table, in the persistence task, not in this audit:

`application_components`

- `id`, `user_id`, `scan_id`, `mobile_app_id`
- `component_type` constrained to `activity`, `service`, `receiver`, `provider`
- `component_name`
- `exported_attribute` nullable (`true`, `false`, or null when absent)
- `permission_attribute` nullable
- `intent_filters` JSON, capped before insert
- timestamps

Certificate facts and manifest flags fit in `summary_metrics` plus evidence rows. They do not need columns on `mobile_applications` for the first version. Indicators fit in evidence rows with a category such as `api_reference` or `static_endpoint`.

No APK blob column.

### API (**Recommendation**, not implemented)

Keep these off `POST /api/v1/scans`.

| Method | Path | Behavior |
|---|---|---|
| `POST` | `/api/v1/mobile/apk-analyses` | Multipart file field. Auth required. Gate, then parse, then persist. `201` with the scan summary. `400` for a bad container. `413` for size. `429` when the concurrency cap is full |
| `GET` | `/api/v1/mobile/apk-analyses` | Owned history, newest first, paginated |
| `GET` | `/api/v1/mobile/apk-analyses/{scan_id}` | Owned summary: metadata, counts, limitations, status |
| `GET` | `/api/v1/mobile/apk-analyses/{scan_id}/permissions` | Owned permission rows |
| `GET` | `/api/v1/mobile/apk-analyses/{scan_id}/sdks` | Owned SDK rows |
| `GET` | `/api/v1/mobile/apk-analyses/{scan_id}/components` | Owned component rows |
| `GET` | `/api/v1/mobile/apk-analyses/{scan_id}/evidence` | Owned evidence for that scan |

`GET /api/v1/evidence?platform=ANDROID` already lists those evidence rows in the explorer. No second evidence store.

When this list exists, `GET /api/v1/scans` as used by the website history page should gain a `scan_type=website_privacy` filter, or the history page must ignore other types. Otherwise APK runs show up as broken website scans. That filter is a compatibility change in the persistence or frontend task. It does not change website scan results.

Analysis stays synchronous from the client's point of view: the POST returns when the child process finishes or times out, matching the website scanner. The difference is the child process and the timeout. A queue is not required for the first version.

`/api/v1/permissions` as a public encyclopedia is unnecessary. Catalog text travels with the permission row. A standalone catalog route can wait.

## 9. Frontend design proposal

Replace the body of `/mobile-analyzer`. Keep `DashboardLayout`, the nav item, light and dark theme, and the existing card and table classes.

**Upload.** Same structure as `WebsiteScannerPage`: a short heading, one file input, client-side checks for empty file and a size hint, submit, inline error from the API envelope, and a limitations sentence that the file is parsed locally and not installed. On `201`, navigate to the result route.

**Progress.** The website scanner waits on the POST. Do the same. The button shows a busy label. There is no fake percent. If the request fails or times out, show the server message and do not navigate.

**Results at `/mobile-analyzer/:scanId`.** Follow `ScanResultPage` sections:

- Summary: package, version, SDK levels, size, hash, status, `EvidenceTypeBadge` counts.
- Limitations panel, always visible, using the planned-page info style.
- Permissions table: name, protection level, runtime-approval rule, catalog meaning, evidence type `DECLARED`.
- Components table: type, name, raw exported value, permission attribute.
- SDK table: name, category, prefix, catalog version, evidence type `INFERRED`, plus the “not transmission” line used by tracker assessments.
- Indicator and evidence list, reusing `EvidenceTypeBadge`.
- Recommendations as plain review notes, not a risk badge colored as a verdict.

**History.** A list on `/mobile-analyzer`, or a second section on that page, fed by `GET /api/v1/mobile/apk-analyses`. Do not send users to `/scans/:scanId` for these rows. Leave Scan History as website runs once it filters on `website_privacy`.

**Nav badge.** Website Scanner has no milestone badge. **Recommendation:** remove the `M4` badge when the real page replaces `PlannedModulePage`. Until that task, leave the badge.

Evidence Explorer needs no new page. Android rows should appear under the existing filters. Overview will show a higher mobile-app count when analyses create targets. That is acceptable if the result copy does not call those rows “scans of running apps”.

## 10. Phased implementation roadmap

Each task is reviewable on its own. None of them is started by this audit.

### M4-T02 — Secure APK container intake

- **Objective.** Reject hostile archives before any Android parser exists.
- **Backend.** A small `app/apk/` gate: streamed size cap, ZIP magic and central directory, entry count, uncompressed budget, ratio, forbidden names, required `AndroidManifest.xml`, temp file create and `finally` delete. Settings on `Settings`, same style as scanner limits. No Androguard, no route is required if the unit tests call the gate directly. A route may wait until persistence exists so the API does not accept files it cannot record.
- **Frontend.** None.
- **Database.** None.
- **Security.** This task is the security control. Tests must not extract archive names onto disk.
- **Tests.** In-memory and temp-file fixtures: valid tiny zip with a manifest entry name, oversized stream, zip-bomb ratios, `../` names, absolute names, missing manifest, non-zip bytes. Assert the temp directory is gone.
- **Depends on.** M4-T01.

### M4-T03 — Manifest, component, and certificate extraction

- **Objective.** Turn a gate-accepted file into in-memory metadata using Androguard 4.1.4.
- **Backend.** Pin `androguard==4.1.4`. Child process plus timeout. Map package, version, SDK levels, components, flags, and certificates into dataclasses. No database writes. No decompiler.
- **Frontend.** None.
- **Database.** None yet. Component shape should match the future table.
- **Security.** Parser only after M4-T02. Timeout kills the child. Fixture APK must be a tiny benign file built for tests, not a third-party app and not a malware sample.
- **Tests.** One minimal fixture APK if it can be produced without the Android SDK; otherwise a mapper test with a fake parser object plus one optional integration test skipped when the fixture is absent. Do not download an APK in CI.
- **Depends on.** M4-T02.

### M4-T04 — Permission catalog and DECLARED evidence objects

- **Objective.** Attach catalog text and build `EvidenceCreate` rows for manifest facts.
- **Backend.** In-repo catalog with source URLs. Unknown names stay unknown. Evidence builder implements `BaseEvidenceCollector` or a plain function that returns `EvidenceCreate`, like the tracker module. No inserts.
- **Frontend.** None.
- **Database.** None.
- **Security.** Catalog strings are static. Do not pull them from the APK.
- **Tests.** Dangerous versus unknown permissions, target SDK below and above 23, `OBSERVED` rejected if someone marks a permission as observed access, confidence bounds.
- **Depends on.** M4-T03's metadata objects. The catalog itself can be written against fixtures before the parser lands, but the task should consume the M4-T03 result type.

### M4-T05 — SDK catalog and bounded DEX indicators

- **Objective.** Prefix matches and capped API or URL indicators, as evidence objects.
- **Backend.** Cited SDK list. One DEX walk with caps. `INFERRED` matches and a single `UNKNOWN` “unlisted code” record. URL redaction. No network I/O.
- **Frontend.** None.
- **Database.** None.
- **Security.** Secret-like strings are not stored. Caps prevent a huge string pool from becoming a huge JSON document.
- **Tests.** Prefix hit, too-short prefix rejected, app's own package ignored, obfuscated name stays unmatched, URL query redacted, cap enforced.
- **Depends on.** M4-T03 for real DEX lists. Matching tests can use fake class lists first.

### M4-T06 — Persistence, API, and history separation

- **Objective.** Store an owned analysis and read it back.
- **Backend.** Migration `0004` for `application_components` only if M4-T03's fields do not fit existing tables. They do not. Service creates or reuses the mobile app by hash, writes the scan, permissions, SDKs, components, and evidence in one transaction, and sets scan status. Routes from section 8. Website scan listing excludes `apk_static`, or the history client does.
- **Frontend.** None in this task if tests use HTTPX. Prefer API tests here and UI next, matching M2's split.
- **Database.** `0004_apk_components` (name flexible). No change to evidence type enums.
- **Security.** Owner tests: user B receives 404 for user A's scan, permissions, and evidence. Failed parse does not leave a temp file and does not leave a `COMPLETED` scan.
- **Tests.** API tests with the gate fixtures and one parsed fixture or a fake analyzer injected the way website scan tests inject a scanner.
- **Depends on.** M4-T02 through M4-T05.

### M4-T07 — Mobile analyzer UI

- **Objective.** Upload, results, and mobile history on the existing dashboard.
- **Backend.** Only if the history filter was not finished in M4-T06.
- **Frontend.** Replace `PlannedModulePage` on `/mobile-analyzer`. Add `/mobile-analyzer/:scanId`. Reuse badges and section layout. Keep website history coherent.
- **Database.** None.
- **Security.** Do not render unsanitized HTML from manifest strings. React text nodes are enough.
- **Tests.** Vitest for the upload form and an empty or sample result. Browser check of upload and result navigation when the API is running.
- **Depends on.** M4-T06.

### M4-T08 — Verification

- **Objective.** Record what was exercised and what static analysis still cannot say.
- **Backend and frontend.** No feature work except defects found in verification.
- **Tests.** Backend suite, frontend suite, and one benign fixture through the gate and parser. Confirm a path-traversal zip never touches a file outside the temp dir, and confirm no test installs an APK.
- **Depends on.** M4-T07.

## 11. Risks, assumptions, and unresolved decisions

**Assumptions**

- Users analyze APK files they are allowed to inspect. The product does not fetch APKs from the Play Store or from arbitrary URLs.
- M4 stores facts about the file, not a judgment that the app is malicious or that it exfiltrates data.
- Androguard 4.1.4 remains the pip-installable release. If that changes before M4-T03, re-read the package and do not follow Androguard 5's emulate or patch extras.
- A minimal test APK can be added later without committing a third-party application.

**Risks**

- Androguard or `lxml` can still use a lot of memory on a file that passed the zip budget, because DEX expansion is larger than the compressed entry. The child timeout limits time, not peak RAM. That residual risk should stay in the M4 limitations text.
- Building a valid binary `AndroidManifest.xml` by hand is awkward. M4-T03 may be blocked on a fixture. Mapper tests should not wait on that fixture.
- Putting APK runs in `scans` without a history filter will confuse the website UI. That is a compatibility requirement, not a polish item.
- The ORM default `OBSERVED — STATIC DECLARATION` will be wrong if a future writer relies on the default. The persistence task must set the column explicitly.
- `system.py` and `README.md` are already behind M3. M4 should update the analyzer module label when the feature exists, and should not “correct” unrelated M3 copy inside an M4 task unless that task's scope says so.
- Pinned Androguard will bring its own dependency set. Review that set at install time in M4-T03. Do not install it during an audit.

**Unresolved, with a recommended default**

| Decision | Recommended default |
|---|---|
| In-process parse versus child process | Child process with a 60 second timeout, because the API has no worker and the host is Windows |
| Upload cap | 32 MiB until a real fixture proves that is too small |
| Keep the APK | No |
| New consent category | No, while bytes are discarded and no external model is called |
| Numeric `risk_assessments` row | Not in the first implementation |
| `exported` when the attribute is absent | Store null and explain the platform rule as inference, do not coerce a boolean |
| Same file uploaded twice | New scan, same `mobile_applications` row matched by SHA-256 |
| Website history | Filter to `website_privacy` when `apk_static` rows exist |
| Androguard 5 | Do not use it for M4 |

## 12. Recommended next task

**M4-T02 — Secure APK container intake.**

Build only the standard-library gate and its tests: size, magic bytes, zip-bomb limits, entry-name rejection, required manifest entry, and temp-file deletion. Do not add Androguard, do not add a migration, do not add an upload route unless the tests need a thin wrapper, and do not change website scan, extension, or evidence behavior.

That task is the M4 equivalent of the M2 URL-security foundation. Manifest parsing is M4-T03, after hostile archives are already rejected.
