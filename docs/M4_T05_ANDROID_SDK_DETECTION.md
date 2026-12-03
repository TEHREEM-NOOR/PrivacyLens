# M4-T05 — Android SDK detection

This task adds a small in-repository SDK catalog and a bounded DEX class walk. It does not install an APK, execute code, decompile methods, score privacy risk, or write to PostgreSQL.

The parser is Androguard 4.1.4, the same pin as M4-T03. The parent process does not import Androguard. The child process is `python -m app.apk.worker`, started only while `ApkContainerGate.validate()` holds the temporary archive. The 60-second parent timeout, child kill and reap, and temporary-file deletion are the M4-T03 controls.

## SDK catalog

`backend/app/apk/sdk_catalog.py` is a separate catalog from the Android permission catalog. Catalog version `2026.12.03`. Each entry has a stable id, display name, vendor, category, one or more DEX descriptor prefixes, an https source URL, and a short note about why that prefix is the signature.

A prefix is copied from the vendor's own reference, guide, or source tree. The catalog is a short selection. It is not a copy of a public tracker blocklist, and a package that is absent from it stays unknown.

| Id | SDK | Category | Prefix | Source |
| --- | --- | --- | --- | --- |
| `google_mobile_ads` | Google Mobile Ads | advertising | `Lcom/google/android/gms/ads/` | [MobileAds](https://developers.google.com/android/reference/com/google/android/gms/ads/MobileAds) |
| `firebase_analytics` | Firebase Analytics | analytics | `Lcom/google/firebase/analytics/` | [FirebaseAnalytics](https://firebase.google.com/docs/reference/android/com/google/firebase/analytics/FirebaseAnalytics) |
| `firebase_crashlytics` | Firebase Crashlytics | crash reporting | `Lcom/google/firebase/crashlytics/` | [FirebaseCrashlytics](https://firebase.google.com/docs/reference/android/com/google/firebase/crashlytics/FirebaseCrashlytics) |
| `adjust` | Adjust SDK | attribution | `Lcom/adjust/sdk/` | [Adjust.java](https://github.com/adjust/android_sdk/blob/master/Adjust/sdk-core/src/main/java/com/adjust/sdk/Adjust.java) |
| `appsflyer` | AppsFlyer SDK | attribution | `Lcom/appsflyer/` | [AFApplication.java](https://github.com/AppsFlyerSDK/appsflyer-android-app/blob/master/app/src/main/java/com/appsflyer/androidsampleapp/AFApplication.java) |
| `facebook_app_events` | Facebook App Events | social | `Lcom/facebook/appevents/` | [AppEventsConstants.kt](https://github.com/facebook/facebook-android-sdk/blob/main/facebook-core/src/main/java/com/facebook/appevents/AppEventsConstants.kt) |
| `mixpanel_android` | Mixpanel Android | analytics | `Lcom/mixpanel/android/` | [MixpanelAPI.java](https://github.com/mixpanel/mixpanel-android/blob/master/src/main/java/com/mixpanel/android/mpmetrics/MixpanelAPI.java) |
| `sentry_android` | Sentry | crash reporting | `Lio/sentry/` | [Sentry for Android](https://docs.sentry.io/platforms/android/) |
| `bugsnag_android` | BugSnag Android | crash reporting | `Lcom/bugsnag/android/` | [BugSnag Android](https://docs.bugsnag.com/platforms/android/) |
| `onesignal` | OneSignal | messaging | `Lcom/onesignal/` | [OneSignal migration guide](https://github.com/OneSignal/OneSignal-Android-SDK/blob/main/MIGRATION_GUIDE.md) |

Sources were checked on 2026-12-03. Facebook Audience Network, Amplitude, and other well-known SDKs are omitted until a current vendor page is recorded here. Omitting an SDK does not mean an app that contains it is free of third-party code.

The catalog rejects a prefix that is too short or too broad to be a signature. `Lcom/google/` and `Lcom/facebook/` are rejected. A two-segment prefix is kept only when the last segment is specific, which is why `Lcom/appsflyer/` and `Lio/sentry/` are allowed and `Lcom/google/` is not. Prefixes may not overlap.

## Signature matching

`AndroidSdkService` in `backend/app/apk/sdk_service.py` consumes a `DexInspection` and the SDK catalog. It does not read permission declarations and it does not mutate the inspection.

A descriptor matches a prefix only when it starts with that prefix. Every shipped prefix ends in `/`, so the boundary is a package separator:

- `Lcom/google/android/gms/ads/MobileAds;` matches `Lcom/google/android/gms/ads/`.
- `Lcom/google/android/gms/ads/MobileAds$1;` matches the same prefix.
- `Lcom/google/android/gms/adsafety/Safe;` does not.
- `Lcom/facebook/login/LoginManager;` does not match `Lcom/facebook/appevents/`.
- `La/b/c;` and the app's own package do not match any entry.

Repeated classes for one signature become one finding. The finding keeps the matched prefix, the SDK id and display name, the catalog version, and up to 8 supporting class descriptors in first-seen order. Further classes still count toward `supporting_class_count` and are not emitted as extra evidence. Two SDKs in one APK become two findings.

Detection method: `dex_class_prefix`. Confidence `0.7` is a fixed signature strength for an exact prefix hit. It is not a probability that the SDK ran or that data left the device.

## DEX traversal

The child uses these Androguard 4.1.4 calls:

- `APK.get_dex_names()`, which returns root names matching `classes.dex` or `classesN.dex`. In 4.1.4 the annotated return type is a list, and the implementation returns a filter. The child copies that filter to a list and sorts it so `classes.dex` is first.
- `APK.get_file(name)` for each selected name.
- `androguard.core.dex.DEX(raw_bytes)` with no decompiler argument.
- `DEX.get_classes_names()`, which reads `class_def_item` type names.

The child does not call `get_all_dex()`, does not pass the `APK` object to `DEX` (that path reads only `classes.dex`), and does not call method, string-pool, or bytecode APIs. Androguard still parses the DEX container far enough to reach the class list. This task does not walk method bodies or use those strings as indicators, so it also does not collect URLs and has nothing to redact.

Names outside the root `classes*.dex` pattern are ignored. A ZIP stored at `assets/library.apk` is not opened, even if that ZIP itself contains `classes.dex`.

A class name is retained only when it is a descriptor of the form `L...;` using letters, digits, `_`, `$`, and `/`, and it is at most 256 characters. Other names are skipped and are not turned into findings.

Initial limits, in `DexInspectionLimits`:

| Limit | Initial value | Hard ceiling |
| --- | --- | --- |
| DEX files inspected | 4 | 16 |
| Class descriptors retained | 2,000 | 4,000 |
| Walk duration | 15 seconds | 20 seconds |
| Retained descriptor bytes | 262,144 | 524,288 |

The parent also keeps the existing 1 MiB stdout cap and the 60-second process timeout. `extract()` and `inspect_dex()` set the limit environment variables for the child, so a surrounding environment cannot raise them. A walk duration of 0 stops before the first file is opened; that is how the deadline is tested without a sleep inside the parser.

If Androguard cannot parse a selected DEX file, that file is listed as unreadable and the manifest result is still returned. The child does not print a traceback. The parent discards stderr.

Windows still has no `RLIMIT_AS`. The child reports `memory_limit: unsupported` there, as in M4-T03. The time limit and the class cap still apply. One large DEX can be materialized by Androguard before the class cap discards the tail. The cap bounds the returned list and the matching work.

## Coverage

`DexInspection.status` and `coverage` use these pairs:

| Status | Coverage | Meaning |
| --- | --- | --- |
| `completed` | `complete` | Every official root DEX file was read and no class, time, or output cap was hit. |
| `partial` | `partial` | At least one cap was hit, or a file was unreadable while another file was read. |
| `failed` | `failed` | Official DEX files were present and none of the attempted files could be read, or the walk itself failed. |
| `not_available` | `not_available` | The archive has no root `classes*.dex` entry. |

A partial result is never given the completed status. Unread files and unread classes are not described as free of SDK code. `not_available` and `failed` are statuses on the inspection. They are not unmatched-code findings.

`ApkManifestExtractor.extract()` still returns only `ApkManifestExtraction`. The child includes a `dex` object, and manifest parsing ignores that object. `inspect_dex()` returns the typed DEX result. Both paths delete the temporary file after success, parser failure, and timeout.

## Evidence

`AndroidSdkService.prepare_evidence()` builds `EvidenceCreate` objects and does not insert them.

A catalog hit:

- `evidence_type`: `INFERRED`
- `platform`: `ANDROID`
- `target_type`: `MOBILE_APPLICATION`
- `evidence_category`: `android_sdk`
- `source`: `privacylens_android_sdk_catalog`
- `source_reference`: the catalog entry's documentation URL
- `detection_method`: `dex_class_prefix`
- `confidence`: `0.7`, recorded as `fixed_signature_strength`
- observed value: SDK id, matched prefix, supporting classes, catalog version, coverage
- metadata: vendor, category, signature note, analysis status, classes examined, and `not_established` for initialization, execution, collection, transmission, and vendor receipt

One `UNKNOWN` summary is prepared only when the status is `completed` or `partial`, at least one class descriptor was retained, and at least one of those descriptors matched no prefix. Its confidence is `0.4`, which must stay at or below the existing `0.5` ceiling for `UNKNOWN`. The record says the catalog cannot classify those descriptors. It does not label the code malicious or tracking-related, and it does not say that every SDK in the APK is known. A partial summary says the inspection is not a complete scan.

No `UNKNOWN` record is created when no classes were retained, when the status is `not_available`, or when the status is `failed`. There is not one `UNKNOWN` record per unmatched class. If every retained class matched, there is no summary even when the inspection is partial; the partial coverage is carried on the inspection and on each match.

Global evidence defaults and validators are unchanged. `android_sdk` records do not use the permission ORM default `OBSERVED — STATIC DECLARATION`.

## False positives and false negatives

A prefix hit can be wrong when an application, or another library, places its own classes under that package. The slash boundary removes the common case of a longer sibling name such as `adsafety`, and the catalog refuses broad prefixes such as `Lcom/google/`. It cannot recognize a coincidental copy of a vendor package.

A miss is expected when:

- the SDK was obfuscated or repackaged into another namespace
- the SDK is loaded only as native code or from an embedded archive
- the class is in a DEX file past the file cap, or past the class, time, or output cap
- the SDK is not one of the ten entries above
- the code refers to an SDK without shipping its classes

Permission declarations are not SDK detections. `android.permission.INTERNET` does not become an advertising or analytics finding.

## What a match does not prove

A matching signature indicates that code from that package is present in a DEX file that was read. It does not show that the SDK was initialized, that it executed, that it collected personal information, that it transmitted information, or that the vendor received user data. Those fields stay `not_established`.

A complete bounded inspection means the configured limits were not hit for the official root DEX files. It does not mean the application was fully understood. Native code, dynamic code, and archives that are not root DEX files were not inspected.

## How later M4 work can use this

`inspect_apk_dex()` or `ApkManifestExtractor.inspect_dex()` returns the `DexInspection`. `AndroidSdkService.analyze()` returns the matches and the optional unmatched summary without changing that inspection. `prepare_evidence()` returns validated `EvidenceCreate` values.

M4-T06 can persist those values with the manifest extraction from the same gate. It should store `INFERRED` for a prefix hit and at most one `UNKNOWN` summary, keep the catalog version and coverage, and leave runtime behavior unclaimed. It should not treat a partial scan as a complete inventory, and it should not copy permission rows into SDK rows.
