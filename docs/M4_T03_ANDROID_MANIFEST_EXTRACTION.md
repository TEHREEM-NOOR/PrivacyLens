# M4-T03 — Android Manifest, Components, and Certificate Extraction

Date: 2026-12-03

This task adds the first Android-specific static-analysis layer. It reads application metadata, manifest declarations, components, and certificate metadata from a gate-accepted archive. It does not install the APK, run it, emulate it, scan DEX, detect SDKs, or score privacy.

The parser is Androguard **4.1.4**, pinned as `androguard==4.1.4` in `backend/requirements.txt`. That pin is exact. Do not replace it with a range, and do not follow Androguard 5 interfaces (`Application`, `apkparser-ag`, emulation, patch, or the native decompiler).

## Where it lives

| Module | Role |
|---|---|
| `backend/app/apk/gate.py` | M4-T02 container gate. Unchanged contract |
| `backend/app/apk/extract.py` | Opens the gate, starts the child, checks the JSON, confirms the temp file is gone |
| `backend/app/apk/worker.py` | Child entry point. The only module that imports Androguard |
| `backend/app/apk/extraction.py` | Typed results and evidence labels. Does not import Androguard |
| `backend/app/apk/exceptions.py` | Container rejections plus parser errors |
| `backend/tests/helpers/synthetic_axml.py` | In-memory binary-XML fixtures. Not a production writer |
| `backend/tests/security/test_apk_manifest_extraction.py` | Parser, timeout, failure, and cleanup tests |

There is no new route, no database model, and no migration. `extract_manifest(source)` takes the same bytes or stream the gate takes. It does not take a filename.

## Androguard 4.1.4 APIs

The child calls these methods on `androguard.core.apk.APK`. They were read from the installed 4.1.4 package, not from Androguard 5 documentation.

| API | What this task uses it for |
|---|---|
| `APK(path)` | Open the temporary archive |
| `is_valid_APK()` | True only when the binary manifest parsed. Not a signature check and not an installability check |
| `get_android_manifest_xml()` | Parsed manifest element, walked in document order |
| `get_attribute_value()` | Package, version, SDK, and application attributes. `format_value` stays false, so a value is not rewritten with the package name |
| `get_androidversion_name()` / `get_androidversion_code()` | Version name and version code |
| `get_min_sdk_version()` / `get_target_sdk_version()` / `get_max_sdk_version()` | Declared SDK attributes only |
| `get_app_name()` | Label resolution, including the documented fallback to a main-activity label |
| `get_value_from_tag()` | Raw attribute on one element |
| `is_signed_v1()` / `is_signed_v2()` / `is_signed_v3()` / `is_signed_v31()` | Whether a signature block of that scheme was found |
| `get_signature_names()` / `get_certificate_der()` | v1 certificate DER. The v1 helper checks PKCS#7 against the `.SF` bytes before returning them |
| `get_certificates_der_v2()` / `get_certificates_der_v3()` / `get_certificates_der_v31()` | Certificate DER from those signing blocks |
| `androguard.util.get_certificate_name_string()` | Subject and issuer text |

`importlib.metadata.version("androguard")` must be `4.1.4`. Any other version is `parser_version_mismatch`. The parent checks the version in the child's JSON again.

These 4.1.4 methods are intentionally not used:

- `get_effective_target_sdk_version()` returns `1` when the manifest omits `targetSdkVersion`. That is a platform default, not a declared value.
- `get_permissions()` builds the list with `set()`, so repeated `<uses-permission>` entries disappear. This task walks the elements instead and keeps each declaration.
- `get_activities()`, `get_services()`, `get_receivers()`, and `get_providers()` come from a set, so their order is not the manifest order, and they rewrite short class names. Component names here are the raw `android:name` strings.
- `get_intent_filters()` omits empty keys and raises if an `<action>` or `<category>` has no name (`None.startswith`). Filters are read from the parsed element with `get_value_from_tag`.
- No DEX method, `Analysis`, or decompiler is called.

Installing the pin also installed Androguard's own dependencies, including `apkInspector`, `asn1crypto`, `cryptography`, `lxml`, and `loguru`. Those were not given separate pins. They are not imported by the parent process.

## How a caller runs it

```python
from app.apk.extract import extract_manifest

result = extract_manifest(upload_bytes)
```

The same object is `ApkManifestExtractor().extract(source)`. `result` is an `ApkManifestExtraction`. Failures are exceptions with `error_code`. A failed parse does not return a half-filled result.

| Exception | `error_code` | When |
|---|---|---|
| `ApkContainerRejected` | gate code, such as `invalid_signature` or `missing_manifest` | M4-T02 rejected the bytes. The child is not started |
| `ApkManifestUnreadable` | `malformed_manifest` | The ZIP passed the gate and the manifest could not be parsed |
| `ApkParseTimeout` | `parser_timeout` | The child exceeded the time limit and was killed |
| `ApkParserFailed` | `parser_failed` or `manifest_limit_exceeded` | The child crashed, returned non-JSON, or the manifest exceeded a count or string cap |
| `ApkParserVersionMismatch` | `parser_version_mismatch` | The child is not Androguard 4.1.4 |
| `ApkContainerError` | `temp_cleanup_failed` | The temporary file was still on disk after the gate finished |

Messages are fixed sentences. They do not include a traceback, the temporary path, entry names, or stderr from the child.

## Extracted fields

Availability is one of `present`, `absent`, or `unresolved`.

- `present` — a concrete value was read.
- `absent` — the manifest did not declare it. The value is `None`. It is not filled with a platform default.
- `unresolved` — the manifest declared a resource reference (`@…`) or a theme reference (`?…`) and this task did not resolve `resources.arsc`.

An empty string is `absent`. Boolean and integer attributes are kept as the text Androguard produced (`"true"`, `"false"`, `"34"`), not converted to Python `bool` or `int`, except the file size, which is the integer length of the bytes the gate hashed.

| Field | Source | Availability |
|---|---|---|
| File size, SHA-256 | Container gate, over the accepted bytes | `present` |
| Package name | `manifest/@package` | `present` or `absent` |
| Version name, version code | `manifest` attributes | `present`, `absent`, or `unresolved` |
| Min, target, and max SDK | `uses-sdk` attributes | `present`, `absent`, or `unresolved`. Omitted max SDK stays `absent` |
| Application label | `application/@android:label` only | `present`, `absent`, or `unresolved` |
| Resolved application name | `get_app_name()` | `present`, `absent`, or `unresolved`. If the application label is absent and this name is present, the source reference is the activity-label fallback |
| Debuggable, allowBackup, usesCleartextTraffic | Application attributes | `present` only when declared. Missing does not become `false` |
| Network security config | Application attribute | Often `unresolved`, because aapt stores a resource id |
| Requested permissions | Each `uses-permission` and `uses-permission-sdk-23`, in document order, including duplicates | Name and optional `maxSdkVersion` |
| Components | Direct children of the first `<application>`: `activity`, `activity-alias`, `service`, `receiver`, `provider` | Name, `exported`, `permission`, `enabled`. Providers also have `authorities`, `grantUriPermissions`, `readPermission`, and `writePermission` |
| Intent filters | Direct `intent-filter` children | Actions, categories, and data (`scheme`, `host`, `port`, `path`, `pathPattern`, `pathPrefix`, `mimeType`) |
| Certificates | DER returned by the methods above | `certificate_status` is `present` or `unavailable` |

`exported` is the raw attribute. If it is missing, availability is `absent`. Android 12 and `targetSdkVersion` rules are not applied, because this task does not invent an effective exported value.

`<permission>` elements, which define a permission the app offers, are not copied into the requested-permission list and are not given a protection level or a purpose.

Caps, so one manifest cannot become an unbounded document: 2,000 permissions, 2,000 components, 100 intent filters per component, 100 actions or data rows per filter, and 2,048 characters per string. Crossing a cap is `manifest_limit_exceeded`.

## Evidence classification

| Fact | Type | `source` | `detection_method` |
|---|---|---|---|
| File size and SHA-256 | `OBSERVED` | `apk_container_gate` | `apk_container_inspection` |
| Package, version, SDK, flags, permissions, components, intent filters | `DECLARED` | `androguard_manifest` | `androguard_4_1_4_manifest`, or `androguard_get_app_name` for the resolved label |
| Certificate subject, issuer, serial, dates, fingerprint, signature algorithm | `OBSERVED` | `androguard_certificate` | `androguard_4_1_4_certificate_der` |
| Runtime grant, runtime use, collection, transmission, effective exported value when the attribute is absent, APK signature validity, certificate trust | `UNKNOWN` | `not_established.topics` | Not decided in this task |

Each permission record sets `runtime_grant` and `runtime_use` to `not_established`. A declared permission is not an observation that it was granted or called.

`source_reference` keeps a stable pointer such as `AndroidManifest.xml#uses-sdk/@android:targetSdkVersion` or `JAR signature (v1)`. `ApkManifestExtraction.as_dict()` is the shape a later task can read. It is not written to PostgreSQL here.

The container gate's hash is the file hash on the result. The child is not asked to hash the file, and it cannot relabel a declaration as `OBSERVED`. The parent assigns the evidence type.

## Child process, timeout, and memory

`ApkManifestExtractor` starts `sys.executable -m app.apk.worker` with the temporary path as the only argument. The command is a list, not a shell. The parent reads one JSON object from stdout, up to 1 MiB. Stderr is discarded and is never copied into an exception.

The default time limit is 60 seconds (`DEFAULT_TIMEOUT_SECONDS`). `communicate` waits for that long. On timeout the parent calls `kill()` and then `communicate` again so the child is reaped. Tests cover this with a one-second limit and a sleep command, so the suite does not wait 60 seconds.

Where `resource.RLIMIT_AS` exists, the child sets a 512 MiB address-space limit before parsing. This Windows environment has no `resource` module, so the result reports `memory_limit="unsupported"` and adds the warning `memory_limit_unsupported`. The time limit and the 32 MiB container cap still apply. A host that supports `RLIMIT_AS` reports `rlimit_as_512mib` instead. A failed `setrlimit` is also `unsupported`; parsing is not aborted only because the limit could not be set.

The parent module does not import Androguard. A crash or a non-JSON exit in the child becomes `parser_failed` in the parent process.

## Temporary-file lifecycle

1. `ApkContainerGate.validate(source)` copies the bytes to `privacylens-apk-*.bin` and validates the ZIP.
2. Only after the gate yields does the parent start the child, and only with `container.archive_path`.
3. The parent checks the JSON and builds `ApkManifestExtraction`. File size and SHA-256 are taken from the gate result.
4. Leaving the `with` block deletes the file, including after a parser exception or a timeout.
5. The extractor then checks that the path is gone. If it is still there, the error is `temp_cleanup_failed`.

The archive is not copied to a second path and it is not stored on the result. `last_archive_path` is kept so a caller can assert deletion; the file itself is already removed.

## Certificate extraction

`signature_blocks_present` lists schemes whose `is_signed_v*` method returned true. Androguard's own docstrings say that true means a block was found, not that it is valid.

`certificate_status` is `unavailable` when no certificate DER was returned. That covers an unsigned archive and an archive whose `META-INF/*.RSA` bytes are not a readable certificate. A present block with no certificate adds `signature_certificate_unavailable`. A DER blob that does not parse adds `certificate_der_unreadable`. Neither case invents a subject or a fingerprint.

When a certificate is returned, the record includes subject, issuer, decimal serial number, validity timestamps, SHA-256 of the DER bytes, and the certificate's own signature algorithm when Androguard's parsed object exposes one. The fingerprint is the hash of those DER bytes. It is not a hash of the APK.

`pkcs7_checked_against_signature_file` is true only for a certificate that came back through `get_certificate_der` (scheme `v1`). That helper verifies the PKCS#7 signature against the `.SF` file before it returns the certificate. v2, v3, and v3.1 DER lists are the certificates found in the signing block. This task does not run a full APK signature verification over the ZIP entries.

Every result sets:

- `apk_signature_verification` = `not_performed`
- `certificate_trust` = `not_assessed`
- warnings `apk_signature_verification_not_performed` and `certificate_trust_not_assessed`

A certificate in the result is not a trusted certificate, and it is not a statement that the APK signature is valid.

## Parser limitations

- The manifest must be Android binary XML. Plain XML with the right ZIP name passes the gate and then fails as `malformed_manifest`.
- Resource references are not resolved. There is no `resources.arsc` walk in this task, so `@7F140001` stays `unresolved`.
- Only the first `<application>` element is read. A second one produces `multiple_application_elements` and is otherwise ignored.
- Components nested under something other than that application element are not listed. Intent filters are the direct `intent-filter` children.
- Short class names are not expanded. `.MainActivity` stays `.MainActivity` rather than being rewritten to `package.MainActivity`.
- `get_app_name()` can return an activity label when the application label is missing. The source reference records that fallback. It is still a declaration, not a user-visible string observed at runtime.
- The child swallows Androguard's log output. A parser bug that does not fail `is_valid_APK()` can surface as `parser_failed` without the library traceback.
- Address-space limiting depends on the operating system. Windows does not apply `RLIMIT_AS`.
- v2, v3, and v3.1 certificate tests are not covered by a fixture. The code calls those DER methods and records failure as unavailable. Only the v1 path is exercised by the synthetic signature fixture.
- The synthetic fixtures are generated by `tests/helpers/synthetic_axml.py`. They are test data written for this repository, not a third-party application, and they are not installable APKs. No APK file is committed.

## What this task does not establish

- The file is not proven installable, benign, or free of hostile DEX.
- A permission declaration is not a grant and not evidence the API was used.
- `debuggable="true"` is not a statement that a debugger is attached.
- `allowBackup="false"` is not a statement about what a backup tool did.
- `usesCleartextTraffic` is not an observation of cleartext traffic.
- An exported attribute is not the platform's effective exported state when the attribute was omitted.
- No SDK, tracker, network endpoint, or privacy score was produced.
- The signer was not judged trusted, and the APK signature was not judged valid.
- Nothing was written to `mobile_applications`, `application_permissions`, `sdk_records`, `evidence_records`, or `risk_assessments`.

## How later M4 tasks should use this

M4-T04 should take `ApkManifestExtraction` and attach catalog text to `permissions`. Unknown names stay unknown. Evidence objects built from these fields are `DECLARED`, with the `source` and `source_reference` already on the value. They must not use the ORM default `OBSERVED — STATIC DECLARATION`. `runtime_grant` and `runtime_use` stay `not_established`. File hash and size can become `OBSERVED` evidence later; this task does not insert them.

M4-T04 should not parse the APK again and should not treat `certificate_status` as a trust decision. DEX and SDK work remain M4-T05. Persistence and routes remain M4-T06.
