# M4-T04 — Android Permission Catalog and DECLARED Evidence Preparation

Date: 2026-12-03

This task adds a small in-repository Android permission catalog and a service that attaches catalog text to manifest declarations from M4-T03. It also builds `EvidenceCreate` objects for those declarations.

It does not insert evidence, open a database session, add a route, parse an APK, or decide that a permission was granted or used.

## Where it lives

| Module | Role |
|---|---|
| `backend/app/apk/permission_catalog.py` | Versioned catalog and exact-name lookup |
| `backend/app/apk/permission_service.py` | Enrichment and `EvidenceCreate` preparation |
| `backend/tests/unit/test_android_permission_catalog.py` | Synthetic declarations only |

```python
from app.apk.permission_service import AndroidPermissionService

service = AndroidPermissionService()
enriched = service.enrich(extraction.permissions)
evidence = service.prepare_evidence(
    extraction.permissions,
    target_id=mobile_app_id,
    scan_id=scan_id,
    observed_at=analyzed_at,
)
```

`enrich` does not modify the `PermissionDeclaration` objects. `prepare_evidence` returns validated `EvidenceCreate` instances and does not call a repository.

## Catalog structure and version

Catalog version: `2026.12.03`.

Each shipped entry has:

| Field | Meaning |
|---|---|
| `name` | Exact platform constant, such as `android.permission.CAMERA` |
| `description` | Short paraphrase of the Android Developers reference |
| `category` | One of the categories below |
| `protection_level` | Base level stated by the cited page: `normal` or `dangerous` in this revision |
| `privacy_relevance` | What the permission names. Not a score, and not a finding that data was collected |
| `documentation_reference` | Constant URL on the Android Developers permission reference |
| `protection_level_reference` | Page that states the protection level. Same URL as the constant, except `CAMERA`, which cites the permissions overview |

Lookup is exact. Case, spaces, and prefixes are not normalized. `android.permission.camera` does not match `android.permission.CAMERA`.

The catalog is not the full platform list. A missing name is unknown.

## Categories in this revision

| Category | Permissions |
|---|---|
| Location | `ACCESS_COARSE_LOCATION`, `ACCESS_FINE_LOCATION`, `ACCESS_BACKGROUND_LOCATION` |
| Camera | `CAMERA` |
| Microphone | `RECORD_AUDIO` |
| Contacts | `READ_CONTACTS`, `WRITE_CONTACTS` |
| Calendar | `READ_CALENDAR`, `WRITE_CALENDAR` |
| Phone | `READ_PHONE_STATE`, `READ_PHONE_NUMBERS`, `READ_CALL_LOG` |
| SMS | `SEND_SMS`, `RECEIVE_SMS`, `READ_SMS` |
| Storage | `READ_EXTERNAL_STORAGE`, `WRITE_EXTERNAL_STORAGE`, `READ_MEDIA_IMAGES`, `READ_MEDIA_VIDEO`, `READ_MEDIA_AUDIO` |
| Network | `INTERNET`, `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE` |
| Bluetooth | `BLUETOOTH`, `BLUETOOTH_CONNECT`, `BLUETOOTH_SCAN`, `BLUETOOTH_ADVERTISE` |
| Notifications | `POST_NOTIFICATIONS` |
| Sensors | `BODY_SENSORS`, `ACTIVITY_RECOGNITION` |

Network and legacy Bluetooth entries are `normal`. The other shipped entries are `dangerous`. A normal permission is still listed, because a declaration can matter without being a dangerous permission. `INTERNET` allows opening sockets and does not identify a data type or show a transmission.

## Sources

Read on 2026-12-03:

- [Permissions on Android](https://developer.android.com/guide/topics/permissions/overview). Normal permissions use protection level `normal`. Runtime permissions use protection level `dangerous`. The overview names camera access as that kind of access. `CAMERA` uses this page for its protection level because the converted constant text did not include the level line.
- [Manifest.permission reference](https://developer.android.com/reference/android/Manifest.permission). Each other shipped constant cites its anchor on this page for the description and the protection level.

Descriptions are paraphrases. The reference is not copied in full. No third-party permission encyclopedia is included.

Flags beyond the base level, such as hard-restricted or privileged, are not stored. Where the reference states only `dangerous` or `normal`, that is the stored level.

## Unknown permissions

`catalog_status` is `matched` or `unknown`.

An unknown declaration keeps the original name, including a custom `com.example...` name and a resource reference such as `@7F010001`. Description, category, protection level, privacy note, and documentation URL are `absent`. They are not filled with a guess, and the name is not dropped.

Duplicate declarations stay in order. Two identical `CAMERA` entries produce two enriched records and two evidence objects.

A blank or whitespace-only name cannot become evidence. `prepare_evidence` raises `PermissionEvidenceError` with the message `Permission name is blank, so declared evidence cannot be prepared.` The declaration is still not given a substitute name.

## Evidence classification

Each prepared record is an existing `EvidenceCreate`:

| Field | Value |
|---|---|
| `target_type` | `MOBILE_APPLICATION` |
| `platform` | `ANDROID` |
| `evidence_category` | `android_permission` |
| `evidence_type` | `DECLARED` |
| `title` | `Declared permission: ` plus the name |
| `description` | Catalog text for a match, or an explicit unknown sentence. Both say the declaration is not a grant or a use |
| `observed_value` | Permission name, manifest element, catalog status, `runtime_grant`, `runtime_use` |
| `normalized_value` | The exact permission name |
| `source` | The extraction source, `androguard_manifest` |
| `source_reference` | The extraction reference, `AndroidManifest.xml#uses-permission/@android:name` |
| `detection_method` | The extraction method, `androguard_4_1_4_manifest` |
| `confidence` | `1.0`, meaning the declaration was read from the manifest. It is not confidence that the permission was granted, used, or understood |
| `additional_metadata` | `catalog_status`, `catalog_version`, present catalog fields, `runtime_grant`, `runtime_use`, and `runtime_grant_evidence_type` / `runtime_use_evidence_type` set to `UNKNOWN` |

`runtime_grant` and `runtime_use` on the enriched record stay `not_established`, which is the M4-T03 value. Their evidence type in metadata is `UNKNOWN`. The record itself stays `DECLARED`, because the manifest declaration was read. The unknown part is the runtime fact, not the declaration.

The service rejects a declaration whose extraction evidence type is not `DECLARED`, so a permission is not relabeled as observed access.

`application_permissions.evidence_status` still defaults to `OBSERVED — STATIC DECLARATION` on the ORM model. That string is not copied into these objects. This task does not change the column default and does not insert a row. The non-null `meaning`, `legitimate_purpose`, and `privacy_implications` columns are also untouched. A later insert must supply its own text, including an explicit unknown sentence, instead of borrowing this default.

Confidence `1.0` passes current validation because the evidence type is `DECLARED`. The rule that blocks confidence above `0.5` applies to evidence type `UNKNOWN`, which these records are not.

## Schema limitation

`EvidenceCreate` can represent this classification. No migration and no change to `validate_evidence_consistency` were required.

The global validator does not know about permissions. It rejects `OBSERVED` when the detection method is an inference method or the source contains `llm`. It does not reject an `OBSERVED` record whose source is `androguard_manifest`. A caller who builds `EvidenceCreate` directly could still mark a declaration as `OBSERVED`. The smallest safe boundary is the one in `AndroidPermissionService`: it only emits `DECLARED`, and it refuses a declaration already labeled otherwise. Changing the global rule would also affect file hashes and other Android observations that are genuinely `OBSERVED`. That change is not part of this task.

`normalized_value` is stripped by the existing schema and limited to 512 characters. A whitespace-only name fails before that, with `PermissionEvidenceError`. A name longer than 512 characters fails `EvidenceCreate` validation. The exact name is not truncated into a different permission.

## Runtime limitations

- Catalog text is static. It is not read from the APK.
- A dangerous protection level is not a grant. Target SDK is not an input to this service, and SDK 23 is not used to decide that an install granted the permission.
- `normal` is not a finding that the permission is harmless. `INTERNET` is the example: the level is normal, and no transmission is observed.
- Unknown is not safe and not dangerous.
- No SDK list, DEX scan, tracker match, or risk score is produced.
- Nothing is written to `evidence_records` or `application_permissions`.

## How later M4 tasks should use this

M4-T05 should not rebuild this catalog and should not turn these `DECLARED` records into SDK detections.

M4-T06 can insert the `EvidenceCreate` list with the existing evidence service. It should store `evidence_type=DECLARED` and should not pass `OBSERVED — STATIC DECLARATION` as the evidence type. If it also writes `application_permissions`, unknown names need an explicit “not in the catalog” sentence for the non-null text columns. `requires_runtime_approval` must not be set from this catalog, because this task does not decide a grant.
