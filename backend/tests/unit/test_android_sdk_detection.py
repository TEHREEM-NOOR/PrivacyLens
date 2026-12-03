"""M4-T05 SDK catalog matching and evidence preparation.

Uses in-memory class descriptors. No APK, no Androguard, and no database session.
"""

import uuid
from datetime import datetime, timezone

import pytest

from app.apk.dex import DexInspection, DexInspectionLimits
from app.apk.permission_catalog import ANDROID_PERMISSION_CATALOG
from app.apk.permission_service import AndroidPermissionService
from app.apk.sdk_catalog import (
    ANDROID_SDK_CATALOG,
    SDK_CATALOG_VERSION,
    SdkCatalogEntry,
    validate_class_prefix,
)
from app.apk.sdk_service import (
    SIGNATURE_CONFIDENCE,
    UNKNOWN_CONFIDENCE,
    AndroidSdkService,
)
from app.evidence.schemas import EvidenceType, Platform, TargetType
from tests.unit.test_android_permission_catalog import _declaration

_WHEN = datetime(2026, 12, 3, tzinfo=timezone.utc)
_TARGET = uuid.UUID("00000000-0000-4000-8000-000000000005")
_ADS = "Lcom/google/android/gms/ads/MobileAds;"
_ADS_REQUEST = "Lcom/google/android/gms/ads/AdRequest;"
_ADS_INNER = "Lcom/google/android/gms/ads/MobileAds$1;"
_ADSAFETY = "Lcom/google/android/gms/adsafety/Safe;"
_APP = "Lcom/example/privacylens/MainActivity;"
_OBFUSCATED = "La/b/c;"
_CRASH = "Lcom/google/firebase/crashlytics/FirebaseCrashlytics;"
_FACEBOOK = "Lcom/facebook/appevents/AppEventsLogger;"
_FACEBOOK_OTHER = "Lcom/facebook/login/LoginManager;"


def _inspection(
    classes: list[str],
    *,
    status: str = "completed",
    coverage: str | None = None,
    reasons: tuple[str, ...] = (),
) -> DexInspection:
    if coverage is None:
        coverage = "complete" if status == "completed" else status
    discovered = 0 if status == "not_available" else 1
    inspected = () if status == "not_available" else ("classes.dex",)
    return DexInspection(
        status=status,
        coverage=coverage,
        dex_files_discovered=discovered,
        dex_files_inspected=inspected,
        dex_files_unreadable=(),
        classes_examined=len(classes),
        class_descriptors=tuple(classes),
        duration_seconds=0.01,
        limit_reasons=reasons,
        warnings=reasons,
        limits=DexInspectionLimits(),
        parser="androguard",
        parser_version="4.1.4",
        isolation="child_process",
        timeout_seconds=60.0,
    )


def _service() -> AndroidSdkService:
    return AndroidSdkService()


def test_exact_sdk_class_prefix_matches() -> None:
    detection = _service().analyze(_inspection([_ADS, _ADS_INNER]))

    assert detection.inspection.class_descriptors == (_ADS, _ADS_INNER)
    assert len(detection.matches) == 1
    match = detection.matches[0]
    assert match.sdk_id == "google_mobile_ads"
    assert match.display_name == "Google Mobile Ads"
    assert match.matched_prefixes == ("Lcom/google/android/gms/ads/",)
    assert match.supporting_classes == (_ADS, _ADS_INNER)
    assert match.detection_method == "dex_class_prefix"
    assert match.catalog_version == SDK_CATALOG_VERSION
    assert match.confidence == SIGNATURE_CONFIDENCE
    assert detection.unmatched is None


def test_non_matching_class_descriptor_stays_unclassified() -> None:
    detection = _service().analyze(_inspection([_APP, _OBFUSCATED]))

    assert detection.matches == ()
    assert detection.unmatched is not None
    assert detection.unmatched.classes_examined == 2
    assert detection.unmatched.classes_unmatched == 2
    assert detection.unmatched.coverage == "complete"


def test_similar_package_names_do_not_match() -> None:
    detection = _service().analyze(_inspection([_ADSAFETY, _FACEBOOK_OTHER, _FACEBOOK]))

    assert [item.sdk_id for item in detection.matches] == ["facebook_app_events"]
    assert detection.matches[0].supporting_classes == (_FACEBOOK,)
    assert _ADSAFETY not in detection.matches[0].supporting_classes
    assert _FACEBOOK_OTHER not in detection.matches[0].supporting_classes
    assert detection.unmatched is not None
    assert detection.unmatched.classes_unmatched == 2


def test_multiple_classes_collapse_to_one_sdk_finding() -> None:
    detection = _service().analyze(_inspection([_ADS, _ADS_REQUEST, _ADS_INNER]))

    assert len(detection.matches) == 1
    assert detection.matches[0].supporting_classes == (_ADS, _ADS_REQUEST, _ADS_INNER)
    assert detection.matches[0].supporting_class_count == 3
    evidence = _service().prepare_evidence(detection.inspection, target_id=_TARGET, observed_at=_WHEN)
    assert len(evidence) == 1
    assert evidence[0].normalized_value == "google_mobile_ads"


def test_multiple_sdks_keep_separate_findings() -> None:
    detection = _service().analyze(_inspection([_ADS, _CRASH, _APP]))

    assert [item.sdk_id for item in detection.matches] == ["google_mobile_ads", "firebase_crashlytics"]
    assert detection.unmatched is not None
    assert detection.unmatched.classes_unmatched == 1


def test_duplicate_evidence_is_one_record_per_signature() -> None:
    classes = [_ADS, _ADS, _ADS_REQUEST]
    evidence = _service().prepare_evidence(_inspection(classes), target_id=_TARGET, observed_at=_WHEN)

    sdk_records = [item for item in evidence if item.evidence_type == EvidenceType.INFERRED]
    assert len(sdk_records) == 1
    assert sdk_records[0].observed_value["supporting_classes"] == [_ADS, _ADS_REQUEST]
    assert sdk_records[0].observed_value["supporting_class_count"] == 3


def test_catalog_metadata_and_references_are_preserved() -> None:
    entry = ANDROID_SDK_CATALOG.get("google_mobile_ads")
    assert entry is not None
    evidence = _service().prepare_evidence(_inspection([_ADS]), target_id=_TARGET, observed_at=_WHEN)

    assert len(evidence) == 1
    record = evidence[0]
    assert record.source_reference == entry.documentation_url
    assert record.additional_metadata["catalog_version"] == SDK_CATALOG_VERSION
    assert record.additional_metadata["vendor"] == "Google"
    assert record.additional_metadata["category"] == "advertising"
    assert record.additional_metadata["signature_note"] == entry.signature_note
    assert record.observed_value["matched_prefixes"] == ["Lcom/google/android/gms/ads/"]
    assert record.observed_value["supporting_classes"] == [_ADS]
    assert record.additional_metadata["documentation_url"].startswith("https://")


def test_inferred_evidence_validates_as_an_indicator() -> None:
    record = _service().prepare_evidence(_inspection([_ADS, _APP]), target_id=_TARGET, observed_at=_WHEN)[0]

    assert record.evidence_type == EvidenceType.INFERRED
    assert record.platform == Platform.ANDROID
    assert record.target_type == TargetType.MOBILE_APPLICATION
    assert record.evidence_category == "android_sdk"
    assert record.detection_method == "dex_class_prefix"
    assert record.confidence == SIGNATURE_CONFIDENCE
    assert record.additional_metadata["confidence_meaning"] == "fixed_signature_strength"
    assert record.additional_metadata["sdk_initialized"] == "not_established"
    assert record.additional_metadata["sdk_executed"] == "not_established"
    assert record.additional_metadata["personal_data_collection"] == "not_established"
    assert record.additional_metadata["personal_data_transmission"] == "not_established"
    assert record.additional_metadata["vendor_receipt"] == "not_established"
    assert "code from that SDK is present" in record.description
    assert "not established" in record.description


def test_unknown_summary_is_one_record_for_unclassified_code() -> None:
    evidence = _service().prepare_evidence(
        _inspection([_APP, _OBFUSCATED, _ADS]),
        target_id=_TARGET,
        observed_at=_WHEN,
    )

    unknown = [item for item in evidence if item.evidence_type == EvidenceType.UNKNOWN]
    assert len(unknown) == 1
    record = unknown[0]
    assert record.confidence == UNKNOWN_CONFIDENCE
    assert record.confidence <= 0.5
    assert record.normalized_value == "unclassified_android_code"
    assert record.observed_value["classes_examined"] == 3
    assert record.observed_value["classes_unmatched"] == 2
    assert record.observed_value["coverage"] == "complete"
    assert "cannot classify" in record.description
    assert "not labeled malicious" in record.description
    assert "does not establish that every SDK" in record.description
    assert "not a complete scan" not in record.description


def test_no_unknown_finding_when_no_classes_were_inspected() -> None:
    service = _service()
    missing = _inspection([], status="not_available", coverage="not_available")
    failed = DexInspection(
        status="failed",
        coverage="failed",
        dex_files_discovered=1,
        dex_files_inspected=(),
        dex_files_unreadable=("classes.dex",),
        classes_examined=0,
        class_descriptors=(),
        duration_seconds=0.01,
        limit_reasons=(),
        warnings=("dex_unreadable",),
        limits=DexInspectionLimits(),
        parser="androguard",
        parser_version="4.1.4",
        isolation="child_process",
        timeout_seconds=60.0,
    )

    assert service.analyze(missing).unmatched is None
    assert service.prepare_evidence(missing, target_id=_TARGET, observed_at=_WHEN) == []
    assert service.analyze(failed).matches == ()
    assert service.prepare_evidence(failed, target_id=_TARGET, observed_at=_WHEN) == []


def test_partial_inspection_is_not_described_as_complete() -> None:
    inspection = _inspection([_ADS, _APP], status="partial", reasons=("class_limit",))
    evidence = _service().prepare_evidence(inspection, target_id=_TARGET, observed_at=_WHEN)

    assert evidence[0].additional_metadata["coverage"] == "partial"
    assert "only the class descriptors that were read" in evidence[0].description
    unknown = evidence[-1]
    assert unknown.evidence_type == EvidenceType.UNKNOWN
    assert "not a complete scan" in unknown.description
    assert unknown.observed_value["classes_examined"] == 2


def test_broad_prefixes_are_rejected() -> None:
    with pytest.raises(ValueError):
        validate_class_prefix("Lcom/google/")
    with pytest.raises(ValueError):
        validate_class_prefix("Lcom/facebook/")
    with pytest.raises(ValueError):
        validate_class_prefix("Lad;")
    with pytest.raises(ValueError):
        SdkCatalogEntry(
            sdk_id="too_broad",
            display_name="Too broad",
            vendor="Example",
            category="analytics",
            prefixes=("Lcom/google/",),
            documentation_url="https://example.com/sdk",
            signature_note="This prefix is intentionally too broad.",
        )


def test_permission_catalog_is_not_an_sdk_catalog() -> None:
    assert ANDROID_PERMISSION_CATALOG.version == "2026.12.03"
    assert len(ANDROID_PERMISSION_CATALOG.entries) == 30
    internet = ANDROID_PERMISSION_CATALOG.get("android.permission.INTERNET")
    camera = ANDROID_PERMISSION_CATALOG.get("android.permission.CAMERA")
    assert internet is not None and internet.protection_level == "normal"
    assert camera is not None and camera.protection_level == "dangerous"

    permission = AndroidPermissionService().enrich([_declaration("android.permission.CAMERA")])[0]
    assert permission.catalog_status == "matched"
    assert permission.protection_level.value == "dangerous"

    detection = _service().analyze(_inspection(["Landroid/permission/INTERNET;"]))
    assert detection.matches == ()
    assert all(entry.sdk_id != "android_permission_INTERNET" for entry in ANDROID_SDK_CATALOG.entries)
