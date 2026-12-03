"""M4-T04 permission catalog and DECLARED evidence preparation.

Uses synthetic manifest declarations. No APK and no database session.
"""

import json
import uuid
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from app.apk.extraction import DECLARED, ExtractedValue, PermissionDeclaration
from app.apk.permission_catalog import (
    ANDROID_PERMISSION_CATALOG,
    PermissionCatalog,
    PermissionCatalogEntry,
)
from app.apk.permission_service import AndroidPermissionService, PermissionEvidenceError
from app.database.models.mobile_artifacts import ApplicationPermission
from app.evidence.schemas import EvidenceCreate, EvidenceType, Platform, TargetType

_WHEN = datetime(2026, 12, 3, tzinfo=timezone.utc)
_ORM_DEFAULT = "OBSERVED — STATIC DECLARATION"


def _value(value: str | None, availability: str | None = None) -> ExtractedValue:
    if availability is None:
        availability = "absent" if value is None else "present"
    return ExtractedValue(
        availability=availability,
        value=value,
        evidence_type=DECLARED,
        source="androguard_manifest",
        source_reference="AndroidManifest.xml#uses-permission/@android:name",
        detection_method="androguard_4_1_4_manifest",
    )


def _declaration(
    name: str | None,
    *,
    evidence_type: str = DECLARED,
    runtime_grant: str = "not_established",
    runtime_use: str = "not_established",
) -> PermissionDeclaration:
    return PermissionDeclaration(
        element="uses-permission",
        name=_value(name),
        max_sdk_version=_value(None),
        evidence_type=evidence_type,
        runtime_grant=runtime_grant,
        runtime_use=runtime_use,
        source="androguard_manifest",
        source_reference="AndroidManifest.xml#uses-permission",
        detection_method="androguard_4_1_4_manifest",
    )


def _service() -> AndroidPermissionService:
    return AndroidPermissionService()


def test_known_permission_matches_the_catalog() -> None:
    declaration = _declaration("android.permission.CAMERA")
    enriched = _service().enrich([declaration])[0]

    assert enriched.catalog_status == "matched"
    assert enriched.permission_name == "android.permission.CAMERA"
    assert enriched.description.availability == "present"
    assert "camera" in (enriched.description.value or "").lower()
    assert enriched.category.value == "camera"
    assert enriched.protection_level.value == "dangerous"
    assert enriched.documentation_reference.value == (
        "https://developer.android.com/reference/android/Manifest.permission#CAMERA"
    )
    assert enriched.catalog_version == ANDROID_PERMISSION_CATALOG.version

    internet = _service().enrich([_declaration("android.permission.INTERNET")])[0]
    assert internet.catalog_status == "matched"
    assert internet.protection_level.value == "normal"
    assert internet.category.value == "network"


def test_unknown_permission_remains_unknown() -> None:
    name = "com.example.app.permission.SPECIAL_ACCESS"
    enriched = _service().enrich([_declaration(name)])[0]

    assert enriched.catalog_status == "unknown"
    assert enriched.permission_name == name
    assert enriched.description.availability == "absent"
    assert enriched.description.value is None
    assert enriched.category.availability == "absent"
    assert enriched.protection_level.availability == "absent"
    assert enriched.documentation_reference.availability == "absent"
    assert enriched.privacy_relevance.availability == "absent"


def test_duplicate_declarations_are_preserved() -> None:
    declarations = (
        _declaration("android.permission.CAMERA"),
        _declaration("android.permission.CAMERA"),
    )
    enriched = _service().enrich(declarations)
    evidence = _service().prepare_evidence(declarations, target_id=uuid.uuid4(), observed_at=_WHEN)

    assert len(enriched) == 2
    assert len(evidence) == 2
    assert [item.permission_name for item in enriched] == [
        "android.permission.CAMERA",
        "android.permission.CAMERA",
    ]
    assert [item.normalized_value for item in evidence] == [
        "android.permission.CAMERA",
        "android.permission.CAMERA",
    ]


def test_original_permission_name_is_preserved_exactly() -> None:
    name = "com.example.app.permission.My_Permission"
    declaration = _declaration(name)
    before = declaration.name.value
    enriched = _service().enrich([declaration])
    evidence = _service().prepare_evidence([declaration], target_id=uuid.uuid4(), observed_at=_WHEN)

    assert declaration.name.value == before == name
    assert enriched[0].permission_name == name
    assert evidence[0].normalized_value == name
    assert evidence[0].observed_value["permission_name"] == name


def test_catalog_description_and_reference_are_attached() -> None:
    evidence = _service().prepare_evidence(
        [_declaration("android.permission.READ_CONTACTS")],
        target_id=uuid.uuid4(),
        observed_at=_WHEN,
    )[0]

    assert "read the user's contacts" in evidence.description.lower() or "contacts" in evidence.description.lower()
    assert evidence.additional_metadata["documentation_reference"] == (
        "https://developer.android.com/reference/android/Manifest.permission#READ_CONTACTS"
    )
    assert evidence.additional_metadata["catalog_status"] == "matched"
    assert evidence.additional_metadata["catalog_version"] == ANDROID_PERMISSION_CATALOG.version
    assert evidence.source == "androguard_manifest"
    assert evidence.source_reference == "AndroidManifest.xml#uses-permission/@android:name"
    assert evidence.detection_method == "androguard_4_1_4_manifest"


def test_missing_optional_catalog_fields_remain_absent() -> None:
    catalog = PermissionCatalog(
        version="test-partial",
        updated_on="2026-12-03",
        source_note="Test catalog with an optional protection level left unset.",
        entries=(
            PermissionCatalogEntry(
                name="android.permission.EXAMPLE",
                description="A partial test entry.",
                category="network",
            ),
        ),
    )
    enriched = AndroidPermissionService(catalog).enrich([_declaration("android.permission.EXAMPLE")])[0]

    assert enriched.catalog_status == "matched"
    assert enriched.description.value == "A partial test entry."
    assert enriched.protection_level.availability == "absent"
    assert enriched.protection_level.value is None
    assert enriched.privacy_relevance.availability == "absent"
    assert enriched.documentation_reference.availability == "absent"


def test_runtime_grant_remains_unknown() -> None:
    enriched = _service().enrich([_declaration("android.permission.CAMERA")])[0]
    evidence = _service().prepare_evidence(
        [_declaration("android.permission.CAMERA")],
        target_id=uuid.uuid4(),
        observed_at=_WHEN,
    )[0]

    assert enriched.runtime_grant == "not_established"
    assert evidence.observed_value["runtime_grant"] == "not_established"
    assert evidence.additional_metadata["runtime_grant_evidence_type"] == "UNKNOWN"


def test_runtime_use_remains_unknown() -> None:
    enriched = _service().enrich([_declaration("android.permission.RECORD_AUDIO")])[0]
    evidence = _service().prepare_evidence(
        [_declaration("android.permission.RECORD_AUDIO")],
        target_id=uuid.uuid4(),
        observed_at=_WHEN,
    )[0]

    assert enriched.runtime_use == "not_established"
    assert evidence.observed_value["runtime_use"] == "not_established"
    assert evidence.additional_metadata["runtime_use_evidence_type"] == "UNKNOWN"


def test_evidence_objects_are_declared_android_manifest_facts() -> None:
    target_id = uuid.uuid4()
    evidence = _service().prepare_evidence(
        [_declaration("android.permission.ACCESS_FINE_LOCATION")],
        target_id=target_id,
        scan_id=None,
        observed_at=_WHEN,
    )[0]

    assert isinstance(evidence, EvidenceCreate)
    assert evidence.evidence_type == EvidenceType.DECLARED
    assert evidence.platform == Platform.ANDROID
    assert evidence.target_type == TargetType.MOBILE_APPLICATION
    assert evidence.target_id == target_id
    assert evidence.evidence_category == "android_permission"
    assert evidence.confidence == 1.0


def test_evidence_objects_pass_existing_validation() -> None:
    evidence = _service().prepare_evidence(
        [_declaration("android.permission.INTERNET")],
        target_id=uuid.uuid4(),
        observed_at=_WHEN,
    )[0]
    again = EvidenceCreate.model_validate(evidence.model_dump())

    assert again.evidence_type == EvidenceType.DECLARED
    assert again.normalized_value == "android.permission.INTERNET"


def test_orm_evidence_status_default_is_not_copied() -> None:
    assert ApplicationPermission.evidence_status.default.arg == _ORM_DEFAULT
    evidence = _service().prepare_evidence(
        [_declaration("android.permission.SEND_SMS")],
        target_id=uuid.uuid4(),
        observed_at=_WHEN,
    )[0]
    payload = json.dumps(evidence.model_dump(mode="json"))

    assert _ORM_DEFAULT not in payload
    assert evidence.evidence_type == EvidenceType.DECLARED


def test_blank_permission_name_raises_a_clear_validation_error() -> None:
    with pytest.raises(PermissionEvidenceError, match="Permission name is blank"):
        _service().prepare_evidence([_declaration("   ")], target_id=uuid.uuid4(), observed_at=_WHEN)


def test_observed_access_label_is_rejected() -> None:
    with pytest.raises(PermissionEvidenceError, match="DECLARED"):
        _service().prepare_evidence(
            [_declaration("android.permission.CAMERA", evidence_type="OBSERVED")],
            target_id=uuid.uuid4(),
            observed_at=_WHEN,
        )


def test_oversized_permission_name_fails_evidence_validation() -> None:
    with pytest.raises(ValidationError):
        _service().prepare_evidence(
            [_declaration("android.permission." + ("A" * 500))],
            target_id=uuid.uuid4(),
            observed_at=_WHEN,
        )


def test_empty_permission_list_is_preserved() -> None:
    service = _service()
    assert service.enrich(()) == ()
    assert service.prepare_evidence([], target_id=uuid.uuid4(), observed_at=_WHEN) == []


def test_enrichment_does_not_modify_the_extraction_declaration() -> None:
    declaration = _declaration("android.permission.CAMERA")
    snapshot = (
        declaration.name.value,
        declaration.runtime_grant,
        declaration.runtime_use,
        declaration.evidence_type,
    )
    _service().enrich([declaration])
    _service().prepare_evidence([declaration], target_id=uuid.uuid4(), observed_at=_WHEN)

    assert (
        declaration.name.value,
        declaration.runtime_grant,
        declaration.runtime_use,
        declaration.evidence_type,
    ) == snapshot
