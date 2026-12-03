"""Persistence and upload rules for synchronous APK analysis.

These tests use synthetic archives and the in-memory repository. They do not
open PostgreSQL and they do not keep the uploaded bytes.
"""

import uuid
from pathlib import Path

import pytest

from app.apk.dex import DexInspectionLimits
from app.apk.models import MAX_APK_BYTES, ApkContainerLimits
from app.repositories.apk_analysis_repository import MemoryApkAnalysisRepository
from app.services.apk_analysis_service import PRODUCTION_MAX_APK_BYTES, ApkAnalysisService
from app.services.exceptions import DomainError, PayloadTooLargeError
from tests.helpers.synthetic_axml import (
    Attr,
    Node,
    compile_manifest,
    full_manifest_tree,
    malformed_manifest_apk,
    manifest_archive,
    sparse_manifest_apk,
    zip_archive,
)
from tests.helpers.synthetic_dex import build_dex

_ORM_DEFAULT = "OBSERVED — STATIC DECLARATION"


def _apk() -> bytes:
    tree = full_manifest_tree()
    tree.children.insert(
        0,
        Node("uses-permission", [Attr("name", "string", "com.example.UNKNOWN_PERMISSION")]),
    )
    dex = build_dex(
        [
            "Lcom/google/android/gms/ads/MobileAds;",
            "Lcom/example/privacylens/MainActivity;",
        ]
    )
    return manifest_archive(compile_manifest(tree), [("classes.dex", dex)])


def _service(tmp_path: Path, **kwargs: object) -> tuple[ApkAnalysisService, MemoryApkAnalysisRepository]:
    repository = MemoryApkAnalysisRepository()
    service = ApkAnalysisService(repository, temp_dir=str(tmp_path), **kwargs)  # type: ignore[arg-type]
    return service, repository


def _left_no_files(tmp_path: Path, service: ApkAnalysisService) -> None:
    assert list(tmp_path.glob("privacylens-apk-*")) == []
    path = service.extractor.last_archive_path
    assert path is None or not path.exists()


def test_production_cap_is_32_mib() -> None:
    assert PRODUCTION_MAX_APK_BYTES == MAX_APK_BYTES == 32 * 1024 * 1024


def test_valid_upload_persists_app_permissions_sdk_and_unknown(tmp_path: Path) -> None:
    service, repository = _service(tmp_path)
    user_id = uuid.uuid4()
    created = service.analyze_upload(user_id=user_id, source=_apk())
    saved = repository.get_owned(user_id, created.id)

    assert saved is not None
    assert created.status == "COMPLETED"
    assert created.coverage == "complete"
    assert created.package_name == "com.example.privacylens"
    assert created.application_name == "Privacy Lens"
    assert created.version_name == "1.2.3"
    assert created.version_code == "7"
    assert len(created.sha256) == 64
    assert created.permission_count == 4
    assert created.sdk_match_count == 1
    assert any(item.code == "certificates_unavailable" for item in created.warnings)
    assert saved.mobile_app_id is not None
    assert repository.apps[0].package_name == "com.example.privacylens"
    assert repository.apps[0].sha256_hash == created.sha256
    assert repository.apps[0].id == saved.mobile_app_id

    permissions = service.list_permissions(user_id=user_id, analysis_id=created.id).items
    names = [item.permission_name for item in permissions]
    assert names.count("android.permission.INTERNET") == 2
    unknown = next(item for item in permissions if item.permission_name == "com.example.UNKNOWN_PERMISSION")
    assert unknown.catalog_status == "unknown"
    assert unknown.description is None
    assert unknown.protection_level is None
    assert unknown.evidence_type == "DECLARED"
    assert unknown.runtime_grant == "not_established"
    assert unknown.runtime_use == "not_established"
    assert all(item.evidence_type == "DECLARED" for item in permissions)
    assert _ORM_DEFAULT not in str([item.model_dump() for item in permissions])

    sdks = service.list_sdks(user_id=user_id, analysis_id=created.id).items
    assert len(sdks) == 1
    assert sdks[0].sdk_id == "google_mobile_ads"
    assert sdks[0].evidence_type == "INFERRED"
    assert "Lcom/google/android/gms/ads/MobileAds;" in sdks[0].supporting_classes

    evidence = service.list_evidence(user_id=user_id, analysis_id=created.id).items
    kinds = {(item.evidence_category, item.evidence_type) for item in evidence}
    assert ("apk_file", "OBSERVED") in kinds
    assert ("android_permission", "DECLARED") in kinds
    assert ("android_sdk", "INFERRED") in kinds
    assert ("android_sdk", "UNKNOWN") in kinds
    assert sum(item.evidence_type == "UNKNOWN" for item in evidence) == 1
    assert all(item.scan_id is None for item in evidence)
    assert all(item.target_id == saved.mobile_app_id for item in evidence)
    assert all(item.user_id == user_id for item in evidence)
    again = service.list_evidence(user_id=user_id, analysis_id=created.id).items
    assert len(again) == len(evidence)
    assert len(repository.get_owned(user_id, created.id).evidence) == len(evidence)  # type: ignore[union-attr]
    _left_no_files(tmp_path, service)


def test_second_upload_is_a_new_analysis_on_the_same_application(tmp_path: Path) -> None:
    service, repository = _service(tmp_path)
    user_id = uuid.uuid4()
    payload = _apk()
    first = service.analyze_upload(user_id=user_id, source=payload)
    second = service.analyze_upload(user_id=user_id, source=payload)
    assert first.id != second.id
    assert repository.get_owned(user_id, first.id).mobile_app_id == repository.get_owned(user_id, second.id).mobile_app_id  # type: ignore[union-attr]
    assert len(repository.apps) == 1
    assert len(repository.get_owned(user_id, first.id).evidence) == len(repository.get_owned(user_id, second.id).evidence)  # type: ignore[union-attr]


def test_oversized_upload_is_rejected_without_a_row(tmp_path: Path) -> None:
    service, repository = _service(tmp_path, container_limits=ApkContainerLimits(max_apk_bytes=32))
    user_id = uuid.uuid4()
    with pytest.raises(PayloadTooLargeError):
        service.analyze_upload(user_id=user_id, source=b"x" * 64)
    assert repository.rows == []
    _left_no_files(tmp_path, service)


def test_invalid_zip_and_missing_manifest_create_no_analysis(tmp_path: Path) -> None:
    service, repository = _service(tmp_path)
    user_id = uuid.uuid4()
    with pytest.raises(DomainError) as invalid:
        service.analyze_upload(user_id=user_id, source=b"this is not a zip")
    assert "Traceback" not in invalid.value.message
    assert "privacylens-apk" not in invalid.value.message
    with pytest.raises(DomainError):
        service.analyze_upload(user_id=user_id, source=zip_archive([("classes.dex", b"no-manifest")]))
    assert repository.rows == []
    _left_no_files(tmp_path, service)


def test_malformed_manifest_is_failed_not_completed(tmp_path: Path) -> None:
    service, repository = _service(tmp_path)
    user_id = uuid.uuid4()
    created = service.analyze_upload(user_id=user_id, source=malformed_manifest_apk())
    saved = repository.get_owned(user_id, created.id)
    assert saved is not None
    assert created.status == "FAILED"
    assert created.coverage == "not_available"
    assert created.package_name is None
    assert created.permission_count == 0
    assert created.sdk_match_count == 0
    assert saved.mobile_app_id is None
    assert saved.evidence == ()
    assert saved.draft.error_code == "malformed_manifest"
    assert saved.draft.sha256
    _left_no_files(tmp_path, service)


def test_invalid_dex_keeps_manifest_findings_and_stays_partial(tmp_path: Path) -> None:
    service, _repository = _service(tmp_path)
    user_id = uuid.uuid4()
    payload = manifest_archive(compile_manifest(full_manifest_tree()), [("classes.dex", b"this is not a dex file")])
    created = service.analyze_upload(user_id=user_id, source=payload)
    assert created.status == "PARTIALLY_COMPLETED"
    assert created.coverage == "failed"
    assert created.package_name == "com.example.privacylens"
    assert created.permission_count == 3
    assert created.sdk_match_count == 0
    evidence = service.list_evidence(user_id=user_id, analysis_id=created.id).items
    assert any(item.evidence_type == "DECLARED" and item.evidence_category == "android_permission" for item in evidence)
    assert not any(item.evidence_type == "UNKNOWN" for item in evidence)
    assert not any(item.evidence_type == "INFERRED" for item in evidence)
    detail = service.get_analysis(user_id=user_id, analysis_id=created.id)
    assert detail.dex_status == "failed"
    assert any(item.code == "dex_unreadable" for item in detail.warnings)


def test_missing_dex_is_partial_rather_than_an_empty_success(tmp_path: Path) -> None:
    service, _repository = _service(tmp_path)
    user_id = uuid.uuid4()
    created = service.analyze_upload(user_id=user_id, source=sparse_manifest_apk())
    assert created.status == "PARTIALLY_COMPLETED"
    assert created.coverage == "not_available"
    assert created.sdk_match_count == 0
    assert created.package_name == "com.example.sparse"
    detail = service.get_analysis(user_id=user_id, analysis_id=created.id)
    assert detail.dex_status == "not_available"
    assert detail.limitations["sdk_executed"] == "not_established"
    assert any(item.code == "dex_not_available" for item in detail.warnings)


def test_class_limit_stays_partial_and_keeps_an_unknown_summary(tmp_path: Path) -> None:
    service, _repository = _service(tmp_path)
    user_id = uuid.uuid4()
    dex = build_dex(
        [
            "Lcom/example/privacylens/MainActivity;",
            "Lcom/google/android/gms/ads/MobileAds;",
        ]
    )
    payload = manifest_archive(compile_manifest(sparse_manifest_tree_with_dex_host()), [("classes.dex", dex)])
    created = service.analyze_upload(
        user_id=user_id,
        source=payload,
        dex_limits=DexInspectionLimits(max_classes=1),
    )
    assert created.status == "PARTIALLY_COMPLETED"
    assert created.coverage == "partial"
    assert created.sdk_match_count == 0
    detail = service.get_analysis(user_id=user_id, analysis_id=created.id)
    assert detail.classes_examined == 1
    assert detail.unclassified_classes_unmatched == 1
    assert any(item.code == "class_limit" for item in detail.warnings)
    evidence = service.list_evidence(user_id=user_id, analysis_id=created.id).items
    assert sum(item.evidence_type == "UNKNOWN" for item in evidence) == 1


def sparse_manifest_tree_with_dex_host():
    from tests.helpers.synthetic_axml import sparse_manifest_tree

    return sparse_manifest_tree()


def test_history_is_newest_first_and_isolated(tmp_path: Path) -> None:
    service, _repository = _service(tmp_path)
    owner = uuid.uuid4()
    other = uuid.uuid4()
    payload = sparse_manifest_apk()
    first = service.analyze_upload(user_id=owner, source=payload)
    second = service.analyze_upload(user_id=owner, source=payload)
    service.analyze_upload(user_id=other, source=payload)
    page = service.list_analyses(user_id=owner, page=1, page_size=1)
    assert page.total == 2
    assert page.items[0].id == second.id
    assert service.list_analyses(user_id=owner, page=2, page_size=1).items[0].id == first.id
    with pytest.raises(DomainError) as missing:
        service.get_analysis(user_id=other, analysis_id=first.id)
    assert missing.value.message == "Analysis not found."
    assert first.package_name not in missing.value.message
    assert first.sha256 not in missing.value.message
