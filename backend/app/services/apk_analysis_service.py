"""Authenticated APK upload, static analysis, and owned history.

Processing is synchronous. The row is inserted once, with its final status.
Clients do not see PENDING or RUNNING rows. There is no task queue.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import BinaryIO

from app.apk.dex import DexInspection, DexInspectionLimits
from app.apk.exceptions import ApkContainerError, ApkContainerRejected
from app.apk.extract import ApkManifestExtractor, ApkStaticRun
from app.apk.extraction import ApkManifestExtraction, ExtractedValue
from app.apk.models import MAX_APK_BYTES, ApkContainerLimits
from app.apk.permission_catalog import CATALOG_VERSION
from app.apk.permission_service import AndroidPermissionService, EnrichedPermission
from app.apk.sdk_catalog import SDK_CATALOG_VERSION
from app.apk.sdk_service import DETECTION_METHOD, AndroidSdkService, SdkDetection, SdkMatch, UnmatchedCodeSummary
from app.evidence.schemas import EvidenceCreate, EvidenceType, Platform, TargetType
from app.repositories.apk_analysis_repository import (
    AnalysisDraft,
    ApkAnalysisRepository,
    MobileAppDraft,
    PermissionDraft,
    SavedAnalysis,
    SdkDraft,
)
from app.schemas.apk_analysis import (
    AnalysisEvidenceItem,
    AnalysisEvidenceResponse,
    AnalysisWarning,
    ApkAnalysisCreated,
    ApkAnalysisDetail,
    ApkAnalysisListItem,
    PaginatedApkAnalyses,
    PermissionFindingResponse,
    PermissionFindingsResponse,
    SdkFindingResponse,
    SdkFindingsResponse,
)
from app.services.exceptions import DomainError, NotFoundError, PayloadTooLargeError

_NOT_FOUND = "Analysis not found."
_LIMITATIONS = {
    "runtime_permission_grants": "not_established",
    "permission_use": "not_established",
    "personal_data_collection": "not_established",
    "personal_data_transmission": "not_established",
    "sdk_initialized": "not_established",
    "sdk_executed": "not_established",
    "vendor_receipt": "not_established",
    "apk_signature_validity": "not_assessed",
    "certificate_trust": "not_assessed",
    "processing": "synchronous",
}
_DEX_MESSAGES = {
    "class_limit": "The class limit was reached. Unread classes are not part of this result.",
    "dex_file_limit": "The DEX file limit was reached. Later DEX files were not read.",
    "analysis_duration": "The DEX walk reached its time limit before it finished.",
    "output_size": "The DEX output limit was reached. Later class descriptors were not retained.",
    "dex_unreadable": "A DEX file could not be read. Manifest findings are unchanged.",
    "dex_inspection_failed": "DEX inspection failed. Manifest findings are unchanged.",
    "not_available": "No classes.dex entry was available, so SDK detection did not run.",
}


class ApkAnalysisService:
    """Run the existing gate, parser, and catalogs, then store the owned result."""

    def __init__(
        self,
        repository: ApkAnalysisRepository,
        *,
        container_limits: ApkContainerLimits | None = None,
        temp_dir: str | None = None,
        extractor: ApkManifestExtractor | None = None,
    ) -> None:
        self.repository = repository
        self.container_limits = container_limits
        self.temp_dir = temp_dir
        self.extractor = extractor or ApkManifestExtractor(container_limits, temp_dir=temp_dir)
        self.permissions = AndroidPermissionService()
        self.sdks = AndroidSdkService()

    def analyze_upload(
        self,
        *,
        user_id: uuid.UUID,
        source: bytes | bytearray | memoryview | BinaryIO,
        dex_limits: DexInspectionLimits | None = None,
    ) -> ApkAnalysisCreated:
        saved = self._analyze(user_id=user_id, source=source, dex_limits=dex_limits)
        return _created(saved)

    def list_analyses(self, *, user_id: uuid.UUID, page: int, page_size: int) -> PaginatedApkAnalyses:
        rows, total = self.repository.list_owned(user_id, page=page, page_size=page_size)
        return PaginatedApkAnalyses(
            items=[_list_item(row) for row in rows],
            total=total,
            page=page,
            page_size=page_size,
        )

    def get_analysis(self, *, user_id: uuid.UUID, analysis_id: uuid.UUID) -> ApkAnalysisDetail:
        return _detail(self._owned(user_id, analysis_id))

    def list_permissions(self, *, user_id: uuid.UUID, analysis_id: uuid.UUID) -> PermissionFindingsResponse:
        saved = self._owned(user_id, analysis_id)
        return PermissionFindingsResponse(
            items=[
                PermissionFindingResponse(
                    id=item.id,
                    permission_name=item.draft.permission_name,
                    manifest_element=item.draft.manifest_element,
                    max_sdk_version=item.draft.max_sdk_version,
                    catalog_status=item.draft.catalog_status,
                    description=item.draft.description,
                    category=item.draft.category,
                    protection_level=item.draft.protection_level,
                    privacy_relevance=item.draft.privacy_relevance,
                    documentation_reference=item.draft.documentation_reference,
                    catalog_version=item.draft.catalog_version,
                    evidence_type="DECLARED",
                    runtime_grant="not_established",
                    runtime_use="not_established",
                    evidence_id=item.evidence_id,
                )
                for item in saved.permissions
            ]
        )

    def list_sdks(self, *, user_id: uuid.UUID, analysis_id: uuid.UUID) -> SdkFindingsResponse:
        saved = self._owned(user_id, analysis_id)
        return SdkFindingsResponse(
            items=[
                SdkFindingResponse(
                    id=item.id,
                    sdk_id=item.draft.sdk_id,
                    display_name=item.draft.display_name,
                    vendor=item.draft.vendor,
                    category=item.draft.category,
                    matched_prefixes=list(item.draft.matched_prefixes),
                    supporting_classes=list(item.draft.supporting_classes),
                    documentation_url=item.draft.documentation_url,
                    catalog_version=item.draft.catalog_version,
                    detection_method=item.draft.detection_method,
                    confidence=item.draft.confidence,
                    coverage=item.draft.coverage,
                    evidence_type=item.draft.evidence_type,
                    evidence_id=item.evidence_id,
                )
                for item in saved.sdks
                if item.draft.finding_kind == "match"
            ]
        )

    def list_evidence(self, *, user_id: uuid.UUID, analysis_id: uuid.UUID) -> AnalysisEvidenceResponse:
        saved = self._owned(user_id, analysis_id)
        return AnalysisEvidenceResponse(
            items=[
                AnalysisEvidenceItem(
                    id=item.id,
                    user_id=item.user_id,
                    scan_id=item.record.scan_id,
                    target_type=item.record.target_type.value,
                    target_id=item.record.target_id,
                    platform=item.record.platform.value,
                    evidence_category=item.record.evidence_category,
                    evidence_type=item.record.evidence_type.value,
                    title=item.record.title,
                    description=item.record.description,
                    observed_value=item.record.observed_value,
                    normalized_value=item.record.normalized_value,
                    source=item.record.source,
                    source_reference=item.record.source_reference,
                    detection_method=item.record.detection_method,
                    confidence=item.record.confidence,
                    observed_at=item.record.observed_at,
                    created_at=item.created_at,
                    additional_metadata=item.record.additional_metadata,
                )
                for item in saved.evidence
            ]
        )

    def _owned(self, user_id: uuid.UUID, analysis_id: uuid.UUID) -> SavedAnalysis:
        saved = self.repository.get_owned(user_id, analysis_id)
        if saved is None:
            raise NotFoundError(_NOT_FOUND)
        return saved

    def _analyze(
        self,
        *,
        user_id: uuid.UUID,
        source: bytes | bytearray | memoryview | BinaryIO,
        dex_limits: DexInspectionLimits | None,
    ) -> SavedAnalysis:
        try:
            run = self.extractor.analyze(source, dex_limits=dex_limits)
        except ApkContainerRejected as exc:
            if exc.error_code == "file_too_large":
                raise PayloadTooLargeError(exc.message) from None
            raise DomainError(exc.message) from None
        except ApkContainerError as exc:
            raise DomainError(exc.message) from None
        return self.repository.save(_draft(user_id, run, self.permissions, self.sdks))


def _draft(
    user_id: uuid.UUID,
    run: ApkStaticRun,
    permissions: AndroidPermissionService,
    sdks: AndroidSdkService,
) -> AnalysisDraft:
    observed_at = datetime.now(timezone.utc)
    if run.manifest is None:
        return _failed_draft(user_id, run)
    manifest = run.manifest
    dex = run.dex
    status, coverage = _outcome(dex)
    enriched = permissions.enrich(manifest.permissions)
    detection = sdks.analyze(dex) if dex is not None else None
    app = _mobile_app(manifest, run)
    evidence: list[EvidenceCreate] = []
    permission_drafts: list[PermissionDraft] = []
    sdk_drafts: list[SdkDraft] = []
    if app is not None:
        return _draft_with_target(
            user_id=user_id,
            run=run,
            manifest=manifest,
            dex=dex,
            status=status,
            coverage=coverage,
            enriched=enriched,
            detection=detection,
            app=app,
            permissions=permissions,
            sdks=sdks,
            observed_at=observed_at,
        )
    for item in enriched:
        permission_drafts.append(_permission_draft(item, evidence_index=None))
    if detection is not None:
        sdk_drafts.extend(_sdk_drafts(detection, evidence_offset=0, with_evidence=False))
    return _success_draft(
        user_id=user_id,
        run=run,
        manifest=manifest,
        dex=dex,
        status=status,
        coverage=coverage,
        app=None,
        permissions=tuple(permission_drafts),
        sdks=tuple(sdk_drafts),
        evidence=tuple(evidence),
    )


def _draft_with_target(
    *,
    user_id: uuid.UUID,
    run: ApkStaticRun,
    manifest: ApkManifestExtraction,
    dex: DexInspection | None,
    status: str,
    coverage: str,
    enriched: tuple[EnrichedPermission, ...],
    detection: SdkDetection | None,
    app: MobileAppDraft,
    permissions: AndroidPermissionService,
    sdks: AndroidSdkService,
    observed_at: datetime,
) -> AnalysisDraft:
    """EvidenceCreate needs a target id before the application row exists.

    The repository replaces ``uuid.UUID(int=0)`` with the stored application id
    in the same transaction. That placeholder is not returned.
    """
    placeholder = uuid.UUID(int=0)
    evidence = [
        _hash_evidence(run, target_id=placeholder, observed_at=observed_at),
        _package_evidence(manifest, target_id=placeholder, observed_at=observed_at),
    ]
    prepared = permissions.prepare_evidence(
        manifest.permissions, target_id=placeholder, scan_id=None, observed_at=observed_at
    )
    permission_drafts = []
    for item, record in zip(enriched, prepared, strict=True):
        evidence.append(record)
        permission_drafts.append(_permission_draft(item, evidence_index=len(evidence) - 1))
    sdk_records: list[EvidenceCreate] = []
    if detection is not None and dex is not None:
        sdk_records = sdks.evidence_for(detection, target_id=placeholder, scan_id=None, observed_at=observed_at)
    offset = len(evidence)
    evidence.extend(sdk_records)
    sdk_drafts = _sdk_drafts(detection, evidence_offset=offset, with_evidence=True) if detection is not None else []
    draft = _success_draft(
        user_id=user_id,
        run=run,
        manifest=manifest,
        dex=dex,
        status=status,
        coverage=coverage,
        app=app,
        permissions=tuple(permission_drafts),
        sdks=tuple(sdk_drafts),
        evidence=tuple(evidence),
    )
    return draft


def _failed_draft(user_id: uuid.UUID, run: ApkStaticRun) -> AnalysisDraft:
    return AnalysisDraft(
        user_id=user_id,
        mobile_app=None,
        status="FAILED",
        coverage="not_available",
        sha256=run.sha256,
        file_size_bytes=run.size_bytes,
        package_name=None,
        application_name=None,
        version_name=None,
        version_code=None,
        min_sdk=None,
        target_sdk=None,
        permission_count=0,
        sdk_match_count=0,
        classes_examined=0,
        dex_status="not_available",
        dex_coverage="not_available",
        permission_catalog_version=CATALOG_VERSION,
        sdk_catalog_version=SDK_CATALOG_VERSION,
        warnings=(),
        limitations=dict(_LIMITATIONS),
        manifest_summary={},
        error_code=run.error_code,
        error_message=run.error_message,
        permissions=(),
        sdks=(),
        evidence=(),
    )


def _success_draft(
    *,
    user_id: uuid.UUID,
    run: ApkStaticRun,
    manifest: ApkManifestExtraction,
    dex: DexInspection | None,
    status: str,
    coverage: str,
    app: MobileAppDraft | None,
    permissions: tuple[PermissionDraft, ...],
    sdks: tuple[SdkDraft, ...],
    evidence: tuple[EvidenceCreate, ...],
) -> AnalysisDraft:
    package = _present_text(manifest.package_name)
    return AnalysisDraft(
        user_id=user_id,
        mobile_app=app,
        status=status,
        coverage=coverage,
        sha256=run.sha256,
        file_size_bytes=run.size_bytes,
        package_name=package[:255] if package else None,
        application_name=_application_name(manifest),
        version_name=_fit(_present_text(manifest.version_name), 64),
        version_code=_fit(_present_text(manifest.version_code), 64),
        min_sdk=_fit(_present_text(manifest.min_sdk_version), 32),
        target_sdk=_fit(_present_text(manifest.target_sdk_version), 32),
        permission_count=len(permissions),
        sdk_match_count=sum(1 for item in sdks if item.finding_kind == "match"),
        classes_examined=dex.classes_examined if dex is not None else 0,
        dex_status=dex.status if dex is not None else "not_available",
        dex_coverage=dex.coverage if dex is not None else "not_available",
        permission_catalog_version=CATALOG_VERSION,
        sdk_catalog_version=SDK_CATALOG_VERSION,
        warnings=tuple(_warnings(manifest, dex)),
        limitations=dict(_LIMITATIONS),
        manifest_summary=_manifest_summary(manifest),
        error_code=None,
        error_message=None,
        permissions=permissions,
        sdks=sdks,
        evidence=evidence,
    )


def _outcome(dex: DexInspection | None) -> tuple[str, str]:
    if dex is None or dex.status != "completed" or dex.coverage != "complete":
        coverage = dex.coverage if dex is not None else "not_available"
        return "PARTIALLY_COMPLETED", coverage
    return "COMPLETED", "complete"


def _mobile_app(manifest: ApkManifestExtraction, run: ApkStaticRun) -> MobileAppDraft | None:
    package = _present_text(manifest.package_name)
    if package is None or len(package) > 255:
        return None
    return MobileAppDraft(
        package_name=package,
        app_name=_application_name(manifest),
        version_name=_fit(_present_text(manifest.version_name), 64),
        version_code=_small_int(_present_text(manifest.version_code)),
        min_sdk=_small_int(_present_text(manifest.min_sdk_version)),
        target_sdk=_small_int(_present_text(manifest.target_sdk_version)),
        sha256_hash=run.sha256,
        file_size_bytes=run.size_bytes,
    )


def _permission_draft(item: EnrichedPermission, *, evidence_index: int | None) -> PermissionDraft:
    return PermissionDraft(
        permission_name=item.permission_name or "",
        manifest_element=item.manifest_element,
        max_sdk_version=item.max_sdk_version.value if item.max_sdk_version.availability == "present" else None,
        catalog_status=item.catalog_status,
        description=item.description.value if item.description.availability == "present" else None,
        category=item.category.value if item.category.availability == "present" else None,
        protection_level=item.protection_level.value if item.protection_level.availability == "present" else None,
        privacy_relevance=item.privacy_relevance.value if item.privacy_relevance.availability == "present" else None,
        documentation_reference=(
            item.documentation_reference.value if item.documentation_reference.availability == "present" else None
        ),
        catalog_version=item.catalog_version,
        evidence_index=evidence_index,
    )


def _sdk_drafts(detection: SdkDetection, *, evidence_offset: int, with_evidence: bool) -> list[SdkDraft]:
    drafts: list[SdkDraft] = []
    index = evidence_offset
    for match in detection.matches:
        drafts.append(_match_draft(match, evidence_index=index if with_evidence else None))
        if with_evidence:
            index += 1
    if detection.unmatched is not None:
        drafts.append(
            _unmatched_draft(detection.unmatched, evidence_index=index if with_evidence else None)
        )
    return drafts


def _match_draft(item: SdkMatch, *, evidence_index: int | None) -> SdkDraft:
    return SdkDraft(
        finding_kind="match",
        sdk_id=item.sdk_id,
        display_name=item.display_name,
        vendor=item.vendor,
        category=item.category,
        matched_prefixes=item.matched_prefixes,
        supporting_classes=item.supporting_classes,
        documentation_url=item.documentation_url,
        catalog_version=item.catalog_version,
        detection_method=item.detection_method,
        confidence=item.confidence,
        coverage=item.coverage,
        evidence_type="INFERRED",
        classes_examined=None,
        classes_unmatched=None,
        evidence_index=evidence_index,
    )


def _unmatched_draft(item: UnmatchedCodeSummary, *, evidence_index: int | None) -> SdkDraft:
    return SdkDraft(
        finding_kind="unclassified",
        sdk_id=None,
        display_name="Unclassified Android code",
        vendor=None,
        category=None,
        matched_prefixes=(),
        supporting_classes=(),
        documentation_url=None,
        catalog_version=item.catalog_version,
        detection_method=DETECTION_METHOD,
        confidence=0.4,
        coverage=item.coverage,
        evidence_type="UNKNOWN",
        classes_examined=item.classes_examined,
        classes_unmatched=item.classes_unmatched,
        evidence_index=evidence_index,
    )


def _hash_evidence(run: ApkStaticRun, *, target_id: uuid.UUID, observed_at: datetime) -> EvidenceCreate:
    return EvidenceCreate(
        scan_id=None,
        target_type=TargetType.MOBILE_APPLICATION,
        target_id=target_id,
        platform=Platform.ANDROID,
        evidence_category="apk_file",
        evidence_type=EvidenceType.OBSERVED,
        title="APK SHA-256",
        description=(
            "The container gate computed the SHA-256 of the uploaded bytes before parsing. "
            "The APK file is not retained. The hash does not establish what the app does at runtime."
        ),
        observed_value={"sha256": run.sha256, "file_size_bytes": run.size_bytes},
        normalized_value=run.sha256,
        source="apk_container_gate",
        source_reference=f"apk:sha256:{run.sha256}",
        detection_method="apk_container_inspection",
        confidence=1.0,
        observed_at=observed_at,
        additional_metadata={"file_retained": False},
    )


def _package_evidence(
    manifest: ApkManifestExtraction, *, target_id: uuid.UUID, observed_at: datetime
) -> EvidenceCreate:
    package = _present_text(manifest.package_name) or ""
    return EvidenceCreate(
        scan_id=None,
        target_type=TargetType.MOBILE_APPLICATION,
        target_id=target_id,
        platform=Platform.ANDROID,
        evidence_category="apk_identity",
        evidence_type=EvidenceType.DECLARED,
        title=f"Declared package {package}"[:255],
        description=(
            "The manifest declares this package name. "
            "The declaration does not establish that the application ran."
        ),
        observed_value={"package_name": package},
        normalized_value=package,
        source=manifest.package_name.source,
        source_reference=manifest.package_name.source_reference,
        detection_method=manifest.package_name.detection_method,
        confidence=1.0,
        observed_at=observed_at,
        additional_metadata={"runtime_execution": "not_established"},
    )


def _warnings(manifest: ApkManifestExtraction, dex: DexInspection | None) -> list[dict[str, str]]:
    warnings = [{"code": item.code, "message": item.message} for item in manifest.warnings]
    if manifest.certificate_status != "present":
        warnings.append(
            {
                "code": "certificates_unavailable",
                "message": "No certificate metadata was extracted. Signature validity and trust were not assessed.",
            }
        )
    if dex is None:
        warnings.append({"code": "dex_not_available", "message": _DEX_MESSAGES["not_available"]})
        return warnings
    if dex.status == "not_available":
        warnings.append({"code": "dex_not_available", "message": _DEX_MESSAGES["not_available"]})
    if dex.status == "failed":
        warnings.append({"code": "dex_inspection_failed", "message": _DEX_MESSAGES["dex_inspection_failed"]})
    seen = {item["code"] for item in warnings}
    for code in (*dex.limit_reasons, *dex.warnings):
        if code in seen:
            continue
        seen.add(code)
        warnings.append({"code": code, "message": _DEX_MESSAGES.get(code, "DEX inspection was incomplete.")})
    return warnings


def _manifest_summary(manifest: ApkManifestExtraction) -> dict[str, object]:
    names = (
        "package_name",
        "version_name",
        "version_code",
        "min_sdk_version",
        "target_sdk_version",
        "application_label",
        "resolved_application_name",
    )
    summary: dict[str, object] = {name: _field(getattr(manifest, name)) for name in names}
    summary["component_count"] = len(manifest.components)
    summary["permission_count"] = len(manifest.permissions)
    summary["certificate_status"] = manifest.certificate_status
    summary["signature_blocks_present"] = list(manifest.signature_blocks_present)
    summary["apk_signature_verification"] = manifest.apk_signature_verification
    summary["certificate_trust"] = manifest.certificate_trust
    summary["parser_version"] = manifest.parser.parser_version
    summary["memory_limit"] = manifest.parser.memory_limit
    return summary


def _field(item: ExtractedValue) -> dict[str, object]:
    value: object = item.value
    if isinstance(value, str) and len(value) > 512:
        value = value[:512]
    return {"availability": item.availability, "value": value}


def _application_name(manifest: ApkManifestExtraction) -> str | None:
    resolved = _present_text(manifest.resolved_application_name)
    if resolved and not resolved.startswith(("@", "?")):
        return resolved[:255]
    label = _present_text(manifest.application_label)
    if label and not label.startswith(("@", "?")):
        return label[:255]
    return None


def _present_text(item: ExtractedValue) -> str | None:
    if item.availability != "present":
        return None
    if isinstance(item.value, str):
        text = item.value.strip()
        return text or None
    if isinstance(item.value, int):
        return str(item.value)
    return None


def _fit(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    return value[:limit]


def _small_int(value: str | None) -> int | None:
    if value is None or not value.isdigit():
        return None
    number = int(value)
    if number > 2_147_483_647:
        return None
    return number


def _created(saved: SavedAnalysis) -> ApkAnalysisCreated:
    draft = saved.draft
    return ApkAnalysisCreated(
        id=saved.id,
        status=draft.status,
        package_name=draft.package_name,
        application_name=draft.application_name,
        version_name=draft.version_name,
        version_code=draft.version_code,
        sha256=draft.sha256,
        permission_count=draft.permission_count,
        sdk_match_count=draft.sdk_match_count,
        coverage=draft.coverage,
        warnings=[AnalysisWarning(**item) for item in draft.warnings],
    )


def _list_item(saved: SavedAnalysis) -> ApkAnalysisListItem:
    draft = saved.draft
    return ApkAnalysisListItem(
        id=saved.id,
        status=draft.status,
        package_name=draft.package_name,
        application_name=draft.application_name,
        version_name=draft.version_name,
        version_code=draft.version_code,
        created_at=saved.created_at,
        permission_count=draft.permission_count,
        sdk_match_count=draft.sdk_match_count,
        coverage=draft.coverage,
    )


def _detail(saved: SavedAnalysis) -> ApkAnalysisDetail:
    created = _created(saved)
    draft = saved.draft
    unclassified = next((item for item in saved.sdks if item.draft.finding_kind == "unclassified"), None)
    return ApkAnalysisDetail(
        **created.model_dump(),
        mobile_app_id=saved.mobile_app_id,
        file_size_bytes=draft.file_size_bytes,
        dex_status=draft.dex_status,
        dex_coverage=draft.dex_coverage,
        classes_examined=draft.classes_examined,
        permission_catalog_version=draft.permission_catalog_version,
        sdk_catalog_version=draft.sdk_catalog_version,
        limitations=dict(draft.limitations),
        manifest_summary=dict(draft.manifest_summary),
        error_code=draft.error_code,
        error_message=draft.error_message,
        created_at=saved.created_at,
        completed_at=saved.completed_at,
        unclassified_classes_examined=None if unclassified is None else unclassified.draft.classes_examined,
        unclassified_classes_unmatched=None if unclassified is None else unclassified.draft.classes_unmatched,
    )


# Re-export the production cap so callers can assert it without reading the gate.
PRODUCTION_MAX_APK_BYTES = MAX_APK_BYTES
