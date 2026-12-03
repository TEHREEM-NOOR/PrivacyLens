"""Persistence for owned APK analyses.

Website ``scans`` rows are not created here. The in-memory repository is the
unit-test store. PostgreSQL is the store used by the API.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Protocol

from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.database.models.apk_analysis import ApkAnalysis, ApkPermissionFinding, ApkSdkFinding
from app.database.models.target import MobileApplication
from app.evidence.models import EvidenceRecord
from app.evidence.schemas import EvidenceCreate, EvidenceType, Platform, TargetType


@dataclass(frozen=True)
class MobileAppDraft:
    package_name: str
    app_name: str | None
    version_name: str | None
    version_code: int | None
    min_sdk: int | None
    target_sdk: int | None
    sha256_hash: str
    file_size_bytes: int


@dataclass(frozen=True)
class PermissionDraft:
    permission_name: str
    manifest_element: str
    max_sdk_version: str | None
    catalog_status: str
    description: str | None
    category: str | None
    protection_level: str | None
    privacy_relevance: str | None
    documentation_reference: str | None
    catalog_version: str
    evidence_index: int | None


@dataclass(frozen=True)
class SdkDraft:
    finding_kind: str
    sdk_id: str | None
    display_name: str
    vendor: str | None
    category: str | None
    matched_prefixes: tuple[str, ...]
    supporting_classes: tuple[str, ...]
    documentation_url: str | None
    catalog_version: str
    detection_method: str
    confidence: float
    coverage: str
    evidence_type: str
    classes_examined: int | None
    classes_unmatched: int | None
    evidence_index: int | None


@dataclass(frozen=True)
class AnalysisDraft:
    user_id: uuid.UUID
    mobile_app: MobileAppDraft | None
    status: str
    coverage: str
    sha256: str
    file_size_bytes: int
    package_name: str | None
    application_name: str | None
    version_name: str | None
    version_code: str | None
    min_sdk: str | None
    target_sdk: str | None
    permission_count: int
    sdk_match_count: int
    classes_examined: int
    dex_status: str
    dex_coverage: str
    permission_catalog_version: str
    sdk_catalog_version: str
    warnings: tuple[dict[str, str], ...]
    limitations: dict[str, str]
    manifest_summary: dict[str, object]
    error_code: str | None
    error_message: str | None
    permissions: tuple[PermissionDraft, ...]
    sdks: tuple[SdkDraft, ...]
    evidence: tuple[EvidenceCreate, ...]


@dataclass(frozen=True)
class SavedPermission:
    id: uuid.UUID
    analysis_id: uuid.UUID
    evidence_id: uuid.UUID | None
    draft: PermissionDraft


@dataclass(frozen=True)
class SavedSdk:
    id: uuid.UUID
    analysis_id: uuid.UUID
    evidence_id: uuid.UUID | None
    draft: SdkDraft


@dataclass(frozen=True)
class SavedEvidence:
    id: uuid.UUID
    user_id: uuid.UUID
    apk_analysis_id: uuid.UUID
    created_at: datetime
    record: EvidenceCreate


@dataclass(frozen=True)
class SavedAnalysis:
    id: uuid.UUID
    user_id: uuid.UUID
    mobile_app_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime
    completed_at: datetime
    draft: AnalysisDraft
    sequence: int = 0
    permissions: tuple[SavedPermission, ...] = field(default_factory=tuple)
    sdks: tuple[SavedSdk, ...] = field(default_factory=tuple)
    evidence: tuple[SavedEvidence, ...] = field(default_factory=tuple)


class ApkAnalysisRepository(Protocol):
    def save(self, draft: AnalysisDraft) -> SavedAnalysis: ...

    def list_owned(
        self, user_id: uuid.UUID, *, page: int, page_size: int
    ) -> tuple[list[SavedAnalysis], int]: ...

    def get_owned(self, user_id: uuid.UUID, analysis_id: uuid.UUID) -> SavedAnalysis | None: ...


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _saved_permission(
    draft: PermissionDraft, *, analysis_id: uuid.UUID, evidence_ids: list[uuid.UUID]
) -> SavedPermission:
    evidence_id = None
    if draft.evidence_index is not None:
        evidence_id = evidence_ids[draft.evidence_index]
    return SavedPermission(
        id=uuid.uuid4(),
        analysis_id=analysis_id,
        evidence_id=evidence_id,
        draft=draft,
    )


def _saved_sdk(draft: SdkDraft, *, analysis_id: uuid.UUID, evidence_ids: list[uuid.UUID]) -> SavedSdk:
    evidence_id = None
    if draft.evidence_index is not None:
        evidence_id = evidence_ids[draft.evidence_index]
    return SavedSdk(id=uuid.uuid4(), analysis_id=analysis_id, evidence_id=evidence_id, draft=draft)


class MemoryApkAnalysisRepository:
    """Process-local store used by API tests. It does not open a database."""

    def __init__(self) -> None:
        self.apps: list[MobileApplication] = []
        self.rows: list[SavedAnalysis] = []

    def save(self, draft: AnalysisDraft) -> SavedAnalysis:
        app_id = self._app_id(draft)
        draft = _rebind_evidence(draft, app_id)
        analysis_id = uuid.uuid4()
        created = _now()
        evidence = tuple(
            SavedEvidence(
                id=uuid.uuid4(),
                user_id=draft.user_id,
                apk_analysis_id=analysis_id,
                created_at=created,
                record=item,
            )
            for item in draft.evidence
        )
        evidence_ids = [item.id for item in evidence]
        saved = SavedAnalysis(
            id=analysis_id,
            user_id=draft.user_id,
            mobile_app_id=app_id,
            created_at=created,
            updated_at=created,
            completed_at=created,
            draft=draft,
            sequence=len(self.rows) + 1,
            permissions=tuple(
                _saved_permission(item, analysis_id=analysis_id, evidence_ids=evidence_ids)
                for item in draft.permissions
            ),
            sdks=tuple(_saved_sdk(item, analysis_id=analysis_id, evidence_ids=evidence_ids) for item in draft.sdks),
            evidence=evidence,
        )
        self.rows.append(saved)
        return saved

    def list_owned(
        self, user_id: uuid.UUID, *, page: int, page_size: int
    ) -> tuple[list[SavedAnalysis], int]:
        owned = [row for row in self.rows if row.user_id == user_id]
        owned.sort(key=lambda row: row.sequence, reverse=True)
        start = (page - 1) * page_size
        return owned[start : start + page_size], len(owned)

    def get_owned(self, user_id: uuid.UUID, analysis_id: uuid.UUID) -> SavedAnalysis | None:
        for row in self.rows:
            if row.id == analysis_id and row.user_id == user_id:
                return row
        return None

    def _app_id(self, draft: AnalysisDraft) -> uuid.UUID | None:
        incoming = draft.mobile_app
        if incoming is None:
            return None
        for app in self.apps:
            if app.user_id == draft.user_id and app.sha256_hash == incoming.sha256_hash:
                return app.id
        app = MobileApplication(
            id=uuid.uuid4(),
            user_id=draft.user_id,
            package_name=incoming.package_name,
            app_name=incoming.app_name,
            platform="ANDROID",
            version_name=incoming.version_name,
            version_code=incoming.version_code,
            min_sdk=incoming.min_sdk,
            target_sdk=incoming.target_sdk,
            sha256_hash=incoming.sha256_hash,
            file_size_bytes=incoming.file_size_bytes,
        )
        self.apps.append(app)
        return app.id


class SqlApkAnalysisRepository:
    """One transaction for an analysis, its findings, and its evidence."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def save(self, draft: AnalysisDraft) -> SavedAnalysis:
        try:
            app_id = self._app_id(draft)
            draft = _rebind_evidence(draft, app_id)
            analysis = ApkAnalysis(
                user_id=draft.user_id,
                mobile_app_id=app_id,
                status=draft.status,
                coverage=draft.coverage,
                sha256=draft.sha256,
                file_size_bytes=draft.file_size_bytes,
                package_name=draft.package_name,
                application_name=draft.application_name,
                version_name=draft.version_name,
                version_code=draft.version_code,
                min_sdk=draft.min_sdk,
                target_sdk=draft.target_sdk,
                permission_count=draft.permission_count,
                sdk_match_count=draft.sdk_match_count,
                classes_examined=draft.classes_examined,
                dex_status=draft.dex_status,
                dex_coverage=draft.dex_coverage,
                permission_catalog_version=draft.permission_catalog_version,
                sdk_catalog_version=draft.sdk_catalog_version,
                warnings=list(draft.warnings),
                limitations=dict(draft.limitations),
                manifest_summary=dict(draft.manifest_summary),
                error_code=draft.error_code,
                error_message=draft.error_message,
                completed_at=_now(),
            )
            self.db.add(analysis)
            self.db.flush()
            evidence_ids = [self._insert_evidence(analysis.id, draft.user_id, item) for item in draft.evidence]
            for item in draft.permissions:
                self.db.add(self._permission_row(analysis.id, draft.user_id, app_id, item, evidence_ids))
            for item in draft.sdks:
                self.db.add(self._sdk_row(analysis.id, draft.user_id, app_id, item, evidence_ids))
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        saved = self.get_owned(draft.user_id, analysis.id)
        if saved is None:
            raise RuntimeError("The APK analysis row was not readable after it was stored.")
        return saved

    def list_owned(
        self, user_id: uuid.UUID, *, page: int, page_size: int
    ) -> tuple[list[SavedAnalysis], int]:
        stmt = select(ApkAnalysis).where(ApkAnalysis.user_id == user_id)
        total = int(self.db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
        rows = list(
            self.db.scalars(
                stmt.order_by(desc(ApkAnalysis.created_at), desc(ApkAnalysis.id))
                .offset((page - 1) * page_size)
                .limit(page_size)
            ).all()
        )
        return [self._summary(row) for row in rows], total

    def get_owned(self, user_id: uuid.UUID, analysis_id: uuid.UUID) -> SavedAnalysis | None:
        row = self.db.scalar(
            select(ApkAnalysis).where(ApkAnalysis.id == analysis_id, ApkAnalysis.user_id == user_id)
        )
        if row is None:
            return None
        return self._full(row)

    def _app_id(self, draft: AnalysisDraft) -> uuid.UUID | None:
        incoming = draft.mobile_app
        if incoming is None:
            return None
        existing = self.db.scalar(
            select(MobileApplication).where(
                MobileApplication.user_id == draft.user_id,
                MobileApplication.sha256_hash == incoming.sha256_hash,
            )
        )
        if existing is not None:
            return existing.id
        app = MobileApplication(
            user_id=draft.user_id,
            package_name=incoming.package_name,
            app_name=incoming.app_name,
            platform="ANDROID",
            version_name=incoming.version_name,
            version_code=incoming.version_code,
            min_sdk=incoming.min_sdk,
            target_sdk=incoming.target_sdk,
            sha256_hash=incoming.sha256_hash,
            file_size_bytes=incoming.file_size_bytes,
        )
        self.db.add(app)
        self.db.flush()
        return app.id

    def _insert_evidence(self, analysis_id: uuid.UUID, user_id: uuid.UUID, item: EvidenceCreate) -> uuid.UUID:
        row = EvidenceRecord(
            user_id=user_id,
            scan_id=None,
            apk_analysis_id=analysis_id,
            target_type=item.target_type.value,
            target_id=item.target_id,
            platform=item.platform.value,
            evidence_category=item.evidence_category,
            evidence_type=item.evidence_type.value,
            title=item.title,
            description=item.description,
            observed_value=item.observed_value,
            normalized_value=item.normalized_value,
            source=item.source,
            source_reference=item.source_reference,
            detection_method=item.detection_method,
            confidence=item.confidence,
            observed_at=item.observed_at,
            additional_metadata=item.additional_metadata,
        )
        self.db.add(row)
        self.db.flush()
        return row.id

    def _permission_row(
        self,
        analysis_id: uuid.UUID,
        user_id: uuid.UUID,
        app_id: uuid.UUID | None,
        item: PermissionDraft,
        evidence_ids: list[uuid.UUID],
    ) -> ApkPermissionFinding:
        evidence_id = evidence_ids[item.evidence_index] if item.evidence_index is not None else None
        return ApkPermissionFinding(
            user_id=user_id,
            analysis_id=analysis_id,
            mobile_app_id=app_id,
            permission_name=item.permission_name,
            manifest_element=item.manifest_element,
            max_sdk_version=item.max_sdk_version,
            catalog_status=item.catalog_status,
            description=item.description,
            category=item.category,
            protection_level=item.protection_level,
            privacy_relevance=item.privacy_relevance,
            documentation_reference=item.documentation_reference,
            catalog_version=item.catalog_version,
            evidence_type="DECLARED",
            runtime_grant="not_established",
            runtime_use="not_established",
            evidence_id=evidence_id,
        )

    def _sdk_row(
        self,
        analysis_id: uuid.UUID,
        user_id: uuid.UUID,
        app_id: uuid.UUID | None,
        item: SdkDraft,
        evidence_ids: list[uuid.UUID],
    ) -> ApkSdkFinding:
        evidence_id = evidence_ids[item.evidence_index] if item.evidence_index is not None else None
        return ApkSdkFinding(
            user_id=user_id,
            analysis_id=analysis_id,
            mobile_app_id=app_id,
            finding_kind=item.finding_kind,
            sdk_id=item.sdk_id,
            display_name=item.display_name,
            vendor=item.vendor,
            category=item.category,
            matched_prefixes=list(item.matched_prefixes),
            supporting_classes=list(item.supporting_classes),
            documentation_url=item.documentation_url,
            catalog_version=item.catalog_version,
            detection_method=item.detection_method,
            confidence=item.confidence,
            coverage=item.coverage,
            evidence_type=item.evidence_type,
            classes_examined=item.classes_examined,
            classes_unmatched=item.classes_unmatched,
            evidence_id=evidence_id,
        )

    def _summary(self, row: ApkAnalysis) -> SavedAnalysis:
        return SavedAnalysis(
            id=row.id,
            user_id=row.user_id,
            mobile_app_id=row.mobile_app_id,
            created_at=row.created_at,
            updated_at=row.updated_at,
            completed_at=row.completed_at or row.created_at,
            draft=_draft_from_row(row),
        )

    def _full(self, row: ApkAnalysis) -> SavedAnalysis:
        permissions = list(
            self.db.scalars(
                select(ApkPermissionFinding)
                .where(ApkPermissionFinding.analysis_id == row.id)
                .order_by(ApkPermissionFinding.created_at, ApkPermissionFinding.id)
            ).all()
        )
        sdks = list(
            self.db.scalars(
                select(ApkSdkFinding)
                .where(ApkSdkFinding.analysis_id == row.id)
                .order_by(ApkSdkFinding.created_at, ApkSdkFinding.id)
            ).all()
        )
        evidence_rows = list(
            self.db.scalars(
                select(EvidenceRecord)
                .where(EvidenceRecord.apk_analysis_id == row.id, EvidenceRecord.user_id == row.user_id)
                .order_by(EvidenceRecord.created_at, EvidenceRecord.id)
            ).all()
        )
        return SavedAnalysis(
            id=row.id,
            user_id=row.user_id,
            mobile_app_id=row.mobile_app_id,
            created_at=row.created_at,
            updated_at=row.updated_at,
            completed_at=row.completed_at or row.created_at,
            draft=_draft_from_row(row),
            permissions=tuple(_permission_from_row(item) for item in permissions),
            sdks=tuple(_sdk_from_row(item) for item in sdks),
            evidence=tuple(_evidence_from_row(item) for item in evidence_rows),
        )


def _rebind_evidence(draft: AnalysisDraft, target_id: uuid.UUID | None) -> AnalysisDraft:
    """Stamp the stored application id onto evidence prepared before that row existed."""
    if target_id is None or not draft.evidence:
        return draft
    evidence = tuple(item.model_copy(update={"target_id": target_id}) for item in draft.evidence)
    return replace(draft, evidence=evidence)


def _draft_from_row(row: ApkAnalysis) -> AnalysisDraft:
    warnings = tuple(row.warnings or [])
    return AnalysisDraft(
        user_id=row.user_id,
        mobile_app=None,
        status=row.status,
        coverage=row.coverage,
        sha256=row.sha256,
        file_size_bytes=int(row.file_size_bytes),
        package_name=row.package_name,
        application_name=row.application_name,
        version_name=row.version_name,
        version_code=row.version_code,
        min_sdk=row.min_sdk,
        target_sdk=row.target_sdk,
        permission_count=row.permission_count,
        sdk_match_count=row.sdk_match_count,
        classes_examined=row.classes_examined,
        dex_status=row.dex_status,
        dex_coverage=row.dex_coverage,
        permission_catalog_version=row.permission_catalog_version,
        sdk_catalog_version=row.sdk_catalog_version,
        warnings=warnings,
        limitations=dict(row.limitations or {}),
        manifest_summary=dict(row.manifest_summary or {}),
        error_code=row.error_code,
        error_message=row.error_message,
        permissions=(),
        sdks=(),
        evidence=(),
    )


def _permission_from_row(row: ApkPermissionFinding) -> SavedPermission:
    return SavedPermission(
        id=row.id,
        analysis_id=row.analysis_id,
        evidence_id=row.evidence_id,
        draft=PermissionDraft(
            permission_name=row.permission_name,
            manifest_element=row.manifest_element,
            max_sdk_version=row.max_sdk_version,
            catalog_status=row.catalog_status,
            description=row.description,
            category=row.category,
            protection_level=row.protection_level,
            privacy_relevance=row.privacy_relevance,
            documentation_reference=row.documentation_reference,
            catalog_version=row.catalog_version,
            evidence_index=None,
        ),
    )


def _sdk_from_row(row: ApkSdkFinding) -> SavedSdk:
    return SavedSdk(
        id=row.id,
        analysis_id=row.analysis_id,
        evidence_id=row.evidence_id,
        draft=SdkDraft(
            finding_kind=row.finding_kind,
            sdk_id=row.sdk_id,
            display_name=row.display_name,
            vendor=row.vendor,
            category=row.category,
            matched_prefixes=tuple(row.matched_prefixes or []),
            supporting_classes=tuple(row.supporting_classes or []),
            documentation_url=row.documentation_url,
            catalog_version=row.catalog_version,
            detection_method=row.detection_method,
            confidence=row.confidence,
            coverage=row.coverage,
            evidence_type=row.evidence_type,
            classes_examined=row.classes_examined,
            classes_unmatched=row.classes_unmatched,
            evidence_index=None,
        ),
    )


def _evidence_from_row(row: EvidenceRecord) -> SavedEvidence:
    record = EvidenceCreate(
        scan_id=row.scan_id,
        target_type=TargetType(row.target_type),
        target_id=row.target_id,
        platform=Platform(row.platform),
        evidence_category=row.evidence_category,
        evidence_type=EvidenceType(row.evidence_type),
        title=row.title,
        description=row.description,
        observed_value=row.observed_value,
        normalized_value=row.normalized_value,
        source=row.source,
        source_reference=row.source_reference,
        detection_method=row.detection_method,
        confidence=row.confidence,
        observed_at=row.observed_at,
        additional_metadata=dict(row.additional_metadata or {}),
    )
    return SavedEvidence(
        id=row.id,
        user_id=row.user_id,
        apk_analysis_id=row.apk_analysis_id or row.id,
        created_at=row.created_at,
        record=record,
    )
