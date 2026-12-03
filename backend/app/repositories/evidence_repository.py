"""Repository for standardized EvidenceRecord queries with strict user ownership."""

import uuid
from datetime import datetime

from sqlalchemy import Select, desc, func, select
from sqlalchemy.orm import Session

from app.evidence.models import EvidenceRecord
from app.evidence.schemas import EvidenceCreate


class EvidenceRepository:
    """User-isolated persistence and querying for unified evidence records."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def create(self, *, user_id: uuid.UUID, payload: EvidenceCreate) -> EvidenceRecord:
        record = EvidenceRecord(
            user_id=user_id,
            scan_id=payload.scan_id,
            target_type=payload.target_type.value,
            target_id=payload.target_id,
            platform=payload.platform.value,
            evidence_category=payload.evidence_category,
            evidence_type=payload.evidence_type.value,
            title=payload.title,
            description=payload.description,
            observed_value=payload.observed_value,
            normalized_value=payload.normalized_value,
            source=payload.source,
            source_reference=payload.source_reference,
            detection_method=payload.detection_method,
            confidence=payload.confidence,
            observed_at=payload.observed_at,
            additional_metadata=payload.additional_metadata,
        )
        self.db.add(record)
        self.db.commit()
        self.db.refresh(record)
        return record

    def get_owned_by_id(
        self, *, user_id: uuid.UUID, evidence_id: uuid.UUID
    ) -> EvidenceRecord | None:
        stmt = select(EvidenceRecord).where(
            EvidenceRecord.id == evidence_id,
            EvidenceRecord.user_id == user_id,
        )
        return self.db.scalar(stmt)

    def _filtered_statement(
        self,
        *,
        user_id: uuid.UUID,
        target_type: str | None = None,
        target_id: uuid.UUID | None = None,
        platform: str | None = None,
        evidence_type: str | None = None,
        evidence_category: str | None = None,
        date_from: datetime | None = None,
        date_to: datetime | None = None,
    ) -> Select[tuple[EvidenceRecord]]:
        stmt = select(EvidenceRecord).where(EvidenceRecord.user_id == user_id)
        if target_type is not None:
            stmt = stmt.where(EvidenceRecord.target_type == target_type)
        if target_id is not None:
            stmt = stmt.where(EvidenceRecord.target_id == target_id)
        if platform is not None:
            stmt = stmt.where(EvidenceRecord.platform == platform)
        if evidence_type is not None:
            stmt = stmt.where(EvidenceRecord.evidence_type == evidence_type)
        if evidence_category is not None:
            stmt = stmt.where(EvidenceRecord.evidence_category == evidence_category)
        if date_from is not None:
            stmt = stmt.where(EvidenceRecord.observed_at >= date_from)
        if date_to is not None:
            stmt = stmt.where(EvidenceRecord.observed_at <= date_to)
        return stmt

    def list_filtered(
        self,
        *,
        user_id: uuid.UUID,
        target_type: str | None = None,
        target_id: uuid.UUID | None = None,
        platform: str | None = None,
        evidence_type: str | None = None,
        evidence_category: str | None = None,
        date_from: datetime | None = None,
        date_to: datetime | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> tuple[list[EvidenceRecord], int]:
        base = self._filtered_statement(
            user_id=user_id,
            target_type=target_type,
            target_id=target_id,
            platform=platform,
            evidence_type=evidence_type,
            evidence_category=evidence_category,
            date_from=date_from,
            date_to=date_to,
        )
        total = self.db.scalar(select(func.count()).select_from(base.subquery())) or 0
        offset = (page - 1) * page_size
        items = list(
            self.db.scalars(
                base.order_by(desc(EvidenceRecord.observed_at), desc(EvidenceRecord.created_at))
                .offset(offset)
                .limit(page_size)
            ).all()
        )
        return items, int(total)

    def summarize_for_user(self, user_id: uuid.UUID) -> dict[str, dict[str, int] | int]:
        total = (
            self.db.scalar(
                select(func.count(EvidenceRecord.id)).where(EvidenceRecord.user_id == user_id)
            )
            or 0
        )

        def group_counts(column) -> dict[str, int]:
            rows = self.db.execute(
                select(column, func.count(EvidenceRecord.id))
                .where(EvidenceRecord.user_id == user_id)
                .group_by(column)
            ).all()
            return {str(key): int(count) for key, count in rows}

        return {
            "total": int(total),
            "by_evidence_type": group_counts(EvidenceRecord.evidence_type),
            "by_platform": group_counts(EvidenceRecord.platform),
            "by_category": group_counts(EvidenceRecord.evidence_category),
        }
