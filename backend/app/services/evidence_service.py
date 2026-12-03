"""Unified Evidence service enforcing ownership and epistemic separation."""

import uuid
from datetime import datetime

from app.evidence.models import EvidenceRecord
from app.evidence.schemas import (
    EvidenceCreate,
    EvidenceResponse,
    EvidenceSummaryResponse,
    EvidenceType,
    PaginatedEvidenceResponse,
    Platform,
    TargetType,
)
from app.repositories.evidence_repository import EvidenceRepository
from app.repositories.target_repository import TargetRepository
from app.services.exceptions import NotFoundError


class EvidenceService:
    """Validates ownership and manages normalized privacy evidence records."""

    def __init__(self, evidence_repo: EvidenceRepository, target_repo: TargetRepository) -> None:
        self.evidence_repo = evidence_repo
        self.target_repo = target_repo

    def create_evidence(
        self, *, user_id: uuid.UUID, payload: EvidenceCreate
    ) -> EvidenceResponse:
        # Enforce target ownership so a user cannot attach evidence to another user's target
        if payload.target_type == TargetType.WEBSITE:
            target = self.target_repo.get_website_owned(user_id, payload.target_id)
        else:
            target = self.target_repo.get_mobile_app_owned(user_id, payload.target_id)

        if target is None:
            raise NotFoundError(
                f"Target {payload.target_type.value} ({payload.target_id}) was not found for this user."
            )

        if payload.scan_id is not None:
            scan = self.target_repo.get_scan_owned(user_id, payload.scan_id)
            if scan is None:
                raise NotFoundError(f"Scan ({payload.scan_id}) was not found for this user.")

        record = self.evidence_repo.create(user_id=user_id, payload=payload)
        return EvidenceResponse.model_validate(record)

    def get_evidence(self, *, user_id: uuid.UUID, evidence_id: uuid.UUID) -> EvidenceResponse:
        record = self.evidence_repo.get_owned_by_id(user_id=user_id, evidence_id=evidence_id)
        if record is None:
            raise NotFoundError("Evidence record not found.")
        return EvidenceResponse.model_validate(record)

    def list_evidence(
        self,
        *,
        user_id: uuid.UUID,
        target_type: TargetType | None = None,
        target_id: uuid.UUID | None = None,
        platform: Platform | None = None,
        evidence_type: EvidenceType | None = None,
        evidence_category: str | None = None,
        date_from: datetime | None = None,
        date_to: datetime | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> PaginatedEvidenceResponse:
        items, total = self.evidence_repo.list_filtered(
            user_id=user_id,
            target_type=target_type.value if target_type else None,
            target_id=target_id,
            platform=platform.value if platform else None,
            evidence_type=evidence_type.value if evidence_type else None,
            evidence_category=evidence_category,
            date_from=date_from,
            date_to=date_to,
            page=page,
            page_size=page_size,
        )
        return PaginatedEvidenceResponse(
            items=[EvidenceResponse.model_validate(item) for item in items],
            total=total,
            page=page,
            page_size=page_size,
        )

    def get_summary(self, *, user_id: uuid.UUID) -> EvidenceSummaryResponse:
        summary = self.evidence_repo.summarize_for_user(user_id)
        return EvidenceSummaryResponse(
            total=int(summary["total"]),
            by_evidence_type=dict(summary["by_evidence_type"]),
            by_platform=dict(summary["by_platform"]),
            by_category=dict(summary["by_category"]),
        )
