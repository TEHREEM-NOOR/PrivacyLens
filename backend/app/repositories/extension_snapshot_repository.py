"""Persistence for extension snapshots, their resources, and evidence rows."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from app.database.models.extension_snapshot import ExtensionSnapshot, ExtensionSnapshotResource
from app.evidence.models import EvidenceRecord
from app.evidence.schemas import EvidenceCreate


class ExtensionSnapshotRepository:
    """Writes one snapshot and its evidence in a single transaction."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def get_by_client_id(
        self, user_id: uuid.UUID, client_snapshot_id: uuid.UUID
    ) -> ExtensionSnapshot | None:
        stmt = (
            select(ExtensionSnapshot)
            .options(selectinload(ExtensionSnapshot.resources))
            .where(
                ExtensionSnapshot.user_id == user_id,
                ExtensionSnapshot.client_snapshot_id == client_snapshot_id,
            )
        )
        return self.db.scalar(stmt)

    def get_owned(self, user_id: uuid.UUID, snapshot_id: uuid.UUID) -> ExtensionSnapshot | None:
        stmt = (
            select(ExtensionSnapshot)
            .options(selectinload(ExtensionSnapshot.resources))
            .where(
                ExtensionSnapshot.id == snapshot_id,
                ExtensionSnapshot.user_id == user_id,
            )
        )
        return self.db.scalar(stmt)

    def list_owned(
        self, user_id: uuid.UUID, *, page: int, page_size: int
    ) -> tuple[list[ExtensionSnapshot], int]:
        total = self.db.scalar(
            select(func.count())
            .select_from(ExtensionSnapshot)
            .where(ExtensionSnapshot.user_id == user_id)
        )
        stmt = (
            select(ExtensionSnapshot)
            .where(ExtensionSnapshot.user_id == user_id)
            .order_by(ExtensionSnapshot.inspected_at.desc(), ExtensionSnapshot.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        return list(self.db.scalars(stmt)), int(total or 0)

    def save(
        self,
        *,
        snapshot_id: uuid.UUID,
        user_id: uuid.UUID,
        website_id: uuid.UUID,
        client_snapshot_id: uuid.UUID,
        page_url: str,
        page_title: str,
        page_origin: str,
        inspected_at: datetime,
        first_party_resources: int,
        third_party_resources: int,
        omitted_resources: int,
        duplicate_resources: int,
        third_party_origins: int,
        resources: list[dict[str, str]],
        evidence: list[EvidenceCreate],
    ) -> tuple[Any, bool]:
        snapshot = ExtensionSnapshot(
            id=snapshot_id,
            user_id=user_id,
            website_id=website_id,
            client_snapshot_id=client_snapshot_id,
            page_url=page_url,
            page_title=page_title,
            page_origin=page_origin,
            inspected_at=inspected_at,
            first_party_resources=first_party_resources,
            third_party_resources=third_party_resources,
            omitted_resources=omitted_resources,
            duplicate_resources=duplicate_resources,
            third_party_origins=third_party_origins,
            status="accepted",
        )
        snapshot.resources = [
            ExtensionSnapshotResource(
                user_id=user_id,
                origin=item["origin"],
                sanitized_url=item["sanitized_url"],
                party=item["party"],
            )
            for item in resources
        ]
        self.db.add(snapshot)
        for payload in evidence:
            self.db.add(
                EvidenceRecord(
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
            )
        try:
            self.db.commit()
        except IntegrityError:
            self.db.rollback()
            existing = self.get_by_client_id(user_id, client_snapshot_id)
            if existing is not None:
                return existing, False
            raise
        self.db.refresh(snapshot)
        return snapshot, True
