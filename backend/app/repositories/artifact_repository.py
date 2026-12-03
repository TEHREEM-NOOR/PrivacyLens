"""Persistence for scan cookies, storage, network observations, and tracker domains."""

import uuid

from sqlalchemy import delete, desc, func, select
from sqlalchemy.orm import Session

from app.database.models.tracker import TrackerDomain
from app.database.models.web_artifacts import Cookie, NetworkObservation, StorageRecord
from app.evidence.models import EvidenceRecord
from app.evidence.schemas import EvidenceCreate
from app.services.scan_persistence import EXTERNAL_RESOURCE_TYPES, OBSERVATION_SOURCE, TRACKER_SOURCE


class ArtifactRepository:
    """Writes scan observations for an already authorized scan."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def commit(self) -> None:
        self.db.commit()

    def rollback(self) -> None:
        self.db.rollback()

    def replace_scan_results(
        self,
        *,
        user_id: uuid.UUID,
        scan_id: uuid.UUID,
        website_id: uuid.UUID,
        cookies: list[dict[str, object]],
        storage: list[dict[str, object]],
        network: list[dict[str, object]],
        evidence: list[EvidenceCreate],
    ) -> None:
        """Replace generated rows for one scan. Tracker registry rows are reused by domain."""
        self.db.execute(delete(Cookie).where(Cookie.scan_id == scan_id))
        self.db.execute(delete(StorageRecord).where(StorageRecord.scan_id == scan_id))
        self.db.execute(delete(NetworkObservation).where(NetworkObservation.scan_id == scan_id))
        self.db.execute(
            delete(EvidenceRecord).where(
                EvidenceRecord.scan_id == scan_id,
                EvidenceRecord.source.in_((OBSERVATION_SOURCE, TRACKER_SOURCE)),
            )
        )
        domain_ids = self._tracker_ids(cookies, network)
        for row in cookies:
            tracker_domain = row.get("tracker_domain")
            self.db.add(
                Cookie(
                    user_id=user_id,
                    scan_id=scan_id,
                    website_id=website_id,
                    tracker_domain_id=domain_ids.get(str(tracker_domain)) if tracker_domain else None,
                    name=str(row["name"]),
                    domain=str(row["domain"]),
                    path=row["path"] if isinstance(row["path"], str) else None,
                    expires_at=row["expires_at"],  # type: ignore[arg-type]
                    is_secure=row["is_secure"] if isinstance(row["is_secure"], bool) else None,
                    is_http_only=row["is_http_only"] if isinstance(row["is_http_only"], bool) else None,
                    same_site=row["same_site"] if isinstance(row["same_site"], str) else None,
                    party_type=str(row["party_type"]),
                    persistence_type=str(row["persistence_type"]),
                    known_provider=row["known_provider"] if isinstance(row["known_provider"], str) else None,
                    purpose=None,
                    classification_basis=(
                        row["classification_basis"] if isinstance(row["classification_basis"], str) else None
                    ),
                )
            )
        for row in storage:
            self.db.add(
                StorageRecord(
                    user_id=user_id,
                    scan_id=scan_id,
                    website_id=website_id,
                    storage_type=str(row["storage_type"]),
                    origin=str(row["origin"]),
                    key_name=str(row["key_name"]),
                    value_length=int(row["value_length"]),  # type: ignore[arg-type]
                    value_classification=str(row["value_classification"]),
                    is_accessible=bool(row["is_accessible"]),
                )
            )
        for row in network:
            tracker_domain = row.get("tracker_domain")
            self.db.add(
                NetworkObservation(
                    user_id=user_id,
                    scan_id=scan_id,
                    website_id=website_id,
                    tracker_domain_id=domain_ids.get(str(tracker_domain)) if tracker_domain else None,
                    request_url=str(row["request_url"]),
                    destination_domain=str(row["destination_domain"]),
                    resource_type=str(row["resource_type"]),
                    http_method=str(row["http_method"]),
                    status_code=row["status_code"] if isinstance(row["status_code"], int) else None,
                    is_third_party=bool(row["is_third_party"]),
                    party_type=str(row["party_type"]) if row.get("party_type") else None,
                    category=str(row["category"]),
                )
            )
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

    def _tracker_ids(
        self, cookies: list[dict[str, object]], network: list[dict[str, object]]
    ) -> dict[str, uuid.UUID]:
        domains = {
            str(row["tracker_domain"])
            for row in [*cookies, *network]
            if isinstance(row.get("tracker_domain"), str)
        }
        ids: dict[str, uuid.UUID] = {}
        for domain in domains:
            existing = self.db.scalar(select(TrackerDomain).where(TrackerDomain.domain == domain))
            if existing is None:
                from app.intelligence.trackers.dataset import DEFAULT_DATASET

                entry = next((item for item in DEFAULT_DATASET.entries if item.domain == domain), None)
                if entry is None:
                    continue
                existing = TrackerDomain(**entry.registry_fields())
                self.db.add(existing)
                self.db.flush()
            ids[domain] = existing.id
        return ids

    def list_cookies(
        self, *, user_id: uuid.UUID, scan_id: uuid.UUID, page: int, page_size: int
    ) -> tuple[list[Cookie], int]:
        return self._page(
            Cookie,
            (Cookie.user_id == user_id, Cookie.scan_id == scan_id),
            (Cookie.name, Cookie.domain, Cookie.id),
            page,
            page_size,
        )

    def list_storage(
        self, *, user_id: uuid.UUID, scan_id: uuid.UUID, page: int, page_size: int
    ) -> tuple[list[StorageRecord], int]:
        return self._page(
            StorageRecord,
            (StorageRecord.user_id == user_id, StorageRecord.scan_id == scan_id),
            (StorageRecord.key_name, StorageRecord.id),
            page,
            page_size,
        )

    def list_network(
        self,
        *,
        user_id: uuid.UUID,
        scan_id: uuid.UUID,
        page: int,
        page_size: int,
        resource_types: frozenset[str] | None = None,
    ) -> tuple[list[NetworkObservation], int]:
        filters = [NetworkObservation.user_id == user_id, NetworkObservation.scan_id == scan_id]
        if resource_types is not None:
            filters.append(NetworkObservation.resource_type.in_(tuple(resource_types)))
        return self._page(
            NetworkObservation,
            tuple(filters),
            (NetworkObservation.destination_domain, NetworkObservation.id),
            page,
            page_size,
        )

    def list_evidence(
        self,
        *,
        user_id: uuid.UUID,
        scan_id: uuid.UUID,
        page: int,
        page_size: int,
        category: str | None = None,
    ) -> tuple[list[EvidenceRecord], int]:
        filters = [EvidenceRecord.user_id == user_id, EvidenceRecord.scan_id == scan_id]
        if category is not None:
            filters.append(EvidenceRecord.evidence_category == category)
        return self._page(
            EvidenceRecord,
            tuple(filters),
            (desc(EvidenceRecord.observed_at), EvidenceRecord.id),
            page,
            page_size,
        )

    def _page(self, model, filters, order, page: int, page_size: int):
        stmt = select(model).where(*filters)
        total = self.db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        items = list(
            self.db.scalars(
                stmt.order_by(*order).offset((page - 1) * page_size).limit(page_size)
            ).all()
        )
        return items, int(total)


def external_resource_types() -> frozenset[str]:
    return EXTERNAL_RESOURCE_TYPES
