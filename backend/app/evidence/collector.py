"""Common collector contract for future M2/M3/M4/M5/M8 integrations."""

import uuid
from abc import ABC, abstractmethod
from typing import Any

from app.evidence.schemas import EvidenceCreate, Platform, TargetType


class BaseEvidenceCollector(ABC):
    """Abstract interface that every PRIVACYLENS collector implements.

    Collectors inspect a target and emit standardized `EvidenceCreate` objects
    without coupling directly to SQLAlchemy ORM sessions or database internals.
    """

    collector_name: str
    platform: Platform

    @abstractmethod
    def collect(
        self,
        *,
        target_type: TargetType,
        target_id: uuid.UUID,
        scan_id: uuid.UUID | None,
        payload: dict[str, Any],
    ) -> list[EvidenceCreate]:
        """Collect and normalize observations into standardized evidence schemas."""
