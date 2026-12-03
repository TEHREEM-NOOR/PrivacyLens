"""Consent management service enforcing default-deny privacy behavior."""

import uuid

from app.repositories.consent_repository import ConsentRepository
from app.schemas.consent import (
    CONSENT_CATEGORY_DEFAULTS,
    ConsentCategory,
    ConsentHistoryResponse,
    ConsentResponse,
    ConsentUpdateRequest,
)


class ConsentService:
    """Manages explicit user consent preferences and immutable consent history."""

    def __init__(self, repo: ConsentRepository) -> None:
        self.repo = repo

    def list_consents(self, user_id: uuid.UUID) -> list[ConsentResponse]:
        stored = {row.category: row for row in self.repo.list_for_user(user_id)}
        results: list[ConsentResponse] = []
        for category in ConsentCategory:
            existing = stored.get(category.value)
            if existing is not None:
                results.append(
                    ConsentResponse(
                        category=category,
                        granted=existing.granted,
                        policy_version=existing.policy_version,
                        purpose=existing.purpose,
                        decided_at=existing.decided_at,
                    )
                )
            else:
                results.append(
                    ConsentResponse(
                        category=category,
                        granted=False,
                        policy_version="1.0",
                        purpose=CONSENT_CATEGORY_DEFAULTS[category],
                        decided_at=None,
                    )
                )
        return results

    def update_consent(
        self,
        *,
        user_id: uuid.UUID,
        category: ConsentCategory,
        payload: ConsentUpdateRequest,
    ) -> ConsentResponse:
        purpose = (payload.purpose or "").strip() or CONSENT_CATEGORY_DEFAULTS[category]
        record = self.repo.upsert_consent(
            user_id=user_id,
            category=category.value,
            granted=payload.granted,
            policy_version=payload.policy_version,
            purpose=purpose,
        )
        return ConsentResponse(
            category=category,
            granted=record.granted,
            policy_version=record.policy_version,
            purpose=record.purpose,
            decided_at=record.decided_at,
        )

    def has_consent(self, user_id: uuid.UUID, category: ConsentCategory) -> bool:
        record = self.repo.get_by_category(user_id, category.value)
        return bool(record and record.granted)

    def get_history(self, user_id: uuid.UUID) -> list[ConsentHistoryResponse]:
        rows = self.repo.list_history(user_id)
        return [ConsentHistoryResponse.model_validate(row) for row in rows]
