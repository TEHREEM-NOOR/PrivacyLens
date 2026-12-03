"""Repository for UserConsent and UserConsentHistory."""

import uuid
from datetime import datetime, timezone

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.database.models.consent import UserConsent, UserConsentHistory


class ConsentRepository:
    """Data-access layer for user-scoped consent preferences and audit history."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def list_for_user(self, user_id: uuid.UUID) -> list[UserConsent]:
        stmt = select(UserConsent).where(UserConsent.user_id == user_id)
        return list(self.db.scalars(stmt).all())

    def get_by_category(self, user_id: uuid.UUID, category: str) -> UserConsent | None:
        stmt = select(UserConsent).where(
            UserConsent.user_id == user_id,
            UserConsent.category == category,
        )
        return self.db.scalar(stmt)

    def upsert_consent(
        self,
        *,
        user_id: uuid.UUID,
        category: str,
        granted: bool,
        policy_version: str,
        purpose: str,
    ) -> UserConsent:
        now = datetime.now(timezone.utc)
        existing = self.get_by_category(user_id, category)
        if existing is None:
            existing = UserConsent(
                user_id=user_id,
                category=category,
                granted=granted,
                policy_version=policy_version,
                purpose=purpose,
                decided_at=now,
            )
            self.db.add(existing)
        else:
            existing.granted = granted
            existing.policy_version = policy_version
            existing.purpose = purpose
            existing.decided_at = now

        history_entry = UserConsentHistory(
            user_id=user_id,
            category=category,
            granted=granted,
            policy_version=policy_version,
            purpose=purpose,
            recorded_at=now,
        )
        self.db.add(history_entry)
        self.db.commit()
        self.db.refresh(existing)
        return existing

    def list_history(self, user_id: uuid.UUID, limit: int = 50) -> list[UserConsentHistory]:
        stmt = (
            select(UserConsentHistory)
            .where(UserConsentHistory.user_id == user_id)
            .order_by(desc(UserConsentHistory.recorded_at))
            .limit(limit)
        )
        return list(self.db.scalars(stmt).all())
