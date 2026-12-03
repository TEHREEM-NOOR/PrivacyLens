"""Repository for User and RevokedToken persistence."""

import uuid
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models.user import RevokedToken, User


class UserRepository:
    """Data-access layer for user accounts and revoked JWTs."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def get_by_id(self, user_id: uuid.UUID) -> User | None:
        return self.db.scalar(select(User).where(User.id == user_id))

    def get_by_email(self, email: str) -> User | None:
        return self.db.scalar(select(User).where(User.email == email.strip().lower()))

    def create(self, *, email: str, hashed_password: str, full_name: str) -> User:
        user = User(
            email=email.strip().lower(),
            hashed_password=hashed_password,
            full_name=full_name,
        )
        self.db.add(user)
        self.db.commit()
        self.db.refresh(user)
        return user

    def update(self, user: User, *, full_name: str | None = None, retention_days: int | None = None) -> User:
        if full_name is not None:
            user.full_name = full_name
        if retention_days is not None:
            user.retention_days = retention_days
        self.db.commit()
        self.db.refresh(user)
        return user

    def delete(self, user: User) -> None:
        self.db.delete(user)
        self.db.commit()

    def is_token_revoked(self, jti: str) -> bool:
        found = self.db.scalar(select(RevokedToken.id).where(RevokedToken.jti == jti))
        return found is not None

    def revoke_token(
        self,
        *,
        jti: str,
        user_id: uuid.UUID,
        token_type: str,
        expires_at: datetime,
    ) -> None:
        if self.is_token_revoked(jti):
            return
        record = RevokedToken(
            jti=jti,
            user_id=user_id,
            token_type=token_type,
            expires_at=expires_at,
        )
        self.db.add(record)
        self.db.commit()
